"use strict";
// 备份文件层：导出、恢复与元数据预览的纯函数实现（路径由调用方确定，便于测试与主进程复用）。
// - writeBackupFile：全部条目和分类列表加密写入（备份口令独立 Argon2id 派生）。
// - inspectBackupFile：只读封套元数据，不解密、不需要保险箱密钥（时间/版本/记录数）。
// - decryptBackupFile：只解密并校验，不碰任何数据库。供 restoreBackupFile 与「数据库损坏后的恢复」共用，
//   保证两条路的解密与校验是同一份实现。
// - restoreBackupFile：校验后用当前保险箱密钥重新加密并原子替换条目，同时在同一事务里合并分类列表
//   （失败一起回滚）。
const fs = require("node:fs");
const crypto = require("node:crypto");
const argon2 = require("argon2");
const { BACKUP_FORMAT, BACKUP_VERSION, BACKUP_KDF, MAX_BACKUP_BYTES, MAX_BACKUP_PLAINTEXT_BYTES, validateBackupPayload, validateBackupEnvelope } = require("./backup-format.cjs");
const { encryptObject, decryptObject } = require("./vault-crypto.cjs");
const { atomicReplaceEntries } = require("./db-safety.cjs");
const { readCategories, listCategories, planCategoryRestore, writeCategories } = require("./categories.cjs");

const b64 = b => Buffer.from(b).toString("base64");

async function deriveBackupKey(password, salt) {
  if (typeof password !== "string" || password.length < 12) throw new Error("备份口令至少需要 12 个字符。");
  return argon2.hash(password, { type: argon2.argon2id, salt, timeCost: BACKUP_KDF.timeCost, memoryCost: BACKUP_KDF.memoryCost, parallelism: BACKUP_KDF.parallelism, hashLength: BACKUP_KDF.hashLength, raw: true });
}

async function writeBackupFile(db, key, password, filePath) {
  // 备份只含在用记录，不含回收站（回收站里的记录仍然加密，到期自动彻底删除）。
  const entries = db.prepare("SELECT * FROM entries WHERE deleted_at IS NULL ORDER BY created_at ASC").all()
    .map(r => ({ id: r.id, ...decryptObject(r.id, r, key), createdAt: r.created_at, updatedAt: r.updated_at }));
  // 分类名称和记录一样只存在于加密内容里；封套上的明文元数据不含分类信息。
  const categories = readCategories(db, key);
  const exportedAt = new Date().toISOString();
  const plain = JSON.stringify({ format: BACKUP_FORMAT, version: BACKUP_VERSION, exportedAt, entries, categories });
  if (Buffer.byteLength(plain, "utf8") > MAX_BACKUP_PLAINTEXT_BYTES) throw new Error("密码库内容过大，无法创建当前格式的备份。");
  const salt = crypto.randomBytes(16), nonce = crypto.randomBytes(12), backupKey = await deriveBackupKey(password, salt);
  try {
    const c = crypto.createCipheriv("aes-256-gcm", backupKey, nonce);
    c.setAAD(Buffer.from(BACKUP_FORMAT + ":" + BACKUP_VERSION));
    const ciphertext = Buffer.concat([c.update(plain, "utf8"), c.final()]);
    // exportedAt/entryCount 为封套明文元数据，供恢复前预览（规划 §9.2：解密前不展示敏感内容）。
    const envelope = { format: BACKUP_FORMAT, version: BACKUP_VERSION, kdf: BACKUP_KDF, salt: b64(salt), nonce: b64(nonce), tag: b64(c.getAuthTag()), ciphertext: b64(ciphertext), exportedAt, entryCount: entries.length };
    fs.writeFileSync(filePath, JSON.stringify(envelope), { mode: 0o600 });
    return { ok: true, count: entries.length, exportedAt };
  } finally { backupKey.fill(0); }
}

function readEnvelopeFile(filePath) {
  const stat = fs.statSync(filePath);
  if (stat.size < 100 || stat.size > MAX_BACKUP_BYTES) throw new Error("备份文件大小无效（允许范围 100 B 至 50 MB）。");
  try { return JSON.parse(fs.readFileSync(filePath, "utf8")); } catch { throw new Error("无法读取备份文件，文件可能已损坏。"); }
}

function inspectBackupFile(filePath) {
  const env = readEnvelopeFile(filePath);
  validateBackupEnvelope(env);
  return { format: env.format, version: env.version, exportedAt: env.exportedAt || null, entryCount: Number.isInteger(env.entryCount) ? env.entryCount : null };
}

async function decryptBackupFile(filePath, password) {
  const env = readEnvelopeFile(filePath);
  const { salt, nonce, tag, ciphertext, version } = validateBackupEnvelope(env);
  const backupKey = await deriveBackupKey(password, salt);
  let plain = null;
  try {
    const d = crypto.createDecipheriv("aes-256-gcm", backupKey, nonce);
    d.setAAD(Buffer.from(BACKUP_FORMAT + ":" + version));
    d.setAuthTag(tag);
    plain = Buffer.concat([d.update(ciphertext), d.final()]);
    let data; try { data = JSON.parse(plain.toString("utf8")); } catch { throw new Error("备份数据无法解析。"); }
    const entries = validateBackupPayload(data);
    // 第 2 版及以后的备份带分类列表；第 1 版备份不带。
    return { version, entries, categories: version >= 2 ? data.categories : [] };
  } catch (e) {
    if (["备份格式", "备份记录", "备份中", "备份数据", "备份分类"].some(x => e.message?.includes(x))) throw e;
    throw new Error("备份口令错误，或备份文件已损坏。");
  } finally { backupKey.fill(0); if (plain) plain.fill(0); }
}

async function restoreBackupFile(db, key, password, filePath, guard) {
  const { entries, categories } = await decryptBackupFile(filePath, password);
  // 派生备份密钥期间保险箱可能被锁定或主密码被修改：提交前确认状态没变，避免用已经失效的密钥写入记录。
  if (guard) guard();
  const now = new Date().toISOString();
  const rows = entries.map(e => ({ id: e.id, ...encryptObject(e.id, e, key), created_at: e.createdAt || now, updated_at: e.updatedAt || now }));
  // 分类合并要先读当前列表，所以在事务外算好；分类列表与记录替换放进同一个事务，失败一起回滚。
  const current = listCategories(db, key);
  const merged = planCategoryRestore(current, categories, entries);
  const count = atomicReplaceEntries(db, rows, () => writeCategories(db, key, merged));
  return { ok: true, count, categoriesAdded: merged.length - current.length };
}

module.exports = { writeBackupFile, inspectBackupFile, decryptBackupFile, restoreBackupFile };
