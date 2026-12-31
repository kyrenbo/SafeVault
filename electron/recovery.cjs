// 数据库损坏后的恢复路径（PLAN「设计记录：数据库损坏后的恢复路径」）。
//
// 原则：先验证，后动文件。校验新主密码、试解备份都不碰数据目录；
// 两样都通过了才给损坏的文件改名（不删除）、新建空保险库、写入记录。
// 第 3 步的写入在一个事务里完成，失败时新库回滚为空，不会留下写了一半的记录。
const fs = require("node:fs");
const crypto = require("node:crypto");
const { openDatabase } = require("./db-safety.cjs");
const { encryptObject } = require("./vault-crypto.cjs");
const { deriveMasterKey, verifierOf } = require("./vault-password.cjs");
const { listCategories, planCategoryRestore, writeCategories } = require("./categories.cjs");
const { inspectBackupFile, decryptBackupFile } = require("./backup.cjs");

const MIN_MASTER_PASSWORD = 12;

// 把 db-safety 抛出的错误归成界面能说清的四类，并保留原始信息。
// 认不出来的归为「无法读取」——不假装知道原因。
function classifyOpenError(error) {
  const detail = error && error.message ? error.message : String(error);
  if (/数据库文件为空/.test(detail)) return { kind: "empty", detail };
  if (/完整性检查/.test(detail)) return { kind: "integrity", detail };
  if (/SafeVault 要求/.test(detail)) return { kind: "schema", detail };
  return { kind: "unreadable", detail };
}

const REASON_TEXT = {
  empty: "数据库文件是空的（0 字节）。",
  // SQLite 对内容损坏的库在打开阶段就报「malformed」，走不到完整性检查那一步，也归在这一类。
  unreadable: "数据库文件无法读取：它可能已损坏，或者不是 SafeVault 的数据库文件。",
  schema: "数据库文件的结构与 SafeVault 要求的不一致。",
  integrity: "数据库的完整性检查没有通过。",
};

function reasonText(kind) {
  return REASON_TEXT[kind] || REASON_TEXT.unreadable;
}

// 校验新主密码。与修改主密码、新建保险箱用同一套规则：至少 12 个字符、不得命中常见密码。
// isWeak 是主进程的校验器（与界面共用同一份规则模块和字典）。只做检查，不碰任何文件。
async function validateNewMasterPassword(password, isWeak) {
  if (typeof password !== "string" || password.length < MIN_MASTER_PASSWORD) {
    throw new Error(`新主密码至少 ${MIN_MASTER_PASSWORD} 个字符。`);
  }
  if (typeof isWeak === "function" && (await isWeak(password)) === true) {
    throw new Error("这个主密码太常见或容易被猜到，请换一个。");
  }
}

// 试解备份：只读备份文件，不碰数据目录。
// 派生密钥与解密在 backup.cjs 的 decryptBackupFile 里完成，临时明文在那里清零；
// 返回的 entries / categories 是解密后的记录内容，由调用方只在内存里使用，不落盘。
async function probeBackup(filePath, password) {
  const info = inspectBackupFile(filePath);
  const { entries, categories } = await decryptBackupFile(filePath, password);
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new Error("这份备份里没有记录，无法用它恢复。");
  }
  return { info, entries, categories };
}

// 第 3 步：给损坏的文件改名、新建空保险库、写入记录。调用方已先跑过上面两步校验。
// 返回新的数据库句柄与保险箱密钥，由调用方接管（用完由调用方清零密钥）。
// 改名之后任何一步失败，损坏文件的副本都留在旁边；错误对象上带 savedPath，调用方告诉用户。
async function performRecovery({ dbPath, newMasterPassword, backupPassword, backupPath, isWeak, now = Date.now() }) {
  await validateNewMasterPassword(newMasterPassword, isWeak);
  const backup = await probeBackup(backupPath, backupPassword);

  const stamp = new Date(now).toISOString().replace(/[:.]/g, "-");
  const savedPath = `${dbPath}.corrupt-${stamp}`;
  fs.renameSync(dbPath, savedPath);

  let db;
  let key;
  try {
    db = openDatabase(dbPath); // 原文件已改名：这里新建一个空库
    const salt = crypto.randomBytes(16);
    key = await deriveMasterKey(newMasterPassword, salt);
    // 与 createVault 写入的三行一致（salt / verifier / version），保证恢复出来的保险库与正常新建的相同。
    const insert = db.transaction(() => {
      db.prepare("INSERT INTO meta(key,value) VALUES('salt',?)").run(salt.toString("base64"));
      db.prepare("INSERT INTO meta(key,value) VALUES('verifier',?)").run(verifierOf(key));
      db.prepare("INSERT INTO meta(key,value) VALUES('version','1')").run();
      const at = new Date(now).toISOString();
      const add = db.prepare("INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES(@id,@nonce,@ciphertext,@tag,@created_at,@updated_at)");
      for (const e of backup.entries) {
        add.run({ id: e.id, ...encryptObject(e.id, e, key), created_at: e.createdAt || at, updated_at: e.updatedAt || at });
      }
      // 新库还没有分类列表，listCategories 会先播种默认分类；合并规则与常规恢复相同。
      const current = listCategories(db, key);
      writeCategories(db, key, planCategoryRestore(current, backup.categories, backup.entries));
    });
    insert();
    return { db, key, savedPath, count: backup.entries.length };
  } catch (error) {
    if (db) { try { db.close(); } catch (_) { /* 保留原始错误 */ } }
    if (key) key.fill(0);
    error.savedPath = savedPath;
    throw error;
  }
}

module.exports = { MIN_MASTER_PASSWORD, classifyOpenError, reasonText, validateNewMasterPassword, probeBackup, performRecovery };
