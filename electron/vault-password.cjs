"use strict";
// 主密码的派生、校验与修改。创建、解锁、修改三处共用同一套派生参数和校验值算法。
// 修改主密码的过程：
//   1. 校验当前主密码（已解锁也要再输一次），检查新主密码的长度、是否与当前相同、是否属于常见密码。
//   2. 生成新的盐并派生新密钥。
//   3. 在一个同步事务里用新密钥重新加密全部记录和全部 vault_meta 条目（分类列表、备份历史），
//      更新 meta 里的盐和校验值；提交前逐条用新密钥解密比对，并做完整性检查。任何一步失败整体回滚。
// 事务是同步的：两次密钥派生之后的提交阶段不会让出事件循环，锁定等事件不可能插在提交之前；
// 派生期间如果发生锁定，由调用方传入的 guard 在提交前抛出，此时数据库尚未改动。
// 进程在事务中途崩溃或断电时，未提交的事务由 SQLite 在下次打开时回滚，旧主密码仍然可用。
const crypto = require("node:crypto");
const argon2 = require("argon2");
const { encryptObject, decryptObject } = require("./vault-crypto.cjs");
const { checkIntegrity } = require("./db-safety.cjs");

const MASTER_MIN_LENGTH = 12;
const VERIFIER_LABEL = "SafeVault vault verifier v1";
const KDF_PARAMS = Object.freeze({ timeCost: 3, memoryCost: 65536, parallelism: 1, hashLength: 32 });

const b64 = b => Buffer.from(b).toString("base64");
const from64 = s => Buffer.from(s, "base64");

async function deriveMasterKey(password, salt) {
  return argon2.hash(password, { ...KDF_PARAMS, type: argon2.argon2id, salt, raw: true });
}

function verifierOf(key) {
  return crypto.createHmac("sha256", key).update(VERIFIER_LABEL).digest("hex");
}

function readAuth(db) {
  const salt = db.prepare("SELECT value FROM meta WHERE key='salt'").get();
  const verifier = db.prepare("SELECT value FROM meta WHERE key='verifier'").get();
  if (!salt || !verifier) throw new Error("尚未创建保险箱。");
  return { salt: from64(salt.value), verifier: verifier.value };
}

// 用给定密码试着解锁，成功返回密钥，失败返回 null（测试与诊断用）。
async function tryUnlock(db, password) {
  const auth = readAuth(db);
  const key = await deriveMasterKey(password, auth.salt);
  if (crypto.timingSafeEqual(Buffer.from(verifierOf(key)), Buffer.from(auth.verifier))) return key;
  key.fill(0);
  return null;
}

// 修改主密码。成功返回 { ok, key }，key 是新的保险箱密钥，由调用方接管（旧的由调用方作废）。
// isWeak(newPassword) 判定新主密码是否属于常见或可猜测的密码；guard() 在提交前调用，抛出即取消修改。
// derive / encrypt / decrypt 默认是正式实现，测试可以换成会出错或会中断的实现。
async function changeMasterPassword(db, { currentPassword, newPassword, isWeak, guard, derive = deriveMasterKey, encrypt = encryptObject, decrypt = decryptObject }) {
  if (typeof newPassword !== "string" || newPassword.length < MASTER_MIN_LENGTH) throw new Error(`新主密码至少需要 ${MASTER_MIN_LENGTH} 个字符。`);
  if (typeof currentPassword !== "string" || !currentPassword) throw new Error("请输入当前主密码。");
  const auth = readAuth(db);
  const currentKey = await derive(currentPassword, auth.salt);
  let verified = false;
  try {
    verified = crypto.timingSafeEqual(Buffer.from(verifierOf(currentKey)), Buffer.from(auth.verifier));
  } finally {
    if (!verified) currentKey.fill(0);
  }
  if (!verified) throw new Error("当前主密码不正确。");
  if (newPassword === currentPassword) { currentKey.fill(0); throw new Error("新主密码不能与当前主密码相同。"); }
  if (isWeak(newPassword)) { currentKey.fill(0); throw new Error("新主密码属于常见或容易被猜到的密码，请换一个。"); }
  const newSalt = crypto.randomBytes(16);
  const newKey = await derive(newPassword, newSalt);
  try {
    if (guard) guard();
    db.transaction(() => {
      // 每一行都解密后用新密钥重新加密，再解密一次与原文比对，比对不上就抛错，整个事务回滚。
      const reencrypt = (aad, row, update) => {
        const plain = decrypt(aad, row, currentKey);
        const enc = encrypt(aad, plain, newKey);
        if (JSON.stringify(decrypt(aad, enc, newKey)) !== JSON.stringify(plain)) throw new Error("重新加密后的校验没有通过，已取消修改。");
        update(enc);
      };
      const updateEntry = db.prepare("UPDATE entries SET nonce=?,ciphertext=?,tag=? WHERE id=?");
      for (const row of db.prepare("SELECT id,nonce,ciphertext,tag FROM entries").all()) {
        reencrypt(row.id, row, enc => updateEntry.run(enc.nonce, enc.ciphertext, enc.tag, row.id));
      }
      const updateMeta = db.prepare("UPDATE vault_meta SET nonce=?,ciphertext=?,tag=? WHERE key=?");
      for (const row of db.prepare("SELECT key,nonce,ciphertext,tag FROM vault_meta").all()) {
        reencrypt(row.key, row, enc => updateMeta.run(enc.nonce, enc.ciphertext, enc.tag, row.key));
      }
      db.prepare("UPDATE meta SET value=? WHERE key='verifier'").run(verifierOf(newKey));
      db.prepare("UPDATE meta SET value=? WHERE key='salt'").run(b64(newSalt));
      checkIntegrity(db);
    })();
  } catch (error) {
    newKey.fill(0);
    throw error;
  } finally {
    currentKey.fill(0);
  }
  return { ok: true, key: newKey };
}

module.exports = { MASTER_MIN_LENGTH, KDF_PARAMS, deriveMasterKey, verifierOf, tryUnlock, changeMasterPassword };
