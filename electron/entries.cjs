"use strict";
// 记录（entries 表）读写层：纯函数实现（数据库句柄与保险箱密钥由调用方传入，便于测试与主进程复用）。
// - listEntries：解密全部在用记录，连同明文列 created_at/updated_at 一起返回给渲染进程。
// - findEntry：取单条已解密的在用记录（计算验证码时用），不存在或已在回收站时返回 null。
// - saveEntry：创建或更新记录。passwordChangedAt（密码最后修改时间，ms 时间戳）只由主进程维护：
//   新建记录写入当前时间；更新时仅当新密码与库中旧密码不同才重置为当前时间，否则保留库中旧值
//   （改名称、分类、标签、收藏都不会清零密码年龄）；客户端传入的值一律忽略。
//   保存到一条已在回收站里的记录（按 id）时，保存后它回到在用状态。
// - 两步验证码设置（totp：密钥、算法、位数、周期）是记录的可选字段：传入时由主进程规范化后入库，不传表示没有。
// - 回收站：删除不删行，只写入 deleted_at（放进回收站的时间，ms），密文原样保留；保留 TRASH_RETENTION_MS，
//   到期后由 purgeExpiredTrash 彻底删除。没有直接删除在用记录的路径，在用记录只能先进回收站。
//   listTrash 只返回摘要，不把回收站记录的密码、备注和验证码密钥发给渲染进程。
const crypto = require("node:crypto");
const { encryptObject, decryptObject } = require("./vault-crypto.cjs");
const { normalizeTotpConfig } = require("./totp.cjs");

const TRASH_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

function listEntries(db, key) {
  return db.prepare("SELECT * FROM entries WHERE deleted_at IS NULL ORDER BY updated_at DESC").all().map(row => ({ id:row.id, ...decryptObject(row.id,row,key), createdAt:row.created_at, updatedAt:row.updated_at }));
}

function findEntry(db, key, id) {
  const row = db.prepare("SELECT nonce,ciphertext,tag FROM entries WHERE id=? AND deleted_at IS NULL").get(id);
  return row ? decryptObject(id, row, key) : null;
}

function saveEntry(db, key, input) {
  const now = new Date().toISOString();
  const id = input.id || crypto.randomUUID();
  const safe = { title:String(input.title||"").slice(0,120), username:String(input.username||"").slice(0,250),
    password:String(input.password||"").slice(0,2000), url:String(input.url||"").slice(0,1000),
    category:String(input.category||"其他").slice(0,40), notes:String(input.notes||"").slice(0,5000),
    favorite:!!input.favorite,
    tags: Array.isArray(input.tags)
      ? [...new Set(input.tags.map(t => String(t||"").trim()).filter(Boolean))].slice(0, 8).map(t => t.slice(0, 40))
      : [] };
  if (!safe.title.trim()) throw new Error("请填写名称。");
  if (!safe.password) throw new Error("请填写密码。");
  // 校验失败会在这里抛出，此时还没有写库。
  if (input.totp !== undefined) safe.totp = normalizeTotpConfig(input.totp);
  const old = db.prepare("SELECT nonce,ciphertext,tag,created_at FROM entries WHERE id=?").get(id);
  const previous = old ? decryptObject(id, old, key) : null;
  // 密码年龄只跟密码本身走：严格相等即视为未修改并沿用库中旧值。1.3 之前的旧记录没有该字段，
  // 未改密码时保持缺省（密码健康检查按“年龄未知”处理），不凭空记成“刚刚修改”。
  safe.passwordChangedAt = !previous || previous.password !== safe.password ? Date.now() : previous.passwordChangedAt;
  const enc = encryptObject(id, safe, key);
  // 同一条记录如果正在回收站里，保存后回到在用状态，不出现“保存成功却看不到”。
  db.prepare(`INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at)
    VALUES(@id,@nonce,@ciphertext,@tag,@created_at,@updated_at)
    ON CONFLICT(id) DO UPDATE SET nonce=@nonce,ciphertext=@ciphertext,tag=@tag,updated_at=@updated_at,deleted_at=NULL`)
    .run({id,...enc,created_at:old?.created_at||now,updated_at:now});
  return {ok:true,id};
}

// 把在用记录放进回收站。记录不存在或已经在回收站时不改动（moved 为 0）。
function moveToTrash(db, id, now = Date.now()) {
  const { changes } = db.prepare("UPDATE entries SET deleted_at=? WHERE id=? AND deleted_at IS NULL").run(now, id);
  return { ok:true, moved:changes };
}

// 彻底删除保留满 TRASH_RETENTION_MS 的回收站记录，返回删除条数。
function purgeExpiredTrash(db, now = Date.now()) {
  return db.prepare("DELETE FROM entries WHERE deleted_at IS NOT NULL AND deleted_at<=?").run(now - TRASH_RETENTION_MS).changes;
}

// 回收站摘要列表（先清掉已到期的），最近删除的在前。只含展示和还原要用的字段。
function listTrash(db, key, now = Date.now()) {
  purgeExpiredTrash(db, now);
  return db.prepare("SELECT id,nonce,ciphertext,tag,deleted_at FROM entries WHERE deleted_at IS NOT NULL ORDER BY deleted_at DESC").all()
    .map(row => { const e = decryptObject(row.id,row,key); return { id:row.id, title:e.title, username:e.username, category:e.category, deletedAt:row.deleted_at, expiresAt:row.deleted_at + TRASH_RETENTION_MS }; });
}

// 还原：只清掉删除时间，记录回到原来的位置（更新时间不变）。记录不在回收站时不改动（restored 为 0）。
function restoreFromTrash(db, id) {
  const { changes } = db.prepare("UPDATE entries SET deleted_at=NULL WHERE id=? AND deleted_at IS NOT NULL").run(id);
  return { ok:true, restored:changes };
}

// 彻底删除一条回收站记录。只能删回收站里的：在用记录必须先进回收站（destroyed 为 0 表示没删）。
function destroyFromTrash(db, id) {
  const { changes } = db.prepare("DELETE FROM entries WHERE id=? AND deleted_at IS NOT NULL").run(id);
  return { ok:true, destroyed:changes };
}

// 清空回收站，返回删除条数。在用记录不受影响。
function emptyTrash(db) {
  return { ok:true, destroyed:db.prepare("DELETE FROM entries WHERE deleted_at IS NOT NULL").run().changes };
}

module.exports = { TRASH_RETENTION_MS, listEntries, findEntry, saveEntry, moveToTrash, purgeExpiredTrash, listTrash, restoreFromTrash, destroyFromTrash, emptyTrash };
