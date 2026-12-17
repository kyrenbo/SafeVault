"use strict";
// 记录（entries 表）读写层：纯函数实现（数据库句柄与保险箱密钥由调用方传入，便于测试与主进程复用）。
// - listEntries：解密全部记录，连同明文列 created_at/updated_at 一起返回给渲染进程。
// - findEntry：取单条已解密的记录（计算验证码时用），不存在返回 null。
// - saveEntry：创建或更新记录。passwordChangedAt（密码最后修改时间，ms 时间戳）只由主进程维护：
//   新建记录写入当前时间；更新时仅当新密码与库中旧密码不同才重置为当前时间，否则保留库中旧值
//   （改名称、分类、标签、收藏都不会清零密码年龄）；客户端传入的值一律忽略。
// - 两步验证码设置（totp：密钥、算法、位数、周期）是记录的可选字段：传入时由主进程规范化后入库，不传表示没有。
const crypto = require("node:crypto");
const { encryptObject, decryptObject } = require("./vault-crypto.cjs");
const { normalizeTotpConfig } = require("./totp.cjs");

function listEntries(db, key) {
  return db.prepare("SELECT * FROM entries ORDER BY updated_at DESC").all().map(row => ({ id:row.id, ...decryptObject(row.id,row,key), createdAt:row.created_at, updatedAt:row.updated_at }));
}

function findEntry(db, key, id) {
  const row = db.prepare("SELECT nonce,ciphertext,tag FROM entries WHERE id=?").get(id);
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
  db.prepare(`INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at)
    VALUES(@id,@nonce,@ciphertext,@tag,@created_at,@updated_at)
    ON CONFLICT(id) DO UPDATE SET nonce=@nonce,ciphertext=@ciphertext,tag=@tag,updated_at=@updated_at`)
    .run({id,...enc,created_at:old?.created_at||now,updated_at:now});
  return {ok:true,id};
}

module.exports = { listEntries, findEntry, saveEntry };
