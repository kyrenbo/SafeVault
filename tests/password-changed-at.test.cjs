const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const argon2 = require('argon2');
const { openDatabase } = require('../electron/db-safety.cjs');
const { encryptObject, decryptObject } = require('../electron/vault-crypto.cjs');
const { listEntries, saveEntry } = require('../electron/entries.cjs');
const { createCategory, renameCategory, deleteCategory } = require('../electron/categories.cjs');
const { BACKUP_FORMAT, BACKUP_KDF } = require('../electron/backup-format.cjs');
const { writeBackupFile, restoreBackupFile } = require('../electron/backup.cjs');

const BACKUP_PW = 'BackupPass!2026';
// 明显早于测试运行时刻的毫秒时间戳（2023-11-14），用来区分“保留旧值”与“重置为现在”。
const LONG_AGO = 1700000000000;

function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-pca-'));
  const db = openDatabase(path.join(dir, 'test.sqlite'));
  const key = crypto.randomBytes(32);
  return { db, key, dir, file: path.join(dir, 'test.svbackup') };
}
function input(overrides = {}) {
  return { title:'Example', username:'user', password:'secret-pw', url:'', category:'网站', notes:'', favorite:false, ...overrides };
}
// 1.3 之前写入的记录：密文里没有 passwordChangedAt。
function addLegacyEntry({ db, key }, id) {
  const now = '2026-12-12T00:00:00.000Z';
  const enc = encryptObject(id, { title:id, username:'u', password:'legacy-pw', url:'', category:'网站', notes:'', favorite:false }, key);
  db.prepare('INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES(@id,@nonce,@ciphertext,@tag,@c,@u)').run({ id, ...enc, c: now, u: now });
}
// 绕过 saveEntry 直接改写库中记录的 passwordChangedAt，模拟“密码在过去某天修改”的记录。
function stampPasswordChangedAt({ db, key }, id, value) {
  const row = db.prepare('SELECT nonce,ciphertext,tag FROM entries WHERE id=?').get(id);
  const enc = encryptObject(id, { ...decryptObject(id, row, key), passwordChangedAt: value }, key);
  db.prepare('UPDATE entries SET nonce=?,ciphertext=?,tag=? WHERE id=?').run(enc.nonce, enc.ciphertext, enc.tag, id);
}
// 渲染进程经 entries:list 拿到的记录；只取被断言的字段，避免失败输出里带出整条记录（含密码）。
function listed(ctx, id) {
  const { title, category, tags, favorite, passwordChangedAt } = listEntries(ctx.db, ctx.key).find(e => e.id === id);
  return { title, category, tags, favorite, passwordChangedAt };
}
function isBetween(value, from, to) {
  return Number.isSafeInteger(value) && value >= from && value <= to;
}
// 用备份口令自制一份密文内容任意的合法备份文件，用来测试校验器对非法字段的拒绝。
async function forgeBackupFile(file, entries) {
  const salt = crypto.randomBytes(16), nonce = crypto.randomBytes(12);
  const backupKey = await argon2.hash(BACKUP_PW, { type: argon2.argon2id, salt, timeCost: BACKUP_KDF.timeCost, memoryCost: BACKUP_KDF.memoryCost, parallelism: BACKUP_KDF.parallelism, hashLength: BACKUP_KDF.hashLength, raw: true });
  const cipher = crypto.createCipheriv('aes-256-gcm', backupKey, nonce);
  cipher.setAAD(Buffer.from(BACKUP_FORMAT + ':1'));
  const plain = JSON.stringify({ format: BACKUP_FORMAT, version: 1, exportedAt: new Date().toISOString(), entries });
  const ciphertext = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  const envelope = { format: BACKUP_FORMAT, version: 1, kdf: BACKUP_KDF, salt: salt.toString('base64'), nonce: nonce.toString('base64'), tag: cipher.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64') };
  fs.writeFileSync(file, JSON.stringify(envelope));
}

test('creating an entry stamps passwordChangedAt with the current time and ignores a client-supplied value', () => {
  const ctx = setup();
  const before = Date.now();
  const { id } = saveEntry(ctx.db, ctx.key, input({ passwordChangedAt: LONG_AGO }));
  const after = Date.now();
  assert.ok(isBetween(listed(ctx, id).passwordChangedAt, before, after), '新建记录的 passwordChangedAt 应为创建时刻的毫秒时间戳，而不是客户端传入的值');
  ctx.db.close();
});

test('editing title, category, tags, notes or favorite keeps the original passwordChangedAt', () => {
  const ctx = setup();
  const { id } = saveEntry(ctx.db, ctx.key, input());
  stampPasswordChangedAt(ctx, id, LONG_AGO);
  saveEntry(ctx.db, ctx.key, input({ id, title:'Renamed', category:'邮箱', tags:['工作'], notes:'note', favorite:true }));
  const entry = listed(ctx, id);
  assert.equal(entry.title, 'Renamed');
  assert.equal(entry.category, '邮箱');
  assert.deepEqual(entry.tags, ['工作']);
  assert.equal(entry.favorite, true);
  assert.equal(entry.passwordChangedAt, LONG_AGO, '密码没变，密码年龄不应被清零');
  ctx.db.close();
});

test('changing the password resets passwordChangedAt to the current time', () => {
  const ctx = setup();
  const { id } = saveEntry(ctx.db, ctx.key, input());
  stampPasswordChangedAt(ctx, id, LONG_AGO);
  const before = Date.now();
  saveEntry(ctx.db, ctx.key, input({ id, password:'secret-pw-2' }));
  const after = Date.now();
  assert.ok(isBetween(listed(ctx, id).passwordChangedAt, before, after), '密码变了，passwordChangedAt 应重置为修改时刻');
  ctx.db.close();
});

test('password comparison is strict: a whitespace-only difference counts as a change', () => {
  const ctx = setup();
  const { id } = saveEntry(ctx.db, ctx.key, input());
  stampPasswordChangedAt(ctx, id, LONG_AGO);
  saveEntry(ctx.db, ctx.key, input({ id, password:'secret-pw ' }));
  assert.notEqual(listed(ctx, id).passwordChangedAt, LONG_AGO);
  ctx.db.close();
});

test('a client-supplied passwordChangedAt is ignored on update', () => {
  const ctx = setup();
  const { id } = saveEntry(ctx.db, ctx.key, input());
  stampPasswordChangedAt(ctx, id, LONG_AGO);
  saveEntry(ctx.db, ctx.key, input({ id, title:'Renamed', passwordChangedAt: 1 }));
  assert.equal(listed(ctx, id).passwordChangedAt, LONG_AGO, '密码没变时客户端传入的值不得覆盖库中旧值');
  const before = Date.now();
  saveEntry(ctx.db, ctx.key, input({ id, password:'secret-pw-2', passwordChangedAt: 1 }));
  const after = Date.now();
  assert.ok(isBetween(listed(ctx, id).passwordChangedAt, before, after), '密码变了时客户端传入的值不得替代主进程写入的当前时间');
  ctx.db.close();
});

test('editing a legacy record without changing its password leaves passwordChangedAt unset', () => {
  const ctx = setup();
  addLegacyEntry(ctx, 'old');
  saveEntry(ctx.db, ctx.key, input({ id:'old', title:'Renamed', password:'legacy-pw' }));
  assert.equal(listed(ctx, 'old').title, 'Renamed');
  assert.equal(listed(ctx, 'old').passwordChangedAt, undefined, '旧记录没改密码时不得凭空记成“刚刚修改”');
  const before = Date.now();
  saveEntry(ctx.db, ctx.key, input({ id:'old', password:'legacy-pw-2' }));
  const after = Date.now();
  assert.ok(isBetween(listed(ctx, 'old').passwordChangedAt, before, after), '旧记录改了密码才写入当前时间');
  ctx.db.close();
});

test('passwordChangedAt survives an encrypted backup export and restore unchanged', async () => {
  const ctx = setup();
  const { id: stamped } = saveEntry(ctx.db, ctx.key, input());
  stampPasswordChangedAt(ctx, stamped, LONG_AGO);
  const { id: fresh } = saveEntry(ctx.db, ctx.key, input({ title:'Fresh' }));
  const freshAt = listed(ctx, fresh).passwordChangedAt;
  await writeBackupFile(ctx.db, ctx.key, BACKUP_PW, ctx.file);
  // 恢复进另一个全新保险库（不同密钥，必须重新加密），字段须原样到达。
  const target = setup();
  const r = await restoreBackupFile(target.db, target.key, BACKUP_PW, ctx.file);
  assert.equal(r.count, 2);
  assert.equal(listed(target, stamped).passwordChangedAt, LONG_AGO);
  assert.equal(listed(target, fresh).passwordChangedAt, freshAt);
  ctx.db.close();
  target.db.close();
});

test('a backup of legacy records without passwordChangedAt still restores', async () => {
  const ctx = setup();
  addLegacyEntry(ctx, 'old');
  await writeBackupFile(ctx.db, ctx.key, BACKUP_PW, ctx.file);
  const target = setup();
  const r = await restoreBackupFile(target.db, target.key, BACKUP_PW, ctx.file);
  assert.equal(r.count, 1);
  assert.equal(listed(target, 'old').title, 'old');
  assert.equal(listed(target, 'old').passwordChangedAt, undefined);
  ctx.db.close();
  target.db.close();
});

test('a backup carrying an invalid passwordChangedAt is rejected as a format error and leaves the vault untouched', async () => {
  const ctx = setup();
  const { id } = saveEntry(ctx.db, ctx.key, input());
  await forgeBackupFile(ctx.file, [{ id:'bad', title:'Bad', username:'', password:'x', url:'', category:'网站', notes:'', favorite:false, passwordChangedAt:'1700000000000' }]);
  await assert.rejects(() => restoreBackupFile(ctx.db, ctx.key, BACKUP_PW, ctx.file), /备份记录密码修改时间无效/);
  assert.equal(listEntries(ctx.db, ctx.key).length, 1);
  assert.equal(listed(ctx, id).title, 'Example');
  ctx.db.close();
});

test('deleting or renaming a category keeps passwordChangedAt through re-encryption', () => {
  const ctx = setup();
  createCategory(ctx.db, ctx.key, '开发');
  const { id } = saveEntry(ctx.db, ctx.key, input({ category:'开发' }));
  stampPasswordChangedAt(ctx, id, LONG_AGO);
  const removed = deleteCategory(ctx.db, ctx.key, '开发', '其他');
  assert.equal(removed.moved, 1);
  assert.equal(listed(ctx, id).category, '其他');
  assert.equal(listed(ctx, id).passwordChangedAt, LONG_AGO, '删除分类的迁移重加密不得丢掉 passwordChangedAt');

  createCategory(ctx.db, ctx.key, '临时');
  saveEntry(ctx.db, ctx.key, input({ id, category:'临时' }));
  const renamed = renameCategory(ctx.db, ctx.key, '临时', '归档');
  assert.equal(renamed.moved, 1);
  assert.equal(listed(ctx, id).category, '归档');
  assert.equal(listed(ctx, id).passwordChangedAt, LONG_AGO, '重命名分类的迁移重加密不得丢掉 passwordChangedAt');
  ctx.db.close();
});
