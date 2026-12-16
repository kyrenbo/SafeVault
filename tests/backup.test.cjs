const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { openDatabase } = require('../electron/db-safety.cjs');
const { encryptObject, decryptObject } = require('../electron/vault-crypto.cjs');
const { writeBackupFile, inspectBackupFile, restoreBackupFile } = require('../electron/backup.cjs');

const PW = 'BackupPass!2026';
const OTHER_PW = 'AnotherPass!2026';

function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-bk-'));
  const db = openDatabase(path.join(dir, 'test.sqlite'));
  const key = crypto.randomBytes(32);
  return { db, key, dir, file: path.join(dir, 'test.svbackup') };
}

function addEntry({ db, key }, id, category = '网站', tags) {
  const now = '2026-12-12T00:00:00.000Z';
  const enc = encryptObject(id, { title: id, username: 'u', password: 'pw-' + id, url: '', category, notes: '', favorite: false, ...(tags ? { tags } : {}) }, key);
  db.prepare('INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES(@id,@nonce,@ciphertext,@tag,@c,@u)').run({ id, ...enc, c: now, u: now });
}

test('export → inspect → restore round-trip with real argon2 and files', async () => {
  const ctx = setup();
  addEntry(ctx, 'e1', '网站', ['工作']);
  addEntry(ctx, 'e2', '邮箱');
  const w = await writeBackupFile(ctx.db, ctx.key, PW, ctx.file);
  assert.equal(w.count, 2);
  assert.ok(fs.existsSync(ctx.file));

  const meta = inspectBackupFile(ctx.file);
  assert.equal(meta.format, 'SAFEVAULT_BACKUP');
  assert.equal(meta.version, 2);
  assert.equal(meta.entryCount, 2);
  assert.ok(/^\d{4}-\d{2}-\d{2}T/.test(meta.exportedAt));
  // 备份口令不出现在文件中；封套只含元数据与密文。
  const raw = fs.readFileSync(ctx.file, 'utf8');
  assert.ok(!raw.includes(PW));

  // 清空后恢复，标签与字段完整往返。
  ctx.db.prepare('DELETE FROM entries').run();
  const r = await restoreBackupFile(ctx.db, ctx.key, PW, ctx.file);
  assert.equal(r.count, 2);
  const e1 = decryptObject('e1', ctx.db.prepare('SELECT nonce,ciphertext,tag FROM entries WHERE id=?').get('e1'), ctx.key);
  assert.equal(e1.category, '网站');
  assert.deepEqual(e1.tags, ['工作']);
  ctx.db.close();
});

test('wrong backup password is rejected and old data untouched', async () => {
  const ctx = setup();
  addEntry(ctx, 'e1');
  await writeBackupFile(ctx.db, ctx.key, PW, ctx.file);
  // 先把库改成另一批记录，恢复失败必须保持这批新数据不变。
  ctx.db.prepare('DELETE FROM entries').run();
  addEntry(ctx, 'fresh');
  await assert.rejects(() => restoreBackupFile(ctx.db, ctx.key, OTHER_PW, ctx.file), /备份口令错误/);
  assert.equal(ctx.db.prepare('SELECT COUNT(*) AS c FROM entries').get().c, 1);
  assert.ok(ctx.db.prepare('SELECT 1 FROM entries WHERE id=?').get('fresh'));
  ctx.db.close();
});

test('tampered ciphertext / tag fails authentication', async () => {
  const ctx = setup();
  addEntry(ctx, 'e1');
  await writeBackupFile(ctx.db, ctx.key, PW, ctx.file);
  const env = JSON.parse(fs.readFileSync(ctx.file, 'utf8'));
  // 翻转密文末字符（保持 base64 合法）。
  const flip = { ...env, ciphertext: env.ciphertext.slice(0, -2) + (env.ciphertext.endsWith('AA') ? 'BB' : 'AA') };
  fs.writeFileSync(ctx.file, JSON.stringify(flip));
  await assert.rejects(() => restoreBackupFile(ctx.db, ctx.key, PW, ctx.file), /备份口令错误，或备份文件已损坏/);
  ctx.db.close();
});

test('truncated, oversized-looking and non-JSON files are rejected before decryption', async () => {
  const ctx = setup();
  fs.writeFileSync(ctx.file, 'short');
  assert.throws(() => inspectBackupFile(ctx.file), /大小无效/);
  await assert.rejects(() => restoreBackupFile(ctx.db, ctx.key, PW, ctx.file), /大小无效/);
  fs.writeFileSync(ctx.file, 'x'.repeat(200) + '!!!not-json');
  assert.throws(() => inspectBackupFile(ctx.file), /无法读取备份文件/);
  ctx.db.close();
});

test('envelope metadata fields are validated', async () => {
  const ctx = setup();
  addEntry(ctx, 'e1');
  await writeBackupFile(ctx.db, ctx.key, PW, ctx.file);
  const env = JSON.parse(fs.readFileSync(ctx.file, 'utf8'));
  fs.writeFileSync(ctx.file, JSON.stringify({ ...env, entryCount: -1 }));
  assert.throws(() => inspectBackupFile(ctx.file), /记录数量无效/);
  fs.writeFileSync(ctx.file, JSON.stringify({ ...env, exportedAt: 'yesterday' }));
  assert.throws(() => inspectBackupFile(ctx.file), /导出时间无效/);
  ctx.db.close();
});

test('envelope without the optional metadata still restores', async () => {
  const ctx = setup();
  addEntry(ctx, 'e1');
  await writeBackupFile(ctx.db, ctx.key, PW, ctx.file);
  const env = JSON.parse(fs.readFileSync(ctx.file, 'utf8'));
  delete env.exportedAt; delete env.entryCount; // 1.1.1 之前写入的封套没有这两个字段
  fs.writeFileSync(ctx.file, JSON.stringify(env));
  const meta = inspectBackupFile(ctx.file);
  assert.equal(meta.entryCount, null);
  assert.equal(meta.exportedAt, null);
  ctx.db.prepare('DELETE FROM entries').run();
  const r = await restoreBackupFile(ctx.db, ctx.key, PW, ctx.file);
  assert.equal(r.count, 1);
  ctx.db.close();
});
