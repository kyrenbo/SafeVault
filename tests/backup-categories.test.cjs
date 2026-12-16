const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const argon2 = require('argon2');
const { openDatabase } = require('../electron/db-safety.cjs');
const { encryptObject, decryptObject } = require('../electron/vault-crypto.cjs');
const { BACKUP_FORMAT, BACKUP_KDF } = require('../electron/backup-format.cjs');
const { writeBackupFile, inspectBackupFile, restoreBackupFile } = require('../electron/backup.cjs');
const { listCategories, createCategory, setCategoryStyle, renameCategory, reorderCategories } = require('../electron/categories.cjs');

const PW = 'BackupPass!2026';

function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-bkc-'));
  const db = openDatabase(path.join(dir, 'test.sqlite'));
  const key = crypto.randomBytes(32);
  return { db, key, dir, file: path.join(dir, 'test.svbackup') };
}

function addEntry({ db, key }, id, category) {
  const now = '2026-12-12T00:00:00.000Z';
  const enc = encryptObject(id, { title: id, username: 'u', password: 'pw-' + id, url: '', category, notes: '', favorite: false }, key);
  db.prepare('INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES(@id,@nonce,@ciphertext,@tag,@c,@u)').run({ id, ...enc, c: now, u: now });
}

function entryIds(ctx) {
  return ctx.db.prepare('SELECT id FROM entries ORDER BY id').all().map(r => r.id);
}

// 按指定版本手工构造备份文件：第 1 版只有记录（AAD 用 ':1'），模拟 1.3.1 及更早版本导出的文件；
// 第 2 版用来构造带异常分类列表的备份。
async function writeRawBackup(file, password, version, payload) {
  const plain = JSON.stringify(payload);
  const salt = crypto.randomBytes(16), nonce = crypto.randomBytes(12);
  const key = await argon2.hash(password, { type: argon2.argon2id, salt, timeCost: BACKUP_KDF.timeCost, memoryCost: BACKUP_KDF.memoryCost, parallelism: BACKUP_KDF.parallelism, hashLength: BACKUP_KDF.hashLength, raw: true });
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  c.setAAD(Buffer.from(BACKUP_FORMAT + ':' + version));
  const ciphertext = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  fs.writeFileSync(file, JSON.stringify({ format: BACKUP_FORMAT, version, kdf: BACKUP_KDF, salt: salt.toString('base64'), nonce: nonce.toString('base64'), tag: c.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64') }));
}

const v1Entry = (id, category) => ({ id, title: id, username: 'u', password: 'pw-' + id, url: '', category, notes: '', favorite: false });

test('the backup carries the category list, encrypted, and restores it into another vault', async () => {
  const a = setup();
  addEntry(a, 'e1', '游戏'); addEntry(a, 'e2', '邮箱');
  createCategory(a.db, a.key, '游戏');
  setCategoryStyle(a.db, a.key, '游戏', { icon: 'gamepad', color: 'pink' });
  createCategory(a.db, a.key, '旅行'); // 没有记录的分类也要跟着走
  const listA = listCategories(a.db, a.key);
  await writeBackupFile(a.db, a.key, PW, a.file);
  const raw = fs.readFileSync(a.file, 'utf8');
  assert.ok(!raw.includes('游戏') && !raw.includes('旅行'), '分类名不得以明文出现在备份里');
  assert.equal(inspectBackupFile(a.file).version, 2);
  a.db.close();

  const b = setup();
  const r = await restoreBackupFile(b.db, b.key, PW, a.file);
  assert.equal(r.count, 2);
  assert.equal(r.categoriesAdded, 2, '另一个保险箱只缺两个自建分类');
  assert.deepEqual(listCategories(b.db, b.key), listA, '分类的名称、图标、颜色和顺序都回来了');
  assert.equal(decryptObject('e1', b.db.prepare("SELECT * FROM entries WHERE id='e1'").get(), b.key).category, '游戏');
  b.db.close();
});

test('restore keeps local categories exactly as they are and only appends what is missing', async () => {
  const a = setup();
  addEntry(a, 'e1', '游戏');
  createCategory(a.db, a.key, '游戏');
  await writeBackupFile(a.db, a.key, PW, a.file);

  const b = setup();
  // 本地：把内置“网站”改名为“网页”并换成灰色；自建“财务”排在最前。
  renameCategory(b.db, b.key, '网站', '网页');
  createCategory(b.db, b.key, '财务');
  setCategoryStyle(b.db, b.key, '财务', { icon: 'heart', color: 'amber' });
  reorderCategories(b.db, b.key, ['财务', '网页', '邮箱', '社交', '工作', '金融', '其他']);
  const local = listCategories(b.db, b.key);
  const r = await restoreBackupFile(b.db, b.key, PW, a.file);
  // 备份里的内置“网站”在本地因为改过名而对不上，按自定义分类补建，沿用备份里的图标和颜色。
  assert.equal(r.categoriesAdded, 2);
  const merged = listCategories(b.db, b.key);
  assert.deepEqual(merged.slice(0, local.length), local, '本地分类的外观和顺序不变');
  assert.deepEqual(merged.slice(local.length), [
    { name: '网站', builtin: false, icon: 'globe', color: 'blue' },
    { name: '游戏', builtin: false, icon: 'gamepad', color: 'indigo' },
  ]);
  a.db.close(); b.db.close();
});

test('a version 1 backup still restores, and categories its records refer to are created', async () => {
  const ctx = setup();
  addEntry(ctx, 'local', '网站');
  await writeRawBackup(ctx.file, PW, 1, { format: BACKUP_FORMAT, version: 1, exportedAt: '2026-12-01T00:00:00.000Z', entries: [v1Entry('e1', '网站'), v1Entry('e2', '游戏'), v1Entry('e3', '')] });
  assert.equal(inspectBackupFile(ctx.file).version, 1);
  const r = await restoreBackupFile(ctx.db, ctx.key, PW, ctx.file);
  assert.equal(r.count, 3);
  assert.equal(r.categoriesAdded, 1, '只为“游戏”补建，空分类和已有的内置分类不用');
  const list = listCategories(ctx.db, ctx.key);
  assert.equal(list.length, 7);
  assert.deepEqual(list[6], { name: '游戏', builtin: false, icon: 'gamepad', color: 'indigo' });
  assert.deepEqual(entryIds(ctx), ['e1', 'e2', 'e3']);
  ctx.db.close();
});

test('unknown icon and color ids in a backup are replaced with defaults instead of rejecting it', async () => {
  const ctx = setup();
  await writeRawBackup(ctx.file, PW, 2, { format: BACKUP_FORMAT, version: 2, exportedAt: '2026-12-01T00:00:00.000Z', entries: [v1Entry('e1', '老分类')],
    categories: [{ name: '网站', builtin: true, icon: 'unicorn', color: 'neon' }, { name: '老分类', builtin: false, icon: 'unicorn', color: 'neon' }] });
  const r = await restoreBackupFile(ctx.db, ctx.key, PW, ctx.file);
  assert.equal(r.categoriesAdded, 1, '本地已有的“网站”保持自己的外观，不会被备份里的未知值覆盖');
  const list = listCategories(ctx.db, ctx.key);
  assert.deepEqual(list[0], { name: '网站', builtin: true, icon: 'globe', color: 'blue' });
  assert.deepEqual(list[6], { name: '老分类', builtin: false, icon: 'tag', color: 'indigo' });
  ctx.db.close();
});

test('a malformed category list is rejected and the existing records stay', async () => {
  const ctx = setup();
  addEntry(ctx, 'local', '网站');
  for (const categories of ['x', undefined, [{ name: '游戏' }], [{ name: '游戏', builtin: false }, { name: '游戏', builtin: false }]]) {
    await writeRawBackup(ctx.file, PW, 2, { format: BACKUP_FORMAT, version: 2, exportedAt: '2026-12-01T00:00:00.000Z', entries: [v1Entry('e1', '网站')], categories });
    await assert.rejects(() => restoreBackupFile(ctx.db, ctx.key, PW, ctx.file), /备份分类列表无效/);
    assert.deepEqual(entryIds(ctx), ['local']);
  }
  ctx.db.close();
});

test('a failure while writing the categories rolls the restored records back too', async () => {
  const a = setup();
  addEntry(a, 'e1', '邮箱');
  await writeBackupFile(a.db, a.key, PW, a.file);
  const b = setup();
  addEntry(b, 'local');
  // 让分类列表的写入失败：vault_meta 上已有“categories”这一行，写入走的是 UPDATE，建一个触发器中止它。
  b.db.exec("CREATE TRIGGER block_categories BEFORE UPDATE ON vault_meta BEGIN SELECT RAISE(ABORT, 'blocked for test'); END;");
  await assert.rejects(() => restoreBackupFile(b.db, b.key, PW, a.file), /blocked for test/);
  assert.deepEqual(entryIds(b), ['local'], '记录替换随分类写入一起回滚');
  b.db.exec('DROP TRIGGER block_categories');
  const r = await restoreBackupFile(b.db, b.key, PW, a.file);
  assert.equal(r.count, 1);
  assert.deepEqual(entryIds(b), ['e1']);
  a.db.close(); b.db.close();
});

test('the guard runs before the commit and cancels the restore untouched', async () => {
  const a = setup();
  addEntry(a, 'e1', '邮箱');
  await writeBackupFile(a.db, a.key, PW, a.file);
  const b = setup();
  addEntry(b, 'local');
  await assert.rejects(() => restoreBackupFile(b.db, b.key, PW, a.file, () => { throw new Error('保险箱状态已变化'); }), /状态已变化/);
  assert.deepEqual(entryIds(b), ['local']);
  a.db.close(); b.db.close();
});
