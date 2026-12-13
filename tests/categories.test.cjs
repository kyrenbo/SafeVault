const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { openDatabase } = require('../electron/db-safety.cjs');
const { encryptObject, decryptObject } = require('../electron/vault-crypto.cjs');
const { DEFAULT_CATEGORIES, listCategories, createCategory, renameCategory, deleteCategory } = require('../electron/categories.cjs');

function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-cat-'));
  const db = openDatabase(path.join(dir, 'test.sqlite'));
  const key = crypto.randomBytes(32);
  return { db, key, dir };
}

function addEntry({ db, key }, id, category, tags) {
  const now = '2026-12-12T00:00:00.000Z';
  const enc = encryptObject(id, { title: id, username: 'u', password: 'p', url: '', category, notes: '', favorite: false, ...(tags ? { tags } : {}) }, key);
  db.prepare('INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES(@id,@nonce,@ciphertext,@tag,@c,@u)')
    .run({ id, ...enc, c: now, u: now });
}

function readEntry({ db, key }, id) {
  return decryptObject(id, db.prepare('SELECT nonce,ciphertext,tag FROM entries WHERE id=?').get(id), key);
}

test('first list seeds the six default categories, encrypted at rest', () => {
  const ctx = setup();
  const list = listCategories(ctx.db, ctx.key);
  assert.deepEqual(list, DEFAULT_CATEGORIES);
  const raw = fs.readFileSync(path.join(ctx.dir, 'test.sqlite'), 'utf8');
  assert.ok(!raw.includes('网站'), '分类名不得以明文落盘');
  ctx.db.close();
});

test('create appends a custom category and rejects duplicates / empties / overflow', () => {
  const ctx = setup();
  const list = createCategory(ctx.db, ctx.key, ' 开发 ').categories;
  assert.deepEqual(list.at(-1), { name: '开发', builtin: false });
  assert.throws(() => createCategory(ctx.db, ctx.key, '开发'), /已存在/);
  assert.throws(() => createCategory(ctx.db, ctx.key, '   '), /不能为空/);
  assert.throws(() => createCategory(ctx.db, ctx.key, 'x'.repeat(41)), /40 个字符/);
  for (let i = 0; i < 23; i++) createCategory(ctx.db, ctx.key, `分类${i}`);
  assert.throws(() => createCategory(ctx.db, ctx.key, '超限'), /上限/);
  ctx.db.close();
});

test('rename moves referencing entries atomically', () => {
  const ctx = setup();
  addEntry(ctx, 'e1', '网站');
  addEntry(ctx, 'e2', '网站');
  addEntry(ctx, 'e3', '邮箱');
  const r = renameCategory(ctx.db, ctx.key, '网站', '门户');
  assert.equal(r.moved, 2);
  assert.equal(readEntry(ctx, 'e1').category, '门户');
  assert.equal(readEntry(ctx, 'e2').category, '门户');
  assert.equal(readEntry(ctx, 'e3').category, '邮箱');
  assert.ok(r.categories.some(c => c.name === '门户' && c.builtin));
  assert.throws(() => renameCategory(ctx.db, ctx.key, '门户', '邮箱'), /已存在/);
  ctx.db.close();
});

test('delete refuses builtin, migrates entries to the chosen target', () => {
  const ctx = setup();
  createCategory(ctx.db, ctx.key, '开发');
  addEntry(ctx, 'e1', '开发');
  assert.throws(() => deleteCategory(ctx.db, ctx.key, '网站', '其他'), /内置分类不能删除/);
  const r = deleteCategory(ctx.db, ctx.key, '开发', '其他');
  assert.equal(r.moved, 1);
  assert.equal(readEntry(ctx, 'e1').category, '其他');
  assert.ok(!r.categories.some(c => c.name === '开发'));
  assert.throws(() => deleteCategory(ctx.db, ctx.key, '开发', '其他'), /不存在/);
  ctx.db.close();
});

test('tampered category ciphertext fails instead of rendering garbage', () => {
  const ctx = setup();
  listCategories(ctx.db, ctx.key);
  ctx.db.prepare("UPDATE vault_meta SET ciphertext=? WHERE key='categories'").run(Buffer.from('tampered!').toString('base64'));
  assert.throws(() => listCategories(ctx.db, ctx.key));
  ctx.db.close();
});

test('tags round-trip through encrypted entry blobs', () => {
  const ctx = setup();
  addEntry(ctx, 'e1', '网站', ['工作', '重要']);
  assert.deepEqual(readEntry(ctx, 'e1').tags, ['工作', '重要']);
  ctx.db.close();
});
