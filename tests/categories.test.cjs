const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { openDatabase } = require('../electron/db-safety.cjs');
const { encryptObject, decryptObject } = require('../electron/vault-crypto.cjs');
const { icons, colors } = require('../electron/category-style.json');
const { DEFAULT_CATEGORIES, listCategories, createCategory, renameCategory, deleteCategory, setCategoryStyle, reorderCategories } = require('../electron/categories.cjs');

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

// 直接读写分类列表的加密存档，用来构造 1.3.1 之前写入的旧数据，以及核对什么被真正写了回去。
function readStored({ db, key }) {
  return decryptObject('categories', db.prepare("SELECT nonce,ciphertext,tag FROM vault_meta WHERE key='categories'").get(), key);
}

function writeStored({ db, key }, list) {
  const enc = encryptObject('categories', list, key);
  db.prepare(`INSERT INTO vault_meta(key,nonce,ciphertext,tag) VALUES('categories',@nonce,@ciphertext,@tag)
    ON CONFLICT(key) DO UPDATE SET nonce=@nonce,ciphertext=@ciphertext,tag=@tag`).run(enc);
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
  assert.deepEqual(list.at(-1), { name: '开发', builtin: false, icon: 'code', color: 'indigo' });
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

test('defaults give each builtin category its designed icon and color', () => {
  const ctx = setup();
  const list = listCategories(ctx.db, ctx.key);
  assert.deepEqual(list.map(c => c.icon), ['globe', 'mail', 'users', 'briefcase', 'credit-card', 'folder-open']);
  assert.deepEqual(list.map(c => c.color), ['blue', 'teal', 'purple', 'orange', 'green', 'grey']);
  for (const c of list) assert.ok(icons.includes(c.icon) && colors.includes(c.color), c.name);
  ctx.db.close();
});

test('a list written before 1.3.1 gets icons and colors filled in and saved once', () => {
  const ctx = setup();
  writeStored(ctx, [
    { name: '网站', builtin: true }, { name: '邮箱', builtin: true }, { name: '社交', builtin: true },
    { name: '工作', builtin: true }, { name: '金融', builtin: true }, { name: '其他', builtin: true },
    { name: '游戏平台', builtin: false }, { name: '随便', builtin: false }, { name: '门户网站', builtin: true },
  ]);
  const list = listCategories(ctx.db, ctx.key);
  assert.deepEqual(list.map(c => c.icon), ['globe', 'mail', 'users', 'briefcase', 'credit-card', 'folder-open', 'gamepad', 'tag', 'globe']);
  // 内置分类用默认色；其余按名称猜不出来的用 tag，颜色依次取用得最少的（并列时按 靛、粉、天蓝 的顺序）。
  assert.deepEqual(list.map(c => c.color), ['blue', 'teal', 'purple', 'orange', 'green', 'grey', 'indigo', 'pink', 'sky']);
  assert.deepEqual(readStored(ctx), list, '补齐后的列表写回存档');
  assert.deepEqual(listCategories(ctx.db, ctx.key), list, '再次读取结果不变');
  ctx.db.close();
});

test('unknown icon/color ids are shown with defaults but never written back', () => {
  const ctx = setup();
  const stored = [{ name: '网站', builtin: true, icon: 'rocket', color: 'blue' }, { name: '邮箱', builtin: true, icon: 'mail', color: null }];
  writeStored(ctx, stored);
  const list = listCategories(ctx.db, ctx.key);
  assert.deepEqual(list.map(c => c.icon + '/' + c.color), ['globe/blue', 'mail/teal']);
  assert.deepEqual(readStored(ctx), stored, '未知 id 只在返回值里顶替，存档原样保留');
  ctx.db.close();
});

test('create guesses an icon from the name and takes the least-used color', () => {
  const ctx = setup();
  const cases = [['旅游', 'plane'], ['网银', 'credit-card'], ['云盘', 'cloud'], ['智能家居', 'home'], ['学习', 'graduation-cap'], ['影视', 'film'], ['音乐', 'music'], ['医疗', 'heart'], ['论坛', 'users'], ['博客', 'globe'], ['公司', 'briefcase'], ['随便', 'tag']];
  const made = cases.map(([name]) => createCategory(ctx.db, ctx.key, name).categories.at(-1));
  assert.deepEqual(made.map(c => c.icon), cases.map(([, icon]) => icon));
  // 先用内置分类没占的四种颜色；都用过一遍后，并列时回到顺序最前的颜色。
  assert.deepEqual(made.slice(0, 11).map(c => c.color), ['indigo', 'pink', 'sky', 'amber', 'indigo', 'pink', 'sky', 'amber', 'purple', 'teal', 'orange']);
  ctx.db.close();
});

test('setCategoryStyle applies known ids and rejects unknown ones without writing', () => {
  const ctx = setup();
  const r = setCategoryStyle(ctx.db, ctx.key, '网站', { icon: 'server', color: 'pink' });
  assert.deepEqual(r.categories[0], { name: '网站', builtin: true, icon: 'server', color: 'pink' });
  assert.deepEqual(readStored(ctx)[0], r.categories[0]);
  const one = setCategoryStyle(ctx.db, ctx.key, '网站', { color: 'amber' }).categories[0];
  assert.deepEqual(one, { name: '网站', builtin: true, icon: 'server', color: 'amber' }, '只改颜色时图标保留');
  assert.throws(() => setCategoryStyle(ctx.db, ctx.key, '网站', { icon: 'rocket' }), /未知的分类图标/);
  assert.throws(() => setCategoryStyle(ctx.db, ctx.key, '网站', { color: 'red' }), /未知的分类颜色/);
  assert.throws(() => setCategoryStyle(ctx.db, ctx.key, '网站', {}), /无效/);
  assert.throws(() => setCategoryStyle(ctx.db, ctx.key, '不存在', { icon: 'tag' }), /不存在/);
  assert.deepEqual(readStored(ctx)[0], one, '被拒绝的修改不写入');
  ctx.db.close();
});

test('reorder accepts a permutation only and keeps each category', () => {
  const ctx = setup();
  const order = ['其他', '网站', '邮箱', '社交', '工作', '金融'];
  const r = reorderCategories(ctx.db, ctx.key, order);
  assert.deepEqual(r.categories.map(c => c.name), order);
  assert.deepEqual(r.categories[0], { name: '其他', builtin: true, icon: 'folder-open', color: 'grey' }, '重排后外观原样保留');
  assert.deepEqual(readStored(ctx).map(c => c.name), order);
  const bad = [
    ['其他', '网站', '邮箱', '社交', '工作'],
    ['其他', '其他', '邮箱', '社交', '工作', '金融'],
    ['其他', '网站', '邮箱', '社交', '工作', '不存在'],
    [['网站'], '邮箱', '社交', '工作', '金融', '其他'],
    '网站', null,
  ];
  for (const b of bad) assert.throws(() => reorderCategories(ctx.db, ctx.key, b), /排序内容/, JSON.stringify(b));
  assert.deepEqual(readStored(ctx).map(c => c.name), order, '被拒绝的排序不写入');
  ctx.db.close();
});

test('rename keeps icon and color; delete leaves the remaining order and styles intact', () => {
  const ctx = setup();
  setCategoryStyle(ctx.db, ctx.key, '网站', { icon: 'server', color: 'pink' });
  createCategory(ctx.db, ctx.key, '游戏');
  reorderCategories(ctx.db, ctx.key, ['其他', '游戏', '网站', '邮箱', '社交', '工作', '金融']);
  const renamed = renameCategory(ctx.db, ctx.key, '网站', '门户').categories.find(c => c.name === '门户');
  assert.deepEqual(renamed, { name: '门户', builtin: true, icon: 'server', color: 'pink' });
  const after = deleteCategory(ctx.db, ctx.key, '游戏', '门户').categories;
  assert.deepEqual(after.map(c => c.name), ['其他', '门户', '邮箱', '社交', '工作', '金融']);
  assert.deepEqual(after[1], renamed);
  ctx.db.close();
});
