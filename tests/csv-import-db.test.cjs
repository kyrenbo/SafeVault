// csv-import 事务写入集成测试（真实 SQLite + 真实 AES-GCM）：
// 分类补建 / 追加不覆盖 / 二次导入全跳过 / 导入后记录与分类可解密读回。
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { tmpdir } = require('./tmpdir.cjs');
const crypto = require('node:crypto');
const { openDatabase } = require('../electron/db-safety.cjs');
const { listEntries } = require('../electron/entries.cjs');
const { listCategories } = require('../electron/categories.cjs');
const { parseCsv, detectProfile, mapRows, planImport, importCsvEntries } = require('../electron/csv-import.cjs');

const PW = 'ImportTest!2026';

function setup() {
  const dir = tmpdir('sv-csv-');
  const db = openDatabase(path.join(dir, 'test.sqlite'));
  const key = crypto.randomBytes(32);
  return { db, key, dir };
}
// 每个测试用完必须关掉数据库：Windows 上句柄不关，文件被占用，临时目录删不掉（见 tmpdir.cjs）。
function teardown(ctx) {
  ctx.key.fill(0);
  ctx.db.close();
}

function importText(ctx, csvText) {
  const rows = parseCsv(csvText);
  const mapped = mapRows(rows[0], rows.slice(1));
  const existing = listEntries(ctx.db, ctx.key).map(e => ({ title: e.title, username: e.username, password: e.password }));
  const { toImport, duplicateCount } = planImport(existing, mapped.entries);
  const stats = importCsvEntries(ctx.db, ctx.key, toImport);
  return { ...stats, duplicateCount, skipped: mapped.skipped, warnings: mapped.warnings };
}

test('导入：分类补建、记录可解密读回、favorite 与 totp 随记录往返', () => {
  const ctx = setup();
  try {
  const csv = [
    'folder,favorite,type,name,notes,login_uri,login_username,login_password,login_totp',
    '加密档案馆,true,login,GitHub,主力,https://github.com,kyrenbo,pw1,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP',
    ',false,login,微博,,https://weibo.com,ren,pw2,',
  ].join('\n');
  const stats = importText(ctx, csv);
  assert.equal(stats.imported, 2);
  assert.equal(stats.categoriesAdded, 1);   // 只有「加密档案馆」是新分类（不在内置六分类里），空 folder 不建
  assert.deepEqual(listCategories(ctx.db, ctx.key).map(c => c.name).filter(n => n === '加密档案馆'), ['加密档案馆']);

  const entries = listEntries(ctx.db, ctx.key);
  const github = entries.find(e => e.title === 'GitHub');
  assert.equal(github.username, 'kyrenbo');
  assert.equal(github.password, 'pw1');
  assert.equal(github.category, '加密档案馆');
  assert.equal(github.favorite, true);
  assert.ok(github.totp && github.totp.secret, 'totp 应随记录加密往返');
  assert.equal(entries.find(e => e.title === '微博').category, '其他');
  } finally { teardown(ctx); }
});

test('二次导入同一文件：全部按重复跳过，库不再增长，分类不重复建', () => {
  const ctx = setup();
  try {
  const csv = 'name,url,username,password\nGitHub,https://github.com,kyrenbo,pw1\n微博,https://weibo.com,ren,pw2';
  const first = importText(ctx, csv);
  assert.equal(first.imported, 2);
  const countAfter = listEntries(ctx.db, ctx.key).length;
  const second = importText(ctx, csv);
  assert.equal(second.imported, 0);
  assert.equal(second.duplicateCount, 2);
  assert.equal(listEntries(ctx.db, ctx.key).length, countAfter);
  } finally { teardown(ctx); }
});

test('导入永远是追加：与现有记录同名的不同密码会新增一条，绝不改写原记录', () => {
  const ctx = setup();
  try {
  importText(ctx, 'name,url,username,password\nGitHub,https://github.com,kyrenbo,old-pw');
  const before = listEntries(ctx.db, ctx.key).find(e => e.title === 'GitHub');
  const stats = importText(ctx, 'name,url,username,password\nGitHub,https://github.com,kyrenbo,new-pw');
  assert.equal(stats.imported, 1);
  const entries = listEntries(ctx.db, ctx.key).filter(e => e.title === 'GitHub');
  assert.equal(entries.length, 2);
  assert.ok(entries.some(e => e.password === 'old-pw') && entries.some(e => e.password === 'new-pw'));
  assert.equal(before.password, 'old-pw');
  } finally { teardown(ctx); }
});

test('空 CSV（只有表头）导入零写入', () => {
  const ctx = setup();
  try {
  const stats = importText(ctx, 'name,url,username,password\n');
  assert.equal(stats.imported, 0);
  assert.equal(listEntries(ctx.db, ctx.key).length, 0);
  } finally { teardown(ctx); }
});
