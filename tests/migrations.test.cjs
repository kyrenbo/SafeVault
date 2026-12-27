const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const Database = require('better-sqlite3');
const { runMigrations, currentVersion } = require('../electron/migrations.cjs');
const { openDatabase, POST_MIGRATION_SCHEMA } = require('../electron/db-safety.cjs');

function tmpDbPath() {
  return path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'sv-mig-')), 'test.sqlite');
}

// 模拟 1.0.x 历史库：有 meta/entries 与数据，无 vault_meta，user_version 为 0。
function legacyDb(dbPath) {
  const db = new Database(dbPath);
  db.exec(`CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE entries (id TEXT PRIMARY KEY, nonce TEXT NOT NULL, ciphertext TEXT NOT NULL,
    tag TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);`);
  db.prepare("INSERT INTO meta(key,value) VALUES('salt','x')").run();
  db.prepare("INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES('e1','n','c','t','2026-01-01','2026-01-01')").run();
  db.close();
}

test('fresh database is migrated to the latest version with vault_meta', () => {
  const p = tmpDbPath();
  const db = openDatabase(p);
  assert.equal(currentVersion(db), 2);
  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(r => r.name);
  assert.ok(tables.includes('vault_meta'));
  assert.deepEqual(POST_MIGRATION_SCHEMA.vault_meta, ['key', 'nonce', 'ciphertext', 'tag']);
  assert.deepEqual(POST_MIGRATION_SCHEMA.entries, ['id', 'nonce', 'ciphertext', 'tag', 'created_at', 'updated_at', 'deleted_at']);
  assert.ok(db.prepare("SELECT name FROM pragma_table_info('entries')").all().some(c => c.name === 'deleted_at'), '新库的 entries 表带 deleted_at 列');
  db.close();
});

test('legacy 1.0.x database migrates in place keeping entries intact', () => {
  const p = tmpDbPath();
  legacyDb(p);
  const db = openDatabase(p);
  assert.equal(currentVersion(db), 2);
  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(r => r.name);
  assert.ok(tables.includes('vault_meta'));
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM entries').get().c, 1);
  assert.equal(db.prepare('SELECT value FROM meta WHERE key=?').get('salt').value, 'x');
  assert.equal(db.prepare('SELECT deleted_at FROM entries WHERE id=?').get('e1').deleted_at, null, '迁移前已有的记录都是在用状态');
  db.close();
});

test('opening an already-migrated database is a no-op', () => {
  const p = tmpDbPath();
  const db = openDatabase(p);
  db.close();
  const db2 = openDatabase(p);
  const result = runMigrations(db2);
  assert.deepEqual(result.applied, []);
  assert.equal(currentVersion(db2), 2);
  db2.close();
});

test('a failing migration rolls back DDL and user_version together', () => {
  const p = tmpDbPath();
  const db = openDatabase(p);
  const bad = [
    { version: 3, description: '注定失败的迁移', up(d) {
      d.exec('CREATE TABLE should_not_exist (id TEXT)');
      throw new Error('boom');
    } }
  ];
  assert.throws(() => runMigrations(db, bad), /已回滚/);
  assert.equal(currentVersion(db), 2);
  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(r => r.name);
  assert.ok(!tables.includes('should_not_exist'), '失败迁移的 DDL 必须回滚');
  db.close();
});

test('openDatabase fails safely when a migration breaks the expected schema', () => {
  const p = tmpDbPath();
  const db = new Database(p);
  db.exec('CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); CREATE TABLE entries (id TEXT PRIMARY KEY);');
  db.pragma('user_version = 0');
  db.close();
  // entries 缺字段 → 结构校验在迁移前拦截，不覆盖文件。
  assert.throws(() => openDatabase(p), /不符合 SafeVault 要求|无法读取/);
});
