const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Database = require('better-sqlite3');
const {
  openDatabase, atomicReplaceEntries, checkIntegrity, checkSchema
} = require('../electron/db-safety.cjs');

const iso = '2026-12-13T10:00:00.000Z';

function tmpDbPath() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-dbsafety-'));
  return path.join(dir, 'safevault.sqlite');
}

// 生成一条已加密形态的行（字段只需满足 schema 约束，内容为测试数据）
function row(i = 1, overrides = {}) {
  return {
    id: `entry-${i}`,
    nonce: Buffer.alloc(12, i).toString('base64'),
    ciphertext: Buffer.from(`cipher-${i}`).toString('base64'),
    tag: Buffer.alloc(16, i).toString('base64'),
    created_at: iso, updated_at: iso,
    ...overrides
  };
}

test('openDatabase 在新路径上创建表结构并通过校验（WAL 模式）', () => {
  const dbPath = tmpDbPath();
  const db = openDatabase(dbPath);
  try {
    assert.equal(db.pragma('journal_mode', { simple: true }), 'wal');
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(r => r.name);
    assert.ok(tables.includes('meta') && tables.includes('entries'));
    checkSchema(db); // 不抛错
    checkIntegrity(db); // 不抛错
  } finally { db.close(); }
});

test('openDatabase 在空文件上安全停止，不自动重建', () => {
  const dbPath = tmpDbPath();
  fs.writeFileSync(dbPath, Buffer.alloc(0));
  assert.throws(() => openDatabase(dbPath), /为空或已损坏/);
  assert.equal(fs.statSync(dbPath).size, 0); // 原文件保持原样
});

test('openDatabase 拒绝非 SQLite 格式的损坏文件', () => {
  const dbPath = tmpDbPath();
  fs.writeFileSync(dbPath, Buffer.alloc(200, 0x07));
  assert.throws(() => openDatabase(dbPath), /无法读取|损坏/);
});

test('openDatabase 拒绝缺少表/字段的数据库（不静默补建）', () => {
  const missingTable = tmpDbPath();
  const db1 = new Database(missingTable);
  db1.exec('CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)');
  db1.close();
  assert.throws(() => openDatabase(missingTable), /缺少表 entries/);

  const missingColumn = tmpDbPath();
  const db2 = new Database(missingColumn);
  db2.exec(`CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE entries (id TEXT PRIMARY KEY, nonce TEXT NOT NULL, ciphertext TEXT NOT NULL,
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`);
  db2.close();
  assert.throws(() => openDatabase(missingColumn), /缺少字段 tag/);
});

test('atomicReplaceEntries 用事务整体替换记录', () => {
  const db = openDatabase(tmpDbPath());
  try {
    const insert = db.prepare('INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES(@id,@nonce,@ciphertext,@tag,@created_at,@updated_at)');
    insert.run(row(1)); insert.run(row(2));
    const count = atomicReplaceEntries(db, [row(10), row(11), row(12)]);
    assert.equal(count, 3);
    const ids = db.prepare('SELECT id FROM entries ORDER BY id').all().map(r => r.id);
    assert.deepEqual(ids, ['entry-10', 'entry-11', 'entry-12']);
  } finally { db.close(); }
});

test('插入失败时事务回滚，原有记录逐条保持不变', () => {
  const db = openDatabase(tmpDbPath());
  try {
    const insert = db.prepare('INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES(@id,@nonce,@ciphertext,@tag,@created_at,@updated_at)');
    insert.run(row(1)); insert.run(row(2));
    // rows 内含重复 ID，第二条插入必然失败
    assert.throws(() => atomicReplaceEntries(db, [row(1), row(1)]), /UNIQUE|约束/);
    const ids = db.prepare('SELECT id FROM entries ORDER BY id').all().map(r => r.id);
    assert.deepEqual(ids, ['entry-1', 'entry-2'], '回滚后原有两条记录必须原样保留');
  } finally { db.close(); }
});

test('事务内 integrity_check 失败时回滚（结果注入，事务与回滚为真实 SQLite）', () => {
  const db = openDatabase(tmpDbPath());
  try {
    const insert = db.prepare('INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES(@id,@nonce,@ciphertext,@tag,@created_at,@updated_at)');
    insert.run(row(1)); insert.run(row(2));
    // 仅替换 integrity_check 的返回结果模拟数据库损坏；prepare/transaction/回滚仍是真实 better-sqlite3
    const broken = {
      prepare: (...a) => db.prepare(...a),
      transaction: fn => db.transaction(fn),
      pragma: (name, opts) => name === 'integrity_check' ? '模拟损坏：page 3 未通过校验' : db.pragma(name, opts)
    };
    assert.throws(() => atomicReplaceEntries(broken, [row(9)]), /完整性检查未通过/);
    const ids = db.prepare('SELECT id FROM entries ORDER BY id').all().map(r => r.id);
    assert.deepEqual(ids, ['entry-1', 'entry-2'], '完整性检查失败后必须回滚到替换前状态');
  } finally { db.close(); }
});

test('atomicReplaceEntries 拒绝非数组输入', () => {
  const db = openDatabase(tmpDbPath());
  try {
    assert.throws(() => atomicReplaceEntries(db, 'not-an-array'), /记录数组/);
  } finally { db.close(); }
});
