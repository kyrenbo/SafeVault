// 回滚兼容守口（PLAN 1.4「安装与升级」）：新版库必须对「上一大版应用视图」保持可读写。
//
// 当前迁移只做加列（deleted_at），旧应用打新版库是安全的：schema 是超集、
// runMigrations 会静默跳过更高版本、旧应用 INSERT 显式列名（deleted_at 缺省 NULL = 在用）。
// 这一切是「碰巧成立」——本守口把它钉成「必须成立」：未来某个迁移若破坏了
// 向后兼容（改名/删除列/改语义），这里立刻红，发布前就得把回滚说明改成「先备份再回滚」。
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const Database = require('better-sqlite3');
const { runMigrations, currentVersion } = require('../electron/migrations.cjs');
const { openDatabase, checkSchema } = require('../electron/db-safety.cjs');
const { encryptObject, decryptObject } = require('../electron/vault-crypto.cjs');

// 1.3.2 时代应用视图：不认识 deleted_at 列，迁移清单止步于 vault_meta（v1）
const PRE_V2_APP = {
  required: {
    meta: ['key', 'value'],
    entries: ['id', 'nonce', 'ciphertext', 'tag', 'created_at', 'updated_at'],
  },
  migrations: [{ version: 1, description: 'vault_meta', up(db) { db.exec(`CREATE TABLE IF NOT EXISTS vault_meta (key TEXT PRIMARY KEY NOT NULL, nonce TEXT NOT NULL, ciphertext TEXT NOT NULL, tag TEXT NOT NULL)`); } }],
};

function upgradedDbPath() {
  const p = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'sv-bc-')), 'test.sqlite');
  const db = openDatabase(p);   // 走完整迁移到最新 schema
  db.close();
  return p;
}

test('旧版应用视图：schema 检查通过（新版库是旧版必需列的超集）', () => {
  const db = new Database(upgradedDbPath());
  assert.doesNotThrow(() => checkSchema(db, PRE_V2_APP.required));
  db.close();
});

test('旧版应用视图：runMigrations 静默跳过更高版本（no-op，不降级不破坏）', () => {
  const db = new Database(upgradedDbPath());
  const r = runMigrations(db, PRE_V2_APP.migrations);
  assert.deepEqual(r.applied, []);
  assert.equal(currentVersion(db), 2, 'user_version 不会被旧清单降级');
  db.close();
});

test('旧版应用读写新库：SELECT * 带出多余列无害，INSERT 的新记录在用（deleted_at 为空）', () => {
  const db = new Database(upgradedDbPath());
  // 旧应用按自己认识的列读
  const rows = db.prepare('SELECT * FROM entries WHERE deleted_at IS NULL').all();
  assert.equal(rows.length, 0);
  // 旧应用按自己认识的列写（不带 deleted_at）——新应用看到的必须是在用记录。
  // 密文用任意字节加密即可：本断言只看行级 deleted_at 缺省语义，不解密。
  const enc = { nonce: 'n', ciphertext: 'c', tag: 't' };
  db.prepare(`INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at)
    VALUES(@id,@nonce,@ciphertext,@tag,@c,@u)`)
    .run({ id: 'old-app-row', ...enc, c: '2026-12-28T00:00:00.000Z', u: '2026-12-28T00:00:00.000Z' });
  const row = db.prepare('SELECT deleted_at FROM entries WHERE id=?').get('old-app-row');
  assert.equal(row.deleted_at, null, '旧应用写入的记录不会被当成回收站记录');
  db.close();
});
