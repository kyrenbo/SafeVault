// 升级后数据保留的自动化检查（PLAN 1.4「安装与升级」的可自动化部分）：
// 用真实 Argon2 派生密钥造一个 1.0.x 形态的旧库（无 vault_meta / deleted_at /
// passwordChangedAt / tags 字段，user_version=0），以当前代码打开迁移后断言——
// 主密码仍能解锁、记录与分类数据完整、新语义（回收站在用态/健康检查旧记录兼容）
// 生效、升级后备份往返无损。回滚机制说明见 docs/upgrade.md。
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const Database = require('better-sqlite3');
const { runMigrations, currentVersion } = require('../electron/migrations.cjs');
const { openDatabase } = require('../electron/db-safety.cjs');
const { encryptObject, decryptObject } = require('../electron/vault-crypto.cjs');
const { deriveMasterKey } = require('../electron/vault-password.cjs');
const { listEntries, moveToTrash, listTrash, restoreFromTrash, destroyFromTrash } = require('../electron/entries.cjs');
const { listCategories, createCategory } = require('../electron/categories.cjs');
const { writeBackupFile, inspectBackupFile, restoreBackupFile } = require('../electron/backup.cjs');

const PW = 'UpgradeTest!2026';

// 造 1.0.x 形态的旧库：user_version=0、无 vault_meta/deleted_at 列；
// 记录明文不带新字段（tags/passwordChangedAt/totp），密钥用真实主密码派生。
async function legacyVault() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-up-'));
  const dbPath = path.join(dir, 'safevault.sqlite');
  const db = new Database(dbPath);
  db.exec(`CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE entries (id TEXT PRIMARY KEY, nonce TEXT NOT NULL, ciphertext TEXT NOT NULL,
    tag TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);`);
  const salt = crypto.randomBytes(16);
  db.prepare("INSERT INTO meta(key,value) VALUES('salt',?)").run(salt.toString('base64'));
  const key = await deriveMasterKey(PW, salt);
  const now = '2026-01-01T00:00:00.000Z';
  const rows = [
    { id: 'legacy-1', title: 'GitHub', username: 'kyrenbo', password: 'OldPass#2020',
      url: 'https://github.com', category: '网站', notes: '', favorite: false },
    { id: 'legacy-2', title: '微博', username: 'ren', password: 'OldPass#2021',
      url: '', category: '社交', notes: '', favorite: false },
  ];
  for (const entry of rows) {
    db.prepare("INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES(@id,@nonce,@ciphertext,@tag,@c,@u)")
      .run({ id: entry.id, ...encryptObject(entry.id, entry, key), c: now, u: now });
  }
  db.close();
  return { dir, dbPath, key };
}

test('旧库经迁移后主密码仍能解锁，记录与分类数据完整', async () => {
  const { dbPath, key } = await legacyVault();
  const db = openDatabase(dbPath);            // openDatabase 内部执行迁移
  assert.equal(currentVersion(db), 2);
  const reopened = await deriveMasterKey(PW, Buffer.from(
    db.prepare("SELECT value FROM meta WHERE key='salt'").get().value, 'base64'));
  assert.deepEqual(reopened, key, '主密码派生密钥在迁移后不变——数据可解密');

  const entries = listEntries(db, key);
  assert.equal(entries.length, 2);
  const github = entries.find(e => e.title === 'GitHub');
  assert.equal(github.username, 'kyrenbo');
  assert.equal(github.category, '网站');
  assert(!('passwordChangedAt' in github), '1.0 记录没有修改时间字段（健康检查按未知处理）');
  assert(!('tags' in github), 'tags 字段按 1.0 形态原样保留（不凭空补字段）');
  db.close();
});

test('迁移后新语义对旧记录生效：回收站进出与分类创建', async () => {
  const { dbPath, key } = await legacyVault();
  const db = openDatabase(dbPath);
  createCategory(db, key, '加密档案馆');
  moveToTrash(db, 'legacy-1');
  assert.equal(listEntries(db, key).length, 1, '在用列表只剩 1 条');
  assert.equal(listTrash(db, key).length, 1, '回收站里是旧记录');
  restoreFromTrash(db, 'legacy-1');
  assert.equal(listEntries(db, key).length, 2, '旧记录可从回收站还原');
  moveToTrash(db, 'legacy-2');
  destroyFromTrash(db, 'legacy-2');
  assert.equal(listEntries(db, key).length, 1, '旧记录可被彻底删除');
  db.close();
});

test('健康检查对 1.0 旧记录不误报密码年龄', async () => {
  // .mjs 是 ES 模块，.cjs 里 require 不了（ERR_REQUIRE_ESM）——与 main.cjs 的 loadWeakChecker 同款动态 import
  const { analyze } = await import('../src/security/password-health.mjs');
  const { dbPath, key } = await legacyVault();
  const db = openDatabase(dbPath);
  const entries = listEntries(db, key);
  const report = analyze(entries, { now: Date.UTC(2026, 5, 1) });   // 创建后 ~5 个月，不足 180 天
  const stale = report.rules.find(r => r.id === 'stale');
  assert.ok(stale.hits.length === 0, '没有 passwordChangedAt 的记录不算超龄', JSON.stringify(stale));
  db.close();
});

test('升级后备份往返无损：导出 → 检查 → 恢复到新目录', async () => {
  const { dir, dbPath, key } = await legacyVault();
  const db = openDatabase(dbPath);
  createCategory(db, key, '加密档案馆');
  moveToTrash(db, 'legacy-2');           // 回收站里的记录不进备份
  const file = path.join(dir, 'after-upgrade.svbackup');
  const w = await writeBackupFile(db, key, PW, file);
  assert.equal(w.count, 1);
  const meta = inspectBackupFile(file);
  assert.equal(meta.entryCount, 1);

  const target = path.join(dir, 'restored.sqlite');
  const rdb = openDatabase(target);
  const r = await restoreBackupFile(rdb, key, PW, file, null);
  assert.equal(r.count, 1);
  const entries = listEntries(rdb, key);
  assert.equal(entries[0].title, 'GitHub');
  assert.equal(entries[0].category, '网站', '记录的分类随密文往返（备份不重命名）');
  assert.equal(listCategories(rdb, key).some(c => c.name === '网站'), true, '内置分类在恢复目标库里就位');
  rdb.close();
  db.close();
});
