"use strict";
// 数据库 schema 迁移框架：
// - 版本号使用 SQLite 原生 PRAGMA user_version（写在文件头，随数据库文件走）。
// - 每个迁移在独立事务内执行：DDL 本身也是事务性的，失败连同 user_version 一起回滚。
// - 迁移在 openDatabase 之后、解锁之前运行，只做结构性变更，不触碰加密数据。
// 测试可注入自定义迁移列表验证回滚行为（runMigrations 的第二个参数）。

const MIGRATIONS = [
  {
    version: 1,
    description: "新增 vault_meta 加密 KV 表（自定义分类存储）",
    up(db) {
      db.exec(`CREATE TABLE IF NOT EXISTS vault_meta (
        key TEXT PRIMARY KEY NOT NULL, nonce TEXT NOT NULL,
        ciphertext TEXT NOT NULL, tag TEXT NOT NULL
      )`);
    }
  },
  {
    version: 2,
    description: "entries 表新增 deleted_at 列（回收站：空表示在用，非空为放进回收站的时间）",
    up(db) {
      db.exec("ALTER TABLE entries ADD COLUMN deleted_at INTEGER");
    }
  }
];

function currentVersion(db) {
  return db.pragma("user_version", { simple: true });
}

// 返回 { from, to, applied:[版本号] }；任一迁移抛错即整体抛出（该迁移已回滚）。
function runMigrations(db, list = MIGRATIONS) {
  const from = currentVersion(db);
  const applied = [];
  for (const m of list) {
    if (m.version <= currentVersion(db)) continue;
    const run = db.transaction(() => {
      m.up(db);
      db.pragma(`user_version = ${m.version}`);
    });
    try {
      run();
      applied.push(m.version);
    } catch (e) {
      throw new Error(`数据库迁移到 v${m.version}（${m.description}）失败，已回滚：${e.message}`);
    }
  }
  return { from, to: currentVersion(db), applied };
}

module.exports = { MIGRATIONS, currentVersion, runMigrations };
