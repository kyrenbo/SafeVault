"use strict";
// 数据库安全辅助模块：
// 1. 启动时对已存在的数据库做完整性（PRAGMA integrity_check）与结构校验，
//    校验失败时抛出错误并保留原始文件，绝不静默重建空库覆盖旧数据。
// 2. 备份恢复时的原子替换：删除旧记录、插入新记录、事务内 integrity_check，
//    任一步失败即回滚，原有记录保持不变。
// 本模块只依赖 better-sqlite3 与 Node 内置模块，可在 Electron 主进程与
// Node 测试运行器中直接使用。

const fs = require("node:fs");
const Database = require("better-sqlite3");
const { runMigrations } = require("./migrations.cjs");

// 迁移前核心结构（1.0.x 历史库满足）；迁移后还要求 vault_meta（1.1+）与 entries.deleted_at（1.5+，回收站）。
const REQUIRED_SCHEMA = Object.freeze({
  meta: ["key", "value"],
  entries: ["id", "nonce", "ciphertext", "tag", "created_at", "updated_at"]
});
const POST_MIGRATION_SCHEMA = Object.freeze({
  ...REQUIRED_SCHEMA,
  entries: [...REQUIRED_SCHEMA.entries, "deleted_at"],
  vault_meta: ["key", "nonce", "ciphertext", "tag"]
});

const SCHEMA_SQL = `
  CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS entries (
    id TEXT PRIMARY KEY, nonce TEXT NOT NULL, ciphertext TEXT NOT NULL,
    tag TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
  );
`;

function checkIntegrity(db) {
  const result = db.pragma("integrity_check", { simple: true });
  if (result !== "ok") {
    const detail = Array.isArray(result) ? result.join("; ") : String(result);
    throw new Error(`数据库完整性检查未通过：${detail.slice(0, 300)}`);
  }
}

function checkSchema(db, schema = REQUIRED_SCHEMA) {
  const problems = [];
  const tableExists = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name=?");
  const tableColumns = db.prepare("SELECT name FROM pragma_table_info(?)");
  for (const [table, columns] of Object.entries(schema)) {
    if (!tableExists.get(table)) { problems.push(`缺少表 ${table}`); continue; }
    const actual = new Set(tableColumns.all(table).map(c => c.name));
    for (const column of columns) if (!actual.has(column)) problems.push(`表 ${table} 缺少字段 ${column}`);
  }
  if (problems.length) throw new Error(`数据库结构不符合 SafeVault 要求：${problems.join("；")}`);
}

function verifyDatabase(db) {
  checkIntegrity(db);
  checkSchema(db);
}

function initializeDatabase(db) {
  db.exec(SCHEMA_SQL);
  checkSchema(db);
}

// 结构校验 → 迁移 → 迁移后全量校验。迁移失败抛错（该迁移已回滚），由 openDatabase 调用方处理。
function migrate(db) {
  const result = runMigrations(db);
  checkSchema(db, POST_MIGRATION_SCHEMA);
  return result;
}

// 打开（必要时初始化）数据库：
// - 文件不存在：创建表结构并立即校验；
// - 文件存在：先做完整性与结构校验，失败则关闭句柄并抛错（不覆盖、不修复）。
function openDatabase(dbPath) {
  const isExisting = fs.existsSync(dbPath);
  if (isExisting && fs.statSync(dbPath).size === 0) {
    throw new Error(`数据库文件为空或已损坏：${dbPath}。为避免覆盖数据，SafeVault 不会自动重建，请从加密备份恢复或检查该文件。`);
  }
  let db;
  try {
    db = new Database(dbPath);
    db.pragma("journal_mode = WAL");
    db.pragma("foreign_keys = ON");
    if (isExisting) verifyDatabase(db); else initializeDatabase(db);
    migrate(db);
  } catch (error) {
    if (db) { try { db.close(); } catch (_) { /* 关闭失败时保留原始错误 */ } }
    if (error && error.code === "ERR_DLOPEN_FAILED") throw error; // 原生模块加载问题属于环境错误，原样抛出
    if (isExisting && !(error instanceof Error && /SafeVault 要求|完整性检查/.test(error.message))) {
      throw new Error(`数据库文件无法读取，可能已损坏：${error.message}`);
    }
    throw error;
  }
  return db;
}

// 备份恢复的原子替换。rows 为已用当前保险箱密钥加密的完整行：
// [{ id, nonce, ciphertext, tag, created_at, updated_at }]
// 任一插入失败或事务内 integrity_check 失败都会回滚，原有记录保持不变。
// 只替换在用记录：回收站里的记录保留，其中与备份同 id 的让位给备份里的在用版本，
// 这样恢复备份不会毁掉还能找回的记录。插入语句本身不变，备份里重复的 id 照样失败回滚。
// inTransaction（可选）在同一事务内执行（恢复备份时一并写分类列表），它抛错同样整体回滚。
function atomicReplaceEntries(db, rows, inTransaction) {
  if (!Array.isArray(rows)) throw new Error("恢复数据必须是记录数组。");
  const replace = db.transaction(() => {
    db.prepare("DELETE FROM entries WHERE deleted_at IS NULL").run();
    const dropShadowed = db.prepare("DELETE FROM entries WHERE id=? AND deleted_at IS NOT NULL");
    const insert = db.prepare(
      "INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) " +
      "VALUES(@id,@nonce,@ciphertext,@tag,@created_at,@updated_at)"
    );
    for (const row of rows) { dropShadowed.run(row.id); insert.run(row); }
    if (inTransaction) inTransaction();
    checkIntegrity(db);
  });
  replace();
  return rows.length;
}

module.exports = { REQUIRED_SCHEMA, POST_MIGRATION_SCHEMA, checkIntegrity, checkSchema, verifyDatabase, initializeDatabase, migrate, openDatabase, atomicReplaceEntries };
