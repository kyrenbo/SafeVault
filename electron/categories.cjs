"use strict";
// 自定义分类（1.1 本地数据管理）：
// - 分类列表整体作为一个 JSON 对象加密存放在 vault_meta 表（key='categories'），
//   未解锁不可读，与条目密文同等的保密级别。
// - 条目以分类“名称”作引用（历史数据如此）；重命名/删除分类时必须迁移受影响条目，
//   迁移逐条解密重加密，与列表更新在同一事务内完成，失败整体回滚。
// - 首次读取（迁移后尚无数据）时用内置默认分类播种；builtin 分类不可删除，避免失去兜底去向。
const { encryptObject, decryptObject } = require("./vault-crypto.cjs");

const META_KEY = "categories";
const MAX_CATEGORIES = 30;
const NAME_MAX = 40;

const DEFAULT_CATEGORIES = [
  { name: "网站", builtin: true },
  { name: "邮箱", builtin: true },
  { name: "社交", builtin: true },
  { name: "工作", builtin: true },
  { name: "金融", builtin: true },
  { name: "其他", builtin: true }
];

function readList(db, key) {
  const row = db.prepare("SELECT nonce,ciphertext,tag FROM vault_meta WHERE key=?").get(META_KEY);
  if (!row) return null;
  const list = decryptObject(META_KEY, row, key);
  if (!Array.isArray(list) || list.some(c => !c || typeof c.name !== "string" || !c.name.trim() || c.name.length > NAME_MAX || typeof c.builtin !== "boolean")) {
    throw new Error("分类数据损坏或格式不受支持。");
  }
  return list;
}

function writeList(db, key, list) {
  const enc = encryptObject(META_KEY, list, key);
  db.prepare(`INSERT INTO vault_meta(key,nonce,ciphertext,tag) VALUES(@key,@nonce,@ciphertext,@tag)
    ON CONFLICT(key) DO UPDATE SET nonce=@nonce,ciphertext=@ciphertext,tag=@tag`)
    .run({ key: META_KEY, ...enc });
}

function sanitizeName(name) {
  if (typeof name !== "string") throw new Error("分类名称无效。");
  const n = name.trim();
  if (!n) throw new Error("分类名称不能为空。");
  if (n.length > NAME_MAX) throw new Error(`分类名称不能超过 ${NAME_MAX} 个字符。`);
  return n;
}

// 将 category === from 的条目改为 to（逐条解密、修改、重加密），返回迁移条数。
function migrateEntries(db, key, from, to) {
  const rows = db.prepare("SELECT id,nonce,ciphertext,tag,created_at,updated_at FROM entries").all();
  let moved = 0;
  for (const row of rows) {
    const entry = decryptObject(row.id, row, key);
    if (entry.category !== from) continue;
    entry.category = to;
    const enc = encryptObject(row.id, entry, key);
    db.prepare("UPDATE entries SET nonce=?,ciphertext=?,tag=? WHERE id=?")
      .run(enc.nonce, enc.ciphertext, enc.tag, row.id);
    moved++;
  }
  return moved;
}

// 读取分类列表；首次读取播种默认分类。
function listCategories(db, key) {
  const list = readList(db, key);
  if (list) return list;
  const tx = db.transaction(() => writeList(db, key, DEFAULT_CATEGORIES));
  tx();
  return DEFAULT_CATEGORIES;
}

function createCategory(db, key, name) {
  const n = sanitizeName(name);
  return db.transaction(() => {
    const list = listCategories(db, key);
    if (list.some(c => c.name === n)) throw new Error("同名分类已存在。");
    if (list.length >= MAX_CATEGORIES) throw new Error(`分类数量已达上限（${MAX_CATEGORIES}）。`);
    const next = [...list, { name: n, builtin: false }];
    writeList(db, key, next);
    return { ok: true, categories: next };
  })();
}

// 重命名分类，并迁移引用旧名称的条目（同事务，失败回滚）。
function renameCategory(db, key, oldName, newName) {
  const old = sanitizeName(oldName);
  const n = sanitizeName(newName);
  return db.transaction(() => {
    const list = listCategories(db, key);
    const item = list.find(c => c.name === old);
    if (!item) throw new Error("分类不存在。");
    if (old !== n && list.some(c => c.name === n)) throw new Error("同名分类已存在。");
    const next = list.map(c => c.name === old ? { ...c, name: n } : c);
    writeList(db, key, next);
    const moved = migrateEntries(db, key, old, n);
    return { ok: true, categories: next, moved };
  })();
}

// 删除非内置分类；受影响条目迁移到 moveTo（必须存在于删除后的列表，否则报错）。
function deleteCategory(db, key, name, moveTo) {
  const target = sanitizeName(name);
  const dest = sanitizeName(moveTo);
  return db.transaction(() => {
    const list = listCategories(db, key);
    const item = list.find(c => c.name === target);
    if (!item) throw new Error("分类不存在。");
    if (item.builtin) throw new Error("内置分类不能删除；可以重命名，或把记录迁移到其他分类。");
    const next = list.filter(c => c.name !== target);
    if (!next.some(c => c.name === dest)) throw new Error(`迁移目标分类“${dest}”不存在。`);
    writeList(db, key, next);
    const moved = migrateEntries(db, key, target, dest);
    return { ok: true, categories: next, moved };
  })();
}

module.exports = { DEFAULT_CATEGORIES, MAX_CATEGORIES, NAME_MAX, listCategories, createCategory, renameCategory, deleteCategory };
