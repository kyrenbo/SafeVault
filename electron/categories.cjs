"use strict";
// 自定义分类（1.1 本地数据管理；1.3.1 起每个分类带图标、颜色和自定义顺序）：
// - 分类列表整体作为一个 JSON 对象加密存放在 vault_meta 表（key='categories'），
//   未解锁不可读，与条目密文同等的保密级别。
// - 条目以分类“名称”作引用（历史数据如此）；重命名/删除分类时必须迁移受影响条目，
//   迁移逐条解密重加密，与列表更新在同一事务内完成，失败整体回滚。
// - 首次读取（迁移后尚无数据）时用内置默认分类播种；builtin 分类不可删除，避免失去兜底去向。
// - 图标和颜色的可选值见 category-style.json（渲染层的图标面板读的是同一个文件）。
//   1.3.1 之前写入的列表没有这两个字段：首次读取时补齐并保存一次。存档里出现未知 id 时只在
//   返回值里用默认值顶替，不改写存档（旧版本打开新版本写过的库，不破坏新版本的数据）。
const { encryptObject, decryptObject } = require("./vault-crypto.cjs");
const { icons: ICONS, colors: COLORS } = require("./category-style.json");

const META_KEY = "categories";
const MAX_CATEGORIES = 30;
const NAME_MAX = 40;
const FALLBACK_ICON = "tag";

const DEFAULT_CATEGORIES = [
  { name: "网站", builtin: true, icon: "globe", color: "blue" },
  { name: "邮箱", builtin: true, icon: "mail", color: "teal" },
  { name: "社交", builtin: true, icon: "users", color: "purple" },
  { name: "工作", builtin: true, icon: "briefcase", color: "orange" },
  { name: "金融", builtin: true, icon: "credit-card", color: "green" },
  { name: "其他", builtin: true, icon: "folder-open", color: "grey" }
];
const DEFAULT_STYLE_BY_NAME = new Map(DEFAULT_CATEGORIES.map(c => [c.name, c]));
// 自定义分类的图标按名称关键字猜测，按顺序取第一个命中。
const KEYWORD_ICONS = [
  [["旅"], "plane"],
  [["游"], "gamepad"],
  [["银", "付", "财", "金", "股", "券"], "credit-card"],
  [["邮"], "mail"],
  [["云"], "cloud"],
  [["服", "主机"], "server"],
  [["开", "程", "代", "码"], "code"],
  [["购", "淘", "商"], "shopping-cart"],
  [["家", "居"], "home"],
  [["学", "课", "教"], "graduation-cap"],
  [["影", "视", "剧"], "film"],
  [["音", "乐", "歌"], "music"],
  [["车", "驾"], "car"],
  [["健", "康", "医"], "heart"],
  [["工", "职", "公司"], "briefcase"],
  [["社", "聊", "友", "坛"], "users"],
  [["网", "站", "博", "论"], "globe"]
];
// 自动分配颜色时的优先顺序；排在前面的是内置分类默认没用到的颜色。
const AUTO_COLOR_ORDER = ["indigo", "pink", "sky", "amber", "purple", "teal", "orange", "blue", "green", "grey"];

const isKnown = (allowed, value) => typeof value === "string" && allowed.includes(value);

function guessIcon(name) {
  for (const [keywords, icon] of KEYWORD_ICONS) {
    if (keywords.some(k => name.includes(k))) return icon;
  }
  return FALLBACK_ICON;
}

// 取列表里用得最少的预设色；并列时按 AUTO_COLOR_ORDER。
function pickColor(list) {
  const used = new Map(COLORS.map(c => [c, 0]));
  for (const c of list) if (used.has(c.color)) used.set(c.color, used.get(c.color) + 1);
  return AUTO_COLOR_ORDER.reduce((best, c) => used.get(c) < used.get(best) ? c : best);
}

function readList(db, key) {
  const row = db.prepare("SELECT nonce,ciphertext,tag FROM vault_meta WHERE key=?").get(META_KEY);
  if (!row) return null;
  const stored = decryptObject(META_KEY, row, key);
  if (!Array.isArray(stored) || stored.some(c => !c || typeof c.name !== "string" || !c.name.trim() || c.name.length > NAME_MAX || typeof c.builtin !== "boolean")) {
    throw new Error("分类数据损坏或格式不受支持。");
  }
  let needsSave = false;
  const list = [];
  for (const c of stored) {
    let item = c;
    // 名字还在内置分类表里的，图标和颜色都按设计表补；其余（自定义或改过名的）才猜。
    const preset = DEFAULT_STYLE_BY_NAME.get(c.name);
    if (!isKnown(ICONS, item.icon)) {
      if (c.icon === undefined) needsSave = true;
      item = { ...item, icon: preset ? preset.icon : guessIcon(c.name) };
    }
    if (!isKnown(COLORS, item.color)) {
      if (c.color === undefined) needsSave = true;
      item = { ...item, color: preset ? preset.color : pickColor(list) };
    }
    list.push(item);
  }
  return { list, needsSave };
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

// 读取分类列表；首次读取播种默认分类，旧数据缺图标/颜色时补齐并保存一次。
function listCategories(db, key) {
  const read = readList(db, key);
  if (!read) {
    db.transaction(() => writeList(db, key, DEFAULT_CATEGORIES))();
    return DEFAULT_CATEGORIES.map(c => ({ ...c }));
  }
  if (read.needsSave) db.transaction(() => writeList(db, key, read.list))();
  return read.list;
}

function createCategory(db, key, name) {
  const n = sanitizeName(name);
  return db.transaction(() => {
    const list = listCategories(db, key);
    if (list.some(c => c.name === n)) throw new Error("同名分类已存在。");
    if (list.length >= MAX_CATEGORIES) throw new Error(`分类数量已达上限（${MAX_CATEGORIES}）。`);
    const next = [...list, { name: n, builtin: false, icon: guessIcon(n), color: pickColor(list) }];
    writeList(db, key, next);
    return { ok: true, categories: next };
  })();
}

// 重命名分类，并迁移引用旧名称的条目（同事务，失败回滚）。图标和颜色随分类保留。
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

// 修改分类外观。icon / color 至少给一项，且必须是已知 id；未知值直接拒绝，不写入存档。
function setCategoryStyle(db, key, name, patch) {
  const target = sanitizeName(name);
  if (!patch || typeof patch !== "object" || Array.isArray(patch)) throw new Error("分类外观参数无效。");
  const { icon, color } = patch;
  if (icon === undefined && color === undefined) throw new Error("分类外观参数无效。");
  if (icon !== undefined && !ICONS.includes(icon)) throw new Error("未知的分类图标。");
  if (color !== undefined && !COLORS.includes(color)) throw new Error("未知的分类颜色。");
  return db.transaction(() => {
    const list = listCategories(db, key);
    if (!list.some(c => c.name === target)) throw new Error("分类不存在。");
    const next = list.map(c => c.name !== target ? c : { ...c, ...(icon !== undefined ? { icon } : {}), ...(color !== undefined ? { color } : {}) });
    writeList(db, key, next);
    return { ok: true, categories: next };
  })();
}

// 按给定顺序重排分类。order 必须是现有分类名的一个排列（不多、不少、不重复），否则拒绝且列表不变。
function reorderCategories(db, key, order) {
  if (!Array.isArray(order)) throw new Error("排序内容无效。");
  return db.transaction(() => {
    const list = listCategories(db, key);
    const byName = new Map(list.map(c => [c.name, c]));
    const seen = new Set();
    for (const n of order) {
      if (!byName.has(n) || seen.has(n)) throw new Error("排序内容与现有分类不一致。");
      seen.add(n);
    }
    if (seen.size !== list.length) throw new Error("排序内容与现有分类不一致。");
    const next = order.map(n => byName.get(n));
    writeList(db, key, next);
    return { ok: true, categories: next };
  })();
}

// 只读分类列表，不播种、不回写（备份导出用）；从未写过时返回空数组。
function readCategories(db, key) {
  const read = readList(db, key);
  return read ? read.list : [];
}

// 计算恢复备份后的分类列表（只计算，不写库）：
// - 当前列表原样保留，外观和顺序都不变；
// - 备份里有、当前没有的分类按名称补建，排在末尾，图标和颜色沿用备份里的，无法识别的用默认值；
// - 记录引用了、合并后仍然没有的分类名也补建（第 1 版备份不带分类，靠这一步保证记录的分类都存在）。
// 补建的一律是自定义分类：备份里的内置分类在当前保险箱里只可能因为被改名而对不上，补成内置会变成删不掉的副本。
// 不受 MAX_CATEGORIES 约束：恢复不能因为分类太多而失败，之后新建分类时上限照常生效。
function planCategoryRestore(current, incoming, entries) {
  const list = current.map(c => ({ ...c }));
  const names = new Set(list.map(c => c.name));
  const add = (name, preset) => {
    list.push({ name, builtin: false,
      icon: preset && isKnown(ICONS, preset.icon) ? preset.icon : guessIcon(name),
      color: preset && isKnown(COLORS, preset.color) ? preset.color : pickColor(list) });
    names.add(name);
  };
  for (const c of incoming) if (!names.has(c.name)) add(c.name, c);
  for (const e of entries) if (typeof e.category === "string" && e.category.trim() && !names.has(e.category)) add(e.category, undefined);
  return list;
}

// 写入分类列表。供备份恢复在“替换记录”的同一个事务内调用。
function writeCategories(db, key, list) {
  writeList(db, key, list);
}

module.exports = { DEFAULT_CATEGORIES, MAX_CATEGORIES, NAME_MAX, listCategories, createCategory, renameCategory, deleteCategory, setCategoryStyle, reorderCategories, readCategories, planCategoryRestore, writeCategories };
