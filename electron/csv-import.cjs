// CSV 导入：解析（RFC 4180 子集）→ 画像识别 → 字段映射 → 去重决策 → 事务写入。
// 设计记录见 PLAN.md「设计记录：CSV 导入」。安全语义：
// - 导入永远是追加，绝不修改已有记录；与现有记录 (名称,用户名,密码) 一致的行跳过。
// - CSV 明文只在主进程内存走完 读取→解析→事务；界面进程只收到统计数字。
const crypto = require("node:crypto");
const { parseTotpInput } = require("./totp.cjs");
const { listCategories, createCategory } = require("./categories.cjs");
const { saveEntry } = require("./entries.cjs");

const MAX_IMPORT_ROWS = 5000;

// 列名别名表（匹配前统一小写去空白）。画像识别也基于这张表。
const COLUMN_ALIASES = {
  title: ["name", "title", "账户名称", "名称", "网站", "标题"],
  url: ["url", "login_uri", "uri", "website", "网址", "登录地址", "网站地址"],
  username: ["username", "login_username", "user name", "login", "用户名", "帐号", "账号", "用户"],
  password: ["password", "login_password", "密码", "口令"],
  notes: ["notes", "note", "备注", "注释"],
  totp: ["login_totp", "totp", "otpauth", "验证码密钥", "两步验证"],
  category: ["folder", "category", "分组", "分类"],
  type: ["type", "类型"],
  favorite: ["favorite", "fav"],
};

function normalizeCell(cell) {
  return String(cell ?? "").trim();
}

// RFC 4180 子集：支持引号包裹（内含逗号/换行/成对引号转义）、CRLF/LF、UTF-8 BOM。
// 纯状态机，一次扫描；不校验每行列数一致性（缺失的列在映射层按空处理）。
function parseCsv(text) {
  let src = String(text ?? "");
  if (src.charCodeAt(0) === 0xfeff) src = src.slice(1);
  const rows = [];
  let row = [];
  let cell = "";
  let inQuotes = false;
  let began = false; // 本行是否已有内容（跳过文件末尾的空行）
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (inQuotes) {
      if (ch === '"') {
        if (src[i + 1] === '"') { cell += '"'; i++; }
        else inQuotes = false;
      } else cell += ch;
      continue;
    }
    if (ch === '"' && cell === "") { inQuotes = true; began = true; continue; }
    if (ch === ",") { row.push(cell); cell = ""; began = true; continue; }
    if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && src[i + 1] === "\n") i++;
      row.push(cell); cell = "";
      if (began || row.some(c => c !== "")) rows.push(row);
      row = []; began = false;
      continue;
    }
    cell += ch; began = true;
  }
  row.push(cell);
  if (began || row.some(c => c !== "")) rows.push(row);
  return rows;
}

function _headerKey(cell) {
  return normalizeCell(cell).toLowerCase();
}

// 按表头行识别画像：bitwarden 有 type+login_* 双前缀特征；chrome 是 name,url,username,password 四件套。
function detectProfile(headerRow) {
  const keys = new Set(headerRow.map(_headerKey));
  const has = (...names) => names.some(n => keys.has(n));
  if (has("type", "folder") && has("login_uri", "login_username", "login_password")) return "bitwarden";
  if (has("name") && has("url", "username", "password")) return "chrome";
  return "generic";
}

function _buildIndex(headerRow) {
  const index = {};
  for (let i = 0; i < headerRow.length; i++) {
    const key = _headerKey(headerRow[i]);
    for (const [field, aliases] of Object.entries(COLUMN_ALIASES)) {
      if (index[field] === undefined && aliases.includes(key)) index[field] = i;
    }
  }
  return index;
}

// 表头 + 数据行 → 规范化条目。返回 { entries, skipped, warnings }：
// - skipped: {line, reason}——Bitwarden 非登录类型行、名称或密码为空的行；
// - warnings: 验证码列解析失败的行数（行仍导入，按无验证码处理）。
function mapRows(headerRow, dataRows) {
  const index = _buildIndex(headerRow);
  const pick = (row, field) => (index[field] === undefined ? "" : normalizeCell(row[index[field]] ?? ""));
  const entries = [];
  const skipped = [];
  let warnings = 0;
  for (let i = 0; i < dataRows.length; i++) {
    const line = i + 2; // 表头占第 1 行
    const row = dataRows[i];
    const type = pick(row, "type").toLowerCase();
    if (type && type !== "login") { skipped.push({ line, reason: `Bitwarden 类型 ${type} 暂不支持（仅登录条目）` }); continue; }
    const entry = {
      title: pick(row, "title"),
      url: pick(row, "url"),
      username: pick(row, "username"),
      password: pick(row, "password"),
      notes: pick(row, "notes"),
      category: pick(row, "category"),
      favorite: /^true$/i.test(pick(row, "favorite")),
    };
    if (!entry.title) { skipped.push({ line, reason: "名称为空" }); continue; }
    if (!entry.password) { skipped.push({ line, reason: "密码为空" }); continue; }
    const totpText = pick(row, "totp");
    if (totpText) {
      try {
        entry.totp = parseTotpInput(totpText);   // 复用 1.3.3 的规范化（otpauth:// 或裸 Base32）
      } catch {
        warnings++;   // 一个坏码不挡整行：按无验证码导入
      }
    }
    entries.push(entry);
  }
  return { entries, skipped, warnings };
}

// 去重决策：与现有记录 (title,username,password) 三元组一致的行跳过；
// 文件内彼此重复的行也只导一条。绝不修改已有记录——导入永远是追加。
function planImport(existingEntries, mappedEntries) {
  const seen = new Set(existingEntries.map(e => `${e.title}\u0000${e.username}\u0000${e.password}`));
  const toImport = [];
  let duplicateCount = 0;
  for (const entry of mappedEntries) {
    const key = `${entry.title}\u0000${entry.username}\u0000${entry.password}`;
    if (seen.has(key)) { duplicateCount++; continue; }
    seen.add(key);
    toImport.push(entry);
  }
  return { toImport, duplicateCount };
}

// 事务写入：补建缺失分类（与备份恢复同一语义），逐条 saveEntry。返回统计。
// 明文语义：entries 由调用方在本次调用后丢弃；本模块不把它们存到任何地方。
function importCsvEntries(db, key, entries) {
  if (!entries.length) return { ok: true, imported: 0, categoriesAdded: 0 };
  const current = listCategories(db, key);
  const wanted = [...new Set(entries.map(e => (e.category || "").trim()).filter(Boolean))];
  const missing = wanted.filter(name => !current.some(c => c.name === name));
  const run = db.transaction(() => {
    for (const name of missing) createCategory(db, key, name);
    for (const entry of entries) saveEntry(db, key, { ...entry, id: crypto.randomUUID() });
    return entries.length;
  });
  return { ok: true, imported: run(), categoriesAdded: missing.length };
}

module.exports = { MAX_IMPORT_ROWS, COLUMN_ALIASES, parseCsv, detectProfile, mapRows, planImport, importCsvEntries };
