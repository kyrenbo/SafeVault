const { app, BrowserWindow, ipcMain, clipboard, dialog, powerMonitor, Tray, Menu, globalShortcut, nativeImage } = require("electron");
const { loadUiSettings, saveUiSettings } = require("./ui-settings.cjs");
const path = require("node:path");
const fs = require("node:fs");
const crypto = require("node:crypto");
const argon2 = require("argon2");
const { openDatabase } = require("./db-safety.cjs");
const { encryptObject: encryptWithKey, decryptObject: decryptWithKey } = require("./vault-crypto.cjs");
const { listCategories, createCategory, renameCategory, deleteCategory } = require("./categories.cjs");
const { writeBackupFile, inspectBackupFile, restoreBackupFile } = require("./backup.cjs");

// 测试隔离：设置了 SAFEVAULT_DATA_DIR 时，数据库与桌面偏好等全部随 userData 一起进临时目录。
if (process.env.SAFEVAULT_DATA_DIR) app.setPath("userData", process.env.SAFEVAULT_DATA_DIR);
let win, db, vaultKey = null;
let uiSettings = null; // whenReady 后载入（依赖 userData 路径）
let tray = null, isQuitting = false;
const SHORTCUT = "CtrlOrCommand+Alt+L";
const CLIPBOARD_CLEAR_MS = 30 * 1000;
let lastActivityAt = Date.now(), idleTimer = null, clipboardTimer = null, lastCopiedText = null;
// 隔离数据目录：自动化/实机验证可用 SAFEVAULT_DATA_DIR 指向临时目录，避免触碰真实密码库。
const DB_PATH = () => path.join(app.getPath("userData"), "safevault.sqlite");
if (process.env.SAFEVAULT_DATA_DIR) app.setPath("userData", process.env.SAFEVAULT_DATA_DIR);
const b64 = b => Buffer.from(b).toString("base64");
const from64 = s => Buffer.from(s, "base64");

// 打开数据库：已存在的文件先做完整性与结构校验，损坏/缺表/空文件时抛错且不覆盖（见 db-safety.cjs）。
function initDb() {
  db = openDatabase(DB_PATH());
}
function encryptObject(id, obj) { return encryptWithKey(id, obj, vaultKey); }
function decryptObject(id, row) { return decryptWithKey(id, row, vaultKey); }
function requireUnlocked() { if (!vaultKey) throw new Error("保险箱已锁定，请先解锁。"); }
async function createVault(masterPassword) {
  if (db.prepare("SELECT value FROM meta WHERE key='salt'").get()) throw new Error("保险箱已存在。");
  if (typeof masterPassword !== "string" || masterPassword.length < 12) throw new Error("主密码至少需要 12 个字符。");
  const salt = crypto.randomBytes(16);
  vaultKey = await argon2.hash(masterPassword, {
    type: argon2.argon2id, salt, hashLength:32, raw:true,
    timeCost:3, memoryCost:65536, parallelism:1
  });
  recordActivity();
  const verifier = crypto.createHmac("sha256", vaultKey).update("SafeVault vault verifier v1").digest("hex");
  const tx = db.transaction(() => {
    db.prepare("INSERT INTO meta(key,value) VALUES('salt',?)").run(b64(salt));
    db.prepare("INSERT INTO meta(key,value) VALUES('verifier',?)").run(verifier);
    db.prepare("INSERT INTO meta(key,value) VALUES('version','1')").run();
  });
  tx();
  return { ok:true };
}
async function unlockVault(masterPassword) {
  const saltRow = db.prepare("SELECT value FROM meta WHERE key='salt'").get();
  const verifierRow = db.prepare("SELECT value FROM meta WHERE key='verifier'").get();
  if (!saltRow || !verifierRow) throw new Error("尚未创建保险箱。");
  const candidate = await argon2.hash(masterPassword, {
    type: argon2.argon2id, salt:from64(saltRow.value), hashLength:32, raw:true,
    timeCost:3, memoryCost:65536, parallelism:1
  });
  const verifier = crypto.createHmac("sha256", candidate).update("SafeVault vault verifier v1").digest("hex");
  if (!crypto.timingSafeEqual(Buffer.from(verifier), Buffer.from(verifierRow.value))) throw new Error("主密码不正确。");
  vaultKey = candidate;
  recordActivity();
  updateTrayTooltip();
  return { ok:true };
}
function clearClipboardIfOwned() {
  if (clipboardTimer) clearTimeout(clipboardTimer);
  clipboardTimer = null;
  if (lastCopiedText !== null && clipboard.readText() === lastCopiedText) clipboard.clear();
  lastCopiedText = null;
}
function lockVault(reason = "manual") {
  vaultKey = null;
  clearClipboardIfOwned();
  updateTrayTooltip();
  if (win && !win.isDestroyed()) win.webContents.send("vault:locked", { reason });
  return {ok:true};
}
function recordActivity() { lastActivityAt = Date.now(); }
function startIdleMonitor() {
  clearInterval(idleTimer);
  idleTimer = setInterval(() => {
    if (uiSettings && vaultKey && uiSettings.autoLockMinutes > 0 && Date.now() - lastActivityAt >= uiSettings.autoLockMinutes * 60 * 1000) lockVault("idle");
  }, 1000);
}
// --- 托盘 / 全局快捷键（1.2） ---
function createTray() {
  tray = new Tray(path.join(__dirname, "..", "assets", "tray.png"));
  tray.setToolTip("SafeVault");
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: "显示 SafeVault", click: () => { if (win && !win.isDestroyed()) { win.show(); win.focus(); } else createWindow(); } },
    { label: "立即锁定", enabled: true, click: () => { if (vaultKey) lockVault("manual"); else if (win && !win.isDestroyed()) { win.show(); win.focus(); } } },
    { type: "separator" },
    { label: "退出", click: () => app.quit() }
  ]));
  tray.on("click", () => { if (win && !win.isDestroyed()) { win.show(); win.focus(); } else createWindow(); });
}
function updateTrayTooltip() {
  if (tray) tray.setToolTip(vaultKey ? "SafeVault — 已解锁" : "SafeVault — 已锁定");
}
function applyGlobalShortcut() {
  globalShortcut.unregister(SHORTCUT);
  if (!uiSettings.globalShortcutEnabled) return "disabled";
  const ok = globalShortcut.register(SHORTCUT, () => { if (vaultKey) lockVault("manual"); else if (win && !win.isDestroyed()) { win.show(); win.focus(); } });
  return ok ? "registered" : "conflict"; // 冲突时下次应用设置时重试
}
function copyToClipboard(value) {
  const text = String(value);
  clearClipboardIfOwned();
  clipboard.writeText(text);
  lastCopiedText = text;
  clipboardTimer = setTimeout(() => {
    if (lastCopiedText === text && clipboard.readText() === text) clipboard.clear();
    lastCopiedText = null; clipboardTimer = null;
  }, CLIPBOARD_CLEAR_MS);
  return {ok:true};
}
function listEntries() {
  requireUnlocked();
  return db.prepare("SELECT * FROM entries ORDER BY updated_at DESC").all().map(row => ({ id:row.id, ...decryptObject(row.id,row), createdAt:row.created_at, updatedAt:row.updated_at }));
}
function saveEntry(input) {
  requireUnlocked();
  const now = new Date().toISOString();
  const id = input.id || crypto.randomUUID();
  const safe = { title:String(input.title||"").slice(0,120), username:String(input.username||"").slice(0,250),
    password:String(input.password||"").slice(0,2000), url:String(input.url||"").slice(0,1000),
    category:String(input.category||"其他").slice(0,40), notes:String(input.notes||"").slice(0,5000),
    favorite:!!input.favorite,
    tags: Array.isArray(input.tags)
      ? [...new Set(input.tags.map(t => String(t||"").trim()).filter(Boolean))].slice(0, 8).map(t => t.slice(0, 40))
      : [] };
  if (!safe.title.trim()) throw new Error("请填写名称。");
  if (!safe.password) throw new Error("请填写密码。");
  const old = db.prepare("SELECT created_at FROM entries WHERE id=?").get(id);
  const enc = encryptObject(id, safe);
  db.prepare(`INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at)
    VALUES(@id,@nonce,@ciphertext,@tag,@created_at,@updated_at)
    ON CONFLICT(id) DO UPDATE SET nonce=@nonce,ciphertext=@ciphertext,tag=@tag,updated_at=@updated_at`)
    .run({id,...enc,created_at:old?.created_at||now,updated_at:now});
  return {ok:true,id};
}
function deleteEntry(id) { requireUnlocked(); db.prepare("DELETE FROM entries WHERE id=?").run(id); return {ok:true}; }
function generatePassword(opts={}) {
  const length = Math.min(64,Math.max(12,Number(opts.length)||20));
  let chars = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  if (opts.symbols !== false) chars += "!@#$%^&*()-_=+[]{}";
  const bytes = crypto.randomBytes(length * 2);
  let out = "";
  for (let i=0; out.length<length && i<bytes.length; i++) {
    const v = bytes[i]; if (v < 256 - (256 % chars.length)) out += chars[v % chars.length];
  }
  return out;
}

// 原生文件对话框层。设置 SAFEVAULT_TEST_DIALOG_DIR（自动化测试专用）时用固定路径替代，
// 使 e2e 能在不驱动系统对话框的情况下跑通导出/恢复全链路；正常运行不受影响。
const TEST_DIALOG_DIR = process.env.SAFEVAULT_TEST_DIALOG_DIR || null;
async function pickSavePath() {
  if (TEST_DIALOG_DIR) return { canceled: false, filePath: path.join(TEST_DIALOG_DIR, "test-export.svbackup") };
  return dialog.showSaveDialog(win, { title:"导出加密备份", defaultPath:`SafeVault-Backup-${new Date().toISOString().slice(0,10)}.svbackup`, filters:[{name:"SafeVault 加密备份",extensions:["svbackup"]}] });
}
async function pickOpenPath() {
  if (TEST_DIALOG_DIR) {
    const p = path.join(TEST_DIALOG_DIR, "test-export.svbackup");
    return fs.existsSync(p) ? { canceled: false, filePaths: [p] } : { canceled: true };
  }
  return dialog.showOpenDialog(win, { title:"恢复加密备份", properties:["openFile"], filters:[{name:"SafeVault 加密备份",extensions:["svbackup"]}] });
}
// 备份元数据（加密存于 vault_meta，仅元数据不含口令）：最近导出时间 + 最多 10 条导出历史。
function recordBackupMeta(filePath, count) {
  const row = db.prepare("SELECT nonce,ciphertext,tag FROM vault_meta WHERE key='backup-meta'").get();
  const meta = row ? decryptObject("backup-meta", row) : { lastBackupAt: null, history: [] };
  const now = new Date().toISOString();
  meta.lastBackupAt = now;
  meta.history = [{ file: filePath, count, exportedAt: now }, ...(Array.isArray(meta.history) ? meta.history : [])].slice(0, 10);
  const enc = encryptObject("backup-meta", meta);
  db.prepare(`INSERT INTO vault_meta(key,nonce,ciphertext,tag) VALUES('backup-meta',@nonce,@ciphertext,@tag)
    ON CONFLICT(key) DO UPDATE SET nonce=@nonce,ciphertext=@ciphertext,tag=@tag`).run(enc);
}
async function exportEncryptedBackup(password) {
  requireUnlocked();
  const r = await pickSavePath();
  if (r.canceled || !r.filePath) return { canceled: true };
  requireUnlocked();
  const result = await writeBackupFile(db, vaultKey, password, r.filePath);
  recordBackupMeta(r.filePath, result.count);
  return { ok: true, count: result.count };
}
async function importEncryptedBackup(password) {
  requireUnlocked();
  const r = await pickOpenPath();
  if (r.canceled || !r.filePaths?.[0]) return { canceled: true };
  requireUnlocked();
  // 原子替换：删除、插入与事务内完整性检查任一步失败都会回滚，原记录保持不变（见 db-safety.cjs）。
  return restoreBackupFile(db, vaultKey, password, r.filePaths[0]);
}
// 预览与恢复共用同一文件选择；预览不解密、不需要备份口令，只读封套元数据。
async function inspectBackup() {
  requireUnlocked();
  const r = await pickOpenPath();
  if (r.canceled || !r.filePaths?.[0]) return { canceled: true };
  return { ...inspectBackupFile(r.filePaths[0]), file: r.filePaths[0] };
}
function getBackupMeta() {
  requireUnlocked();
  const row = db.prepare("SELECT nonce,ciphertext,tag FROM vault_meta WHERE key='backup-meta'").get();
  return row ? decryptObject("backup-meta", row) : { lastBackupAt: null, history: [] };
}

function createWindow() {
  win = new BrowserWindow({ width:1280, height:820, minWidth:900, minHeight:650,
    backgroundColor:"#0b1220", title:"SafeVault", icon:path.join(__dirname,"..","assets","icon.png"),
    webPreferences:{ preload:path.join(__dirname,"preload.cjs"), contextIsolation:true, nodeIntegration:false, sandbox:true }
  });
  // 关闭行为：默认最小化到托盘（可设置改为直接退出）；托盘菜单“退出”与 app.quit() 会置位 isQuitting 放行真正关闭。
  win.on("close", e => { if (!isQuitting && uiSettings?.minimizeToTray) { e.preventDefault(); win.hide(); } });
  if (process.env.VITE_DEV_SERVER_URL) win.loadURL(process.env.VITE_DEV_SERVER_URL);
  else win.loadFile(path.join(__dirname,"../dist/index.html"));
}
app.whenReady().then(() => {
  uiSettings = loadUiSettings(path.join(app.getPath("userData"), "ui-settings.json"));
  try {
    initDb();
  } catch (error) {
    dialog.showErrorBox("SafeVault 数据库异常",
      `${error.message}\n\n为避免覆盖原有数据，SafeVault 不会自动重建或修复数据库。` +
      `请检查数据库文件，或解锁后使用加密备份恢复。\n数据库通常位于 %APPDATA%\\safevault-desktop\\safevault.sqlite`);
    app.exit(1);
    return;
  }
  ipcMain.on("activity:ping", () => recordActivity());
  ipcMain.handle("vault:status", () => ({ exists:!!db.prepare("SELECT value FROM meta WHERE key='salt'").get(), unlocked:!!vaultKey }));
  ipcMain.handle("vault:create", (_,p) => createVault(p));
  ipcMain.handle("vault:unlock", (_,p) => unlockVault(p));
  ipcMain.handle("vault:lock", () => lockVault("manual"));
  ipcMain.handle("entries:list", () => listEntries());
  ipcMain.handle("entries:save", (_,v) => saveEntry(v));
  ipcMain.handle("entries:delete", (_,id) => deleteEntry(id));
  ipcMain.handle("categories:list", () => { requireUnlocked(); return listCategories(db, vaultKey); });
  ipcMain.handle("categories:create", (_,name) => { requireUnlocked(); return createCategory(db, vaultKey, name); });
  ipcMain.handle("categories:rename", (_,oldName,newName) => { requireUnlocked(); return renameCategory(db, vaultKey, oldName, newName); });
  ipcMain.handle("categories:delete", (_,name,moveTo) => { requireUnlocked(); return deleteCategory(db, vaultKey, name, moveTo); });
  ipcMain.handle("password:generate", (_,o) => generatePassword(o));
  ipcMain.handle("backup:export", (_,p) => exportEncryptedBackup(p));
  ipcMain.handle("backup:import", (_,p) => importEncryptedBackup(p));
  ipcMain.handle("backup:inspect", () => inspectBackup());
  ipcMain.handle("backup:meta", () => getBackupMeta());
  ipcMain.handle("clipboard:copy", (_,s) => copyToClipboard(s));
  ipcMain.handle("ui:get", () => ({ ...uiSettings, version: app.getVersion(), dataDir: app.getPath("userData"), shortcut: applyGlobalShortcut() }));
  ipcMain.handle("ui:set", (_, patch) => {
    const file = path.join(app.getPath("userData"), "ui-settings.json");
    uiSettings = saveUiSettings(file, { ...uiSettings, ...patch });
    return { ...uiSettings, version: app.getVersion(), dataDir: app.getPath("userData"), shortcut: applyGlobalShortcut() };
  });
  createWindow();
  createTray();
  applyGlobalShortcut();
  startIdleMonitor();
  powerMonitor.on("suspend", () => { if (vaultKey) lockVault("suspend"); });
});
app.on("before-quit", () => { isQuitting = true; vaultKey = null; clearClipboardIfOwned(); clearInterval(idleTimer); globalShortcut.unregisterAll(); if (tray) tray.destroy(); if(db) db.close(); });
app.on("window-all-closed", () => { if(process.platform!=="darwin") app.quit(); }); // 仅当关闭行为为“退出应用”时走到这里
