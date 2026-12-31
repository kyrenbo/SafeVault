const { app, BrowserWindow, ipcMain, clipboard, dialog, powerMonitor, Tray, Menu, globalShortcut, nativeImage } = require("electron");
const { loadUiSettings, saveUiSettings } = require("./ui-settings.cjs");
const path = require("node:path");
const fs = require("node:fs");
const crypto = require("node:crypto");
const { openDatabase } = require("./db-safety.cjs");
const { encryptObject: encryptWithKey, decryptObject: decryptWithKey } = require("./vault-crypto.cjs");
const { listCategories, createCategory, renameCategory, deleteCategory, setCategoryStyle, reorderCategories } = require("./categories.cjs");
const { writeBackupFile, inspectBackupFile, restoreBackupFile } = require("./backup.cjs");
const { listEntries, findEntry, saveEntry, moveToTrash, listTrash, restoreFromTrash, destroyFromTrash, emptyTrash, purgeExpiredTrash } = require("./entries.cjs");
const { MAX_IMPORT_ROWS, parseCsv, detectProfile, mapRows, planImport, importCsvEntries } = require("./csv-import.cjs");
const { parseTotpInput, totpAt } = require("./totp.cjs");
const { deriveMasterKey, verifierOf, changeMasterPassword } = require("./vault-password.cjs");
const { classifyOpenError, reasonText, performRecovery } = require("./recovery.cjs");
const { shell } = require("electron");

// 测试隔离：设置了 SAFEVAULT_DATA_DIR 时，数据库与桌面偏好等全部随 userData 一起进临时目录。
if (process.env.SAFEVAULT_DATA_DIR) app.setPath("userData", process.env.SAFEVAULT_DATA_DIR);
let win, db, vaultKey = null;
// 数据库打不开时非空：{ kind, reason, dbPath, dataDir }。此时 db 为 null，保险箱相关的通道一律拒绝。
let recoveryState = null;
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
// 需要保险库的通道统一经过这里。数据库打不开时（需要恢复）db 为 null：此时一律拒绝，
// 并说清楚原因，而不是让调用方在 db.prepare 上崩掉。
function requireUnlocked() {
  if (!db) throw new Error("数据库无法打开，需要先从备份恢复。");
  if (!vaultKey) throw new Error("保险箱已锁定，请先解锁。");
}
async function createVault(masterPassword) {
  if (db.prepare("SELECT value FROM meta WHERE key='salt'").get()) throw new Error("保险箱已存在。");
  if (typeof masterPassword !== "string" || masterPassword.length < 12) throw new Error("主密码至少需要 12 个字符。");
  const salt = crypto.randomBytes(16);
  vaultKey = await deriveMasterKey(masterPassword, salt);
  recordActivity();
  const verifier = verifierOf(vaultKey);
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
  const candidate = await deriveMasterKey(masterPassword, from64(saltRow.value));
  if (!crypto.timingSafeEqual(Buffer.from(verifierOf(candidate)), Buffer.from(verifierRow.value))) { candidate.fill(0); throw new Error("主密码不正确。"); }
  vaultKey = candidate;
  purgeExpiredTrash(db); // 回收站里保留满 30 天的记录在解锁时彻底删除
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
  if (!tray) return;
  tray.setToolTip(recoveryState ? "SafeVault — 数据库需要恢复" : vaultKey ? "SafeVault — 已解锁" : "SafeVault — 已锁定");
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
function deleteEntry(id) { requireUnlocked(); return moveToTrash(db, id); }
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
// CSV 导入的文件选择。与备份共用 SAFEVAULT_TEST_DIALOG_DIR 打桩：测试目录里放 test-import.csv 即被选中。
async function pickCsvPath() {
  if (TEST_DIALOG_DIR) {
    const p = path.join(TEST_DIALOG_DIR, "test-import.csv");
    return fs.existsSync(p) ? { canceled: false, filePaths: [p] } : { canceled: true };
  }
  return dialog.showOpenDialog(win, { title:"导入 CSV（Chrome / Bitwarden / 通用表头）", properties:["openFile"], filters:[{name:"CSV",extensions:["csv"]}] });
}
// CSV 明文只在主进程内存走完 读取→解析→规划→（确认后）事务写入；界面进程只拿到统计数字，拿不到行内容。
// 预览与执行是两次独立的「选文件→解析」：不做跨对话框状态传递，文件在两次之间被改动就以改动后的为准。
function runCsvStage(filePath) {
  requireUnlocked();
  let text;
  try { text = fs.readFileSync(filePath, "utf8"); } catch { throw new Error("无法读取 CSV 文件。"); }
  const rows = parseCsv(text);
  if (!rows.length) throw new Error("CSV 文件是空的。");
  if (rows.length - 1 > MAX_IMPORT_ROWS) throw new Error(`单次最多导入 ${MAX_IMPORT_ROWS} 行，请拆分文件后再试。`);
  const mapped = mapRows(rows[0], rows.slice(1));
  const existing = listEntries(db, vaultKey).map(e => ({ title: e.title, username: e.username, password: e.password }));
  const { toImport, duplicateCount } = planImport(existing, mapped.entries);
  return {
    profile: detectProfile(rows[0]), total: rows.length - 1,
    entries: toImport, duplicateCount,
    skippedCount: mapped.skipped.length, warnings: mapped.warnings,
    categoriesCount: new Set(toImport.map(e => (e.category || "").trim()).filter(Boolean)).size,
  };
}
async function previewCsvImport() {
  const r = await pickCsvPath();
  if (r.canceled || !r.filePaths?.[0]) return { canceled: true };
  const s = runCsvStage(r.filePaths[0]);
  return { canceled: false, file: path.basename(r.filePaths[0]), profile: s.profile, total: s.total,
           willImport: s.entries.length, duplicateCount: s.duplicateCount,
           skippedCount: s.skippedCount, warnings: s.warnings, categoriesCount: s.categoriesCount };
}
async function runCsvImport() {
  const r = await pickCsvPath();
  if (r.canceled || !r.filePaths?.[0]) return { canceled: true };
  const stage = runCsvStage(r.filePaths[0]);
  const stats = importCsvEntries(db, vaultKey, stage.entries);
  return { canceled: false, imported: stats.imported, categoriesAdded: stats.categoriesAdded,
           duplicateCount: stage.duplicateCount, skippedCount: stage.skippedCount, warnings: stage.warnings };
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
  // 派生备份密钥期间保险箱可能被锁定或主密码被修改：提交前确认密钥没变，避免用旧密钥写入记录。
  const key = vaultKey;
  return restoreBackupFile(db, key, password, r.filePaths[0], () => { if (vaultKey !== key) throw new Error("保险箱状态已变化，请重新选择备份文件。"); });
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

// 修改主密码时判定新主密码是否属于常见或可猜测的密码。主进程与界面用同一份规则模块和常见密码字典
// （二者随安装包一起打包，见 package.json 的 build.files）。加载失败时不缓存，下次调用会重试。
let weakCheckerPromise = null;
function loadWeakChecker() {
  if (!weakCheckerPromise) {
    weakCheckerPromise = (async () => {
      const [{ checkPassword, parsePasswordList }, text] = await Promise.all([
        import("../src/security/password-health.mjs"),
        fs.promises.readFile(path.join(__dirname, "..", "src", "data", "common-passwords.txt"), "utf8")
      ]);
      const commonPasswords = parsePasswordList(text);
      return password => checkPassword(password, { commonPasswords }).includes("common");
    })().catch(error => { weakCheckerPromise = null; throw error; });
  }
  return weakCheckerPromise;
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
  // 数据库打不开时不再退出。旧的做法是弹一个原生错误框后 app.exit(1)：主窗口从未创建，
  // 用户进不了解锁界面，而错误框写着「请解锁后使用加密备份恢复」——这句话做不到。
  // 现在照常打开主窗口，界面处于「需要恢复」状态，由用户明确选择是否从备份恢复。
  // 坏文件在这里一个字节都不动（db-safety 打开失败时不覆盖、不修复）。
  try {
    initDb();
  } catch (error) {
    if (error && error.code === "ERR_DLOPEN_FAILED") throw error; // 原生模块加载失败是环境问题，不是数据损坏
    const { kind, detail } = classifyOpenError(error);
    recoveryState = { kind, detail, reason: reasonText(kind), dbPath: DB_PATH(), dataDir: app.getPath("userData") };
    updateTrayTooltip();
  }
  ipcMain.on("activity:ping", () => recordActivity());
  ipcMain.handle("vault:status", () => recoveryState
    ? { needsRecovery: true, reason: recoveryState.reason, kind: recoveryState.kind, dataDir: recoveryState.dataDir, exists: false, unlocked: false }
    : { needsRecovery: false, exists:!!db.prepare("SELECT value FROM meta WHERE key='salt'").get(), unlocked:!!vaultKey });
  // 「需要恢复」状态下的三个通道。原则：先验证，后动文件（见 recovery.cjs）。
  ipcMain.handle("recovery:open-folder", () => {
    if (!recoveryState) throw new Error("数据库正常，不需要恢复。");
    shell.openPath(recoveryState.dataDir);
    return { ok: true };
  });
  ipcMain.handle("recovery:pick-backup", async () => {
    if (!recoveryState) throw new Error("数据库正常，不需要恢复。");
    const r = await pickOpenPath();
    return r.canceled || !r.filePaths?.[0] ? { canceled: true } : { canceled: false, file: r.filePaths[0] };
  });
  ipcMain.handle("recovery:run", async (_, newPassword, backupPassword, backupPath) => {
    if (!recoveryState) throw new Error("数据库正常，不需要恢复。");
    // 校验器加载失败时这里会抛错，恢复做不了，但此时还没有动任何文件。
    // 宁可恢复不了，也不在无法校验主密码强度的情况下放行一个弱密码。
    const isWeak = await loadWeakChecker();
    if (!recoveryState) throw new Error("状态已变化，请重试。");
    const state = recoveryState;
    // 恢复期间保险箱密钥不可能存在（数据库都还没有），不需要 guard。
    const r = await performRecovery({ dbPath: state.dbPath, newMasterPassword: newPassword, backupPassword, backupPath, isWeak });
    db = r.db;
    vaultKey = r.key;
    recoveryState = null;
    // 与创建、解锁一致：刷新「上次活动时间」。不刷新的话，空闲监视会发现「已解锁且距上次活动已超过阈值」
    // （用户读说明、找备份、输密码很容易超过），恢复成功的下一秒就把刚恢复的保险箱锁上。
    recordActivity();
    updateTrayTooltip();
    return { ok: true, count: r.count, savedPath: r.savedPath };
  });
  ipcMain.handle("vault:create", (_,p) => createVault(p));
  ipcMain.handle("vault:unlock", (_,p) => unlockVault(p));
  ipcMain.handle("vault:lock", () => lockVault("manual"));
  ipcMain.handle("vault:change-password", async (_, currentPassword, newPassword) => {
    requireUnlocked();
    const isWeak = await loadWeakChecker();
    requireUnlocked();
    // guard：派生密钥期间如果保险箱被锁定，提交前取消修改（此时数据库尚未改动）。
    const { key } = await changeMasterPassword(db, { currentPassword, newPassword, isWeak, guard: requireUnlocked });
    const previous = vaultKey;
    vaultKey = key;
    if (previous) previous.fill(0);
    return { ok: true };
  });
  ipcMain.handle("entries:list", () => { requireUnlocked(); return listEntries(db, vaultKey); });
  ipcMain.handle("entries:save", (_,v) => { requireUnlocked(); return saveEntry(db, vaultKey, v); });
  ipcMain.handle("entries:delete", (_,id) => deleteEntry(id));
  ipcMain.handle("entries:trash", () => { requireUnlocked(); return listTrash(db, vaultKey); });
  ipcMain.handle("entries:restore", (_,id) => { requireUnlocked(); return restoreFromTrash(db, id); });
  ipcMain.handle("entries:destroy", (_,id) => { requireUnlocked(); return destroyFromTrash(db, id); });
  ipcMain.handle("entries:empty-trash", () => { requireUnlocked(); return emptyTrash(db); });
  // 两步验证码：解析在保存前和离开输入框时做；验证码按秒取，密钥的解码和计算都在主进程，界面只拿到数字。
  ipcMain.handle("totp:parse", (_, text) => { requireUnlocked(); return parseTotpInput(text); });
  ipcMain.handle("totp:code", (_, id) => {
    requireUnlocked();
    const entry = findEntry(db, vaultKey, id);
    if (!entry) throw new Error("记录不存在，可能已被删除。");
    if (!entry.totp) throw new Error("这条记录没有设置验证码。");
    return totpAt(entry.totp, Date.now());
  });
  ipcMain.handle("categories:list", () => { requireUnlocked(); return listCategories(db, vaultKey); });
  ipcMain.handle("categories:create", (_,name) => { requireUnlocked(); return createCategory(db, vaultKey, name); });
  ipcMain.handle("categories:rename", (_,oldName,newName) => { requireUnlocked(); return renameCategory(db, vaultKey, oldName, newName); });
  ipcMain.handle("categories:delete", (_,name,moveTo) => { requireUnlocked(); return deleteCategory(db, vaultKey, name, moveTo); });
  ipcMain.handle("categories:style", (_,name,patch) => { requireUnlocked(); return setCategoryStyle(db, vaultKey, name, patch); });
  ipcMain.handle("categories:reorder", (_,order) => { requireUnlocked(); return reorderCategories(db, vaultKey, order); });
  ipcMain.handle("password:generate", (_,o) => generatePassword(o));
  ipcMain.handle("backup:export", (_,p) => exportEncryptedBackup(p));
  ipcMain.handle("backup:import", (_,p) => importEncryptedBackup(p));
  ipcMain.handle("backup:inspect", () => inspectBackup());
  ipcMain.handle("backup:meta", () => getBackupMeta());
  ipcMain.handle("csv:preview", () => previewCsvImport());
  ipcMain.handle("csv:run", () => runCsvImport());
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
