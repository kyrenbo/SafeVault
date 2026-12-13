const { app, BrowserWindow, ipcMain, clipboard, dialog, powerMonitor } = require("electron");
const path = require("node:path");
const fs = require("node:fs");
const crypto = require("node:crypto");
const argon2 = require("argon2");
const { openDatabase, atomicReplaceEntries } = require("./db-safety.cjs");
const { encryptObject: encryptWithKey, decryptObject: decryptWithKey } = require("./vault-crypto.cjs");
const { listCategories, createCategory, renameCategory, deleteCategory } = require("./categories.cjs");
const { BACKUP_FORMAT, BACKUP_KDF, MAX_BACKUP_BYTES, MAX_BACKUP_PLAINTEXT_BYTES, validateBackupPayload, validateBackupEnvelope } = require("./backup-format.cjs");

let win, db, vaultKey = null;
const AUTO_LOCK_MS = 5 * 60 * 1000;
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
  if (win && !win.isDestroyed()) win.webContents.send("vault:locked", { reason });
  return {ok:true};
}
function recordActivity() { lastActivityAt = Date.now(); }
function startIdleMonitor() {
  if (idleTimer) clearInterval(idleTimer);
  idleTimer = setInterval(() => {
    if (vaultKey && Date.now() - lastActivityAt >= AUTO_LOCK_MS) lockVault("idle");
  }, 1000);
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

async function deriveBackupKey(password, salt) {
  if (typeof password !== "string" || password.length < 12) throw new Error("备份口令至少需要 12 个字符。");
  return argon2.hash(password, { type:argon2.argon2id, salt, timeCost:BACKUP_KDF.timeCost, memoryCost:BACKUP_KDF.memoryCost, parallelism:BACKUP_KDF.parallelism, hashLength:BACKUP_KDF.hashLength, raw:true });
}
async function exportEncryptedBackup(password) {
  requireUnlocked();
  const entries = db.prepare("SELECT * FROM entries ORDER BY created_at ASC").all().map(r => ({id:r.id,...decryptObject(r.id,r),createdAt:r.created_at,updatedAt:r.updated_at}));
  const plain = JSON.stringify({format:BACKUP_FORMAT,version:1,exportedAt:new Date().toISOString(),entries});
  if (Buffer.byteLength(plain, "utf8") > MAX_BACKUP_PLAINTEXT_BYTES) throw new Error("密码库内容过大，无法创建当前格式的备份。");
  const salt=crypto.randomBytes(16), nonce=crypto.randomBytes(12), key=await deriveBackupKey(password,salt);
  try {
    const c=crypto.createCipheriv("aes-256-gcm",key,nonce); c.setAAD(Buffer.from(BACKUP_FORMAT+":1"));
    const ciphertext=Buffer.concat([c.update(plain,"utf8"),c.final()]);
    const envelope={format:BACKUP_FORMAT,version:1,kdf:BACKUP_KDF,salt:b64(salt),nonce:b64(nonce),tag:b64(c.getAuthTag()),ciphertext:b64(ciphertext)};
    const r=await dialog.showSaveDialog(win,{title:"导出加密备份",defaultPath:`SafeVault-Backup-${new Date().toISOString().slice(0,10)}.svbackup`,filters:[{name:"SafeVault 加密备份",extensions:["svbackup"]}]});
    if(r.canceled||!r.filePath)return {canceled:true};
    fs.writeFileSync(r.filePath,JSON.stringify(envelope),{mode:0o600});
    return {ok:true,count:entries.length};
  } finally {key.fill(0);}
}
async function importEncryptedBackup(password) {
  requireUnlocked();
  const r=await dialog.showOpenDialog(win,{title:"恢复加密备份",properties:["openFile"],filters:[{name:"SafeVault 加密备份",extensions:["svbackup"]}]});
  if(r.canceled||!r.filePaths?.[0])return {canceled:true};
  const stat=fs.statSync(r.filePaths[0]); if(stat.size<100||stat.size>MAX_BACKUP_BYTES)throw new Error("备份文件大小无效（允许范围 100 B 至 50 MB）。");
  let env;try{env=JSON.parse(fs.readFileSync(r.filePaths[0],"utf8"));}catch{throw new Error("无法读取备份文件，文件可能已损坏。");}
  const {salt,nonce,tag,ciphertext}=validateBackupEnvelope(env);
  const key=await deriveBackupKey(password,salt);let entries;let plain=null;
  try{
    const d=crypto.createDecipheriv("aes-256-gcm",key,nonce);d.setAAD(Buffer.from(BACKUP_FORMAT+":1"));d.setAuthTag(tag);
    plain=Buffer.concat([d.update(ciphertext),d.final()]);
    let data;try{data=JSON.parse(plain.toString("utf8"));}catch{throw new Error("备份数据无法解析。");}
    entries=validateBackupPayload(data);
  } catch(e) {
    if(["备份格式","备份记录","备份中","备份数据"].some(x=>e.message?.includes(x)))throw e;
    throw new Error("备份口令错误，或备份文件已损坏。");
  } finally { key.fill(0); if(plain)plain.fill(0); }
  requireUnlocked();
  const now=new Date().toISOString();const rows=entries.map(e=>({id:e.id,...encryptObject(e.id,e),created_at:e.createdAt||now,updated_at:e.updatedAt||now}));
  // 原子替换：删除、插入与事务内完整性检查任一步失败都会回滚，原记录保持不变（见 db-safety.cjs）。
  return {ok:true,count:atomicReplaceEntries(db,rows)};
}

function createWindow() {
  win = new BrowserWindow({ width:1280, height:820, minWidth:900, minHeight:650,
    backgroundColor:"#0b1220", title:"SafeVault",
    webPreferences:{ preload:path.join(__dirname,"preload.cjs"), contextIsolation:true, nodeIntegration:false, sandbox:true }
  });
  if (process.env.VITE_DEV_SERVER_URL) win.loadURL(process.env.VITE_DEV_SERVER_URL);
  else win.loadFile(path.join(__dirname,"../dist/index.html"));
}
app.whenReady().then(() => {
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
  ipcMain.handle("clipboard:copy", (_,s) => copyToClipboard(s));
  createWindow();
  startIdleMonitor();
  powerMonitor.on("suspend", () => { if (vaultKey) lockVault("suspend"); });
});
app.on("before-quit", () => { vaultKey = null; clearClipboardIfOwned(); if (idleTimer) clearInterval(idleTimer); if(db) db.close(); });
app.on("window-all-closed", () => { if(process.platform!=="darwin") app.quit(); });
