const { app, BrowserWindow, ipcMain, clipboard, dialog, powerMonitor } = require("electron");
const path = require("node:path");
const fs = require("node:fs");
const crypto = require("node:crypto");
const argon2 = require("argon2");
const Database = require("better-sqlite3");

let win, db, vaultKey = null;
const AUTO_LOCK_MS = 5 * 60 * 1000;
const CLIPBOARD_CLEAR_MS = 30 * 1000;
let lastActivityAt = Date.now(), idleTimer = null, clipboardTimer = null, lastCopiedText = null;
const DB_PATH = () => path.join(app.getPath("userData"), "safevault.sqlite");
const b64 = b => Buffer.from(b).toString("base64");
const from64 = s => Buffer.from(s, "base64");

function initDb() {
  db = new Database(DB_PATH());
  db.pragma("journal_mode = WAL");
  db.pragma("foreign_keys = ON");
  db.exec(`
    CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS entries (
      id TEXT PRIMARY KEY, nonce TEXT NOT NULL, ciphertext TEXT NOT NULL,
      tag TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    );
  `);
}
function encryptObject(id, obj) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", vaultKey, nonce);
  cipher.setAAD(Buffer.from(id, "utf8"));
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(obj), "utf8"), cipher.final()]);
  return { nonce:b64(nonce), ciphertext:b64(ciphertext), tag:b64(cipher.getAuthTag()) };
}
function decryptObject(id, row) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", vaultKey, from64(row.nonce));
  decipher.setAAD(Buffer.from(id, "utf8"));
  decipher.setAuthTag(from64(row.tag));
  const plain = Buffer.concat([decipher.update(from64(row.ciphertext)), decipher.final()]);
  return JSON.parse(plain.toString("utf8"));
}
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
    favorite:!!input.favorite };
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

const BACKUP_FORMAT = "SAFEVAULT_BACKUP";
const BACKUP_KDF = { name:"argon2id", timeCost:3, memoryCost:65536, parallelism:1, hashLength:32 };
async function deriveBackupKey(password, salt) {
  if (typeof password !== "string" || password.length < 12) throw new Error("备份口令至少需要 12 个字符。");
  return argon2.hash(password, { type:argon2.argon2id, salt, timeCost:BACKUP_KDF.timeCost, memoryCost:BACKUP_KDF.memoryCost, parallelism:BACKUP_KDF.parallelism, hashLength:BACKUP_KDF.hashLength, raw:true });
}
function validateBackupPayload(payload) {
  if (!payload || payload.format !== BACKUP_FORMAT || payload.version !== 1 || !Array.isArray(payload.entries)) throw new Error("备份格式不正确或版本不受支持。");
  if (payload.entries.length > 10000) throw new Error("备份记录数量超出允许范围。");
  const ids = new Set();
  for (const e of payload.entries) {
    if (!e || typeof e.id !== "string" || !e.id || e.id.length > 128 || ids.has(e.id)) throw new Error("备份包含无效或重复的记录标识。");
    ids.add(e.id);
    for (const [k,n] of [["title",120],["username",250],["password",2000],["url",1000],["category",40],["notes",5000]]) if (typeof e[k] !== "string" || e[k].length > n) throw new Error("备份记录字段无效："+k);
    if (!e.title.trim() || !e.password || typeof e.favorite !== "boolean") throw new Error("备份中包含不完整的记录。");
  }
  return payload.entries;
}
async function exportEncryptedBackup(password) {
  requireUnlocked();
  const entries = db.prepare("SELECT * FROM entries ORDER BY created_at ASC").all().map(r => ({id:r.id,...decryptObject(r.id,r),createdAt:r.created_at,updatedAt:r.updated_at}));
  const plain = JSON.stringify({format:BACKUP_FORMAT,version:1,exportedAt:new Date().toISOString(),entries});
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
  const stat=fs.statSync(r.filePaths[0]); if(stat.size<100||stat.size>50*1024*1024)throw new Error("备份文件大小无效（允许范围 100 B 至 50 MB）。");
  let env;try{env=JSON.parse(fs.readFileSync(r.filePaths[0],"utf8"));}catch{throw new Error("无法读取备份文件，文件可能已损坏。");}
  if(!env||env.format!==BACKUP_FORMAT||env.version!==1||env.kdf?.name!=="argon2id"||env.kdf.timeCost!==3||env.kdf.memoryCost!==65536||env.kdf.parallelism!==1||env.kdf.hashLength!==32)throw new Error("备份格式或加密参数不受支持。");
  const dec=(v,n)=>{if(typeof v!=="string"||!/^[A-Za-z0-9+/]+={0,2}$/.test(v))throw new Error("备份编码无效。");const b=Buffer.from(v,"base64");if(b.length!==n)throw new Error("备份字段长度无效。");return b;};
  const salt=dec(env.salt,16),nonce=dec(env.nonce,12),tag=dec(env.tag,16);
  if(typeof env.ciphertext!=="string"||env.ciphertext.length>70*1024*1024)throw new Error("备份密文无效。");
  const ciphertext=Buffer.from(env.ciphertext,"base64"),key=await deriveBackupKey(password,salt);let entries;
  try{const d=crypto.createDecipheriv("aes-256-gcm",key,nonce);d.setAAD(Buffer.from(BACKUP_FORMAT+":1"));d.setAuthTag(tag);const p=Buffer.concat([d.update(ciphertext),d.final()]);let data;try{data=JSON.parse(p.toString("utf8"));}catch{throw new Error("备份数据无法解析。");}entries=validateBackupPayload(data);p.fill(0);}
  catch(e){if(["备份格式","备份记录","备份中","备份数据"].some(x=>e.message?.includes(x)))throw e;throw new Error("备份口令错误，或备份文件已损坏。");}finally{key.fill(0);}
  const now=new Date().toISOString();const rows=entries.map(e=>({id:e.id,...encryptObject(e.id,e),created_at:typeof e.createdAt==="string"?e.createdAt:now,updated_at:typeof e.updatedAt==="string"?e.updatedAt:now}));
  const tx=db.transaction(()=>{db.prepare("DELETE FROM entries").run();const q=db.prepare("INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES(@id,@nonce,@ciphertext,@tag,@created_at,@updated_at)");for(const row of rows)q.run(row);});tx();return {ok:true,count:entries.length};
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
  initDb();
  ipcMain.on("activity:ping", () => recordActivity());
  ipcMain.handle("vault:status", () => ({ exists:!!db.prepare("SELECT value FROM meta WHERE key='salt'").get(), unlocked:!!vaultKey }));
  ipcMain.handle("vault:create", (_,p) => createVault(p));
  ipcMain.handle("vault:unlock", (_,p) => unlockVault(p));
  ipcMain.handle("vault:lock", () => lockVault("manual"));
  ipcMain.handle("entries:list", () => listEntries());
  ipcMain.handle("entries:save", (_,v) => saveEntry(v));
  ipcMain.handle("entries:delete", (_,id) => deleteEntry(id));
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
