const { app, BrowserWindow, ipcMain, clipboard } = require("electron");
const path = require("node:path");
const fs = require("node:fs");
const crypto = require("node:crypto");
const argon2 = require("argon2");
const Database = require("better-sqlite3");

let win, db, vaultKey = null;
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
  return { ok:true };
}
function lockVault() { vaultKey = null; clipboard.clear(); return {ok:true}; }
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
  ipcMain.handle("vault:status", () => ({ exists:!!db.prepare("SELECT value FROM meta WHERE key='salt'").get(), unlocked:!!vaultKey }));
  ipcMain.handle("vault:create", (_,p) => createVault(p));
  ipcMain.handle("vault:unlock", (_,p) => unlockVault(p));
  ipcMain.handle("vault:lock", () => lockVault());
  ipcMain.handle("entries:list", () => listEntries());
  ipcMain.handle("entries:save", (_,v) => saveEntry(v));
  ipcMain.handle("entries:delete", (_,id) => deleteEntry(id));
  ipcMain.handle("password:generate", (_,o) => generatePassword(o));
  ipcMain.handle("clipboard:copy", (_,s) => { clipboard.writeText(String(s)); return {ok:true}; });
  createWindow();
});
app.on("before-quit", () => { vaultKey = null; if(db) db.close(); });
app.on("window-all-closed", () => { if(process.platform!=="darwin") app.quit(); });
