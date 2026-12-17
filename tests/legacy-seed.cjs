"use strict";
// 供端到端测试使用：往正在运行的测试保险箱里写入一条“1.3 之前的记录”（没有 passwordChangedAt）。
// 要用 Electron 的 Node 运行（ELECTRON_RUN_AS_NODE=1），因为原生模块是按 Electron 的 ABI 编译的。
// 环境变量：SAFEVAULT_SEED_DIR（保险箱数据目录）、SAFEVAULT_SEED_PW（主密码）。
const path = require("node:path");
const { openDatabase } = require("../electron/db-safety.cjs");
const { encryptObject } = require("../electron/vault-crypto.cjs");
const { deriveMasterKey } = require("../electron/vault-password.cjs");

(async () => {
  const db = openDatabase(path.join(process.env.SAFEVAULT_SEED_DIR, "safevault.sqlite"));
  const salt = Buffer.from(db.prepare("SELECT value FROM meta WHERE key='salt'").get().value, "base64");
  const key = await deriveMasterKey(process.env.SAFEVAULT_SEED_PW, salt);
  const now = new Date().toISOString();
  const entry = { id: "e2e-legacy-entry", title: "E2E 旧记录", username: "legacy-user", password: "LegacyPass#2020", url: "", category: "网站", notes: "", favorite: false };
  db.prepare("INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES(@id,@nonce,@ciphertext,@tag,@c,@u)").run({ id: entry.id, ...encryptObject(entry.id, entry, key), c: now, u: now });
  db.close();
})().catch(e => { console.error(e); process.exit(1); });
