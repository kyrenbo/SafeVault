"use strict";
// 供端到端测试使用（回收站）。
// 默认：往测试保险箱里写入一条“31 天前放进回收站”的记录，用来验证解锁时的到期清理。
// 设置 SAFEVAULT_TRASH_REPORT=1 时不写入，只打印当前回收站里记录的 id（JSON 数组）。
// 为什么要直接读写数据库：查看回收站这个动作本身也会清掉到期记录，只看页面分不清是解锁清的还是查看清的。
// 要用 Electron 的 Node 运行（ELECTRON_RUN_AS_NODE=1），因为原生模块是按 Electron 的 ABI 编译的。
// 环境变量：SAFEVAULT_SEED_DIR（保险箱数据目录）、SAFEVAULT_SEED_PW（主密码）。
const path = require("node:path");
const { openDatabase } = require("../electron/db-safety.cjs");
const { encryptObject } = require("../electron/vault-crypto.cjs");
const { deriveMasterKey } = require("../electron/vault-password.cjs");

(async () => {
  const db = openDatabase(path.join(process.env.SAFEVAULT_SEED_DIR, "safevault.sqlite"));
  if (process.env.SAFEVAULT_TRASH_REPORT) {
    console.log(JSON.stringify(db.prepare("SELECT id FROM entries WHERE deleted_at IS NOT NULL ORDER BY id").all().map(r => r.id)));
    db.close();
    return;
  }
  const salt = Buffer.from(db.prepare("SELECT value FROM meta WHERE key='salt'").get().value, "base64");
  const key = await deriveMasterKey(process.env.SAFEVAULT_SEED_PW, salt);
  const id = "e2e-expired-trash";
  const entry = { title: "E2E 过期待清", username: "expired-user", password: "ExpiredPass#2020", url: "", category: "网站", notes: "", favorite: false };
  const now = new Date().toISOString();
  db.prepare("INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at,deleted_at) VALUES(@id,@nonce,@ciphertext,@tag,@c,@u,@d)")
    .run({ id, ...encryptObject(id, entry, key), c: now, u: now, d: Date.now() - 31 * 24 * 60 * 60 * 1000 });
  db.close();
})().catch(e => { console.error(e); process.exit(1); });
