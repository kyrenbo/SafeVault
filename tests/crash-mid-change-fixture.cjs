"use strict";
// 崩溃测试用的子进程（由 vault-password.test.cjs 启动）：在修改主密码的事务进行到第二行时把自己强杀，
// 用来验证未提交的事务会在下次打开时回滚。
// 参数：数据库路径、当前主密码、新主密码、标记文件路径。
const fs = require("node:fs");
const { openDatabase } = require("../electron/db-safety.cjs");
const { encryptObject } = require("../electron/vault-crypto.cjs");
const { changeMasterPassword } = require("../electron/vault-password.cjs");
const [dbPath, currentPassword, newPassword, marker] = process.argv.slice(2);
const db = openDatabase(dbPath);
let reencrypted = 0;
changeMasterPassword(db, { currentPassword, newPassword, isWeak: () => false,
  encrypt: (aad, obj, key) => {
    if (++reencrypted === 2) { fs.writeFileSync(marker, "killing"); process.kill(process.pid, "SIGKILL"); }
    return encryptObject(aad, obj, key);
  } })
  // 走到这里说明没有被强杀（无论是正常结束还是出错），用退出码 3 告诉测试“崩溃没有发生”。
  .then(() => process.exit(3), () => process.exit(3));
