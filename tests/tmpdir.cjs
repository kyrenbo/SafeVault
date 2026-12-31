// 测试用的临时目录。用法：
//   const { tmpdir } = require('./tmpdir.cjs');
//   const dir = tmpdir('sv-foo-');   // 替代 fs.mkdtempSync(path.join(os.tmpdir(), 'sv-foo-'))
//
// 为什么要有它：各测试文件此前各自 mkdtempSync，从不删除——每跑一次单测在系统临时目录
// 里留下约一百个目录，CI 与本机都在堆积。
//
// 两条原则：
// 1. 只删本文件登记过的目录（即本进程里通过 tmpdir() 建的那几个）。不按前缀扫整个临时目录，
//    否则会删掉正在同时运行的另一个测试进程的目录。
// 2. 删不掉就报出来。Windows 上数据库句柄没关时文件被占用（EBUSY），目录删不掉——
//    这几乎总是「测试忘了 db.close()」。清理失败如果被吞掉，这个问题就永远没人发现。
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { after } = require("node:test");

const created = [];

function tmpdir(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  created.push(dir);
  return dir;
}

// 每个测试文件跑完后清掉自己建的目录。node:test 每个文件一个进程，所以 created 只含本文件的。
after(function removeAll() {
  const failed = [];
  for (const dir of created.splice(0)) {
    try {
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    } catch (error) {
      failed.push(`${path.basename(dir)} (${error.code || error.message})`);
    }
  }
  if (failed.length) {
    // 让这个测试文件整体变红，并说清楚是哪几个目录、通常是什么原因。
    throw new Error(
      `临时目录没删掉：${failed.join("、")}。在 Windows 上这几乎总是因为有数据库句柄没关——` +
      "检查这个文件里的 openDatabase() 是否都有对应的 db.close()。",
    );
  }
});

module.exports = { tmpdir };
