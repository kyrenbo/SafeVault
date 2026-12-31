// 守住「临时目录删不掉就报错」这件事本身。
//
// tests/tmpdir.cjs 的清理钩子只在删不掉时抛错；如果哪天它被改成悄悄跳过，
// 忘了 db.close() 的测试就又没人发现了（这正是 csv-import-db 与 totp 当时的状况）。
// 这里在一个子进程里真的跑一个「不关数据库」的测试文件，断言那个进程以失败退出，
// 并且输出里点名了删不掉的目录。
//
// 必须用子进程：清理失败是让「所在的那个测试文件」变红，在本进程里做就会把本文件自己弄红。
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
// 与 package.json 的 test 脚本一致：必须用 Electron 的运行时——better-sqlite3 是按它的 ABI 编译的，
// 普通 Node 加载不了；而直接拿 electron.exe 当 Node 用、不带 ELECTRON_RUN_AS_NODE，也不会去跑测试。
// node_modules/.bin/electron 这个入口配合 ELECTRON_RUN_AS_NODE=1，就是 npm test 的启动方式。
const RUNTIME = path.join(ROOT, 'node_modules', '.bin', process.platform === 'win32' ? 'electron.cmd' : 'electron');
// NODE_TEST_CONTEXT 是测试运行器给每个测试进程打的标记。子进程若继承了它，会认定自己
// 「在另一个测试里被递归调用」，于是什么都不跑、退出码 0——守护就会静默变绿。必须去掉。
const RUN_ENV = { ...process.env, ELECTRON_RUN_AS_NODE: '1' };
delete RUN_ENV.NODE_TEST_CONTEXT;
const run = file => spawnSync(RUNTIME, ['--test', file], { cwd: ROOT, encoding: 'utf8', env: RUN_ENV, shell: process.platform === 'win32' });

// 一个最小的「坏」测试文件：开数据库、建临时目录，用完不关。
const SLOPPY_TEST = `
const test = require('node:test');
const path = require('node:path');
const crypto = require('node:crypto');
const { tmpdir } = require(${JSON.stringify(path.join(ROOT, 'tests', 'tmpdir.cjs'))});
const { openDatabase } = require(${JSON.stringify(path.join(ROOT, 'electron', 'db-safety.cjs'))});
let leaked; // 持有句柄，避免被垃圾回收后文件被释放、目录又能删了
test('sloppy', () => {
  const dir = tmpdir('sv-sloppy-');
  leaked = openDatabase(path.join(dir, 'v.sqlite')); // 没关
});
`;

test('a test that leaves its database open makes its file fail, naming the directory', { skip: process.platform !== 'win32' ? ' relies on Windows file locking' : false }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-cleanup-guard-'));
  try {
    const sloppy = path.join(dir, 'sloppy.test.cjs');
    fs.writeFileSync(sloppy, SLOPPY_TEST);
    const r = run(sloppy);
    const out = (r.stdout || '') + (r.stderr || '');
    assert.notEqual(r.status, 0, `不关数据库的测试文件应当以失败退出。输出：\n${out.slice(0, 600)}`);
    assert.match(out, /临时目录没删掉/, '失败信息要说清楚是临时目录没删掉');
    assert.match(out, /sv-sloppy-/, '失败信息要点名删不掉的目录');
    assert.match(out, /db\.close\(\)/, '失败信息要提示常见原因');
    // 它自己建的那个目录真的留下来了（否则上面就没有证明任何东西）。
    const left = fs.readdirSync(os.tmpdir()).filter(f => f.startsWith('sv-sloppy-'));
    assert.ok(left.length >= 1, '应当留下一个删不掉的 sv-sloppy- 目录');
    for (const d of left) fs.rmSync(path.join(os.tmpdir(), d), { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('a test that closes its database leaves no temp directory behind', () => {
  const before = new Set(fs.readdirSync(os.tmpdir()).filter(f => f.startsWith('sv-tidy-')));
  const tidy = `
const test = require('node:test');
const path = require('node:path');
const crypto = require('node:crypto');
const { tmpdir } = require(${JSON.stringify(path.join(ROOT, 'tests', 'tmpdir.cjs'))});
const { openDatabase } = require(${JSON.stringify(path.join(ROOT, 'electron', 'db-safety.cjs'))});
test('tidy', () => {
  const dir = tmpdir('sv-tidy-');
  const db = openDatabase(path.join(dir, 'v.sqlite'));
  db.close();
});
`;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-cleanup-guard-'));
  try {
    const file = path.join(dir, 'tidy.test.cjs');
    fs.writeFileSync(file, tidy);
    const r = run(file);
    assert.equal(r.status, 0, `关了数据库的测试文件应当通过。输出：\n${((r.stdout || '') + (r.stderr || '')).slice(0, 600)}`);
    const left = fs.readdirSync(os.tmpdir()).filter(f => f.startsWith('sv-tidy-') && !before.has(f));
    assert.deepEqual(left, [], `关了数据库就不该留下目录，但留下了：${left.join(', ')}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
