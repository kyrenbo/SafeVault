const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { openDatabase } = require('../electron/db-safety.cjs');
const { writeBackupFile } = require('../electron/backup.cjs');
const { deriveMasterKey, verifierOf } = require('../electron/vault-password.cjs');
const { listEntries } = require('../electron/entries.cjs');
const { listCategories } = require('../electron/categories.cjs');
const { classifyOpenError, reasonText, validateNewMasterPassword, probeBackup, performRecovery } = require('../electron/recovery.cjs');

const NEW_PW = 'Recovered!Vault#2027';
const BACKUP_PW = 'BackupPass!2026';
const NOW = Date.parse('2027-01-01T12:00:00.000Z');

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'sv-recovery-'));
}

// 造一个正常的保险库并导出备份：两条记录，一条在自定义分类里。
function makeBackup(dir) {
  const src = openDatabase(path.join(dir, 'source.sqlite'));
  const key = crypto.randomBytes(32);
  src.prepare("INSERT INTO meta(key,value) VALUES('salt','x')").run();
  src.prepare("INSERT INTO meta(key,value) VALUES('verifier','x')").run();
  src.prepare("INSERT INTO meta(key,value) VALUES('version','1')").run();
  const at = '2026-06-01T00:00:00.000Z';
  const { encryptObject } = require('../electron/vault-crypto.cjs');
  const add = src.prepare('INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES(@id,@nonce,@ciphertext,@tag,@created_at,@updated_at)');
  for (const [id, category] of [['e1', '网站'], ['e2', '订阅']]) {
    add.run({ id, ...encryptObject(id, { id, title: 'T-' + id, username: 'u-' + id, password: 'Secret-' + id, url: '', category, notes: '', favorite: false }, key), created_at: at, updated_at: at });
  }
  listCategories(src, key); // 播种默认分类，备份里会带上分类列表
  const file = path.join(dir, 'good.svbackup');
  return writeBackupFile(src, key, BACKUP_PW, file).then(() => { src.close(); return file; });
}

function plantCorrupt(dir, content) {
  const dbPath = path.join(dir, 'safevault.sqlite');
  fs.writeFileSync(dbPath, content);
  return dbPath;
}

async function rejects(promise, pattern) {
  let caught;
  try { await promise; } catch (e) { caught = e; }
  assert.ok(caught, 'expected the call to reject');
  assert.match(caught.message, pattern);
  return caught;
}

test('classifyOpenError：四类损坏各自归到对应的原因', () => {
  assert.equal(classifyOpenError(new Error('数据库文件为空或已损坏：x')).kind, 'empty');
  assert.equal(classifyOpenError(new Error('数据库完整性检查失败: x')).kind, 'integrity');
  assert.equal(classifyOpenError(new Error('SafeVault 要求的表或字段缺失: x')).kind, 'schema');
  assert.equal(classifyOpenError(new Error('数据库文件无法读取，可能已损坏：file is not a database')).kind, 'unreadable');
  // 认不出来的错误不假装知道原因：归为「无法读取」，并保留原始信息。
  const odd = classifyOpenError(new Error('something unexpected'));
  assert.equal(odd.kind, 'unreadable');
  assert.match(odd.detail, /something unexpected/);
});

test('reasonText：每一类都有一句用户能看懂的说明', () => {
  for (const kind of ['empty', 'unreadable', 'schema', 'integrity']) {
    assert.ok(reasonText(kind).length > 8, kind);
  }
  assert.equal(reasonText('nonexistent'), reasonText('unreadable'));
});

test('validateNewMasterPassword：太短、非字符串、常见密码都被拒绝，且不碰任何文件', async () => {
  await rejects(validateNewMasterPassword('short', null), /至少 12 个字符/);
  await rejects(validateNewMasterPassword(undefined, null), /至少 12 个字符/);
  await rejects(validateNewMasterPassword('x'.repeat(13), async () => true), /太常见/);
  // 备份口令错、新主密码弱，这两类失败都必须发生在动文件之前——见下面的 performRecovery 用例。
  await validateNewMasterPassword(NEW_PW, async () => false);
});

test('probeBackup：只读备份，口令错误时拒绝', async () => {
  const dir = tmp();
  const file = await makeBackup(dir);
  const r = await probeBackup(file, BACKUP_PW);
  assert.equal(r.entries.length, 2);
  assert.deepEqual(r.entries.map(e => e.id), ['e1', 'e2']);
  await rejects(probeBackup(file, 'WrongPassword!2026'), /备份口令错误/);
});

test('performRecovery：坏文件是 0 字节——识别、改名保存、用备份重建、新主密码可解锁', async () => {
  const dir = tmp();
  const file = await makeBackup(dir);
  const dbPath = plantCorrupt(dir, Buffer.alloc(0));
  const before = fs.readFileSync(dbPath);
  const r = await performRecovery({ dbPath, newMasterPassword: NEW_PW, backupPassword: BACKUP_PW, backupPath: file, isWeak: async () => false, now: NOW });
  try {
    assert.equal(r.count, 2);
    assert.ok(!fs.existsSync(dbPath) === false, '原路径上现在是一个新库');
    assert.ok(fs.existsSync(r.savedPath), '损坏文件的副本在旁边');
    assert.deepEqual(fs.readFileSync(r.savedPath), before, '副本与原坏文件逐字节相同');
    const rows = listEntries(r.db, r.key);
    assert.deepEqual(rows.map(e => e.title).sort(), ['T-e1', 'T-e2']);
    assert.equal(rows.find(e => e.id === 'e2').password, 'Secret-e2');
    assert.deepEqual(listCategories(r.db, r.key).map(c => c.name), ['网站', '邮箱', '社交', '工作', '金融', '其他', '订阅']);
    // 新库与正常新建的保险库结构一致：三行 meta 都在。
    const meta = Object.fromEntries(r.db.prepare('SELECT key,value FROM meta').all().map(x => [x.key, x.value]));
    assert.deepEqual(Object.keys(meta).sort(), ['salt', 'verifier', 'version']);
    // 新主密码能派生出这把密钥（verifier 对得上）。
    const salt = Buffer.from(meta.salt, 'base64');
    const again = await deriveMasterKey(NEW_PW, salt);
    assert.equal(verifierOf(again), meta.verifier);
    again.fill(0);
  } finally { r.key.fill(0); r.db.close(); }
});

test('performRecovery：坏文件不是数据库——同样走完全流程', async () => {
  const dir = tmp();
  const file = await makeBackup(dir);
  const dbPath = plantCorrupt(dir, Buffer.from('this is not a sqlite file at all, just garbage bytes'));
  const before = fs.readFileSync(dbPath);
  const r = await performRecovery({ dbPath, newMasterPassword: NEW_PW, backupPassword: BACKUP_PW, backupPath: file, isWeak: async () => false, now: NOW });
  try {
    assert.equal(r.count, 2);
    assert.deepEqual(fs.readFileSync(r.savedPath), before);
    assert.equal(listEntries(r.db, r.key).length, 2);
  } finally { r.key.fill(0); r.db.close(); }
});

test('performRecovery：先验证后动文件——新主密码太弱时拒绝，坏文件原名原内容都不变', async () => {
  const dir = tmp();
  const file = await makeBackup(dir);
  const dbPath = plantCorrupt(dir, Buffer.from('garbage'));
  const before = fs.readFileSync(dbPath);
  await rejects(
    performRecovery({ dbPath, newMasterPassword: 'password12345', backupPassword: BACKUP_PW, backupPath: file, isWeak: async pw => pw === 'password12345', now: NOW }),
    /太常见/,
  );
  assert.deepEqual(fs.readFileSync(dbPath), before, '坏文件内容逐字节不变');
  assert.equal(fs.readdirSync(dir).filter(f => f.includes('.corrupt-')).length, 0, '没有产生改名副本');
  assert.equal(fs.readdirSync(dir).filter(f => f.endsWith('.sqlite-wal') || f.endsWith('.sqlite-shm')).length, 0, '没有打开过新库');
});

test('performRecovery：先验证后动文件——备份口令错误时停在原地，坏文件保持原名原内容', async () => {
  const dir = tmp();
  const file = await makeBackup(dir);
  const dbPath = plantCorrupt(dir, Buffer.from('garbage'));
  const before = fs.readFileSync(dbPath);
  await rejects(
    performRecovery({ dbPath, newMasterPassword: NEW_PW, backupPassword: 'WrongPassword!2026', backupPath: file, isWeak: async () => false, now: NOW }),
    /备份口令错误/,
  );
  assert.deepEqual(fs.readFileSync(dbPath), before);
  assert.equal(fs.readdirSync(dir).filter(f => f.includes('.corrupt-')).length, 0);
});

test('performRecovery：备份口令正确但新主密码与常见密码规则冲突时，同样不动文件', async () => {
  const dir = tmp();
  const file = await makeBackup(dir);
  const dbPath = plantCorrupt(dir, Buffer.from('garbage'));
  const before = fs.readFileSync(dbPath);
  await rejects(
    performRecovery({ dbPath, newMasterPassword: 'short', backupPassword: BACKUP_PW, backupPath: file, isWeak: async () => false, now: NOW }),
    /至少 12 个字符/,
  );
  assert.deepEqual(fs.readFileSync(dbPath), before);
});

test('performRecovery：备份里没有记录时拒绝，不动文件', async () => {
  const dir = tmp();
  const emptySrc = openDatabase(path.join(dir, 'empty.sqlite'));
  const k = crypto.randomBytes(32);
  emptySrc.prepare("INSERT INTO meta(key,value) VALUES('salt','x')").run();
  emptySrc.prepare("INSERT INTO meta(key,value) VALUES('verifier','x')").run();
  const file = path.join(dir, 'empty.svbackup');
  await writeBackupFile(emptySrc, k, BACKUP_PW, file);
  emptySrc.close();
  const dbPath = plantCorrupt(dir, Buffer.from('garbage'));
  const before = fs.readFileSync(dbPath);
  await rejects(
    performRecovery({ dbPath, newMasterPassword: NEW_PW, backupPassword: BACKUP_PW, backupPath: file, isWeak: async () => false, now: NOW }),
    /没有记录/,
  );
  assert.deepEqual(fs.readFileSync(dbPath), before);
});

// 四类损坏各造一个真实的文件，走 db-safety 的真实打开路径，核对归类、原因文案，
// 以及打开失败时文件有没有被动过（恢复页对用户说「你的数据还在原来的文件里」）。
const Sqlite = require('better-sqlite3'); // 导出的就是构造函数本身

function openAndClassify(dir, name, plant) {
  const p = path.join(dir, name);
  plant(p);
  const before = fs.readFileSync(p);
  let outcome;
  try { openDatabase(p).close(); outcome = { opened: true }; }
  catch (e) { outcome = { opened: false, kind: classifyOpenError(e).kind, reason: reasonText(classifyOpenError(e).kind), raw: e.message }; }
  return { ...outcome, untouched: before.equals(fs.readFileSync(p)) };
}

test('空文件：归为「文件为空」，文件不变', () => {
  const r = openAndClassify(tmp(), 'db.sqlite', p => fs.writeFileSync(p, Buffer.alloc(0)));
  assert.equal(r.kind, 'empty');
  assert.match(r.reason, /空的/);
  assert.equal(r.untouched, true);
});

test('不是数据库：归为「无法读取」，原因写明可能已损坏，文件不变', () => {
  const r = openAndClassify(tmp(), 'db.sqlite', p => fs.writeFileSync(p, Buffer.from('this is not a sqlite file at all, just garbage bytes 0123456789')));
  assert.equal(r.kind, 'unreadable');
  assert.match(r.reason, /已损坏/);
  assert.equal(r.untouched, true);
});

test('内容损坏（页内容被改坏）：SQLite 在打开阶段报 malformed，归为「无法读取」，文件不变', () => {
  const r = openAndClassify(tmp(), 'db.sqlite', p => {
    openDatabase(p).close(); // 先建一个结构正确的库
    const buf = fs.readFileSync(p);
    for (let off = 100; off < Math.min(buf.length, 4000); off += 97) buf[off] ^= 0xff; // 改坏页内容，但保留文件头
    fs.writeFileSync(p, buf);
  });
  assert.equal(r.opened, false);
  assert.equal(r.kind, 'unreadable');
  assert.match(r.raw, /malformed/);
  assert.equal(r.untouched, true);
});

test('结构不符（缺表、缺字段）：归为「结构不符」，数据仍可读', () => {
  for (const [name, ddl] of [
    ['no-tables.sqlite', 'CREATE TABLE something_else(x INTEGER)'],
    ['missing-column.sqlite', 'CREATE TABLE meta(key TEXT PRIMARY KEY NOT NULL)'],
  ]) {
    const dir = tmp();
    const r = openAndClassify(dir, name, p => { const d = new Sqlite(p); d.exec(ddl); d.close(); });
    assert.equal(r.kind, 'schema', name);
    assert.match(r.raw, /结构不符合 SafeVault 要求/, name);
    // 这类库能被 SQLite 打开，SafeVault 会先把日志模式设为 WAL，改写文件头的几个字节；表和数据不动。
    // 所以恢复页不说「文件没有被改动」，而说「你的数据还在原来的文件里」。
    if (name === 'no-tables.sqlite') {
      const d = new Sqlite(path.join(dir, name));
      try { assert.deepEqual(d.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(x => x.name), ['something_else']); } finally { d.close(); }
    }
  }
});

test('改名之后新库写入失败时：副本仍在，错误带 savedPath，新库回滚为空', async () => {
  // recovery.cjs 在加载时就把 encryptObject 取成了模块内常量，事后替换导出够不着它。
  // 所以先替换 vault-crypto 的导出，再重新加载 recovery.cjs，让它拿到的是会出错的那一份。
  // 备份校验器会拒绝备份里重复的记录标识，所以「主键冲突」这种自然的写入失败造不出来，
  // 只能用注入的方式。注入点是第二条记录加密时：此时第一条已经写进事务里，
  // 正好验证事务把第一条也回滚掉，新库不会留下写了一半的记录。
  const dir = tmp();
  const file = await makeBackup(dir);
  const dbPath = plantCorrupt(dir, Buffer.from('garbage'));
  const before = fs.readFileSync(dbPath);
  const vcPath = require.resolve('../electron/vault-crypto.cjs');
  const recPath = require.resolve('../electron/recovery.cjs');
  const vc = require(vcPath);
  const original = vc.encryptObject;
  let calls = 0;
  vc.encryptObject = (...a) => { if (++calls === 2) throw new Error('disk full (simulated)'); return original(...a); };
  delete require.cache[recPath];
  let caught;
  try {
    const fresh = require(recPath);
    await fresh.performRecovery({ dbPath, newMasterPassword: NEW_PW, backupPassword: BACKUP_PW, backupPath: file, isWeak: async () => false, now: NOW });
  } catch (e) { caught = e; } finally {
    vc.encryptObject = original;
    delete require.cache[recPath];
    require(recPath); // 恢复成拿到真实 encryptObject 的那一份，不影响后面的用例
  }
  assert.ok(caught, '应当抛错');
  assert.match(caught.message, /disk full/);
  assert.ok(caught.savedPath && fs.existsSync(caught.savedPath), '错误对象带副本路径，副本仍在');
  assert.deepEqual(fs.readFileSync(caught.savedPath), before, '损坏文件的副本与原文件逐字节相同');
  // 新库回滚为空：一条记录都没有，也没有 salt / verifier——用任何主密码都解不出东西来。
  const freshDb = openDatabase(dbPath);
  try {
    assert.equal(freshDb.prepare('SELECT COUNT(*) AS n FROM entries').get().n, 0);
    assert.equal(freshDb.prepare("SELECT COUNT(*) AS n FROM meta WHERE key IN ('salt','verifier')").get().n, 0);
  } finally { freshDb.close(); }
});
