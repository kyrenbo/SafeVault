const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const { openDatabase } = require('../electron/db-safety.cjs');
const { encryptObject, decryptObject } = require('../electron/vault-crypto.cjs');
const { deriveMasterKey, verifierOf, tryUnlock, changeMasterPassword } = require('../electron/vault-password.cjs');

const OLD_PW = 'OldMaster!2026a';
const NEW_PW = 'NewMaster!2026b';
const notWeak = () => false;

// 建一个与 createVault 结构相同的保险箱：盐、校验值、三条记录（带标签、修改时间、收藏、验证码），
// 以及分类列表和备份历史各一条 vault_meta。
async function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-pw-'));
  const dbPath = path.join(dir, 'vault.sqlite');
  const db = openDatabase(dbPath);
  const salt = crypto.randomBytes(16);
  const key = await deriveMasterKey(OLD_PW, salt);
  db.prepare("INSERT INTO meta(key,value) VALUES('salt',?)").run(salt.toString('base64'));
  db.prepare("INSERT INTO meta(key,value) VALUES('verifier',?)").run(verifierOf(key));
  db.prepare("INSERT INTO meta(key,value) VALUES('version','1')").run();
  const now = '2026-12-16T00:00:00.000Z';
  const entries = [
    { id: 'e1', title: 'GitHub', username: 'kyrenbo', password: 'pw-one', url: 'https://github.com', category: '工作', notes: '', favorite: true, tags: ['工作', '常用'], passwordChangedAt: 1700000000000, totp: { secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 30 } },
    { id: 'e2', title: 'QQ 邮箱', username: 'a@qq.com', password: 'pw-two', url: '', category: '邮箱', notes: 'n', favorite: false },
    { id: 'e3', title: 'Steam', username: 'ren', password: 'pw-three', url: '', category: '游戏', notes: '', favorite: false, tags: [] }
  ];
  for (const e of entries) {
    db.prepare('INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES(@id,@nonce,@ciphertext,@tag,@c,@u)').run({ id: e.id, ...encryptObject(e.id, e, key), c: now, u: now });
  }
  putMeta(db, key, 'categories', [{ name: '网站', builtin: true, icon: 'globe', color: 'blue' }, { name: '游戏', builtin: false, icon: 'gamepad', color: 'pink' }]);
  putMeta(db, key, 'backup-meta', { lastBackupAt: '2026-12-10T00:00:00.000Z', history: [{ file: 'x.svbackup', count: 3, exportedAt: '2026-12-10T00:00:00.000Z' }] });
  return { db, dbPath, dir, key, salt: salt.toString('base64') };
}

function putMeta(db, key, name, value) {
  db.prepare(`INSERT INTO vault_meta(key,nonce,ciphertext,tag) VALUES(@key,@nonce,@ciphertext,@tag)
    ON CONFLICT(key) DO UPDATE SET nonce=@nonce,ciphertext=@ciphertext,tag=@tag`).run({ key: name, ...encryptObject(name, value, key) });
}

// 库里三张表的原始行，用来核对“什么都没有被改动”。
function snapshot(db) {
  return {
    meta: db.prepare('SELECT * FROM meta ORDER BY key').all(),
    entries: db.prepare('SELECT * FROM entries ORDER BY id').all(),
    vaultMeta: db.prepare('SELECT * FROM vault_meta ORDER BY key').all()
  };
}

function readAll(db, key) {
  return {
    entries: db.prepare('SELECT * FROM entries ORDER BY id').all().map(r => decryptObject(r.id, r, key)),
    categories: decryptObject('categories', db.prepare("SELECT * FROM vault_meta WHERE key='categories'").get(), key),
    backupMeta: decryptObject('backup-meta', db.prepare("SELECT * FROM vault_meta WHERE key='backup-meta'").get(), key)
  };
}

test('changing the master password re-encrypts everything and the old password stops working', async () => {
  const ctx = await setup();
  const before = await readAll(ctx.db, ctx.key);
  const beforeRows = snapshot(ctx.db);
  const r = await changeMasterPassword(ctx.db, { currentPassword: OLD_PW, newPassword: NEW_PW, isWeak: notWeak });
  assert.equal(r.ok, true);
  assert.equal(await tryUnlock(ctx.db, OLD_PW), null, '旧主密码不能再解锁');
  const newKey = await tryUnlock(ctx.db, NEW_PW);
  assert.ok(newKey, '新主密码可以解锁');
  assert.deepEqual(await readAll(ctx.db, newKey), before, '记录（含标签、修改时间、收藏、验证码）、分类、备份历史逐项相同');
  const afterRows = snapshot(ctx.db);
  assert.notEqual(afterRows.meta.find(m => m.key === 'salt').value, ctx.salt, '盐已更换');
  assert.notEqual(afterRows.meta.find(m => m.key === 'verifier').value, beforeRows.meta.find(m => m.key === 'verifier').value, '校验值已更换');
  for (let i = 0; i < beforeRows.entries.length; i++) {
    assert.notEqual(afterRows.entries[i].ciphertext, beforeRows.entries[i].ciphertext, `记录 ${afterRows.entries[i].id} 已重新加密`);
  }
  assert.notEqual(afterRows.vaultMeta.find(m => m.key === 'categories').ciphertext, beforeRows.vaultMeta.find(m => m.key === 'categories').ciphertext);
  assert.notEqual(afterRows.vaultMeta.find(m => m.key === 'backup-meta').ciphertext, beforeRows.vaultMeta.find(m => m.key === 'backup-meta').ciphertext);
  assert.deepEqual(afterRows.entries.map(e => [e.id, e.created_at, e.updated_at]), beforeRows.entries.map(e => [e.id, e.created_at, e.updated_at]), '明文列不变');
  ctx.db.close();
});

test('wrong current password, and short / identical / weak new passwords, are rejected without touching the vault', async () => {
  const ctx = await setup();
  const before = snapshot(ctx.db);
  const cases = [
    [{ currentPassword: 'WrongMaster!2026', newPassword: NEW_PW, isWeak: notWeak }, /当前主密码不正确/],
    [{ currentPassword: '', newPassword: NEW_PW, isWeak: notWeak }, /请输入当前主密码/],
    [{ currentPassword: OLD_PW, newPassword: 'short', isWeak: notWeak }, /至少需要 12 个字符/],
    [{ currentPassword: OLD_PW, newPassword: OLD_PW, isWeak: notWeak }, /不能与当前主密码相同/],
  ];
  for (const [options, expected] of cases) {
    await assert.rejects(() => changeMasterPassword(ctx.db, options), expected);
    assert.deepEqual(snapshot(ctx.db), before);
  }
  let checked = '';
  await assert.rejects(() => changeMasterPassword(ctx.db, { currentPassword: OLD_PW, newPassword: 'Password12345!', isWeak: p => { checked = p; return true; } }), /常见或容易被猜到/);
  assert.equal(checked, 'Password12345!', '常见密码检查拿到的是新主密码');
  assert.deepEqual(snapshot(ctx.db), before);
  // 便宜的检查先做：新主密码明显不合格时直接拒绝，不去跑 Argon2。
  let derived = 0;
  await assert.rejects(() => changeMasterPassword(ctx.db, { currentPassword: 'WrongMaster!2026', newPassword: 'short', isWeak: notWeak,
    derive: async (...args) => { derived++; return deriveMasterKey(...args); } }), /至少需要 12 个字符/);
  assert.equal(derived, 0, '没有为不合格的新主密码跑密钥派生');
  assert.deepEqual(snapshot(ctx.db), before);
  assert.ok(await tryUnlock(ctx.db, OLD_PW), '旧主密码仍然可以解锁');
  ctx.db.close();
});

test('a row that cannot be re-encrypted rolls the whole change back', async () => {
  const ctx = await setup();
  // 破坏第二条记录的密文（已提交），重新加密到它时会解密失败。
  const damaged = Buffer.from(ctx.db.prepare("SELECT ciphertext FROM entries WHERE id='e2'").get().ciphertext, 'base64');
  damaged[0] ^= 1;
  ctx.db.prepare("UPDATE entries SET ciphertext=? WHERE id='e2'").run(damaged.toString('base64'));
  const before = snapshot(ctx.db);
  await assert.rejects(() => changeMasterPassword(ctx.db, { currentPassword: OLD_PW, newPassword: NEW_PW, isWeak: notWeak }));
  assert.deepEqual(snapshot(ctx.db), before, '库内各表逐行不变');
  ctx.db.close();
  // 重新打开（带完整性校验）：旧主密码仍然可用，其余记录完好。
  const db = openDatabase(ctx.dbPath);
  const key = await tryUnlock(db, OLD_PW);
  assert.ok(key, '重新打开后旧主密码仍然可以解锁');
  assert.equal(decryptObject('e1', db.prepare("SELECT * FROM entries WHERE id='e1'").get(), key).title, 'GitHub');
  assert.equal(decryptObject('e3', db.prepare("SELECT * FROM entries WHERE id='e3'").get(), key).title, 'Steam');
  db.close();
});

test('the guard runs after both derivations and cancels the change before anything is written', async () => {
  const ctx = await setup();
  const before = snapshot(ctx.db);
  let derived = 0;
  await assert.rejects(() => changeMasterPassword(ctx.db, { currentPassword: OLD_PW, newPassword: NEW_PW, isWeak: notWeak,
    derive: async (...args) => { derived++; return deriveMasterKey(...args); },
    guard: () => { throw new Error('保险箱已锁定，请先解锁。'); } }), /已锁定/);
  assert.equal(derived, 2, '两次派生都完成后才轮到 guard');
  assert.deepEqual(snapshot(ctx.db), before);
  assert.ok(await tryUnlock(ctx.db, OLD_PW));
  ctx.db.close();
});

test('a process killed in the middle of the transaction leaves the vault on the old password', { timeout: 90000 }, async () => {
  const ctx = await setup();
  ctx.db.close();
  const marker = path.join(ctx.dir, 'killed.txt');
  const child = spawn(process.execPath, [path.join(__dirname, 'crash-mid-change-fixture.cjs'), ctx.dbPath, OLD_PW, NEW_PW, marker], { env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' }, stdio: 'ignore' });
  const exit = await new Promise((resolve, reject) => { child.on('error', reject); child.on('exit', code => resolve(code)); });
  assert.equal(fs.readFileSync(marker, 'utf8'), 'killing', '子进程确实走到了事务中途');
  assert.notEqual(exit, 0, '子进程没有跑完修改');
  assert.notEqual(exit, 3, '子进程是被强杀的，不是自己退出的');
  const db = openDatabase(ctx.dbPath);
  const key = await tryUnlock(db, OLD_PW);
  assert.ok(key, '旧主密码仍然可以解锁');
  assert.equal(await tryUnlock(db, NEW_PW), null, '新主密码没有生效');
  assert.deepEqual((await readAll(db, key)).entries.map(e => e.id), ['e1', 'e2', 'e3'], '记录完整');
  db.close();
});
