const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { tmpdir } = require('./tmpdir.cjs');
const crypto = require('node:crypto');
const { parseTotpInput, normalizeTotpConfig, totpAt, isCanonicalTotpConfig } = require('../electron/totp.cjs');
const { openDatabase } = require('../electron/db-safety.cjs');
const { listEntries, saveEntry } = require('../electron/entries.cjs');
const { BACKUP_FORMAT, BACKUP_VERSION, validateBackupPayload } = require('../electron/backup-format.cjs');
const { writeBackupFile, restoreBackupFile } = require('../electron/backup.cjs');

const DEFAULTS = { algorithm: 'SHA1', digits: 6, period: 30 };
const GOOGLE_SECRET = 'JBSWY3DPEHPK3PXP'; // Google Authenticator 文档里的样例："Hello!\xde\xad\xbe\xef"

// 测试自带的 Base32 编码器，不依赖被测模块：RFC 给的种子是十六进制，要先变成密钥文本才能喂给被测模块。
// 按位搬运，写法刻意与被测模块不同；它本身用公开样例钉住（见下面的用例）。
function base32(bytes) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let out = '', bits = [];
  for (const byte of bytes) for (let i = 7; i >= 0; i--) bits.push((byte >> i) & 1);
  while (bits.length >= 5) out += alphabet[parseInt(bits.splice(0, 5).join(''), 2)];
  if (bits.length) out += alphabet[parseInt(bits.concat(Array(5 - bits.length).fill(0)).join(''), 2)];
  return out;
}

// 测试自带的参照实现：用 BigInt 写 64 位计数器，直接按 RFC 4226 的动态截断写，用来对照被测模块。
function referenceCode(keyBytes, hash, steps, digits) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(steps));
  const hmac = crypto.createHmac(hash, keyBytes).update(counter).digest();
  const binary = hmac.readUInt32BE(hmac.readUInt8(hmac.length - 1) & 15) & 0x7fffffff;
  return String(binary % 10 ** digits).padStart(digits, '0');
}

// RFC 6238 附录 B 的种子（十六进制），拼接方式与该文档的参考实现一致。
const SEED20 = '3132333435363738393031323334353637383930';
const RFC_SEEDS = { sha1: SEED20, sha256: SEED20 + '313233343536373839303132', sha512: SEED20 + SEED20 + SEED20 + '31323334' };
// RFC 6238 附录 B 表 1 的 8 位验证码，依次是 SHA1、SHA256、SHA512。
const RFC_VECTORS = [
  [59, '94287082', '46119246', '90693936'],
  [1111111109, '07081804', '68084774', '25091201'],
  [1111111111, '14050471', '67062674', '99943326'],
  [1234567890, '89005924', '91819424', '93441116'],
  [2000000000, '69279037', '90698825', '38618901'],
  [20000000000, '65353130', '77737706', '47863826'],
];

test('RFC 6238 appendix B: all 18 official vectors for SHA1, SHA256 and SHA512', () => {
  ['SHA1', 'SHA256', 'SHA512'].forEach((algorithm, i) => {
    const keyBytes = Buffer.from(RFC_SEEDS[algorithm.toLowerCase()], 'hex');
    const config = normalizeTotpConfig({ secret: base32(keyBytes), algorithm, digits: 8 });
    for (const [seconds, ...codes] of RFC_VECTORS) {
      assert.equal(totpAt(config, seconds * 1000).code, codes[i], `${algorithm} at T=${seconds}s`);
    }
  });
});

test('6-digit codes are the last 6 digits of the official 8-digit values; remaining seconds count down within the period', () => {
  const config = normalizeTotpConfig({ secret: base32(Buffer.from(SEED20, 'hex')) });
  for (const [seconds, code8] of RFC_VECTORS) assert.equal(totpAt(config, seconds * 1000).code, code8.slice(-6));
  assert.equal(totpAt(config, 59000).remainingSeconds, 1);
  assert.equal(totpAt(config, 60000).remainingSeconds, 30);
  assert.notEqual(totpAt(config, 59000).code, totpAt(config, 60000).code, 'RFC 6238 4.2：59 秒和 60 秒分属两个时间步');
});

test('a 60-second period and 8 digits change both the time step and the code length', () => {
  const keyBytes = Buffer.from(SEED20, 'hex');
  const custom = normalizeTotpConfig({ secret: base32(keyBytes), period: 60, digits: 8 });
  assert.equal(totpAt(custom, 59000).code, referenceCode(keyBytes, 'sha1', 0, 8), '60 秒周期下，第 59 秒还在第 0 步');
  assert.equal(totpAt(custom, 60000).code, referenceCode(keyBytes, 'sha1', 1, 8), '第 60 秒进入第 1 步');
  assert.equal(totpAt(custom, 59000).remainingSeconds, 1);
  assert.equal(totpAt(custom, 120000).remainingSeconds, 60);
});

test('Base32 decoding matches the Google Authenticator key URI example', () => {
  const keyBytes = Buffer.from([0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef]);
  assert.equal(base32(keyBytes), GOOGLE_SECRET, '测试自带的编码器与公开样例一致');
  const config = normalizeTotpConfig({ secret: GOOGLE_SECRET });
  for (const steps of [0, 1, 123456789]) {
    assert.equal(totpAt(config, steps * 30000).code, referenceCode(keyBytes, 'sha1', steps, 6), `steps=${steps}`);
  }
});

test('time steps beyond 32 bits are computed with a 64-bit counter', () => {
  const keyBytes = crypto.randomBytes(20);
  const config = normalizeTotpConfig({ secret: base32(keyBytes), algorithm: 'SHA256', digits: 8 });
  for (const steps of [2 ** 32 - 1, 2 ** 32, 2 ** 32 + 1, 5 * 2 ** 32 + 7]) {
    assert.equal(totpAt(config, steps * 30000).code, referenceCode(keyBytes, 'sha256', steps, 8), `steps=${steps}`);
  }
});

test('raw secrets are canonicalized: lowercase, spaces and padding are tolerated, stray bits are dropped', () => {
  assert.deepEqual(parseTotpInput('  jbsw y3dp ehpk 3pxp==  '), { secret: GOOGLE_SECRET, ...DEFAULTS, issuer: '', accountName: '' });
  // “77”共 10 位：前 8 位是一个字节，剩下 2 位丢弃，所以与只编码这一个字节的“74”等价。
  assert.equal(normalizeTotpConfig({ secret: '77' }).secret, '74');
  for (const bad of ['', '   ', 'A', '0', '189', 'ABC!', 'A'.repeat(129), null, 42]) {
    assert.throws(() => parseTotpInput(bad), undefined, `should reject ${String(bad)}`);
  }
});

test('totp settings reject unsupported algorithms, digit counts and periods', () => {
  assert.deepEqual(normalizeTotpConfig({ secret: GOOGLE_SECRET }), { secret: GOOGLE_SECRET, ...DEFAULTS });
  assert.deepEqual(normalizeTotpConfig({ secret: GOOGLE_SECRET, algorithm: 'sha512', digits: 8, period: 60, issuer: 'x', extra: 1 }), { secret: GOOGLE_SECRET, algorithm: 'SHA512', digits: 8, period: 60 });
  const bad = [
    [{ algorithm: 'MD5' }, /算法/], [{ algorithm: 1 }, /算法/],
    [{ digits: 7 }, /位数/], [{ digits: '6' }, /位数/], [{ digits: null }, /位数/],
    [{ period: 0 }, /周期/], [{ period: 301 }, /周期/], [{ period: 30.5 }, /周期/], [{ period: '30' }, /周期/], [{ period: null }, /周期/],
    [{ secret: 42 }, /验证码设置无效/],
  ];
  for (const [patch, pattern] of bad) assert.throws(() => normalizeTotpConfig({ secret: GOOGLE_SECRET, ...patch }), pattern, JSON.stringify(patch));
  assert.throws(() => normalizeTotpConfig(null), /验证码设置无效/);
  assert.throws(() => normalizeTotpConfig([]), /验证码设置无效/);
  assert.throws(() => normalizeTotpConfig('JBSWY3DPEHPK3PXP'), /验证码设置无效/);
});

test('otpauth links follow the Google Authenticator key URI format', () => {
  assert.deepEqual(
    parseTotpInput('otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example'),
    { secret: GOOGLE_SECRET, ...DEFAULTS, issuer: 'Example', accountName: 'alice@google.com' });
  const allParams = 'otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30';
  assert.deepEqual(parseTotpInput(allParams), { secret: 'HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ', ...DEFAULTS, issuer: 'ACME Co', accountName: 'john.doe@email.com' });
  const custom = parseTotpInput(allParams.replace('algorithm=SHA1&digits=6&period=30', 'algorithm=SHA256&digits=8&period=60'));
  assert.deepEqual([custom.algorithm, custom.digits, custom.period], ['SHA256', 8, 60]);
  // 没有 issuer 参数时，发行方取标签里冒号前的部分；%3A 是编码后的冒号，%20 是冒号后的空格。
  const prefixed = parseTotpInput('otpauth://totp/Big%20Corporation%3A%20alice%40bigco.com?secret=JBSWY3DPEHPK3PXP');
  assert.deepEqual([prefixed.issuer, prefixed.accountName], ['Big Corporation', 'alice@bigco.com']);
  assert.deepEqual([parseTotpInput('otpauth://totp/alice%40gmail.com?secret=JBSWY3DPEHPK3PXP').issuer, parseTotpInput('otpauth://totp?secret=JBSWY3DPEHPK3PXP').accountName], ['', '']);
  const rejected = [
    ['otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=7', /HOTP/],
    ['otpauth://steam/alice?secret=JBSWY3DPEHPK3PXP', /有效的 otpauth/],
    ['otpauth://totp/Example:alice?issuer=Example', /secret/],
    ['otpauth://totp/Example:alice?secret=0123456789', /Base32/],
    ['otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&algorithm=MD5', /算法/],
    ['otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=7', /位数/],
    ['otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&period=0', /周期/],
    ['https://example.com/?secret=JBSWY3DPEHPK3PXP', /otpauth/],
  ];
  for (const [uri, pattern] of rejected) assert.throws(() => parseTotpInput(uri), pattern, uri);
});

function setup() {
  const dir = tmpdir('sv-totp-');
  const file = path.join(dir, 'vault.sqlite');
  return { dir, file, db: openDatabase(file), key: crypto.randomBytes(32) };
}
// 每个测试用完必须关掉数据库：Windows 上句柄不关，文件被占用，临时目录删不掉（见 tmpdir.cjs）。
function teardown(ctx) {
  ctx.key.fill(0);
  ctx.db.close();
}
const input = overrides => ({ title: 'Example', username: 'user', password: 'secret-pw', url: '', category: '网站', notes: '', favorite: false, ...overrides });

test('a saved entry carries a canonical totp setting; an invalid one is rejected without touching the stored record', () => {
  const ctx = setup();
  try {
  const { id } = saveEntry(ctx.db, ctx.key, input({ totp: { secret: 'jbsw y3dp ehpk 3pxp', issuer: 'Example', accountName: 'alice' } }));
  const totpOf = () => listEntries(ctx.db, ctx.key).find(e => e.id === id).totp;
  assert.deepEqual(totpOf(), { secret: GOOGLE_SECRET, ...DEFAULTS }, '入库的是规范写法，发行方和账户名不进设置');
  saveEntry(ctx.db, ctx.key, input({ favorite: true, id }));
  assert.equal(totpOf(), undefined, '更新时不带验证码设置，等于移除');
  saveEntry(ctx.db, ctx.key, input({ totp: { secret: GOOGLE_SECRET, algorithm: 'SHA512', digits: 8, period: 60 }, id }));
  assert.deepEqual(totpOf(), { secret: GOOGLE_SECRET, algorithm: 'SHA512', digits: 8, period: 60 });
  const before = ctx.db.prepare('SELECT nonce,ciphertext,tag FROM entries WHERE id=?').get(id);
  assert.throws(() => saveEntry(ctx.db, ctx.key, input({ totp: { secret: 'not-a-key!' }, id })), /Base32/);
  assert.deepEqual(ctx.db.prepare('SELECT nonce,ciphertext,tag FROM entries WHERE id=?').get(id), before, '校验失败时库里的记录原样不动');
  } finally { teardown(ctx); }
});

test('the totp secret is not stored in plaintext', () => {
  const ctx = setup();
  try {
  saveEntry(ctx.db, ctx.key, input({ totp: { secret: GOOGLE_SECRET } }));
  ctx.db.pragma('wal_checkpoint(TRUNCATE)');
  for (const name of fs.readdirSync(ctx.dir)) {
    assert.ok(!fs.readFileSync(path.join(ctx.dir, name)).includes(Buffer.from(GOOGLE_SECRET)), `${name} 不含验证码密钥明文`);
  }
  } finally { teardown(ctx); }
});

test('backups carry the totp setting and reject malformed ones', async () => {
  const ctx = setup();
  try {
  const password = 'BackupPass!2026';
  const file = path.join(ctx.dir, 'test.svbackup');
  const custom = { secret: GOOGLE_SECRET, algorithm: 'SHA256', digits: 8, period: 60 };
  const { id } = saveEntry(ctx.db, ctx.key, input({ totp: custom }));
  await writeBackupFile(ctx.db, ctx.key, password, file);
  assert.ok(!fs.readFileSync(file, 'utf8').includes(GOOGLE_SECRET), '备份文件里没有密钥明文');
  ctx.db.prepare('DELETE FROM entries WHERE id=?').run(id);
  await restoreBackupFile(ctx.db, ctx.key, password, file, null);
  const restored = listEntries(ctx.db, ctx.key).find(e => e.id === id);
  assert.deepEqual(restored.totp, custom, '恢复后验证码设置原样回来');
  assert.equal(totpAt(restored.totp, 59000).code, referenceCode(Buffer.from([0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef]), 'sha256', 0, 8));

  const iso = '2026-12-17T10:00:00.000Z';
  const payload = entries => ({ format: BACKUP_FORMAT, version: BACKUP_VERSION, exportedAt: iso, categories: [], entries });
  const base = { id: 'e1', title: 'Example', username: 'u', password: 'p', url: '', category: '网站', notes: '', favorite: false };
  assert.equal(validateBackupPayload(payload([base])).length, 1, '旧备份没有该字段，照常有效');
  assert.equal(validateBackupPayload(payload([{ ...base, totp: { secret: GOOGLE_SECRET, ...DEFAULTS } }])).length, 1);
  assert.equal(isCanonicalTotpConfig({ secret: GOOGLE_SECRET, ...DEFAULTS }), true);
  const malformed = [null, {}, { secret: GOOGLE_SECRET }, { secret: 'jbsw' }, { secret: GOOGLE_SECRET, ...DEFAULTS, issuer: 'x' }, { secret: GOOGLE_SECRET, ...DEFAULTS, period: 0 }, { secret: GOOGLE_SECRET, ...DEFAULTS, digits: '6' }];
  for (const bad of malformed) {
    assert.throws(() => validateBackupPayload(payload([{ ...base, totp: bad }])), /备份记录的验证码设置无效/, JSON.stringify(bad));
  }
  } finally { teardown(ctx); }
});
