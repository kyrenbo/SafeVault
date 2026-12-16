const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {
  BACKUP_FORMAT, BACKUP_VERSION, BACKUP_KDF,
  decodeBase64Exact, validateBackupPayload, validateBackupEnvelope
} = require('../electron/backup-format.cjs');

const iso = '2026-12-08T10:00:00.000Z';
function entry(overrides = {}) {
  return { id:'entry-1', title:'Example', username:'user', password:'secret', url:'https://example.com', category:'网站', notes:'', favorite:false, createdAt:iso, updatedAt:iso, ...overrides };
}
function envelope(overrides = {}) {
  return {
    format:BACKUP_FORMAT, version:BACKUP_VERSION, kdf:{...BACKUP_KDF},
    salt:crypto.randomBytes(16).toString('base64'),
    nonce:crypto.randomBytes(12).toString('base64'),
    tag:crypto.randomBytes(16).toString('base64'),
    ciphertext:Buffer.from('ciphertext').toString('base64'),
    ...overrides
  };
}

test('accepts a well-formed backup payload', () => {
  assert.equal(validateBackupPayload({format:BACKUP_FORMAT,version:1,exportedAt:iso,entries:[entry()]}).length, 1);
});

test('rejects duplicate IDs', () => {
  assert.throws(() => validateBackupPayload({format:BACKUP_FORMAT,version:1,exportedAt:iso,entries:[entry(),entry()]}), /重复/);
});

test('rejects invalid or oversized record fields', () => {
  assert.throws(() => validateBackupPayload({format:BACKUP_FORMAT,version:1,exportedAt:iso,entries:[entry({title:'x'.repeat(121)})]}), /字段无效/);
  assert.throws(() => validateBackupPayload({format:BACKUP_FORMAT,version:1,exportedAt:'not-a-date',entries:[]}), /格式/);
});

test('accepts well-formed tags and rejects malformed ones', () => {
  assert.equal(validateBackupPayload({format:BACKUP_FORMAT,version:1,exportedAt:iso,entries:[entry({tags:['工作','重要']})]}).length, 1);
  assert.throws(() => validateBackupPayload({format:BACKUP_FORMAT,version:1,exportedAt:iso,entries:[entry({tags:'工作'})]}), /标签无效/);
  assert.throws(() => validateBackupPayload({format:BACKUP_FORMAT,version:1,exportedAt:iso,entries:[entry({tags:['x'.repeat(41)]})]}), /标签无效/);
  assert.throws(() => validateBackupPayload({format:BACKUP_FORMAT,version:1,exportedAt:iso,entries:[entry({tags:new Array(9).fill('t')})]}), /标签无效/);
});

test('passwordChangedAt is optional and must be a non-negative safe integer when present', () => {
  const payload = entries => ({format:BACKUP_FORMAT,version:1,exportedAt:iso,entries});
  assert.equal(validateBackupPayload(payload([entry()])).length, 1); // 1.3 之前的备份没有该字段
  assert.equal(validateBackupPayload(payload([entry({passwordChangedAt:0}), entry({id:'entry-2',passwordChangedAt:1700000000000})])).length, 2);
  for (const bad of ['1700000000000', NaN, Infinity, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, null]) {
    assert.throws(() => validateBackupPayload(payload([entry({passwordChangedAt:bad})])), /密码修改时间无效/, `should reject ${String(bad)}`);
  }
});

test('rejects unsupported backup KDF parameters', () => {
  const e = envelope({kdf:{...BACKUP_KDF,memoryCost:1}});
  assert.throws(() => validateBackupEnvelope(e), /加密参数/);
});

test('rejects malformed and non-canonical base64', () => {
  assert.throws(() => decodeBase64Exact('!!!!', 1), /编码无效/);
  assert.throws(() => decodeBase64Exact('AB==', 1), /长度或编码无效/);
});

test('validates salt, nonce, tag lengths and ciphertext encoding', () => {
  assert.throws(() => validateBackupEnvelope(envelope({salt:Buffer.alloc(15).toString('base64')})), /长度或编码无效/);
  assert.throws(() => validateBackupEnvelope(envelope({ciphertext:'not base64!'})), /密文无效/);
  assert.equal(validateBackupEnvelope(envelope()).ciphertext.length, 10);
});


test('AES-256-GCM authentication rejects a modified ciphertext', () => {
  const key = crypto.randomBytes(32), nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(Buffer.from(BACKUP_FORMAT + ':1'));
  const encrypted = Buffer.concat([cipher.update('test payload'), cipher.final()]);
  const tag = cipher.getAuthTag();
  encrypted[0] ^= 1;
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(Buffer.from(BACKUP_FORMAT + ':1'));
  decipher.setAuthTag(tag);
  assert.throws(() => { decipher.update(encrypted); decipher.final(); });
});

test('version 2 requires a well-formed category list; unknown icon and color ids are tolerated', () => {
  const base = { format:BACKUP_FORMAT, version:2, exportedAt:iso, entries:[entry()] };
  assert.equal(validateBackupPayload({ ...base, categories:[] }).length, 1);
  assert.equal(validateBackupPayload({ ...base, categories:[{name:'游戏',builtin:false,icon:'gamepad',color:'pink'},{name:'unicorn',builtin:true,icon:'whatever',color:'neon'}] }).length, 1);
  for (const categories of [undefined, 'x', [{name:'游戏'}], [{name:' 游戏',builtin:false}], [{name:'游戏',builtin:false},{name:'游戏',builtin:false}], [{name:'x'.repeat(41),builtin:false}], [{name:'游戏',builtin:false,icon:7}]]) {
    assert.throws(() => validateBackupPayload({ ...base, categories }), /分类列表无效/, `should reject ${JSON.stringify(categories)}`);
  }
});

test('version 1 payloads need no category list, and version 3 is unsupported', () => {
  assert.equal(validateBackupPayload({format:BACKUP_FORMAT,version:1,exportedAt:iso,entries:[entry()]}).length, 1);
  assert.throws(() => validateBackupPayload({format:BACKUP_FORMAT,version:3,exportedAt:iso,entries:[entry()],categories:[]}), /版本不受支持/);
  assert.throws(() => validateBackupEnvelope(envelope({version:3})), /不受支持/);
  assert.equal(validateBackupEnvelope(envelope({version:1})).version, 1);
  assert.equal(validateBackupEnvelope(envelope()).version, 2);
});
