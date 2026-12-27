const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { openDatabase } = require('../electron/db-safety.cjs');
const {
  listEntries, findEntry, saveEntry, moveToTrash, listTrash, restoreFromTrash, destroyFromTrash, emptyTrash, purgeExpiredTrash, TRASH_RETENTION_MS
} = require('../electron/entries.cjs');
const { createCategory, deleteCategory } = require('../electron/categories.cjs');
const { writeBackupFile, restoreBackupFile } = require('../electron/backup.cjs');
const { planImport } = require('../electron/csv-import.cjs');
const { deriveMasterKey, verifierOf, changeMasterPassword } = require('../electron/vault-password.cjs');

const BACKUP_PW = 'BackupPass!2026';
const DAY = 24 * 60 * 60 * 1000;
// 固定的“现在”：删除时间都相对它来算，结果不随测试运行时刻变化。
const NOW = 1800000000000;

function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-trash-'));
  const db = openDatabase(path.join(dir, 'test.sqlite'));
  return { db, key: crypto.randomBytes(32), dir, file: path.join(dir, 'test.svbackup') };
}
function input(overrides = {}) {
  return { title:'Example', username:'user', password:'secret-pw', url:'', category:'网站', notes:'', favorite:false, ...overrides };
}
function raw(db, id) { return db.prepare('SELECT * FROM entries WHERE id=?').get(id); }
function titles(list) { return list.map(e => e.title).sort(); }

test('删除只是放进回收站：在用列表里消失，密文不变', () => {
  const { db, key } = setup();
  try {
    const { id } = saveEntry(db, key, input());
    const before = raw(db, id);
    assert.deepEqual(moveToTrash(db, id, NOW), { ok: true, moved: 1 });
    assert.equal(listEntries(db, key).length, 0);
    const after = raw(db, id);
    assert.equal(after.deleted_at, NOW);
    for (const col of ['nonce', 'ciphertext', 'tag', 'created_at', 'updated_at']) assert.equal(after[col], before[col], `${col} 不应改变`);
    const [item] = listTrash(db, key, NOW);
    assert.equal(item.id, id);
    assert.equal(item.title, 'Example');
    assert.equal(item.deletedAt, NOW);
    assert.equal(item.expiresAt, NOW + TRASH_RETENTION_MS);
    assert.deepEqual(moveToTrash(db, id, NOW + 1), { ok: true, moved: 0 }, '已在回收站的记录不重复处理，删除时间也不变');
    assert.equal(raw(db, id).deleted_at, NOW);
    assert.deepEqual(moveToTrash(db, 'missing', NOW), { ok: true, moved: 0 });
  } finally { db.close(); }
});

test('回收站列表只有摘要：不含密码、备注和验证码密钥', () => {
  const { db, key } = setup();
  try {
    const id = saveEntry(db, key, input({ notes: '私密备注', totp: { secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 30 } })).id;
    moveToTrash(db, id, NOW);
    const [item] = listTrash(db, key, NOW);
    assert.deepEqual(Object.keys(item).sort(), ['category', 'deletedAt', 'expiresAt', 'id', 'title', 'username']);
    const text = JSON.stringify(item);
    for (const secret of ['secret-pw', '私密备注', 'JBSWY3DPEHPK3PXP']) assert.ok(!text.includes(secret), `摘要不应包含 ${secret}`);
  } finally { db.close(); }
});

test('回收站里的记录取不到：验证码计算拿不到它', () => {
  const { db, key } = setup();
  try {
    const { id } = saveEntry(db, key, input());
    assert.equal(findEntry(db, key, id).title, 'Example');
    moveToTrash(db, id, NOW);
    assert.equal(findEntry(db, key, id), null);
  } finally { db.close(); }
});

test('还原：回到在用列表，位置和内容都不变', () => {
  const { db, key } = setup();
  try {
    const { id } = saveEntry(db, key, input({ title: 'A', tags: ['常用'], favorite: true }));
    saveEntry(db, key, input({ title: 'B' }));
    const before = raw(db, id);
    moveToTrash(db, id, NOW);
    assert.deepEqual(restoreFromTrash(db, id), { ok: true, restored: 1 });
    const after = raw(db, id);
    assert.equal(after.deleted_at, null);
    for (const col of ['nonce', 'ciphertext', 'tag', 'created_at', 'updated_at']) assert.equal(after[col], before[col], `还原不应改变 ${col}`);
    const restored = listEntries(db, key).find(e => e.id === id);
    assert.equal(restored.title, 'A');
    assert.deepEqual(restored.tags, ['常用']);
    assert.equal(restored.favorite, true);
    assert.deepEqual(restoreFromTrash(db, id), { ok: true, restored: 0 }, '不在回收站的记录不重复还原');
    assert.deepEqual(restoreFromTrash(db, 'missing'), { ok: true, restored: 0 });
  } finally { db.close(); }
});

test('保存到回收站里的同一条记录后，它回到在用状态', () => {
  const { db, key } = setup();
  try {
    const { id } = saveEntry(db, key, input({ title: '原来' }));
    moveToTrash(db, id, NOW);
    saveEntry(db, key, { id, ...input({ title: '改过的' }) });
    assert.equal(raw(db, id).deleted_at, null);
    assert.deepEqual(titles(listEntries(db, key)), ['改过的']);
    assert.equal(listTrash(db, key, NOW).length, 0);
  } finally { db.close(); }
});

test('保留 30 天：到期前还在，满 30 天即彻底删除', () => {
  const { db, key } = setup();
  try {
    assert.equal(TRASH_RETENTION_MS, 30 * DAY);
    const { id } = saveEntry(db, key, input());
    moveToTrash(db, id, NOW);
    assert.equal(purgeExpiredTrash(db, NOW + TRASH_RETENTION_MS - 1), 0);
    assert.ok(raw(db, id), '差 1 毫秒到期时还在');
    assert.equal(purgeExpiredTrash(db, NOW + TRASH_RETENTION_MS), 1);
    assert.equal(raw(db, id), undefined);
    assert.equal(purgeExpiredTrash(db, NOW + TRASH_RETENTION_MS), 0);
  } finally { db.close(); }
});

test('查看回收站时先清掉已到期的，在用记录不受影响', () => {
  const { db, key } = setup();
  try {
    const gone = saveEntry(db, key, input({ title: '早该清掉' })).id;
    const kept = saveEntry(db, key, input({ title: '还在保留期' })).id;
    const live = saveEntry(db, key, input({ title: '在用' })).id;
    moveToTrash(db, gone, NOW - 31 * DAY);
    moveToTrash(db, kept, NOW - DAY);
    assert.deepEqual(listTrash(db, key, NOW).map(t => t.id), [kept]);
    assert.equal(raw(db, gone), undefined);
    assert.ok(raw(db, live) && raw(db, kept));
  } finally { db.close(); }
});

test('彻底删除只对回收站里的记录生效', () => {
  const { db, key } = setup();
  try {
    const { id } = saveEntry(db, key, input());
    assert.deepEqual(destroyFromTrash(db, id), { ok: true, destroyed: 0 }, '在用记录不能被直接彻底删除');
    assert.ok(raw(db, id));
    moveToTrash(db, id, NOW);
    assert.deepEqual(destroyFromTrash(db, id), { ok: true, destroyed: 1 });
    assert.equal(raw(db, id), undefined);
    assert.deepEqual(restoreFromTrash(db, id), { ok: true, restored: 0 }, '彻底删除后无法还原');
  } finally { db.close(); }
});

test('清空回收站只删回收站里的记录', () => {
  const { db, key } = setup();
  try {
    saveEntry(db, key, input({ title: '在用' }));
    moveToTrash(db, saveEntry(db, key, input({ title: 'B' })).id, NOW);
    moveToTrash(db, saveEntry(db, key, input({ title: 'C' })).id, NOW - 40 * DAY);
    assert.deepEqual(emptyTrash(db), { ok: true, destroyed: 2 });
    assert.deepEqual(titles(listEntries(db, key)), ['在用']);
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM entries').get().c, 1);
    assert.deepEqual(emptyTrash(db), { ok: true, destroyed: 0 });
  } finally { db.close(); }
});

test('备份不含回收站；恢复备份保留回收站，与备份同 id 的让位给备份', async () => {
  const { db, key, file } = setup();
  try {
    const a = saveEntry(db, key, input({ title: 'A' })).id;
    saveEntry(db, key, input({ title: 'B' }));
    assert.equal((await writeBackupFile(db, key, BACKUP_PW, file)).count, 2);
    moveToTrash(db, a, NOW);                                // A 进回收站
    const c = saveEntry(db, key, input({ title: 'C' })).id; // 备份之后新建的 C 也进了回收站
    moveToTrash(db, c, NOW + DAY);
    assert.equal((await writeBackupFile(db, key, BACKUP_PW, `${file}.2`)).count, 1, '备份只含在用记录');
    assert.deepEqual(titles(listEntries(db, key)), ['B']);
    await restoreBackupFile(db, key, BACKUP_PW, file);
    assert.deepEqual(titles(listEntries(db, key)), ['A', 'B'], '备份里的记录回到在用列表');
    assert.equal(raw(db, a).deleted_at, null, '回收站里与备份同 id 的记录让位给备份里的在用版本');
    assert.deepEqual(listTrash(db, key, NOW + 2 * DAY).map(t => t.id), [c], '备份里没有的回收站记录保留');
    restoreFromTrash(db, c);
    assert.deepEqual(titles(listEntries(db, key)), ['A', 'B', 'C']);
  } finally { db.close(); }
});

test('修改主密码后，回收站里的记录仍能还原并解开', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-trash-pw-'));
  const db = openDatabase(path.join(dir, 'vault.sqlite'));
  try {
    const salt = crypto.randomBytes(16);
    const key = await deriveMasterKey('OldMaster!2026a', salt);
    db.prepare("INSERT INTO meta(key,value) VALUES('salt',?)").run(salt.toString('base64'));
    db.prepare("INSERT INTO meta(key,value) VALUES('verifier',?)").run(verifierOf(key));
    const { id } = saveEntry(db, key, input({ password: 'kept-secret' }));
    moveToTrash(db, id, NOW);
    const { key: newKey } = await changeMasterPassword(db, { currentPassword: 'OldMaster!2026a', newPassword: 'NewMaster!2026b', isWeak: () => false });
    assert.equal(raw(db, id).deleted_at, NOW, '修改主密码不动回收站状态');
    restoreFromTrash(db, id);
    const [entry] = listEntries(db, newKey);
    assert.equal(entry.id, id);
    assert.equal(entry.password, 'kept-secret');
  } finally { db.close(); }
});

test('删除分类时回收站里的记录一并迁移，还原后分类存在', () => {
  const { db, key } = setup();
  try {
    createCategory(db, key, '游戏');
    const { id } = saveEntry(db, key, input({ category: '游戏' }));
    moveToTrash(db, id, NOW);
    deleteCategory(db, key, '游戏', '其他');
    assert.equal(listTrash(db, key, NOW)[0].category, '其他');
    restoreFromTrash(db, id);
    assert.equal(listEntries(db, key)[0].category, '其他');
  } finally { db.close(); }
});

test('CSV 导入去重的输入不含回收站记录：误删后重新导入同一行会导入', () => {
  const { db, key } = setup();
  try {
    const row = input({ title: 'GitHub', username: 'me', password: 'pw-123456' });
    moveToTrash(db, saveEntry(db, key, row).id, NOW);
    // 与 main.cjs 的导入处理相同：去重比对的“已有记录”取自 listEntries。
    const existing = listEntries(db, key).map(e => ({ title: e.title, username: e.username, password: e.password }));
    const plan = planImport(existing, [row]);
    assert.equal(plan.duplicateCount, 0);
    assert.equal(plan.toImport.length, 1);
  } finally { db.close(); }
});
