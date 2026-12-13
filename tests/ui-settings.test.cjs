const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { DEFAULTS, loadUiSettings, saveUiSettings } = require('../electron/ui-settings.cjs');

const tmp = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ui-')), 'ui-settings.json');

test('missing or corrupted settings file falls back to defaults', () => {
  const file = tmp();
  assert.deepEqual(loadUiSettings(file), DEFAULTS);
  fs.writeFileSync(file, 'not json at all', 'utf8');
  assert.deepEqual(loadUiSettings(file), DEFAULTS);
  fs.writeFileSync(file, '[1,2]', 'utf8');
  assert.deepEqual(loadUiSettings(file), DEFAULTS);
});

test('partial or invalid values fall back per-field, valid ones survive', () => {
  const file = tmp();
  fs.writeFileSync(file, JSON.stringify({ autoLockMinutes: 99, minimizeToTray: false }), 'utf8');
  const s = loadUiSettings(file);
  assert.equal(s.autoLockMinutes, DEFAULTS.autoLockMinutes, '非法时长回落默认');
  assert.equal(s.minimizeToTray, false, '合法布尔保留');
  assert.equal(s.globalShortcutEnabled, DEFAULTS.globalShortcutEnabled, '缺失字段补默认');
});

test('save persists and reload returns identical settings', () => {
  const file = tmp();
  saveUiSettings(file, { autoLockMinutes: 15, minimizeToTray: false, globalShortcutEnabled: false });
  assert.deepEqual(loadUiSettings(file), { autoLockMinutes: 15, minimizeToTray: false, globalShortcutEnabled: false });
});

test('save rejects unsupported lock duration and non-boolean values', () => {
  const file = tmp();
  assert.throws(() => saveUiSettings(file, { autoLockMinutes: 7 }), /自动锁定时长/);
  assert.throws(() => saveUiSettings(file, { minimizeToTray: 'yes' }), /类型无效/);
  assert.equal(fs.existsSync(file), false, '非法设置不落盘');
});
