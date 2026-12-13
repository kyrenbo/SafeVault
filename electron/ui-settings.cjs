"use strict";
// 桌面行为偏好（非敏感，明文 JSON 存 userData）：
// 主题走渲染层 localStorage；这里只存影响主进程行为的设置
// （自动锁定时长、关闭最小化到托盘、全局快捷键开关）。
// 读取失败（文件损坏/缺字段/值非法）一律回落默认值，绝不因偏好文件损坏阻塞启动。
const fs = require("node:fs");

const AUTO_LOCK_CHOICES = [0, 1, 5, 10, 15]; // 分钟，0 = 永不（UI 明示风险）
const DEFAULTS = Object.freeze({ autoLockMinutes: 5, minimizeToTray: true, globalShortcutEnabled: true });

function loadUiSettings(file) {
  try {
    const raw = JSON.parse(fs.readFileSync(file, "utf8"));
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { ...DEFAULTS };
    const s = { ...DEFAULTS };
    if (AUTO_LOCK_CHOICES.includes(raw.autoLockMinutes)) s.autoLockMinutes = raw.autoLockMinutes;
    if (typeof raw.minimizeToTray === "boolean") s.minimizeToTray = raw.minimizeToTray;
    if (typeof raw.globalShortcutEnabled === "boolean") s.globalShortcutEnabled = raw.globalShortcutEnabled;
    return s;
  } catch { /* 文件不存在或损坏：默认值 */ return { ...DEFAULTS }; }
}

function saveUiSettings(file, settings) {
  const s = { ...DEFAULTS, ...settings };
  if (!AUTO_LOCK_CHOICES.includes(s.autoLockMinutes)) throw new Error("不支持的自动锁定时长。");
  if (typeof s.minimizeToTray !== "boolean" || typeof s.globalShortcutEnabled !== "boolean") throw new Error("桌面偏好类型无效。");
  fs.writeFileSync(file, JSON.stringify(s, null, 2), "utf8");
  return s;
}

module.exports = { AUTO_LOCK_CHOICES, DEFAULTS, loadUiSettings, saveUiSettings };
