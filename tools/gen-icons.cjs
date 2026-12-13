// 生成应用图标资源（零外部依赖）：assets/icon.png(256)、assets/tray.png(32)、assets/icon.ico(256 PNG 容器)。
// 用法：node tools/gen-icons.cjs  （在 SafeVault 仓库根运行）
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const zlib = require("node:zlib");

const N = 256; // 主画布
const GREEN = [23, 148, 78], DARK = [13, 94, 48], WHITE = [246, 250, 247];

// 盾形轮廓：顶部圆角、底部收尖；返回像素是否在盾内。
function inShield(x, y) {
  if (y < 16 || y > 232) return false;
  const cx = 128;
  let hw = 100;
  if (y < 44) hw = 100 - ((44 - y) ** 2) / 44;                 // 顶部圆角
  if (y > 150) hw = Math.max(0, 100 * (1 - (y - 150) / 82));   // 底部收尖
  return Math.abs(x - cx) <= hw;
}
// 距盾边缘的距离（粗略：向外探测）。
function edgeDist(x, y) {
  for (let r = 0; r <= 12; r++) {
    if (!inShield(x + r, y) || !inShield(x - r, y) || !inShield(x, y + r) || !inShield(x, y - r)) return r;
  }
  return 13;
}
function keyhole(x, y) {
  const dx = x - 128, dy = y - 104;
  if (dx * dx + dy * dy <= 30 * 30) return true;               // 圆孔
  return x >= 116 && x <= 140 && y >= 120 && y <= 172;         // 锁梁
}
function pixel(x, y) {
  if (!inShield(x, y)) return [0, 0, 0, 0];
  if (keyhole(x, y)) return [...WHITE, 255];
  if (edgeDist(x, y) <= 8) return [...DARK, 255];              // 深色描边
  return [...GREEN, 255];
}

// --- PNG 编码（RGBA 无滤波，按扫描线滤波 0） ---
const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0;
});
const crc32 = buf => {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};
const chunk = (type, data) => {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, "ascii"), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
};
function encodePng(size, pixelfn) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; ihdr[9] = 6; // 8bit RGBA
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y++) {
    const row = y * (size * 4 + 1); raw[row] = 0;
    for (let x = 0; x < size; x++) {
      const [r, g, b, a] = pixelfn(x, y);
      raw[row + 1 + x * 4] = r; raw[row + 2 + x * 4] = g; raw[row + 3 + x * 4] = b; raw[row + 4 + x * 4] = a;
    }
  }
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr), chunk("IDAT", zlib.deflateSync(raw, { level: 9 })), chunk("IEND", Buffer.alloc(0))
  ]);
}
// 托盘 32px：直接采样 256 画布的 8 倍缩放（足够清晰）。
const sample = (x, y) => pixel(x * 8 + 4, y * 8 + 4);

const out = p => path.join(__dirname, "..", "assets");
fs.mkdirSync(out(), { recursive: true });
fs.writeFileSync(path.join(out(), "icon.png"), encodePng(N, pixel));
fs.writeFileSync(path.join(out(), "tray.png"), encodePng(32, sample));

// ICO：PNG-in-ICO 容器（256px，宽度字节 0 表示 256）。
const png256 = fs.readFileSync(path.join(out(), "icon.png"));
const header = Buffer.alloc(6); header.writeUInt16LE(1, 2); header.writeUInt16LE(1, 4); // type=icon, count=1
const entry = Buffer.alloc(16);
entry.writeUInt16LE(1, 4); entry.writeUInt16LE(32, 6);
entry.writeUInt32LE(png256.length, 8); entry.writeUInt32LE(22, 12);
fs.writeFileSync(path.join(out(), "icon.ico"), Buffer.concat([header, entry, png256]));
console.log("生成:", ["icon.png", "tray.png", "icon.ico"].map(f => `assets/${f} (${fs.statSync(path.join(out(), f)).size} B)`).join(", "));
