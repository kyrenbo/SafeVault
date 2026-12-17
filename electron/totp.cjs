"use strict";
// 两步验证码（TOTP，RFC 6238）：Base32 解码、otpauth:// 链接解析、验证码计算。全是纯函数，
// 不依赖数据库或 Electron，所以能直接用 RFC 附录 B 的官方测试向量验证。
// - parseTotpInput：接受 otpauth:// 链接或裸 Base32 密钥，返回规范化后的设置（缺省值在这里补齐）。
// - normalizeTotpConfig：记录入库前再校验一遍渲染进程发来的设置，只保留四个字段。
// - totpAt：某一时刻的验证码和本周期剩余秒数。
const crypto = require("node:crypto");

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ALGORITHMS = Object.freeze(["SHA1", "SHA256", "SHA512"]);
const MAX_SECRET_CHARS = 128;
// 周期上限不是标准规定的（RFC 6238 只给了 30 秒这个缺省值），是本项目定的，理由见 PLAN.md 的设计记录。
const MAX_PERIOD_SECONDS = 300;

// RFC 3548 的 Base32。容忍小写、空白和末尾的等号填充；末尾不足 8 位的部分丢弃，只保留完整的字节。
function decodeBase32(text) {
  const clean = String(text).toUpperCase().replace(/\s+/g, "").replace(/=+$/, "");
  if (!clean || clean.length > MAX_SECRET_CHARS || !/^[A-Z2-7]+$/.test(clean)) throw new Error("验证码密钥不是有效的 Base32 文本（只允许字母 A 到 Z 和数字 2 到 7）。");
  const bytes = [];
  let value = 0, bits = 0;
  for (const ch of clean) {
    value = (value << 5) | BASE32_ALPHABET.indexOf(ch);
    bits += 5;
    if (bits >= 8) { bits -= 8; bytes.push((value >>> bits) & 0xff); }
  }
  if (!bytes.length) throw new Error("验证码密钥太短。");
  return Buffer.from(bytes);
}

// 规范写法：大写、不带填充。
function encodeBase32(bytes) {
  let out = "", value = 0, bits = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { bits -= 5; out += BASE32_ALPHABET[(value >>> bits) & 31]; }
  }
  if (bits) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function readAlgorithm(value) {
  const algorithm = value === undefined ? "SHA1" : String(value).toUpperCase();
  if (!ALGORITHMS.includes(algorithm)) throw new Error("不支持的验证码算法，只支持 SHA1、SHA256 和 SHA512。");
  return algorithm;
}

function readDigits(value) {
  if (value === undefined) return 6;
  if (value !== 6 && value !== 8) throw new Error("验证码的位数只能是 6 位或 8 位。");
  return value;
}

function readPeriod(value) {
  if (value === undefined) return 30;
  if (!Number.isInteger(value) || value < 1 || value > MAX_PERIOD_SECONDS) throw new Error(`验证码的周期必须是 1 到 ${MAX_PERIOD_SECONDS} 秒之间的整数。`);
  return value;
}

const percentDecode = text => { try { return decodeURIComponent(text); } catch { return text; } };

// 按 Google Authenticator 的 Key Uri Format 解析：otpauth://totp/发行方:账户名?secret=…&issuer=…&algorithm=…&digits=…&period=…
// 发行方和账户名只返回给界面用来填名称，不进设置。
function parseOtpauth(text) {
  let url;
  try { url = new URL(text); } catch { throw new Error("这不是有效的 otpauth:// 链接。"); }
  const type = url.hostname.toLowerCase();
  if (type === "hotp") throw new Error("暂不支持计数器型的验证码（HOTP），只支持基于时间的验证码（TOTP）。");
  if (type !== "totp") throw new Error("这不是有效的 otpauth:// 链接。");
  const params = url.searchParams;
  const secret = params.get("secret");
  if (secret === null) throw new Error("这个链接里没有验证码密钥（缺少 secret 参数）。");
  const label = percentDecode(url.pathname.slice(1));
  const colon = label.indexOf(":");
  const issuerParam = params.get("issuer");
  return {
    secret: encodeBase32(decodeBase32(secret)),
    algorithm: readAlgorithm(params.get("algorithm") ?? undefined),
    digits: readDigits(params.get("digits") === null ? undefined : Number(params.get("digits"))),
    period: readPeriod(params.get("period") === null ? undefined : Number(params.get("period"))),
    issuer: issuerParam !== null ? issuerParam : colon === -1 ? "" : label.slice(0, colon),
    accountName: colon === -1 ? label : label.slice(colon + 1).replace(/^ +/, ""),
  };
}

// otpauth:// 链接或裸密钥 → 规范化后的设置。
function parseTotpInput(text) {
  if (typeof text !== "string" || !text.trim()) throw new Error("请填写验证码密钥或 otpauth:// 链接。");
  if (/^\s*otpauth:/i.test(text)) return parseOtpauth(text);
  // 密钥里不可能有冒号：带着其他协议前缀的（例如 https:// 链接）不是密钥，单独说明原因。
  if (/^[a-z][a-z0-9+.-]*:/i.test(text.trim())) throw new Error("只支持 otpauth:// 开头的验证码链接。");
  return { ...normalizeTotpConfig({ secret: text }), issuer: "", accountName: "" };
}

function normalizeTotpConfig(input) {
  if (!input || typeof input !== "object" || Array.isArray(input) || typeof input.secret !== "string") throw new Error("验证码设置无效。");
  return { secret: encodeBase32(decodeBase32(input.secret)), algorithm: readAlgorithm(input.algorithm), digits: readDigits(input.digits), period: readPeriod(input.period) };
}

// 备份校验用：设置是否已经是规范写法（恢复时原样入库，不再规范化）。
function isCanonicalTotpConfig(value) {
  try {
    const normalized = normalizeTotpConfig(value);
    return Object.keys(value).length === 4 && normalized.secret === value.secret && normalized.algorithm === value.algorithm && normalized.digits === value.digits && normalized.period === value.period;
  } catch { return false; }
}

// RFC 6238：以 30 秒（或 period）为一个时间步，把步数当作计数器算 HOTP（RFC 4226）。
function totpAt(config, nowMs) {
  const seconds = Math.floor(nowMs / 1000);
  const steps = Math.floor(seconds / config.period);
  // 计数器是 64 位大端整数：高 32 位和低 32 位分开写，2038 年之后步数超过 32 位时依然正确。
  const counter = Buffer.alloc(8);
  counter.writeUInt32BE(Math.floor(steps / 0x100000000), 0);
  counter.writeUInt32BE(steps % 0x100000000, 4);
  const hmac = crypto.createHmac(config.algorithm.toLowerCase(), decodeBase32(config.secret)).update(counter).digest();
  // 动态截断（RFC 4226 5.3）：末字节的低 4 位是偏移量，从那里取 4 个字节并去掉最高位。
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary = ((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3];
  return { code: String(binary % 10 ** config.digits).padStart(config.digits, "0"), remainingSeconds: config.period - (seconds % config.period) };
}

module.exports = { parseTotpInput, normalizeTotpConfig, totpAt, isCanonicalTotpConfig };
