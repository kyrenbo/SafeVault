"use strict";
// 保险箱加密原语：AES-256-GCM 加解密 JSON 对象，AAD 绑定记录标识。
// 从 main.cjs 抽出为纯函数模块（密钥由调用方传入），供主进程与测试共用。
const crypto = require("node:crypto");

const b64 = b => Buffer.from(b).toString("base64");
const from64 = s => Buffer.from(s, "base64");

// aad：记录 id（或 vault_meta 的 key）。同一 aad 重放旧密文会因随机 nonce 自然不同。
function encryptObject(aad, obj, key) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(obj), "utf8"), cipher.final()]);
  return { nonce: b64(nonce), ciphertext: b64(ciphertext), tag: b64(cipher.getAuthTag()) };
}

function decryptObject(aad, row, key) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, from64(row.nonce));
  decipher.setAAD(Buffer.from(aad, "utf8"));
  decipher.setAuthTag(from64(row.tag));
  const plain = Buffer.concat([decipher.update(from64(row.ciphertext)), decipher.final()]);
  return JSON.parse(plain.toString("utf8"));
}

module.exports = { encryptObject, decryptObject };
