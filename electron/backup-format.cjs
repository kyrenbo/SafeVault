// 备份格式版本：第 1 版只有记录；第 2 版（1.3.2 起）是记录加分类列表（名称、是否内置、图标、颜色）。
// 新版本两种都能恢复；1.3.1 及更早的版本打不开第 2 版备份。
// 1.3.3 起记录可以带两步验证码设置（可选字段，版本号不变）。
// 1.3.2 能打开并恢复带它的备份，设置也原样保留，只是看不到；但在 1.3.2 里保存过这类记录后，设置会丢失（已用 1.3.2 的代码实测）。
const { isCanonicalTotpConfig } = require("./totp.cjs");
const BACKUP_FORMAT = "SAFEVAULT_BACKUP";
const BACKUP_VERSION = 2;
const SUPPORTED_VERSIONS = Object.freeze([1, 2]);
const BACKUP_KDF = Object.freeze({ name:"argon2id", timeCost:3, memoryCost:65536, parallelism:1, hashLength:32 });
const MAX_ENTRIES = 10000;
// 分类列表在恢复合并后可能超过应用内新建分类的上限（恢复不因分类多而失败），所以这里给宽松的上限。
const MAX_BACKUP_CATEGORIES = 200;
const MAX_BACKUP_BYTES = 50 * 1024 * 1024;
const MAX_BACKUP_PLAINTEXT_BYTES = 36 * 1024 * 1024;

function decodeBase64Exact(value, expectedLength, label = "备份字段") {
  if (typeof value !== "string" || value.length > 128 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new Error(`${label}编码无效。`);
  }
  const decoded = Buffer.from(value, "base64");
  if (decoded.toString("base64") !== value || (expectedLength !== undefined && decoded.length !== expectedLength)) {
    throw new Error(`${label}长度或编码无效。`);
  }
  return decoded;
}

function isValidIsoDate(value) {
  return typeof value === "string" && value.length <= 40 && /^\d{4}-\d{2}-\d{2}T/.test(value) && Number.isFinite(Date.parse(value));
}

function validateCategories(categories) {
  if (!Array.isArray(categories) || categories.length > MAX_BACKUP_CATEGORIES) throw new Error("备份分类列表无效。");
  const names = new Set();
  for (const c of categories) {
    if (!c || typeof c !== "object" || Array.isArray(c) || typeof c.name !== "string" || !c.name.trim() || c.name.trim() !== c.name || c.name.length > 40 ||
        names.has(c.name) || typeof c.builtin !== "boolean") {
      throw new Error("备份分类列表无效。");
    }
    names.add(c.name);
    // 图标和颜色只校验类型：无法识别的 id 在恢复时用默认值顶替，不因此拒绝整个备份。
    if ((c.icon !== undefined && typeof c.icon !== "string") || (c.color !== undefined && typeof c.color !== "string")) throw new Error("备份分类列表无效。");
  }
}

function validateBackupPayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload) || payload.format !== BACKUP_FORMAT || !SUPPORTED_VERSIONS.includes(payload.version) || !Array.isArray(payload.entries) || !isValidIsoDate(payload.exportedAt)) {
    throw new Error("备份格式不正确或版本不受支持。");
  }
  if (payload.entries.length > MAX_ENTRIES) throw new Error("备份记录数量超出允许范围。");
  // 第 2 版起必须带分类列表；第 1 版没有这个字段。
  if (payload.version >= 2) validateCategories(payload.categories);
  const ids = new Set();
  for (const entry of payload.entries) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry) || typeof entry.id !== "string" || !entry.id || entry.id.length > 128 || ids.has(entry.id)) {
      throw new Error("备份包含无效或重复的记录标识。");
    }
    ids.add(entry.id);
    for (const [key, max] of [["title",120],["username",250],["password",2000],["url",1000],["category",40],["notes",5000]]) {
      if (typeof entry[key] !== "string" || entry[key].length > max) throw new Error("备份记录字段无效：" + key);
    }
    if (!entry.title.trim() || !entry.password || typeof entry.favorite !== "boolean") throw new Error("备份中包含不完整的记录。");
    if (entry.tags !== undefined) {
      if (!Array.isArray(entry.tags) || entry.tags.length > 8 || entry.tags.some(t => typeof t !== "string" || !t.trim() || t.length > 40)) {
        throw new Error("备份记录标签无效。");
      }
    }
    if (entry.createdAt !== undefined && !isValidIsoDate(entry.createdAt)) throw new Error("备份记录创建时间无效。");
    if (entry.updatedAt !== undefined && !isValidIsoDate(entry.updatedAt)) throw new Error("备份记录更新时间无效。");
    // 1.3：可选的密码最后修改时间（ms 时间戳）；旧备份没有该字段照常有效。
    if (entry.passwordChangedAt !== undefined && !(Number.isSafeInteger(entry.passwordChangedAt) && entry.passwordChangedAt >= 0)) throw new Error("备份记录密码修改时间无效。");
    // 1.3.3：可选的两步验证码设置；旧备份没有该字段照常有效。恢复时原样入库，所以这里要求它已是规范写法。
    if (entry.totp !== undefined && !isCanonicalTotpConfig(entry.totp)) throw new Error("备份记录的验证码设置无效。");
  }
  return payload.entries;
}

function validateBackupEnvelope(envelope) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope) || envelope.format !== BACKUP_FORMAT || !SUPPORTED_VERSIONS.includes(envelope.version) ||
      !envelope.kdf || Object.keys(BACKUP_KDF).some(key => envelope.kdf[key] !== BACKUP_KDF[key])) {
    throw new Error("备份格式或加密参数不受支持。");
  }
  // 1.1.1：封套新增可选明文元数据（恢复前预览用），旧备份无这些字段仍可读。
  if (envelope.exportedAt !== undefined && !isValidIsoDate(envelope.exportedAt)) throw new Error("备份导出时间无效。");
  if (envelope.entryCount !== undefined && (!Number.isInteger(envelope.entryCount) || envelope.entryCount < 0 || envelope.entryCount > MAX_ENTRIES)) throw new Error("备份记录数量无效。");
  const salt = decodeBase64Exact(envelope.salt, 16, "Salt");
  const nonce = decodeBase64Exact(envelope.nonce, 12, "Nonce");
  const tag = decodeBase64Exact(envelope.tag, 16, "认证标签");
  if (typeof envelope.ciphertext !== "string" || !envelope.ciphertext || envelope.ciphertext.length > Math.ceil(MAX_BACKUP_BYTES * 4 / 3) + 4 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(envelope.ciphertext)) {
    throw new Error("备份密文无效或超出大小限制。");
  }
  const ciphertext = Buffer.from(envelope.ciphertext, "base64");
  if (ciphertext.toString("base64") !== envelope.ciphertext || ciphertext.length > MAX_BACKUP_BYTES) throw new Error("备份密文长度或编码无效。");
  return { salt, nonce, tag, ciphertext, version: envelope.version };
}

module.exports = { BACKUP_FORMAT, BACKUP_VERSION, SUPPORTED_VERSIONS, BACKUP_KDF, MAX_ENTRIES, MAX_BACKUP_CATEGORIES, MAX_BACKUP_BYTES, MAX_BACKUP_PLAINTEXT_BYTES, decodeBase64Exact, validateBackupPayload, validateBackupEnvelope };
