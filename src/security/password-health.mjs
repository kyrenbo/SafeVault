// 密码健康管理：纯函数模块，不依赖任何运行环境，可在渲染进程和测试中直接使用。

const DAY_MS = 86400000;
const STALE_DAYS = 180;
const SHORT_LENGTH = 12;
const MIN_ENTROPY = 50;
const MIN_DISTINCT = 4;

// 内置键盘序列（小写），命中即视为常见密码
const KEYBOARD_SEQUENCES = new Set([
  'qwertyuiop',
  'asdfghjkl',
  'zxcvbnm',
  '1qaz2wsx',
  '1q2w3e4r',
  'qazwsx',
  'qweasdzxc',
  'poiuytrewq',
  'lkjhgfdsa',
  'mnbvcxz',
  '1234567890',
  '0987654321',
  '0123456789',
]);

// 月份 01-12，日 01-31，年份 19xx / 20xx 或两位
const MM = '(0[1-9]|1[0-2])';
const DD = '(0[1-9]|[12][0-9]|3[01])';
const YYYY = '(19|20)[0-9]{2}';
const YY = '[0-9]{2}';
const DATE_PATTERNS = [
  new RegExp(`^${MM}${DD}${YYYY}$`),
  new RegExp(`^${YYYY}${MM}${DD}$`),
  new RegExp(`^${DD}${MM}${YYYY}$`),
  new RegExp(`^${YY}${MM}${DD}$`),
  new RegExp(`^${MM}${DD}${YY}$`),
  new RegExp(`^${DD}${MM}${YY}$`),
];

// 11 位手机号形态：1 开头，第二位 3-9
const PHONE_RE = /^1[3-9][0-9]{9}$/;

const RULE_DEFS = [
  {
    id: 'common',
    title: '常见或可猜测的密码',
    desc: '这个密码出现在常见密码表中，或是键盘序列、日期、手机号这类很容易被猜到的组合，建议换一个。',
    severity: 'high',
    weight: 30,
  },
  {
    id: 'short',
    title: '长度不足 12 位',
    desc: '密码越短越容易被暴力破解，建议至少使用 12 位。',
    severity: 'high',
    weight: 20,
  },
  {
    id: 'similar-username',
    title: '密码与用户名相同或互相包含',
    desc: '密码里含有用户名，或用户名里含有密码，别人很容易联想到，建议把两者分开。',
    severity: 'high',
    weight: 15,
  },
  {
    id: 'low-entropy',
    title: '字符组成过于单一',
    desc: '密码只用了很少的字符或单一类型，建议混合大小写、数字和符号。',
    severity: 'high',
    weight: 15,
  },
  {
    id: 'reused',
    title: '多条记录使用同一个密码',
    desc: '同一个密码用在了多条记录上，一处泄露会牵连其他账户，建议分别设置不同的密码。',
    severity: 'medium',
    weight: 10,
  },
  {
    id: 'stale',
    title: '超过 180 天未修改',
    desc: '这个密码已经超过 180 天没有换过，建议定期更新。',
    severity: 'low',
    weight: 10,
  },
];

/** 是否为 ASCII 可打印字符（0x21 到 0x7E） */
function isAsciiPrintableCodePoint(cp) {
  return cp >= 0x21 && cp <= 0x7e;
}

/** 按行解析常见密码表：trim、转小写，丢弃空行和非 ASCII 可打印字符的行 */
export function parsePasswordList(text) {
  const result = new Set();
  for (let rawLine of String(text).split(/\r?\n/)) {
    const line = rawLine.trim().toLowerCase();
    if (!line) continue;
    let ok = true;
    for (const ch of line) {
      if (!isAsciiPrintableCodePoint(ch.codePointAt(0))) {
        ok = false;
        break;
      }
    }
    if (ok) result.add(line);
  }
  return result;
}

function isDateLike(p) {
  const s = p.replace(/[-/.]/g, '');
  if (!/^[0-9]{6}$|^[0-9]{8}$/.test(s)) return false;
  return DATE_PATTERNS.some((re) => re.test(s));
}

/**
 * 对单个密码做与历史无关的检查
 * @returns {string[]} 命中的规则 id，取值范围：common、short、similar-username、low-entropy
 */
export function checkPassword(password, { commonPasswords, username = '' } = {}) {
  const hits = [];
  if (typeof password !== 'string' || password === '') return hits;

  const chars = Array.from(password);
  const p = password.toLowerCase();
  const length = chars.length;

  // common
  const common = commonPasswords instanceof Set ? commonPasswords : new Set(commonPasswords ?? []);
  let isCommon = common.has(p);
  if (!isCommon) {
    const lowerChars = Array.from(p);
    outer: for (let start = 0; start < lowerChars.length; start++) {
      for (let len = 8; len <= 12; len++) {
        if (start + len > lowerChars.length) break;
        if (common.has(lowerChars.slice(start, start + len).join(''))) {
          isCommon = true;
          break outer;
        }
      }
    }
  }
  if (!isCommon && isDateLike(p)) isCommon = true;
  if (!isCommon && PHONE_RE.test(p)) isCommon = true;
  if (!isCommon && KEYBOARD_SEQUENCES.has(p)) isCommon = true;
  if (isCommon) hits.push('common');

  // short
  if (length < SHORT_LENGTH) hits.push('short');

  // similar-username
  const u = String(username ?? '').toLowerCase();
  const uLen = Array.from(u).length;
  if (
    (uLen >= 3 && (p === u || p.includes(u))) ||
    (length >= 4 && u.includes(p))
  ) {
    hits.push('similar-username');
  }

  // low-entropy
  let lower = false;
  let upper = false;
  let digit = false;
  let other = false;
  const distinct = new Set(chars);
  for (const ch of chars) {
    if (ch >= 'a' && ch <= 'z') lower = true;
    else if (ch >= 'A' && ch <= 'Z') upper = true;
    else if (ch >= '0' && ch <= '9') digit = true;
    else other = true;
  }
  let pool = 0;
  if (lower) pool += 26;
  if (upper) pool += 26;
  if (digit) pool += 10;
  if (other) pool += 32;
  const entropy = length * Math.log2(pool);
  if (distinct.size < MIN_DISTINCT || entropy < MIN_ENTROPY) hits.push('low-entropy');

  return hits;
}

/**
 * 分析全部记录的密码健康情况
 * @returns {{ score: number, rules: object[], reusedGroups: { ids: string[] }[], perEntry: Record<string, string[]>, checkedAt: number, checkedCount: number, unknownAge: number }}
 */
export function analyze(entries, { commonPasswords, now = Date.now() } = {}) {
  const list = Array.isArray(entries) ? entries : [];
  const common = commonPasswords instanceof Set ? commonPasswords : new Set(commonPasswords ?? []);

  const hitsByRule = new Map(RULE_DEFS.map((r) => [r.id, []]));
  const perEntry = {};
  const reusedHits = hitsByRule.get('reused');
  const staleHits = hitsByRule.get('stale');

  // 密码 -> 使用它的记录 id 列表（仅在本次分析内临时存在，不输出）
  const groupsByPassword = new Map();
  let checkedCount = 0;
  let unknownAge = 0;

  for (const entry of list) {
    const id = entry?.id;
    const password = entry?.password;
    if (typeof password !== 'string' || password === '') continue;
    checkedCount++;

    const hits = checkPassword(password, { commonPasswords: common, username: entry.username });
    perEntry[id] = hits;
    for (const ruleId of hits) hitsByRule.get(ruleId).push(id);

    const changedAt = entry.passwordChangedAt;
    if (typeof changedAt === 'number' && Number.isFinite(changedAt)) {
      if (now - changedAt > STALE_DAYS * DAY_MS) {
        staleHits.push(id);
        hits.push('stale');
      }
    } else {
      unknownAge++;
    }

    if (!groupsByPassword.has(password)) groupsByPassword.set(password, []);
    groupsByPassword.get(password).push(id);
  }

  // 复用：只在本地变量中按密码分组，输出时仅保留 id
  const reusedGroups = [];
  const indexById = new Map();
  list.forEach((e, i) => indexById.set(e?.id, i));
  for (const ids of groupsByPassword.values()) {
    if (ids.length >= 2) {
      reusedGroups.push({ ids });
      for (const id of ids) {
        reusedHits.push(id);
        perEntry[id].push('reused');
      }
    }
  }
  reusedGroups.sort((a, b) => indexById.get(a.ids[0]) - indexById.get(b.ids[0]));
  reusedHits.sort((a, b) => indexById.get(a) - indexById.get(b));

  let totalLost = 0;
  const rules = RULE_DEFS.map((def) => {
    const hits = hitsByRule.get(def.id);
    const pointsLost = checkedCount === 0 ? 0 : (def.weight * hits.length) / checkedCount;
    totalLost += pointsLost;
    return { ...def, hits, pointsLost };
  });

  return {
    score: Math.max(0, Math.round(100 - totalLost)),
    rules,
    reusedGroups,
    perEntry,
    checkedAt: now,
    checkedCount,
    unknownAge,
  };
}
