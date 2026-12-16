import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parsePasswordList, checkPassword, analyze } from '../src/security/password-health.mjs';

const NOW = Date.UTC(2026, 11, 16);
const DAY = 86400000;
const STRONG = 'vJ9#kQ2!mL7$pZ4x';

// 注入的小字典（均为小写）
const COMMON = parsePasswordList('Password\n  QWERTY  \n123456\n\ntrustyou1\nabcdefghijklm\n包含中文\n');

const entry = (id, password, extra = {}) => ({
  id,
  title: id,
  username: '',
  password,
  url: '',
  category: '',
  notes: '',
  favorite: false,
  createdAt: 0,
  updatedAt: 0,
  ...extra,
});
const check = (password, username = '') => checkPassword(password, { commonPasswords: COMMON, username });
const run = (entries, options = {}) => analyze(entries, { commonPasswords: COMMON, now: NOW, ...options });
const ruleById = (result) => Object.fromEntries(result.rules.map((r) => [r.id, r]));

test('parsePasswordList：trim、转小写、丢弃空行与非 ASCII 可打印字符的行', () => {
  assert.deepEqual([...COMMON], ['password', 'qwerty', '123456', 'trustyou1', 'abcdefghijklm']);
  assert.deepEqual([...parsePasswordList('')], []);
});

test('parsePasswordList：解析真实的常见密码表', () => {
  const text = readFileSync(new URL('../src/data/common-passwords.txt', import.meta.url), 'utf8');
  const list = parsePasswordList(text);
  assert.ok(list.size >= 9000, `只解析到 ${list.size} 条`);
  for (const word of ['password', 'qwerty', 'iloveyou']) assert.ok(list.has(word), `缺少 ${word}`);
});

test('规则表：顺序、标题、严重度、权重固定，每条都有说明', () => {
  const { rules } = run([]);
  assert.deepEqual(
    rules.map((r) => [r.id, r.title, r.severity, r.weight]),
    [
      ['common', '常见或可猜测的密码', 'high', 30],
      ['short', '长度不足 12 位', 'high', 20],
      ['similar-username', '密码与用户名相同或互相包含', 'high', 15],
      ['low-entropy', '字符组成过于单一', 'high', 15],
      ['reused', '多条记录使用同一个密码', 'medium', 10],
      ['stale', '超过 180 天未修改', 'low', 10],
    ],
  );
  for (const r of rules) assert.ok(typeof r.desc === 'string' && r.desc.trim().length >= 8, `${r.id} 缺少说明`);
});

test('checkPassword：空密码返回空数组', () => {
  assert.deepEqual(check('', 'admin'), []);
});

test('common a：大小写混合的字典密码命中', () => {
  assert.ok(check('QwErTy').includes('common'));
  assert.ok(check('PASSWORD').includes('common'));
  assert.ok(!check('notindict!').includes('common'));
});

test('common b：8 到 12 位码点子串在字典里即命中', () => {
  assert.ok(check('trustyou123!').includes('common')); // 子串 trustyou1
  assert.ok(check('xTrUsTyOu1X').includes('common')); // 大小写不敏感
  assert.ok(!check('Abcdefghijklm!').includes('common')); // 字典里的 13 位整词只按整词匹配，不能作为子串命中
  assert.ok(!check('TrustYou').includes('common')); // 子串只有 8 位且不在字典里
});

test('common c：日期形态命中，非法月日不命中', () => {
  for (const p of ['1990-01-01', '01.02.2001', '2001/12/31', '01021990', '901231', '010203']) {
    assert.ok(check(p).includes('common'), p);
  }
  for (const p of ['1990-13-01', '1990-01-32', '1990-00-01', '1990-01-00']) {
    assert.ok(!check(p).includes('common'), p);
  }
});

test('common d：11 位手机号形态命中', () => {
  assert.ok(check('13812345678').includes('common'));
  assert.ok(!check('12345678901').includes('common')); // 第二位是 2
  assert.ok(!check('1381234567').includes('common')); // 只有 10 位
  assert.ok(!check('138123456789').includes('common')); // 12 位
});

test('common e：内置键盘序列命中', () => {
  for (const p of ['1qaz2wsx', '1Q2W3E4R', 'POIUYTREWQ', '0987654321', '0123456789', 'qweasdzxc', 'zxcvbnm']) {
    assert.ok(check(p).includes('common'), p);
  }
  assert.ok(!check('1qaz2wsx!').includes('common'));
});

test('checkPassword：不在字典里的强随机密码不命中任何规则', () => {
  assert.deepEqual(check(STRONG, 'alice'), []);
});

test('short：码点长度小于 12 命中，12 及以上不命中', () => {
  assert.deepEqual(check('Ab3!Gh6%'), ['short']);
  assert.deepEqual(check('Ab3!Gh6%Qw9$'), []);
  // 12 个码点，但 UTF-16 长度 23
  assert.ok(!check('𝐀'.repeat(11) + 'x').includes('short'));
});

test('similar-username：双向包含、大小写不敏感、两个长度门槛', () => {
  assert.ok(check('alice2022!x', 'alice').includes('similar-username')); // p 包含 u
  assert.ok(check('Alice2022!X', 'ALICE').includes('similar-username'));
  assert.ok(check('alice', 'alice@example.com').includes('similar-username')); // u 包含 p
  assert.ok(check('BigAlicePass', 'bigalicepass').includes('similar-username')); // 相同
  assert.ok(!check('alice2022!x', 'al').includes('similar-username')); // 用户名不足 3 位
  assert.ok(!check('abc', 'xabcx').includes('similar-username')); // 密码不足 4 位
  assert.ok(!check(STRONG, 'alice').includes('similar-username'));
});

test('low-entropy：单字符重复，以及字符数过少', () => {
  assert.deepEqual(check('a'.repeat(12)), ['low-entropy']);
  assert.ok(check('abcabcabcabcabc').includes('low-entropy')); // 15 位但只有 3 个不同字符
  assert.ok(check('zebrawords').includes('low-entropy')); // 10 位全小写，熵 47.0 < 50
  assert.ok(!check('zebracubwords').includes('low-entropy')); // 12 位全小写，熵 56.4
});

test('low-entropy：多字符类的短密码不命中', () => {
  assert.deepEqual(check('Passw0rd1!'), ['short']); // 10 位、熵 65.6
  assert.deepEqual(check('Ab3!Gh6%'), ['short']);
});

test('analyze：六条规则各自的命中与不命中，hits 按记录顺序', () => {
  const result = run([
    entry('strong', STRONG, { username: 'alice', passwordChangedAt: NOW - DAY }),
    entry('common', 'trustyou123!', { passwordChangedAt: NOW - DAY }),
    entry('short', 'Ab3!Gh6%', { passwordChangedAt: NOW - DAY }),
    entry('similar', 'alice1234567!', { username: 'alice', passwordChangedAt: NOW - DAY }),
    entry('low', 'abcabcabcabcabc', { passwordChangedAt: NOW - DAY }),
    entry('stale', 'Xk4!mQ9#pL2@vB5&', { passwordChangedAt: NOW - 181 * DAY }),
    entry('edge', 'Xk4!mQ9#pL2@vB6&', { passwordChangedAt: NOW - 180 * DAY }),
  ]);
  const r = ruleById(result);
  assert.deepEqual(r.common.hits, ['common']);
  assert.deepEqual(r.short.hits, ['short']);
  assert.deepEqual(r['similar-username'].hits, ['similar']);
  assert.deepEqual(r['low-entropy'].hits, ['low']);
  assert.deepEqual(r.reused.hits, []);
  assert.deepEqual(r.stale.hits, ['stale']);
  assert.deepEqual(result.reusedGroups, []);
  assert.deepEqual(result.perEntry, {
    strong: [],
    common: ['common'],
    short: ['short'],
    similar: ['similar-username'],
    low: ['low-entropy'],
    stale: ['stale'],
    edge: [],
  });
  assert.equal(result.checkedAt, NOW);
  assert.equal(result.checkedCount, 7);
  assert.equal(result.unknownAge, 0);
});

test('reused：只输出 2 条及以上的组，按首条记录顺序，输出不含密码', () => {
  const result = run([
    entry('a', 'Zz9#Unique!Pair'),
    entry('b', STRONG),
    entry('c', 'Zz9#Unique!Pair'),
    entry('d', 'Rr8&Two!Words'),
    entry('e', 'Rr8&Two!Words'),
    entry('d2', 'Rr8&Two!Words'),
    entry('f', 'Rr8&two!words'), // 大小写不同，严格相等才算同一密码
  ]);
  assert.deepEqual(result.reusedGroups, [{ ids: ['a', 'c'] }, { ids: ['d', 'e', 'd2'] }]);
  assert.deepEqual(ruleById(result).reused.hits, ['a', 'c', 'd', 'e', 'd2']);
  assert.deepEqual(result.perEntry.f, []);
  assert.deepEqual(result.perEntry.d, ['reused']);
  const json = JSON.stringify(result);
  for (const secret of ['Zz9#Unique!Pair', 'Rr8&Two!Words', 'zz9#unique!pair', 'rr8&two!words']) {
    assert.ok(!json.includes(secret), '输出泄露了密码');
  }
});

test('stale：没有 passwordChangedAt 不命中且计入 unknownAge', () => {
  const result = run([
    entry('fresh', STRONG, { passwordChangedAt: NOW - DAY }),
    entry('unknown', 'Xk4!mQ9#pL2@vB5&'),
    entry('unknown2', 'Xk4!mQ9#pL2@vB7&', { passwordChangedAt: undefined }),
    entry('empty', '', {}),
  ]);
  assert.equal(result.unknownAge, 2);
  assert.deepEqual(ruleById(result).stale.hits, []);
});

test('评分：4 条记录里 1 条 common、1 条 short、2 条 reused 得 83 分', () => {
  const result = run([
    entry('c', 'trustyou123!'),
    entry('s', 'Ab3!Gh6%'),
    entry('r1', STRONG),
    entry('r2', STRONG),
  ]);
  const r = ruleById(result);
  assert.equal(r.common.pointsLost, 7.5);
  assert.equal(r.short.pointsLost, 5);
  assert.equal(r.reused.pointsLost, 5);
  assert.equal(result.score, 83);
});

test('评分：四舍五入、下限 0、checkedCount 只算非空密码', () => {
  // 3 条里 1 条 short：20/3 = 6.67，100 - 6.67 = 93.33 -> 93
  const three = run([entry('a', STRONG), entry('b', STRONG + 'y'), entry('c', 'Ab3!Gh6%')]);
  assert.equal(three.score, 93);
  // 手算：两条全中 common 30 + short 20 + similar 15 + low-entropy 15 + reused 10 + stale 10 = 100 -> 0
  const zero = run([
    entry('a', '123456', { username: '123456', passwordChangedAt: NOW - 200 * DAY }),
    entry('b', '123456', { username: '123456', passwordChangedAt: NOW - 200 * DAY }),
  ]);
  assert.deepEqual(zero.rules.map((r) => r.pointsLost), [30, 20, 15, 15, 10, 10]);
  assert.equal(zero.score, 0);
  // 同样两条但不复用、不陈旧：扣 30 + 20 + 15 + 15 = 80，得 20
  const twenty = run([
    entry('a', 'qwerty', { username: 'qwerty' }),
    entry('b', '123456', { username: '123456' }),
  ]);
  assert.equal(twenty.score, 20);
  // 空密码不参与计分：1 条 short 的满分记录 + 3 条空密码，按 1/1 扣分得 80
  const sparse = run([entry('a', 'Ab3!Gh6%'), entry('b', ''), entry('c', ''), entry('d', '')]);
  assert.equal(sparse.checkedCount, 1);
  assert.equal(sparse.score, 80);
  assert.deepEqual(sparse.perEntry, { a: ['short'] });
});

test('空列表与全是空密码的列表：100 分，所有规则 0 命中', () => {
  for (const entries of [[], [entry('a', ''), entry('b', '')]]) {
    const result = run(entries);
    assert.equal(result.score, 100);
    assert.equal(result.checkedCount, 0);
    assert.equal(result.unknownAge, 0);
    assert.equal(result.checkedAt, NOW);
    assert.deepEqual(result.reusedGroups, []);
    assert.deepEqual(result.perEntry, {});
    assert.deepEqual(
      result.rules.map((r) => [r.hits.length, r.pointsLost]),
      [[0, 0], [0, 0], [0, 0], [0, 0], [0, 0], [0, 0]],
    );
  }
});

test('commonPasswords 接受任意可迭代的字符串，now 缺省为当前时间', () => {
  const result = analyze([entry('a', 'password')], { commonPasswords: ['password'] });
  assert.deepEqual(ruleById(result).common.hits, ['a']);
  assert.ok(Math.abs(Date.now() - result.checkedAt) < 5000);
});
