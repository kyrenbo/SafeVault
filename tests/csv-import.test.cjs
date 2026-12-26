// csv-import 纯函数层测试：RFC 4180 解析 / 画像识别 / 字段映射 / 去重决策 / 行数上限。
// 集成（真实 SQLite 事务写入）见 csv-import-db.test.cjs。
const test = require('node:test');
const assert = require('node:assert/strict');
const { parseCsv, detectProfile, mapRows, planImport, MAX_IMPORT_ROWS } = require('../electron/csv-import.cjs');

test('parseCsv 处理引号包裹的逗号、成对引号转义与引号内换行', () => {
  const rows = parseCsv('a,"b,c",d\n"e""f","g\nh",i\r\n');
  assert.deepEqual(rows, [['a', 'b,c', 'd'], ['e"f', 'g\nh', 'i']]);
});

test('parseCsv 去掉 UTF-8 BOM 与文件末尾的空行', () => {
  const rows = parseCsv('\uFEFFname,password\nx,1\n\n');
  assert.deepEqual(rows, [['name', 'password'], ['x', '1']]);
});

test('detectProfile 识别 Bitwarden / Chrome 表头，其余走通用', () => {
  assert.equal(detectProfile(['folder', 'favorite', 'type', 'name', 'notes', 'login_uri', 'login_username', 'login_password', 'login_totp']), 'bitwarden');
  assert.equal(detectProfile(['name', 'url', 'username', 'password']), 'chrome');
  assert.equal(detectProfile(['标题', '网址', '用户名', '密码']), 'generic');
});

test('mapRows Chrome 画像：四列映射，行号从 2 起算', () => {
  const rows = parseCsv('name,url,username,password,note\nGitHub,https://github.com,kyrenbo,pw1,主力\n微博,https://weibo.com,ren,pw2,');
  const { entries, skipped, warnings } = mapRows(rows[0], rows.slice(1));
  assert.equal(skipped.length, 0); assert.equal(warnings, 0);
  assert.deepEqual(entries[0], {
    title: 'GitHub', url: 'https://github.com', username: 'kyrenbo', password: 'pw1',
    notes: '主力', category: '', favorite: false,
  });
  // note 列不在 Chrome 四件套里，但通用别名应接住它
  assert.equal(entries[0].notes, '主力');
});

test('mapRows Bitwarden 画像：folder→分类、favorite、login_totp 走规范化，非登录行跳过', () => {
  const csv = [
    'folder,favorite,type,name,notes,login_uri,login_username,login_password,login_totp',
    '工作,true,login,GitHub,主力,https://github.com,kyrenbo,pw1,otpauth://totp/GitHub:kyrenbo?secret=JBSWY3DPEHPK3PXP&issuer=GitHub',
    '金融,false,card,银行卡,,,,',
    ',false,login,微博,,https://weibo.com,ren,pw2,不合法密钥',
  ].join('\n');
  const rows = parseCsv(csv);
  const { entries, skipped, warnings } = mapRows(rows[0], rows.slice(1));
  assert.equal(skipped.length, 1);
  assert.match(skipped[0].reason, /card/);
  assert.equal(warnings, 1);   // 坏验证码不拒行：按无验证码导入
  assert.equal(entries.length, 2);
  const github = entries[0];
  assert.equal(github.category, '工作');
  assert.equal(github.favorite, true);
  assert.ok(github.totp, 'otpauth 链接应解析成规范化配置');
  assert.equal(github.totp.algorithm, 'SHA1');
  assert.equal(entries[1].category, '');
  assert.equal(entries[1].totp, undefined);
});

test('mapRows 通用别名：中文表头也能映射', () => {
  const rows = parseCsv('标题,网址,用户名,密码,备注\n知乎,https://zhihu.com,ren,pw3,回答存档');
  const { entries, skipped } = mapRows(rows[0], rows.slice(1));
  assert.equal(skipped.length, 0);
  assert.deepEqual(entries[0], {
    title: '知乎', url: 'https://zhihu.com', username: 'ren', password: 'pw3',
    notes: '回答存档', category: '', favorite: false,
  });
});

test('mapRows 名称或密码为空的行跳过并给出行号', () => {
  const rows = parseCsv('name,url,username,password\n,https://x.com,u,pw\n微博,https://weibo.com,ren,');
  const { entries, skipped } = mapRows(rows[0], rows.slice(1));
  assert.equal(entries.length, 0);
  assert.deepEqual(skipped.map(s => [s.line, s.reason]), [[2, '名称为空'], [3, '密码为空']]);
});

test('planImport 与现有记录三元组一致的行跳过，文件内重复只导一条', () => {
  const existing = [{ title: 'GitHub', username: 'kyrenbo', password: 'pw1' }];
  const mapped = [
    { title: 'GitHub', username: 'kyrenbo', password: 'pw1' },          // 与现有重复
    { title: 'GitHub', username: 'kyrenbo', password: 'pw1' },          // 文件内彼此重复
    { title: 'GitHub', username: 'kyrenbo', password: 'pw2' },          // 密码不同 → 不算重复
    { title: '微博', username: 'ren', password: 'pw2' },
  ];
  const { toImport, duplicateCount } = planImport(existing, mapped);
  assert.equal(duplicateCount, 2);
  assert.equal(toImport.length, 2);
});

test('行数超上限在上层报错——这里只验证常量契约（解析 5001 行数据）', () => {
  const header = 'name,url,username,password';
  const body = Array.from({ length: MAX_IMPORT_ROWS + 1 }, (_, i) => `site-${i},https://x.com,u,pw`).join('\n');
  const rows = parseCsv(`${header}\n${body}`);
  assert.equal(rows.length - 1, MAX_IMPORT_ROWS + 1);
});
