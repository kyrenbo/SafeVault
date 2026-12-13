#!/usr/bin/env node
// SafeVault Electron 端到端测试（需 Node 22+，使用内置 WebSocket）。
//
// 覆盖：启动（隔离数据目录）→ 创建保险箱 → 数据库加密落盘检查 → 锁定 →
// 错误口令拒绝 → 正确口令解锁 → 新增记录 → 记录行语义结构（Epic E1）→
// 详情面板密码显隐（Epic E2）→ 锁定后敏感状态清空 → typography token 生效。
//
// 不覆盖（仍需人工实测，见 SECURITY_TEST_PLAN.md）：5 分钟自动锁定、系统休眠锁定、
// 剪贴板 30 秒条件清理、原生保存/打开对话框的备份恢复流程。

const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

if (typeof WebSocket !== 'function') {
  console.error(`test:e2e 需要 Node.js 22+（内置 WebSocket），当前 ${process.version}`);
  process.exit(1);
}

const ROOT = path.join(__dirname, '..');
const MASTER = 'E2eMasterPass123!';
const SECRET = 'E2eSecret!456';

let passed = 0, failed = 0;
const ok = (name) => { passed++; console.log(`ok ${passed} - ${name}`); };
const fail = (name, detail) => { failed++; console.log(`not ok ${failed} - ${name}\n  ${detail}`); };
const assert = (cond, name, detail = '断言失败') => { cond ? ok(name) : fail(name, String(detail)); };

const sleep = ms => new Promise(r => setTimeout(r, ms));

async function main() {
  const electronPath = require('electron'); // npm 包导出可执行文件路径
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'safevault-e2e-'));
  const backupDir = path.join(dataDir, 'backups');
  fs.mkdirSync(backupDir, { recursive: true });
  const child = spawn(electronPath, ['.', '--remote-debugging-port=0'], {
    cwd: ROOT,
    env: (() => { const e = { ...process.env, SAFEVAULT_DATA_DIR: dataDir, SAFEVAULT_TEST_DIALOG_DIR: backupDir }; delete e.ELECTRON_RUN_AS_NODE; return e; })(),
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const killApp = () => {
    if (child.exitCode !== null) return;
    if (process.platform === 'win32') spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F']);
    else child.kill('SIGTERM');
  };
  process.on('exit', killApp);

  try {
    // --- 等待 CDP 端口（--remote-debugging-port=0 自动分配） ---
    const port = await new Promise((resolve, reject) => {
      let buf = '';
      const onData = d => {
        buf += d.toString();
        const m = buf.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)/);
        if (m) { resolve(+m[1]); }
      };
      child.stdout.on('data', onData);
      child.stderr.on('data', onData);
      child.on('exit', code => reject(new Error(`Electron 提前退出（code=${code}）`)));
      setTimeout(() => reject(new Error('等待 CDP 端口超时')), 30000);
    });

    const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    const page = list.find(t => t.type === 'page');
    if (!page) throw new Error('未找到页面 target');

    const ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('CDP WebSocket 连接失败')); });
    let msgId = 0; const pending = new Map();
    ws.onmessage = ev => { const m = JSON.parse(ev.data); if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); } };
    const call = (method, params = {}) => Promise.race([
      new Promise(res => { const i = ++msgId; pending.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); }),
      new Promise((_, rej) => setTimeout(() => rej(new Error(`CDP 调用超时：${method}`)), 20000)),
    ]);
    const ev = async expression => {
      const r = (await call('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true })).result.result;
      if (r.type === 'object' && r.subtype === 'error') throw new Error('页面错误: ' + r.description);
      return r.value;
    };
    const waitFor = async (expr, timeout, label) => {
      const t0 = Date.now();
      for (;;) {
        if (await ev(`!!(${expr})`)) return true;
        if (Date.now() - t0 > timeout) throw new Error('timeout: ' + (label || expr));
        await sleep(250);
      }
    };
    // --- 1. 创建保险箱 ---
    // 注意：__set 必须等初始文档加载完成后再注入，否则会被后续导航重置（真实页面加载会换 window）。
    await waitFor(`document.querySelector('.auth-form')`, 20000, 'auth 表单');
    await ev(`window.__set = (el, v) => { const proto = el.tagName === 'TEXTAREA' ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype; Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })); }; 'ok'`);
    const nInputs = await ev(`(() => { const i = document.querySelectorAll('.auth-form input[type=password]'); window.__set(i[0], ${JSON.stringify(MASTER)}); window.__set(i[1], ${JSON.stringify(MASTER)}); return i.length; })()`);
    assert(nInputs === 2, '创建页出现主密码与确认输入框');
    await ev(`document.querySelector('.auth-form button.primary').click(); 'ok'`);
    await waitFor(`document.querySelector('.app-shell')`, 30000, '创建后进入主界面');
    ok('创建保险箱并解锁');

    // --- 2. 数据库加密落盘 ---
    await sleep(600); // WAL 落盘
    const dbPath = path.join(dataDir, 'safevault.sqlite');
    assert(fs.existsSync(dbPath), 'SQLite 数据库已创建（SAFEVAULT_DATA_DIR 生效）', dbPath);
    const files = fs.readdirSync(dataDir).filter(f => f.startsWith('safevault.sqlite'));
    let plaintextLeak = null;
    for (const f of files) {
      const raw = fs.readFileSync(path.join(dataDir, f), 'latin1');
      if (raw.includes(SECRET)) plaintextLeak = `${f} 含记录密码明文`;
      if (raw.includes(MASTER)) plaintextLeak = `${f} 含主密码明文`;
    }
    assert(plaintextLeak === null, '数据库文件不含主密码/记录密码明文', plaintextLeak || 'clean');

    // --- 3. 锁定 ---
    await ev(`document.querySelector('.sidebar-bottom .nav-item').click(); 'ok'`);
    await waitFor(`document.querySelector('.auth-wrap')`, 5000, '锁定回认证页');
    ok('手动锁定返回认证页');

    // --- 4. 错误口令 ---
    await ev(`window.__set(document.querySelector('.auth-form input[type=password]'), 'WrongPassword999!')`);
    await ev(`document.querySelector('.auth-form button.primary').click(); 'ok'`);
    await waitFor(`document.querySelector('.auth-form .error')`, 15000, '错误口令提示');
    const errMsg = await ev(`document.querySelector('.auth-form .error').textContent`);
    assert(errMsg.includes('主密码不正确'), '错误口令被拒绝且提示明确', errMsg);

    // --- 5. 正确口令解锁 ---
    await ev(`(() => { const i = document.querySelector('.auth-form input[type=password]'); window.__set(i, ${JSON.stringify(MASTER)}); return 'ok'; })()`);
    await ev(`document.querySelector('.auth-form button.primary').click(); 'ok'`);
    await waitFor(`document.querySelector('.app-shell')`, 30000, '正确口令解锁');
    ok('正确口令解锁');

    // --- 6. 新增记录 + 行结构（E1） ---
    await ev(`document.querySelector('.page-heading button.primary').click(); 'ok'`);
    await waitFor(`document.querySelector('.entry-form')`, 5000, '添加表单');
    await ev(`(() => { const f = document.querySelector('.entry-form'); const q = s => f.querySelector(s); window.__set(q('input[placeholder="例如：Google"]'), 'E2E 测试站点'); window.__set(q('input[placeholder="https://example.com"]'), 'https://e2e.example.com'); window.__set(q('input[placeholder="登录账号"]'), 'e2e@example.com'); window.__set(q('.password-input input'), ${JSON.stringify(SECRET)}); return 'ok'; })()`);
    await ev(`document.querySelector('.entry-form button.primary').click(); 'ok'`);
    await waitFor(`document.querySelector('.entry-row')`, 8000, '记录行出现');
    const structure = await ev(`(() => { const row = document.querySelector('.entry-row'); return { hasRole: row.hasAttribute('role'), hasTabIndex: row.hasAttribute('tabindex'), mainButton: !!row.querySelector(':scope > button.entry-main'), directButtons: row.querySelectorAll(':scope > button').length, actionsButtons: row.querySelectorAll(':scope > .entry-actions button').length, navCount: document.querySelector('.nav-item .nav-count')?.textContent }; })()`);
    assert(!structure.hasRole && !structure.hasTabIndex, '记录行不再是伪按钮容器（无 role/tabIndex）');
    assert(structure.mainButton, '选择区是独立 button.entry-main');
    assert(structure.directButtons === 2 && structure.actionsButtons === 3, '操作按钮独立于选择区（2 直接按钮 + 3 操作按钮）', JSON.stringify(structure));
    assert(structure.navCount === '1', '侧栏记录计数更新为 1', structure.navCount);

    // --- 7. 详情面板显隐（E2） ---
    await ev(`document.querySelector('.entry-row > button.entry-main').click(); 'ok'`);
    await waitFor(`document.querySelector('.detail-panel')`, 5000, '详情面板');
    const masked = await ev(`document.querySelector('.detail-panel .secret').textContent`);
    assert(!masked.includes(SECRET), '密码默认遮罩', masked);
    await ev(`document.querySelector('.detail-panel .detail-field button[title="显示密码"]').click(); 'ok'`);
    const revealed = await ev(`document.querySelector('.detail-panel .secret').textContent`);
    assert(revealed === SECRET, '点击后显示明文密码', revealed);
    const eyeToggles = await ev(`!!document.querySelector('.detail-panel .detail-field button[title="隐藏密码"]')`);
    assert(eyeToggles, '显隐按钮状态随密码可见性切换');

    // --- 8. 自定义分类与标签（1.1） ---
    await ev(`[...document.querySelectorAll('.nav-item')].find(b=>b.textContent.includes('分类管理')).click(); 'ok'`);
    await sleep(400);
    await ev(`window.__set(document.querySelector('.category-create input'), '测试分类'); 'ok'`);
    await ev(`document.querySelector('.category-create button.primary').click(); 'ok'`);
    await waitFor(`[...document.querySelectorAll('.category-card .category-info b')].some(b=>b.textContent.includes('测试分类'))`, 5000, '新分类卡片出现');
    assert(await ev(`[...document.querySelectorAll('.category-card')].find(c=>c.textContent.includes('测试分类')).querySelector('.category-builtin') === null`), '新分类是自定义（非内置）');
    await ev(`[...document.querySelectorAll('.nav-item')].find(b=>b.textContent.includes('密码库')).click(); 'ok'`);
    await sleep(400);
    await ev(`document.querySelector('.page-heading button.primary').click(); 'ok'`);
    await waitFor(`document.querySelector('.entry-form')`, 5000, '添加表单');
    await ev(`(() => { const f = document.querySelector('.entry-form'); const sel = f.querySelector('select'); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(sel, '测试分类'); sel.dispatchEvent(new Event('change', { bubbles: true })); window.__set(f.querySelector('input[placeholder="例如：Google"]'), 'E2E 标签记录'); window.__set(f.querySelector('input[placeholder="登录账号"]'), 'tag-user'); window.__set(f.querySelector('.password-input input'), 'TagTest#99x'); const ti = f.querySelector('.tag-editor input'); window.__set(ti, 'e2e'); ti.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); return 'ok'; })()`);
    await ev(`document.querySelector('.entry-form button.primary').click(); 'ok'`);
    await waitFor(`document.querySelector('.tag-row')`, 8000, '标签筛选行出现');
    assert(await ev(`[...document.querySelectorAll('.tag-row .tag-chip')].some(b=>b.textContent.includes('e2e'))`), '标签 chip 出现在密码库');
    await ev(`[...document.querySelectorAll('.tag-row .tag-chip')].find(b=>b.textContent.includes('e2e')).click(); 'ok'`);
    await sleep(300);
    const tagFiltered = await ev(`document.querySelector('.section-head span').textContent`);
    assert(tagFiltered === '1 条记录', '按标签筛选只剩 1 条', tagFiltered);
    await ev(`document.querySelector('.entry-row > button.entry-main').click(); 'ok'`);
    await waitFor(`document.querySelector('.detail-panel .detail-tags')`, 5000, '详情面板标签');
    assert((await ev(`document.querySelector('.detail-panel .detail-tags').textContent`)).includes('e2e'), '详情面板显示标签');
    await ev(`[...document.querySelectorAll('.tag-row .tag-chip')].find(b=>b.textContent.includes('e2e')).click(); 'ok'`);
    await sleep(300);
    await ev(`[...document.querySelectorAll('.nav-item')].find(b=>b.textContent.includes('分类管理')).click(); 'ok'`);
    await sleep(400);
    await ev(`[...document.querySelectorAll('.category-card')].find(c=>c.textContent.includes('测试分类')).querySelector('[title="删除分类"]').click(); 'ok'`);
    await waitFor(`document.querySelector('.modal-backdrop')`, 5000, '删除分类对话框');
    await ev(`document.querySelector('.modal .modal-actions .secondary.danger').click(); 'ok'`);
    await sleep(800);
    await ev(`[...document.querySelectorAll('.nav-item')].find(b=>b.textContent.includes('密码库')).click(); 'ok'`);
    await sleep(400);
    const migratedCat = await ev(`[...document.querySelectorAll('.entry-row')].find(r=>r.textContent.includes('E2E 标签记录')).querySelector('.category-tag').textContent`);
    assert(migratedCat === '其他', '删除分类后记录迁移到「其他」', migratedCat);

    // --- 9. 备份导出 / 预览 / 错误口令 / 恢复全链路（SAFEVAULT_TEST_DIALOG_DIR 替代原生对话框） ---
    await ev(`[...document.querySelectorAll('.nav-item')].find(b=>b.textContent.includes('设置')).click(); 'ok'`);
    await sleep(400);
    await ev(`window.__set(document.querySelector('.backup-card input[placeholder="设置独立的备份口令"]'), 'BackupPass!2026'); 'ok'`);
    await ev(`[...document.querySelectorAll('.backup-actions button')].find(b=>b.textContent.includes('导出加密备份')).click(); 'ok'`);
    await waitFor(`[...document.querySelectorAll('.toast')].some(t=>t.textContent.includes('已导出'))`, 20000, '导出成功提示');
    const backupFile = path.join(backupDir, 'test-export.svbackup');
    assert(fs.existsSync(backupFile), '备份文件已写入测试目录');
    const backupEnv = JSON.parse(fs.readFileSync(backupFile, 'utf8'));
    assert(backupEnv.format === 'SAFEVAULT_BACKUP' && backupEnv.entryCount === 2 && /^\d{4}-/.test(backupEnv.exportedAt), '封套含格式/记录数/导出时间元数据', JSON.stringify({ f: backupEnv.format, n: backupEnv.entryCount }));
    assert(!fs.readFileSync(backupFile, 'utf8').includes('BackupPass!2026'), '备份口令不出现在文件中');
    await ev(`[...document.querySelectorAll('.backup-actions button')].find(b=>b.textContent.includes('预览备份信息')).click(); 'ok'`);
    await waitFor(`document.querySelector('.backup-inspect')`, 8000, '备份预览信息块');
    const inspectText = await ev(`document.querySelector('.backup-inspect').textContent`);
    assert(inspectText.includes('SAFEVAULT_BACKUP') && inspectText.includes('2'), '预览显示格式与记录数（未解密）', inspectText);
    await ev(`window.confirm = () => true; 'ok'`);
    await ev(`window.__set(document.querySelector('.backup-card input[placeholder="输入创建备份时使用的口令"]'), 'WrongPass!2026'); 'ok'`);
    await ev(`[...document.querySelectorAll('.backup-card button')].find(b=>b.textContent.includes('选择备份文件并恢复')).click(); 'ok'`);
    await waitFor(`document.querySelector('.backup-card .error')`, 20000, '错误口令错误提示');
    const restoreErr = await ev(`document.querySelector('.backup-card .error').textContent`);
    assert(restoreErr.includes('备份口令错误'), '错误恢复口令被明确拒绝', restoreErr);
    await ev(`window.__set(document.querySelector('.backup-card input[placeholder="输入创建备份时使用的口令"]'), 'BackupPass!2026'); 'ok'`);
    await ev(`[...document.querySelectorAll('.backup-card button')].find(b=>b.textContent.includes('选择备份文件并恢复')).click(); 'ok'`);
    await waitFor(`[...document.querySelectorAll('.toast')].some(t=>t.textContent.includes('恢复成功'))`, 20000, '恢复成功提示');
    // --- 10. 桌面行为设置（1.2.0） ---
    await ev(`[...document.querySelectorAll('.nav-item')].find(b=>b.textContent.includes('设置')).click(); 'ok'`);
    await waitFor(`document.querySelector('.backup-card .ui-select')`, 5000, '桌面行为卡');
    const ver = await ev(`document.querySelector('.ui-meta span').textContent`);
    assert(ver.includes('版本 1.2.0'), '设置页显示应用版本', ver);
    const lockBefore = await ev(`window.safeVault.uiSettings().then(s=>s.autoLockMinutes)`);
    await ev(`document.querySelectorAll('.backup-card .ui-select')[0].value = '15'; document.querySelectorAll('.backup-card .ui-select')[0].dispatchEvent(new Event('change', { bubbles: true })); 'ok'`);
    await sleep(400);
    const lockAfter = await ev(`window.safeVault.uiSettings().then(s=>s.autoLockMinutes)`);
    assert(lockAfter === 15 && lockBefore === 5, '自动锁定时长改为 15 分钟并持久化', `before=${lockBefore} after=${lockAfter}`);
    // 托盘/全局快捷键为主进程对象，无法从渲染层断言，见 SECURITY_TEST_PLAN 实机清单。

    await waitFor(`document.querySelector('.backup-history')`, 5000, '导出历史列表');
    await ev(`[...document.querySelectorAll('.nav-item')].find(b=>b.textContent.includes('密码库')).click(); 'ok'`);
    await sleep(400);
    await waitFor(`document.querySelector('.entry-row')`, 5000, '恢复后记录列表还原');

    // --- 8. typography token 生效（全局字体放大；须在锁定前，认证页无 .page-heading） ---
    const fonts = await ev(`({ h1: getComputedStyle(document.querySelector('.page-heading h1')).fontSize, primary: getComputedStyle(document.querySelector('.page-heading button.primary')).fontSize, rowTitle: getComputedStyle(document.querySelector('.entry-info b')).fontSize })`);
    assert(fonts.h1 === '26px', '页面标题使用 --font-3xl（26px）', fonts.h1);
    assert(fonts.primary === '13px', '主按钮使用 --font-sm（13px）', fonts.primary);
    assert(fonts.rowTitle === '13px', '记录标题使用 --font-sm（13px）', fonts.rowTitle);

    // --- 9. 主题切换（顶栏按钮：明亮 → 暗色 → 明亮） ---
    await ev(`document.querySelector('.top-actions button.avatar').click(); 'ok'`);
    await sleep(300);
    const themeDark = await ev(`document.documentElement.dataset.theme`);
    assert(themeDark === 'dark', '顶栏一键切换到暗色主题', String(themeDark));
    const darkBg = await ev(`getComputedStyle(document.body).backgroundColor`);
    assert(darkBg === 'rgb(15, 21, 18)', '暗色主题背景色生效', darkBg);
    assert(await ev(`localStorage.getItem('safevault.theme')`) === 'dark', '主题选择写入 localStorage 持久化');
    await ev(`document.querySelector('.top-actions button.avatar').click(); 'ok'`);
    await sleep(300);
    assert(await ev(`document.documentElement.dataset.theme`) === 'light', '再次点击切回明亮主题');

    // --- 9. 锁定后敏感状态清空 ---
    await ev(`document.querySelector('.sidebar-bottom .nav-item').click(); 'ok'`);
    await waitFor(`document.querySelector('.auth-wrap')`, 5000, '再次锁定');
    const afterLock = await ev(`({ rows: document.querySelectorAll('.entry-row').length, secrets: [...document.querySelectorAll('.secret')].map(s => s.textContent) })`);
    assert(afterLock.rows === 0 && afterLock.secrets.length === 0, '锁定后记录与密码明文全部清空', JSON.stringify(afterLock));

    ws.close();
  } finally {
    killApp();
    await sleep(800);
    try { fs.rmSync(dataDir, { recursive: true, force: true }); } catch (_) { /* 临时目录清理失败不影响结果 */ }
  }

  console.log(`\n# tests ${passed + failed} · pass ${passed} · fail ${failed}`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch(err => {
  console.error(`\n# e2e 异常终止：${err.message}`);
  process.exit(1);
});
