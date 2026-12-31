#!/usr/bin/env node
// SafeVault Electron 端到端测试（需 Node 22+，使用内置 WebSocket）。
//
// 覆盖：启动（隔离数据目录）→ 创建保险箱 → 数据库加密落盘检查 → 锁定 →
// 错误口令拒绝 → 正确口令解锁 → 新增记录 → 记录行语义结构（Epic E1）→
// 详情面板密码显隐（Epic E2）→ 锁定后敏感状态清空 → typography token 生效 →
// 分类/标签 → 备份全链路 → 桌面行为设置 → 密码健康检查（评分、规则清单、跳转、生成器修复）→
// 分类外观与排序（默认外观、外观面板、真实鼠标拖拽、方向键、明暗两套主题的对比度）→
// 修改主密码（对话框校验、改后新旧密码是否生效、锁定时清空）与备份携带分类列表（第 2 版、预览、恢复合并）→
// 两步验证码（链接解析、与参照实现对照、复制、锁定清理、搜索、编辑、备份往返）→ 旧记录的密码修改时间显示“未知”。
//
// 设 E2E_SHOTS=<目录> 可在关键步骤额外保存截图（PNG）。
//
// 在 Windows 上会读写系统剪贴板（复制验证码，锁定时清空，30 秒后自动清空），运行期间原有的剪贴板内容会被覆盖。
//
// 不覆盖（仍需人工实测，见 SECURITY_TEST_PLAN.md）：5 分钟自动锁定、系统休眠锁定、
// 原生保存/打开对话框的备份恢复流程。

const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

if (typeof WebSocket !== 'function') {
  console.error(`test:e2e 需要 Node.js 22+（内置 WebSocket），当前 ${process.version}`);
  process.exit(1);
}

const ROOT = path.join(__dirname, '..');
const MASTER = 'E2eMasterPass123!';
const SECRET = 'E2eSecret!456';
const PKG_VERSION = require('../package.json').version;
// 可选截图目录：设置后会在关键步骤存 PNG，并关掉窗口遮挡检测（见 shot）。
const SHOTS = process.env.E2E_SHOTS ? path.resolve(process.env.E2E_SHOTS) : null;
if (SHOTS) fs.mkdirSync(SHOTS, { recursive: true });

let passed = 0, failed = 0;
const ok = (name) => { passed++; console.log(`ok ${passed} - ${name}`); };
const fail = (name, detail) => { failed++; console.log(`not ok ${failed} - ${name}\n  ${detail}`); };
const assert = (cond, name, detail = '断言失败') => { cond ? ok(name) : fail(name, String(detail)); };

const sleep = ms => new Promise(r => setTimeout(r, ms));

async function main() {
  // 默认测开发目录（electron .）；设 E2E_EXE=<打包后的 SafeVault.exe> 可对安装包产物跑同一套流程。
  const exe = process.env.E2E_EXE ? path.resolve(process.env.E2E_EXE) : require('electron');
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'safevault-e2e-'));
  const backupDir = path.join(dataDir, 'backups');
  fs.mkdirSync(backupDir, { recursive: true });
  const child = spawn(exe, [...(process.env.E2E_EXE ? [] : ['.']), '--remote-debugging-port=0', ...(SHOTS ? ['--disable-features=CalculateNativeWinOcclusion'] : [])], {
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
    ]).then(m => { if (m.error) throw new Error(`CDP 返回错误（${method}）：${m.error.message}`); return m; });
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
    // 截图：窗口被其他程序完全遮挡时 Chromium 会停止出帧，截图模式因此关掉遮挡检测。
    const shot = async name => {
      if (!SHOTS) return;
      const r = await call('Page.captureScreenshot', { format: 'png' });
      if (!r.result || !r.result.data) throw new Error('截图失败：' + name);
      fs.writeFileSync(path.join(SHOTS, `${name}.png`), Buffer.from(r.result.data, 'base64'));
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
    // --- 9.5 CSV 导入全链路（SAFEVAULT_TEST_DIALOG_DIR 里放 test-import.csv；追加不覆盖） ---
    fs.writeFileSync(path.join(backupDir, 'test-import.csv'),
      ['name,url,username,password', 'E2E 导入站,https://import.example.com,u1,csv-pw-1',
       'GitHub,https://github.com,u1,csv-pw-1'].join('\n'));
    await ev(`[...document.querySelectorAll('.nav-item')].find(b=>b.textContent.includes('密码库')).click(); 'ok'`);
    await sleep(400);
    const rowsBefore = await ev(`window.safeVault.list().then(l=>l.length)`);
    await ev(`[...document.querySelectorAll('.heading-actions button')].find(b=>b.textContent.includes('导入 CSV')).click(); 'ok'`);
    await waitFor(`document.querySelector('.csv-summary')`, 8000, 'CSV 预览摘要');
    const summary = await ev(`document.querySelector('.csv-summary').textContent`);
    assert(summary.includes('Chrome / Edge 导出'), '预览显示识别出的画像', summary);
    const willImport = await ev(`document.querySelector('.csv-summary').textContent.match(/将导入(\\d+)/)?.[1]`);
    assert(Number(willImport) === 2, '预览显示将导入 2 条', String(willImport));
    await ev(`[...document.querySelectorAll('.modal button')].find(b=>b.textContent.includes('确认导入')).click(); 'ok'`);
    await waitFor(`[...document.querySelectorAll('.toast')].some(t=>t.textContent.includes('导入完成'))`, 20000, '导入完成提示');
    const rowsAfter = await ev(`window.safeVault.list().then(l=>l.length)`);
    assert(rowsAfter === rowsBefore + 2, '导入新增 2 条记录', `${rowsBefore} -> ${rowsAfter}`);
    // 二次导入同一文件：全部按重复跳过（将导入 0），确认取消不写库
    await ev(`[...document.querySelectorAll('.heading-actions button')].find(b=>b.textContent.includes('导入 CSV')).click(); 'ok'`);
    await waitFor(`document.querySelector('.csv-summary')`, 8000, '二次导入预览');
    const againWill = await ev(`document.querySelector('.csv-summary').textContent.match(/将导入(\\d+)/)?.[1]`);
    assert(Number(againWill) === 0, '重复行全部被跳过', String(againWill));
    await ev(`[...document.querySelectorAll('.modal button')].find(b=>b.textContent.includes('取消')).click(); 'ok'`);
    await sleep(300);
    const rowsAfterCancel = await ev(`window.safeVault.list().then(l=>l.length)`);
    assert(rowsAfterCancel === rowsAfter, '取消导入不写库');
    // 清理导入的两条记录：本段必须条数中性——后面的分段（修改主密码的备份记录数等）断言基于导入前的条目数。
    // 必须走界面删除按钮（与真实用户同一入口）：直接调 IPC 删库不刷新界面进程的 entries state，
    // 后面的健康检查会按旧 state 算分（本轮实测踩过：库已删干净、评分却还是导入后的 73 分）
    await ev(`window.confirm = () => true; 'ok'`);
    await ev(`(async()=>{for(;;){const b=[...document.querySelectorAll('.entry-row button[title="删除"]')].find(b=>{const r=b.closest('.entry-row');return r&&(r.textContent.includes('E2E 导入站')||(r.textContent.includes('GitHub')&&r.textContent.includes('u1')))});if(!b)break;b.click();await new Promise(res=>setTimeout(res,350));}return 'ok'})()`);
    await sleep(400);
    const rowsRestored = await ev(`window.safeVault.list().then(l=>l.length)`);
    assert(rowsRestored === rowsBefore, '导入的测试记录已清理，条目数还原', `${rowsBefore} -> ${rowsRestored}`);
    // --- 10. 桌面行为设置（1.2.0） ---
    await ev(`[...document.querySelectorAll('.nav-item')].find(b=>b.textContent.includes('设置')).click(); 'ok'`);
    await waitFor(`document.querySelector('.backup-card .ui-select')`, 5000, '桌面行为卡');
    const ver = await ev(`document.querySelector('.ui-meta span').textContent`);
    assert(ver.includes(`版本 ${PKG_VERSION}`), '设置页显示的版本与 package.json 一致', ver);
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

    // --- 11. 密码健康检查（1.3.0）：评分、规则清单、跳转定位、生成器修复、密码修改时间 ---
    const nav = label => `[...document.querySelectorAll('.nav-item')].find(b=>b.textContent.includes(${JSON.stringify(label)})).click(); 'ok'`;
    const fieldText = (scope, label) => `[...document.querySelectorAll(${JSON.stringify(scope + ' .detail-field')})].find(d => d.querySelector('small').textContent === ${JSON.stringify(label)}).querySelector('b').textContent`;
    const ruleByTitle = keyword => `[...document.querySelectorAll('.rule')].find(e => e.querySelector('.rule-head b').textContent.includes(${JSON.stringify(keyword)}))`;
    await ev(nav('安全检查'));
    await waitFor(`document.querySelector('.health-score')`, 5000, '安全检查页');
    // 此时共 2 条记录：「E2E 标签记录」的密码只有 11 位，长度规则扣 20×1/2=10 分。
    const score0 = await ev(`document.querySelector('.health-score strong').textContent`);
    assert(score0 === '90', '评分由规则扣分得出（2 条记录中 1 条长度不足 → 90）', score0);
    const summary0 = await ev(`document.querySelector('.health-score p').textContent`);
    assert(summary0.includes('1 条记录有待处理项'), '评分卡说明有待处理的记录数', summary0);
    const ruleView = await ev(`(() => { const x = ${ruleByTitle('长度不足')}; return { rules: document.querySelectorAll('.rule').length, sideBySide: document.querySelector('.rule-list').getBoundingClientRect().left >= document.querySelector('.health-score').getBoundingClientRect().right - 1, count: x.querySelector('.rule-count').textContent, points: x.querySelector('.rule-points').textContent, chips: [...x.querySelectorAll('.tag-chip.jump')].map(c => c.textContent), otherHits: [...document.querySelectorAll('.rule.hit')].filter(e => e !== x).length }; })()`);
    assert(ruleView.rules === 6, '安全检查页列出 6 条规则', ruleView.rules);
    assert(ruleView.sideBySide, '规则清单排在分数卡右侧，各占一栏', 'rule-list 没有落在 health-grid 的第二列');
    assert(ruleView.count === '1 条命中' && ruleView.points === '扣 10 分', '规则行显示命中条数与扣分', JSON.stringify(ruleView));
    assert(ruleView.chips.length === 1 && ruleView.chips[0] === 'E2E 标签记录', '命中的记录以可点击条目列出', JSON.stringify(ruleView.chips));
    assert(ruleView.otherHits === 0, '其余 5 条规则未命中', ruleView.otherHits);
    await shot('health-light');
    await ev(`${ruleByTitle('长度不足')}.querySelector('.tag-chip.jump').click(); 'ok'`);
    await waitFor(`document.querySelector('.detail-panel')`, 5000, '跳转后的详情面板');
    const jumped = await ev(`({ title: document.querySelector('.detail-panel h2').textContent, hints: ${fieldText('.detail-panel', '安全提示')}, flags: document.querySelectorAll('.entry-flag').length })`);
    assert(jumped.title === 'E2E 标签记录' && jumped.hints.includes('长度不足 12 位'), '点击命中条目跳回密码库并打开这条记录', JSON.stringify(jumped));
    assert(jumped.flags === 1, '列表里命中记录带安全提示标记', jumped.flags);
    await ev(nav('安全检查'));
    await waitFor(`document.querySelector('.rule')`, 5000, '回到安全检查页');
    await ev(`${ruleByTitle('长度不足')}.querySelector('.link-button').click(); 'ok'`);
    await sleep(300);
    const ruleFiltered = await ev(`({ banner: document.querySelector('.rule-filter b')?.textContent, rows: document.querySelectorAll('.entry-row').length })`);
    assert((ruleFiltered.banner || '').includes('长度不足 12 位') && ruleFiltered.rows === 1, '「在密码库中查看」只列出命中记录', JSON.stringify(ruleFiltered));
    await ev(`document.querySelector('.rule-filter .secondary').click(); 'ok'`);
    await sleep(300);
    assert(await ev(`document.querySelectorAll('.entry-row').length`) === 2, '清除筛选后记录全部回来');
    // 修复：编辑 → 用生成器换强密码 → 保存。提示消失，并记下密码修改时间。
    await ev(`[...document.querySelectorAll('.entry-row')].find(r => r.textContent.includes('E2E 标签记录')).querySelector('.entry-actions [title="编辑"]').click(); 'ok'`);
    await waitFor(`document.querySelector('.entry-form')`, 5000, '编辑表单');
    await waitFor(`document.querySelector('.pw-hint.warn')`, 3000, '弱密码实时提示');
    const hintBefore = await ev(`document.querySelector('.pw-hint').textContent`);
    assert(hintBefore.includes('长度不足 12 位'), '编辑表单对现有弱密码实时提示', hintBefore);
    await shot('entry-form-hint');
    await ev(`document.querySelector('.password-input button.generate').click(); 'ok'`);
    await waitFor(`document.querySelector('.pw-hint.ok')`, 5000, '生成后提示转为通过');
    const gen = await ev(`({ len: document.querySelector('.password-input input').value.length, type: document.querySelector('.password-input input').type })`);
    assert(gen.len === 20 && gen.type === 'text', '生成按钮填入 20 位强密码并显示明文', JSON.stringify(gen));
    await ev(`document.querySelector('.entry-form button.primary').click(); 'ok'`);
    await waitFor(`!document.querySelector('.entry-form')`, 8000, '保存后表单关闭');
    await ev(`[...document.querySelectorAll('.entry-row')].find(r => r.textContent.includes('E2E 标签记录')).querySelector('button.entry-main').click(); 'ok'`);
    await waitFor(`document.querySelector('.detail-panel')`, 5000, '保存后的详情面板');
    const fixed = await ev(`window.safeVault.list().then(list => { const e = list.find(x => x.title === 'E2E 标签记录'); return { fresh: typeof e.passwordChangedAt === 'number' && Date.now() - e.passwordChangedAt < 60000, age: ${fieldText('.detail-panel', '密码修改时间')}, hints: ${fieldText('.detail-panel', '安全提示')}, flags: document.querySelectorAll('.entry-flag').length }; })`);
    assert(fixed.fresh, '改密码后写入密码修改时间', JSON.stringify(fixed));
    assert(!fixed.age.includes('未知') && fixed.hints === '未发现问题' && fixed.flags === 0, '详情显示修改时间，安全提示与列表标记消失', JSON.stringify(fixed));
    const statClean = await ev(`[...document.querySelectorAll('.stat-card')].find(c=>c.textContent.includes('安全状态')).textContent`);
    assert(statClean.includes('良好'), '问题修复后密码库的安全状态卡回到良好', statClean);
    // 再加记录：表单实时提示常见密码、密码与用户名相像；两条共用同一个密码时归为一组。
    const setForm = (title, user, pw) => ev(`(() => { const f = document.querySelector('.entry-form'); const q = s => f.querySelector(s); window.__set(q('input[placeholder="例如：Google"]'), ${JSON.stringify(title)}); window.__set(q('input[placeholder="登录账号"]'), ${JSON.stringify(user)}); window.__set(q('.password-input input'), ${JSON.stringify(pw)}); return 'ok'; })()`);
    const addEntry = async (title, user, pw) => { await ev(`document.querySelector('.page-heading button.primary').click(); 'ok'`); await waitFor(`document.querySelector('.entry-form')`, 5000, '添加表单'); await setForm(title, user, pw); };
    await addEntry('E2E 论坛', 'ren_games', 'Password123!');
    await waitFor(`document.querySelector('.pw-hint')?.textContent.includes('常见密码')`, 3000, '常见密码提示');
    await ev(`window.__set(document.querySelector('.password-input input'), 'ren_games2024'); 'ok'`);
    await waitFor(`document.querySelector('.pw-hint')?.textContent.includes('和用户名太像')`, 3000, '与用户名相像提示');
    ok('表单实时提示常见密码、密码与用户名相像');
    await shot('entry-form-hint-username');
    await ev(`window.__set(document.querySelector('.password-input input'), 'Shared-Strong-Pass-77'); 'ok'`);
    await waitFor(`document.querySelector('.pw-hint.ok')`, 3000, '换成强密码后提示通过');
    await ev(`document.querySelector('.entry-form button.primary').click(); 'ok'`);
    await waitFor(`!document.querySelector('.entry-form')`, 8000, '第三条保存');
    await addEntry('E2E 共用密码', 'other-user', 'Shared-Strong-Pass-77');
    await ev(`document.querySelector('.entry-form button.primary').click(); 'ok'`);
    await waitFor(`!document.querySelector('.entry-form')`, 8000, '第四条保存');
    await ev(nav('安全检查'));
    await waitFor(`document.querySelector('.reuse-group')`, 5000, '重复密码分组');
    const reusedView = await ev(`(() => { const x = ${ruleByTitle('同一个密码')}; return { score: document.querySelector('.health-score strong').textContent, summary: document.querySelector('.health-score p').textContent, groups: [...x.querySelectorAll('.reuse-group')].map(g => [...g.querySelectorAll('.tag-chip')].map(c => c.textContent)), chips: [...x.querySelectorAll('.tag-chip')].map(c => c.textContent) }; })()`);
    assert(reusedView.groups.length === 1 && reusedView.groups[0].length === 2 && reusedView.groups[0].includes('E2E 论坛') && reusedView.groups[0].includes('E2E 共用密码'), '共用密码的两条记录归为一组（组内顺序同密码库列表）', JSON.stringify(reusedView.groups));
    assert(!reusedView.chips.some(c => c.includes('E2E 测试站点') || c.includes('E2E 标签记录')), '独享密码的记录不算重复', JSON.stringify(reusedView.chips));
    assert(reusedView.score === '95', '重复密码按占比扣分（4 条里 2 条 → 95）', reusedView.score);
    assert(reusedView.summary.includes('2 条记录有待处理项'), '评分卡只统计真正有问题的记录', reusedView.summary);
    await shot('health-light-reused');
    await ev(nav('密码库'));
    await sleep(300);
    const statFlagged = await ev(`[...document.querySelectorAll('.stat-card')].find(c=>c.textContent.includes('安全状态')).textContent`);
    assert(statFlagged.includes('需关注') && statFlagged.includes('2 条记录待处理'), '密码库的安全状态卡显示待处理记录数', statFlagged);

    // --- 12. 分类增强（1.3.1）：默认外观、外观面板、拖拽与方向键排序、对比度 ---
    // 把任意 CSS 颜色（含 var()）解析成 rgb()，用来比较和计算对比度。
    await ev(`window.__rgb = c => { const d = document.createElement('div'); d.style.color = c; document.body.appendChild(d); const v = getComputedStyle(d).color; d.remove(); return v; }; 'ok'`);
    // 等一个异步条件成立。waitFor 外面包了 !!()，对 Promise 恒为真，不能用来等 IPC 的结果。
    const waitUntil = async (expr, timeout, label) => { const t0 = Date.now(); for (;;) { if (await ev(expr)) return; if (Date.now() - t0 > timeout) throw new Error('timeout: ' + label); await sleep(200); } };
    const rgbOf = v => ev(`window.__rgb(${JSON.stringify(v)})`);
    // 每个分类色取“深字色对浅底色”和“深字色对页面底色”两个对比度里较小的那个。
    const catContrast = () => ev(`(() => { const lum = rgb => rgb.slice(4, -1).split(',').map(Number).map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }).reduce((s, v, i) => s + v * [0.2126, 0.7152, 0.0722][i], 0); const ratio = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); }; const page = window.__rgb('var(--c-page)'); return ['grey', 'green', 'teal', 'sky', 'blue', 'indigo', 'purple', 'pink', 'orange', 'amber'].map(id => { const soft = window.__rgb('var(--cat-' + id + '-soft)'), strong = window.__rgb('var(--cat-' + id + '-strong)'); return { id, min: Math.min(ratio(strong, soft), ratio(strong, page)) }; }); })()`);
    const lightContrast = await catContrast();
    assert(lightContrast.every(c => c.min >= 4.5), '明亮主题下 10 个分类色的对比度都不低于 4.5:1', JSON.stringify(lightContrast));
    await ev(nav('分类管理'));
    await waitFor(`document.querySelector('[data-cat-card]')`, 5000, '分类管理页卡片');
    const catView = await ev(`(() => { const tile = n => [...document.querySelectorAll('[data-cat-card]')].find(c => c.dataset.catCard === n).querySelector('.cat-logo'); const expected = { '网站': 'blue', '邮箱': 'teal', '社交': 'purple', '工作': 'orange', '金融': 'green', '其他': 'grey' }; return { names: [...document.querySelectorAll('[data-cat-card]')].map(c => c.dataset.catCard), grips: document.querySelectorAll('.cat-grip').length, styles: [...document.querySelectorAll('[data-cat-card] .cat-logo')].map(t => getComputedStyle(t).backgroundColor), matched: Object.entries(expected).map(([n, c]) => getComputedStyle(tile(n)).backgroundColor === window.__rgb('var(--cat-' + c + '-soft)')) }; })()`);
    assert(catView.names.join() === '网站,邮箱,社交,工作,金融,其他' && catView.grips === 6, '六个内置分类各带拖拽把手，顺序为默认顺序', JSON.stringify(catView));
    assert(catView.matched.every(Boolean) && new Set(catView.styles).size === 6, '内置分类按设计表着色，六个颜色各不相同', JSON.stringify(catView));
    await ev(`[...document.querySelectorAll('[data-cat-card]')].find(c => c.dataset.catCard === '网站').querySelector('[title="外观"]').click(); 'ok'`);
    await waitFor(`document.querySelector('.category-style-panel')`, 5000, '外观面板');
    // 图标 id 和图标库生成的类名大部分相同，只有这三个不同：gamepad → Gamepad2，home → House（Home 是它的别名），building2 → Building2。
    const panel = await ev(`(() => { const p = document.querySelector('.category-style-panel'); const cls = { gamepad: 'gamepad2', home: 'house', building2: 'building2' }; const icons = [...p.querySelectorAll('.icon-grid button[data-icon]')].map(b => { const c = b.querySelector('svg')?.getAttribute('class') || ''; return { id: b.dataset.icon, cls: c, ok: (' ' + c + ' ').includes(' lucide-' + (cls[b.dataset.icon] || b.dataset.icon) + ' ') }; }); return { icons, colors: p.querySelectorAll('.color-grid button[data-color]').length, pressed: [...p.querySelectorAll('[aria-pressed="true"]')].map(b => b.dataset.icon || b.dataset.color) }; })()`);
    assert(panel.icons.length === 24 && panel.icons.every(i => i.ok), '外观面板列出 24 个图标，每个 id 都对应正确的图标组件', JSON.stringify(panel.icons.filter(i => !i.ok)));
    assert(panel.colors === 10 && panel.pressed.join() === 'globe,blue', '外观面板列出 10 个颜色，当前选中的是「网站」的外观', JSON.stringify(panel));
    await shot('categories-light-default');
    await ev(`document.querySelector('.icon-grid button[data-icon="server"]').click(); 'ok'`);
    await waitFor(`document.querySelector('.icon-grid button[data-icon="server"]').getAttribute('aria-pressed') === 'true'`, 5000, '图标点选生效');
    await ev(`document.querySelector('.color-grid button[data-color="pink"]').click(); 'ok'`);
    await waitFor(`document.querySelector('.color-grid button[data-color="pink"]').getAttribute('aria-pressed') === 'true'`, 5000, '颜色点选生效');
    const restyled = await ev(`(async () => { const card = [...document.querySelectorAll('[data-cat-card]')].find(c => c.dataset.catCard === '网站'); const c = (await window.safeVault.categories()).find(x => x.name === '网站'); return { tile: getComputedStyle(card.querySelector('.cat-logo')).backgroundColor, icon: card.querySelector('.cat-logo svg').getAttribute('class'), stored: c.icon + '/' + c.color }; })()`);
    assert(restyled.stored === 'server/pink' && restyled.tile === await rgbOf('var(--cat-pink-soft)') && restyled.icon.includes('lucide-server'), '点选图标和颜色后立即生效并保存', JSON.stringify(restyled));
    await shot('categories-light');
    await ev(nav('密码库'));
    await sleep(300);
    const pinkStrong = await rgbOf('var(--cat-pink-strong)'), pinkSoft = await rgbOf('var(--cat-pink-soft)');
    const vaultStyle = await ev(`(() => { const row = [...document.querySelectorAll('.entry-row')].find(r => r.querySelector('.category-tag').textContent === '网站'); const chip = [...document.querySelectorAll('.category-row .chip')].find(c => c.textContent === '网站'); return { tag: getComputedStyle(row.querySelector('.category-tag')).color, tile: getComputedStyle(row.querySelector('.cat-logo')).backgroundColor, dot: getComputedStyle(chip.querySelector('.chip-dot')).backgroundColor, icon: row.querySelector('.cat-logo svg').getAttribute('class') }; })()`);
    assert(vaultStyle.tag === pinkStrong && vaultStyle.tile === pinkSoft && vaultStyle.dot === pinkStrong && vaultStyle.icon.includes('lucide-server'), '密码库里记录行、分类标签和筛选按钮圆点都用上了新的外观', JSON.stringify(vaultStyle));
    await ev(`[...document.querySelectorAll('.category-row .chip')].find(c => c.textContent === '邮箱').click(); 'ok'`);
    await sleep(250);
    const chipSel = await ev(`(() => { const c = [...document.querySelectorAll('.category-row .chip')].find(c => c.textContent === '邮箱'); return { bg: getComputedStyle(c).backgroundColor, color: getComputedStyle(c).color }; })()`);
    assert(chipSel.bg === await rgbOf('var(--cat-teal-soft)') && chipSel.color === await rgbOf('var(--cat-teal-strong)'), '选中的分类按钮用该分类的浅底和深字', JSON.stringify(chipSel));
    await shot('vault-light-cats');
    await ev(`document.querySelector('.page-heading button.primary').click(); 'ok'`);
    await waitFor(`document.querySelector('.entry-form .cat-select')`, 5000, '表单的分类下拉框');
    await ev(`(() => { const sel = document.querySelector('.entry-form .cat-select select'); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(sel, '邮箱'); sel.dispatchEvent(new Event('change', { bubbles: true })); return 'ok'; })()`);
    await sleep(150);
    const formTile = await ev(`(() => { const t = document.querySelector('.entry-form .cat-select .cat-logo'); return { bg: getComputedStyle(t).backgroundColor, icon: t.querySelector('svg').getAttribute('class') }; })()`);
    assert(formTile.bg === await rgbOf('var(--cat-teal-soft)') && formTile.icon.includes('lucide-mail'), '表单里分类下拉框旁的图标块随所选分类变化', JSON.stringify(formTile));
    await shot('form-category-tile');
    await ev(`document.querySelector('.modal .modal-actions .secondary').click(); 'ok'`);
    await waitFor(`!document.querySelector('.entry-form')`, 5000, '关闭表单');
    await ev(nav('分类管理'));
    await waitFor(`document.querySelector('[data-cat-card="其他"] .cat-grip')`, 5000, '分类管理页');
    // 先收起外观面板：它展开时会把下面的卡片顶出窗口的可视区域，按下去就落在空白处了。
    await ev(`document.querySelector('.style-actions .secondary').click(); 'ok'`);
    await waitFor(`!document.querySelector('.category-style-panel')`, 5000, '收起外观面板');
    // 真实鼠标事件拖拽（DOM 的 click() 不会产生 pointer 事件序列）：把「其他」拖到「网站」的位置。
    const center = sel => ev(`(() => { const el = document.querySelector(${JSON.stringify(sel)}); el.scrollIntoView({ block: 'nearest' }); const r = el.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`);
    const mouseEvent = (type, x, y, extra = {}) => call('Input.dispatchMouseEvent', { type, x, y, button: 'left', pointerType: 'mouse', clickCount: 1, ...extra });
    const gripAt = await center('[data-cat-card="其他"] .cat-grip'), overSite = await center('[data-cat-card="网站"] .category-main');
    // 记录页面实际收到的指针事件，拖拽不生效时用来区分“鼠标事件没送到”和“界面没响应”。
    await ev(`(() => { window.__ptr = []; for (const t of ['pointerdown', 'pointerup', 'pointercancel']) document.addEventListener(t, e => window.__ptr.push(t + ' ' + e.target.tagName + '.' + (e.target.getAttribute('class') || '') + ' ' + e.clientX + ',' + e.clientY + ' button=' + e.button), true); return 'ok'; })()`);
    await mouseEvent('mouseMoved', gripAt.x, gripAt.y, { button: 'none' });
    await mouseEvent('mousePressed', gripAt.x, gripAt.y);
    for (let i = 1; i <= 8; i++) { await mouseEvent('mouseMoved', gripAt.x + (overSite.x - gripAt.x) * i / 8, gripAt.y + (overSite.y - gripAt.y) * i / 8); await sleep(30); }
    const live = await ev(`({ first: document.querySelector('[data-cat-card]').dataset.catCard, dragging: document.querySelectorAll('.category-card.dragging').length, ptr: window.__ptr })`);
    await mouseEvent('mouseReleased', overSite.x, overSite.y);
    assert(live.first === '其他' && live.dragging === 1, '拖动过程中卡片即时让位，被拖的卡片带拖动态', JSON.stringify(live));
    await waitUntil(`window.safeVault.categories().then(list => list.map(c => c.name).join() === '其他,网站,邮箱,社交,工作,金融')`, 5000, '拖拽后的顺序保存');
    assert(await ev(`[...document.querySelectorAll('[data-cat-card]')].map(c => c.dataset.catCard).join()`) === '其他,网站,邮箱,社交,工作,金融' && await ev(`document.querySelectorAll('.category-card.dragging').length`) === 0, '松手后界面顺序与保存的顺序一致，拖动态清除');
    ok('拖拽把手把「其他」拖到第一位并保存');
    await ev(`(() => { const g = document.querySelector('[data-cat-card="其他"] .cat-grip'); g.focus(); g.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true })); return 'ok'; })()`);
    await waitUntil(`window.safeVault.categories().then(list => list.map(c => c.name).join() === '网站,其他,邮箱,社交,工作,金融')`, 5000, '方向键下移后的顺序');
    await waitUntil(`document.activeElement === document.querySelector('[data-cat-card="其他"] .cat-grip')`, 3000, '焦点回到把手');
    assert(await ev(`[...document.querySelectorAll('[data-cat-card]')].map(c => c.dataset.catCard).join()`) === '网站,其他,邮箱,社交,工作,金融', '选中把手按方向键下移一位并保存，焦点留在把手上');
    await ev(`document.querySelector('.sidebar-bottom .nav-item').click(); 'ok'`);
    await waitFor(`document.querySelector('.auth-wrap')`, 5000, '锁定');
    await ev(`(() => { const i = document.querySelector('.auth-form input[type=password]'); window.__set(i, ${JSON.stringify(MASTER)}); return 'ok'; })()`);
    await ev(`document.querySelector('.auth-form button.primary').click(); 'ok'`);
    await waitFor(`document.querySelector('.app-shell')`, 30000, '重新解锁');
    const persisted = await ev(`(async () => { const list = await window.safeVault.categories(); const site = list.find(c => c.name === '网站'); return { order: list.map(c => c.name).join(), style: site.icon + '/' + site.color }; })()`);
    assert(persisted.order === '网站,其他,邮箱,社交,工作,金融' && persisted.style === 'server/pink', '锁定再解锁后，顺序和外观都保持', JSON.stringify(persisted));
    await ev(nav('密码库'));
    await sleep(300);
    assert(await ev(`[...document.querySelectorAll('.category-row .chip')].map(c => c.textContent).join()`) === '全部,网站,其他,邮箱,社交,工作,金融', '密码库筛选按钮的顺序跟着分类顺序走');
    await ev(`document.querySelector('.category-row .chip').click(); 'ok'`);
    await sleep(200);
    // --- 9. 主题切换（顶栏按钮：明亮 → 暗色 → 明亮） ---
    await ev(`document.querySelector('.top-actions button.avatar').click(); 'ok'`);
    await sleep(300);
    const themeDark = await ev(`document.documentElement.dataset.theme`);
    assert(themeDark === 'dark', '顶栏一键切换到暗色主题', String(themeDark));
    const darkBg = await ev(`getComputedStyle(document.body).backgroundColor`);
    assert(darkBg === 'rgb(15, 21, 18)', '暗色主题背景色生效', darkBg);
    assert(await ev(`localStorage.getItem('safevault.theme')`) === 'dark', '主题选择写入 localStorage 持久化');
    await ev(nav('安全检查'));
    await waitFor(`document.querySelector('.reuse-group')`, 5000, '暗色下的安全检查页');
    await shot('health-dark');
    await ev(nav('密码库'));
    await waitFor(`document.querySelector('.entry-flag')`, 5000, '暗色下带安全提示标记的列表');
    await shot('vault-dark-flags');
    const darkContrast = await catContrast();
    assert(darkContrast.every(c => c.min >= 4.5), '暗色主题下 10 个分类色的对比度都不低于 4.5:1', JSON.stringify(darkContrast));
    await shot('vault-dark-cats');
    await ev(nav('分类管理'));
    await waitFor(`document.querySelector('[data-cat-card]')`, 5000, '暗色下的分类管理页');
    if (!(await ev(`!!document.querySelector('.category-style-panel')`))) await ev(`[...document.querySelectorAll('[data-cat-card]')].find(c => c.dataset.catCard === '网站').querySelector('[title="外观"]').click(); 'ok'`);
    await waitFor(`document.querySelector('.category-style-panel')`, 5000, '暗色下展开的外观面板');
    await shot('categories-dark');
    await ev(nav('密码库'));
    await sleep(300);
    await ev(`document.querySelector('.top-actions button.avatar').click(); 'ok'`);
    await sleep(300);
    assert(await ev(`document.documentElement.dataset.theme`) === 'light', '再次点击切回明亮主题');

    // --- 9. 锁定后敏感状态清空 ---
    await ev(`document.querySelector('.sidebar-bottom .nav-item').click(); 'ok'`);
    await waitFor(`document.querySelector('.auth-wrap')`, 5000, '再次锁定');
    const afterLock = await ev(`({ rows: document.querySelectorAll('.entry-row').length, secrets: [...document.querySelectorAll('.secret')].map(s => s.textContent) })`);
    assert(afterLock.rows === 0 && afterLock.secrets.length === 0, '锁定后记录与密码明文全部清空', JSON.stringify(afterLock));

    // --- 13. 修改主密码（1.3.2）与备份携带分类列表 ---
    const NEW_MASTER = 'E2eMasterPass456!';
    const unlockWith = async pw => { await ev(`(() => { const i = document.querySelector('.auth-form input[type=password]'); window.__set(i, ${JSON.stringify(pw)}); return 'ok'; })()`); await ev(`document.querySelector('.auth-form button.primary').click(); 'ok'`); };
    const lockNow = async () => { await ev(`document.querySelector('.sidebar-bottom .nav-item').click(); 'ok'`); await waitFor(`document.querySelector('.auth-wrap')`, 5000, '锁定'); };
    const pwInputs = `document.querySelectorAll('.modal .entry-form input')`;
    const pwHint = `document.querySelector('.modal .pw-hint')?.textContent || ''`;
    const pwSubmitDisabled = `document.querySelector('.modal .modal-actions .primary').disabled`;
    const masterCard = `[...document.querySelectorAll('.backup-card')].find(c => c.querySelector('h2')?.textContent === '主密码')`;
    const setPwFields = (current, next, confirmPw) => ev(`(() => { const i = ${pwInputs}; window.__set(i[0], ${JSON.stringify(current)}); window.__set(i[1], ${JSON.stringify(next)}); window.__set(i[2], ${JSON.stringify(confirmPw)}); return 'ok'; })()`);
    const openPwDialog = async () => { await ev(`${masterCard}.scrollIntoView({ block: 'center' }); [...${masterCard}.querySelectorAll('button')].find(b => b.textContent === '修改主密码').click(); 'ok'`); await waitFor(`${pwInputs}.length === 3`, 5000, '修改主密码对话框'); };
    const snapshotVault = () => ev(`(async () => ({ titles: (await window.safeVault.list()).map(e => e.title).sort(), cats: (await window.safeVault.categories()).map(c => c.name + ':' + c.icon + '/' + c.color) }))()`);
    await unlockWith(MASTER);
    await waitFor(`document.querySelector('.app-shell')`, 30000, '重新解锁');
    const beforeChange = await snapshotVault();
    await ev(nav('设置'));
    await waitFor(`!!${masterCard}`, 5000, '设置页的主密码卡片');
    await ev(`${masterCard}.scrollIntoView({ block: 'center' }); 'ok'`);
    const themeTiles = await ev(`[...document.querySelectorAll('.theme-options label')].map(l => ({ text: l.textContent, h: Math.round(l.getBoundingClientRect().height), w: Math.round(l.querySelector('input').getBoundingClientRect().width) }))`);
    assert(themeTiles.length === 3 && themeTiles.every(t => t.h <= 60 && t.w <= 30), '外观的三个选项各占一行，单选按钮保持正常大小', JSON.stringify(themeTiles));
    await shot('settings-light-master');
    await openPwDialog();
    const emptyState = await ev(`({ inputs: ${pwInputs}.length, types: [...${pwInputs}].map(i => i.type), disabled: ${pwSubmitDisabled} })`);
    assert(emptyState.inputs === 3 && emptyState.types.every(t => t === 'password') && emptyState.disabled, '修改主密码对话框有三个密码输入框，默认隐藏，未填写时不能提交', JSON.stringify(emptyState));
    await ev(`document.querySelector('.modal .password-input button').click(); 'ok'`);
    assert(await ev(`[...${pwInputs}].map(i => i.type).join()`) === 'text,text,text', '显隐按钮把三个输入框切换为明文');
    await ev(`document.querySelector('.modal .password-input button').click(); 'ok'`);
    // 当前主密码错误：明确拒绝，对话框不关，保险箱仍是解锁状态。
    await setPwFields('WrongMaster!2026x', NEW_MASTER, NEW_MASTER);
    await ev(`document.querySelector('.modal .modal-actions .primary').click(); 'ok'`);
    await waitFor(`document.querySelector('.modal .entry-form .error')`, 20000, '当前主密码错误提示');
    const wrongCurrent = await ev(`({ err: document.querySelector('.modal .entry-form .error').textContent, open: ${pwInputs}.length === 3, unlocked: !!document.querySelector('.app-shell') })`);
    assert(wrongCurrent.err === '当前主密码不正确。' && wrongCurrent.open && wrongCurrent.unlocked, '当前主密码错误时明确拒绝，对话框保持打开，保险箱仍处于解锁状态', JSON.stringify(wrongCurrent));
    // 实时提示：太短、与当前相同、容易被猜到、两次不一致。
    await setPwFields(MASTER, 'short', 'short');
    await waitUntil(`${pwHint}.includes('至少 12 个字符')`, 3000, '长度提示');
    assert(await ev(pwSubmitDisabled && `!document.querySelector('.modal .entry-form .error')`), '新主密码太短时提示原因且不能提交，上一次提交的报错随输入变动清除');
    await setPwFields(MASTER, MASTER, MASTER);
    await waitUntil(`${pwHint}.includes('不能与当前主密码相同')`, 3000, '与当前相同的提示');
    await setPwFields(MASTER, 'qwertyuiop123', 'qwertyuiop123');
    await waitUntil(`${pwHint}.includes('常见或容易被猜到')`, 3000, '常见密码提示');
    assert(await ev(pwSubmitDisabled), '键盘序列这类容易被猜到的新主密码被拦下');
    await setPwFields(MASTER, NEW_MASTER, 'E2eMasterPass999!');
    await waitUntil(`${pwHint}.includes('不一致')`, 3000, '两次不一致的提示');
    assert(await ev(pwSubmitDisabled), '两次输入的新主密码不一致时不能提交');
    await shot('pw-dialog-light');
    ok('对话框实时提示太短、与当前相同、常见密码、两次不一致这四种情况');
    // 正常修改。
    await setPwFields(MASTER, NEW_MASTER, NEW_MASTER);
    await waitUntil(`!${pwHint}`, 3000, '提示消失');
    await ev(`document.querySelector('.modal .modal-actions .primary').click(); 'ok'`);
    await waitFor(`[...document.querySelectorAll('.toast')].some(t => t.textContent.includes('主密码已修改'))`, 20000, '修改成功提示');
    assert(await ev(`${pwInputs}.length === 0 && !!document.querySelector('.app-shell')`), '修改成功后对话框关闭，保险箱保持解锁，不用重新输入');
    assert(JSON.stringify(await snapshotVault()) === JSON.stringify(beforeChange), '修改主密码后，记录和分类（含外观）逐项不变', JSON.stringify({ beforeChange, afterChange: await snapshotVault() }));
    // 新旧密码是否生效：旧的被拒，新的可以解锁。提示文字不应带通道包装。
    await lockNow();
    await unlockWith(MASTER);
    await waitFor(`document.querySelector('.auth-form .error')`, 15000, '旧主密码被拒');
    const oldRejected = await ev(`document.querySelector('.auth-form .error').textContent`);
    assert(oldRejected === '主密码不正确。', '锁定后旧主密码不能再解锁，提示文字干净', oldRejected);
    await unlockWith(NEW_MASTER);
    await waitFor(`document.querySelector('.app-shell')`, 30000, '新主密码解锁');
    ok('新主密码可以解锁');
    // 锁定时，修改主密码的对话框和备份口令输入框都要清空。
    await ev(nav('设置'));
    await waitFor(`!!${masterCard}`, 5000, '设置页');
    await openPwDialog();
    await setPwFields('typed-secret-1', NEW_MASTER, NEW_MASTER);
    await ev(`window.safeVault.lock(); 'ok'`);
    await waitFor(`document.querySelector('.auth-wrap')`, 5000, '对话框打开时锁定');
    assert(await ev(`document.querySelectorAll('.modal-backdrop').length === 0 && !document.body.textContent.includes('typed-secret-1')`), '锁定时修改主密码的对话框连同已输入的内容一起关闭');
    await unlockWith(NEW_MASTER);
    await waitFor(`document.querySelector('.app-shell')`, 30000, '解锁');
    await ev(nav('设置'));
    await waitFor(`document.querySelector('.backup-card input[placeholder="设置独立的备份口令"]')`, 5000, '设置页的备份卡片');
    await ev(`window.__set(document.querySelector('.backup-card input[placeholder="设置独立的备份口令"]'), 'BackupPass!2026'); window.__set(document.querySelector('.backup-card input[placeholder="输入创建备份时使用的口令"]'), 'BackupPass!2026'); 'ok'`);
    await ev(`window.safeVault.lock(); 'ok'`);
    await waitFor(`document.querySelector('.auth-wrap')`, 5000, '设置页锁定');
    await unlockWith(NEW_MASTER);
    await waitFor(`document.querySelector('.app-shell')`, 30000, '解锁');
    await ev(nav('设置'));
    await waitFor(`document.querySelector('.backup-card input[placeholder="设置独立的备份口令"]')`, 5000, '设置页的备份卡片');
    const cleared = await ev(`[...document.querySelectorAll('.backup-card input[type=password]')].map(i => i.placeholder + '=' + JSON.stringify(i.value))`);
    assert(cleared.length === 2 && cleared.every(v => v.endsWith('=""')), '锁定后备份口令和恢复口令的输入框被清空', JSON.stringify(cleared));
    // 可以再次修改：上一次用过的主密码已经作废，要用现在的主密码。
    await openPwDialog();
    await setPwFields(MASTER, 'AnotherMaster!789x', 'AnotherMaster!789x');
    await ev(`document.querySelector('.modal .modal-actions .primary').click(); 'ok'`);
    await waitFor(`document.querySelector('.modal .entry-form .error')?.textContent === '当前主密码不正确。'`, 20000, '更早用过的主密码被拒');
    await setPwFields(NEW_MASTER, MASTER, MASTER);
    await ev(`document.querySelector('.modal .modal-actions .primary').click(); 'ok'`);
    await waitFor(`${pwInputs}.length === 0`, 20000, '再次修改成功');
    ok('可以再次修改，且更早用过的主密码已经作废');
    // 暗色主题下的对话框。
    await ev(`document.querySelector('.top-actions button.avatar').click(); 'ok'`);
    await sleep(300);
    await openPwDialog();
    await setPwFields('', 'short', '');
    await ev(`document.querySelector('.modal .password-input button').click(); 'ok'`);
    await waitUntil(`!!${pwHint}`, 3000, '暗色下的提示');
    await shot('pw-dialog-dark');
    await ev(`document.querySelector('.modal .icon-button').click(); 'ok'`);
    await waitFor(`!document.querySelector('.modal-backdrop')`, 5000, '关闭对话框');
    await ev(`document.querySelector('.top-actions button.avatar').click(); 'ok'`);
    await sleep(300);
    // 备份携带分类列表：建一个带外观的自建分类 → 导出 → 预览显示包含分类 → 删掉它 → 恢复后补建回来。
    await ev(`window.safeVault.createCategory('E2E 分类甲').then(() => window.safeVault.setCategoryStyle('E2E 分类甲', { icon: 'gamepad', color: 'amber' }))`);
    await ev(`window.__set(document.querySelector('.backup-card input[placeholder="设置独立的备份口令"]'), 'BackupPass!2026'); 'ok'`);
    await ev(`[...document.querySelectorAll('.backup-actions button')].find(b => b.textContent.includes('导出加密备份')).click(); 'ok'`);
    await waitFor(`[...document.querySelectorAll('.toast')].some(t => t.textContent.includes('已导出'))`, 20000, '导出成功提示');
    const backupV2 = JSON.parse(fs.readFileSync(backupFile, 'utf8'));
    const backupRawV2 = fs.readFileSync(backupFile, 'utf8');
    assert(backupV2.version === 2 && backupV2.entryCount === 4, '导出的备份是第 2 版，含 4 条记录', JSON.stringify({ v: backupV2.version, n: backupV2.entryCount }));
    assert(!backupRawV2.includes('E2E 分类甲') && !backupRawV2.includes('网站'), '分类名称不以明文出现在备份里');
    const previewBtn = `[...document.querySelectorAll('.backup-actions button')].find(b => b.textContent.includes('预览备份信息'))`;
    // 导出刚提示成功时，按钮可能还没从“进行中”恢复，等它可用再点。
    await waitUntil(`!${previewBtn}.disabled`, 8000, '预览按钮可用');
    await ev(`${previewBtn}.click(); 'ok'`);
    // 上一轮留下的预览信息会一直显示，所以要等到新的记录数出现，才算这一次预览完成。
    await waitUntil(`document.querySelector('.backup-inspect')?.textContent.includes('记录数4')`, 8000, '第 2 版备份的预览');
    const inspectV2 = await ev(`document.querySelector('.backup-inspect').textContent`);
    assert(inspectV2.includes('分类列表') && inspectV2.includes('包含'), '预览显示这份备份包含分类列表', inspectV2);
    await ev(`document.querySelector('.backup-inspect').scrollIntoView({ block: 'center' }); 'ok'`);
    await shot('backup-inspect-v2');
    await ev(`document.querySelector('.top-actions button.avatar').click(); 'ok'`);
    await sleep(300);
    await shot('backup-inspect-v2-dark');
    await ev(`document.querySelector('.top-actions button.avatar').click(); 'ok'`);
    await sleep(300);
    await ev(`window.safeVault.deleteCategory('E2E 分类甲', '其他')`);
    const catsBeforeRestore = await ev(`window.safeVault.categories().then(l => l.map(c => c.name).join())`);
    await ev(`window.__set(document.querySelector('.backup-card input[placeholder="输入创建备份时使用的口令"]'), 'BackupPass!2026'); 'ok'`);
    const restoreBtn = `[...document.querySelectorAll('.backup-card button')].find(b => b.textContent.includes('选择备份文件并恢复'))`;
    await waitUntil(`!${restoreBtn}.disabled`, 8000, '恢复按钮可用');
    await ev(`${restoreBtn}.click(); 'ok'`);
    await waitUntil(`document.querySelector('.backup-card .error') || [...document.querySelectorAll('.toast')].some(t => t.textContent.includes('恢复成功'))`, 20000, '恢复结束');
    const restoreOutcome = await ev(`({ err: document.querySelector('.backup-card .error')?.textContent || '', toast: [...document.querySelectorAll('.toast')].map(t => t.textContent).join('|') })`);
    assert(restoreOutcome.toast.includes('恢复成功') && restoreOutcome.toast.includes('补建 1 个分类'), '恢复成功，提示里说明补建了 1 个分类', JSON.stringify(restoreOutcome));
    const restoredCats = await ev(`window.safeVault.categories().then(l => l.map(c => c.name + ':' + c.icon + '/' + c.color))`);
    assert(!catsBeforeRestore.includes('E2E 分类甲') && restoredCats.includes('E2E 分类甲:gamepad/amber'), '恢复后，备份里的自建分类带着图标和颜色回来了', JSON.stringify({ catsBeforeRestore, restoredCats }));
    assert(restoredCats.includes('网站:server/pink'), '恢复不改动本地已有分类的外观', JSON.stringify(restoredCats));
    assert(await ev(`window.safeVault.list().then(l => l.length)`) === 4, '恢复后记录数不变');
    // --- 14. 提示条：锁定页上要能看到；前一条的消失计时器不能把后一条提前清掉 ---
    await lockNow();
    const lockToast = await ev(`document.querySelector('.toast')?.textContent || ''`);
    assert(lockToast.includes('保险箱已锁定'), '锁定后，锁定页上显示锁定提示', lockToast);
    // 第一条提示 3 秒后自动消失。在它消失前（约 2 秒时）解锁再锁定一次，第二条提示必须活满自己的 3 秒，
    // 所以 3.6 秒时它应该还在：这时第一条的期限已过，第二条的期限（约 5 秒）还没到。
    const toastT0 = Date.now();
    await unlockWith(MASTER);
    await waitFor(`document.querySelector('.app-shell')`, 30000, '解锁');
    await sleep(Math.max(0, 2000 - (Date.now() - toastT0)));
    await lockNow();
    const secondToastAt = Date.now() - toastT0;
    const secondToastShown = await ev(`document.querySelector('.toast')?.textContent || ''`);
    await sleep(Math.max(0, 3600 - (Date.now() - toastT0)));
    const keptToast = await ev(`document.querySelector('.toast')?.textContent || ''`);
    assert(secondToastAt < 3000 && secondToastShown.includes('已锁定') && keptToast.includes('已锁定'), '后一条提示不会被前一条的计时器提前清掉', JSON.stringify({ secondToastAt, secondToastShown, keptToast }));
    // --- 15. 两步验证码（1.3.3）：粘贴链接保存 → 详情里的验证码与参照实现一致 → 复制 → 锁定清理 → 搜索 → 编辑 → 备份往返 ---
    // 参照实现写在测试里（BigInt 计数器，直接用 node:crypto），不调用应用里的模块。
    // 密钥用 Google Authenticator 文档里的样例 JBSWY3DPEHPK3PXP，它解码后是 "Hello!\xde\xad\xbe\xef"。
    const TOTP_SECRET = 'JBSWY3DPEHPK3PXP';
    const TOTP_KEY = Buffer.from([0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef]);
    const TOTP_TITLE = 'E2E Issuer（e2e@example.com）'; // 名称留空时，由链接里的发行方和账户名填上
    const refTotp = keyBytes => {
      const counter = Buffer.alloc(8);
      counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
      const hmac = crypto.createHmac('sha1', keyBytes).update(counter).digest();
      return String((hmac.readUInt32BE(hmac.readUInt8(hmac.length - 1) & 15) & 0x7fffffff) % 1e6).padStart(6, '0');
    };
    // 系统剪贴板只能借系统工具来读；返回 null 表示这个平台上看不了。
    const readClipboard = () => process.platform === 'win32'
      ? spawnSync('powershell.exe', ['-NoProfile', '-Command', 'Get-Clipboard | Out-String'], { encoding: 'utf8' }).stdout.trim()
      : null;
    const remainingExpr = `Number((document.querySelector('.totp-code')?.title || '').match(/\\d+/)?.[0] || 0)`;
    await unlockWith(MASTER);
    await waitFor(`document.querySelector('.app-shell')`, 30000, '解锁');
    await ev(nav('密码库'));
    await waitFor(`document.querySelector('.page-heading button.primary')`, 5000, '密码库');
    await ev(`document.querySelector('.page-heading button.primary').click(); 'ok'`);
    await waitFor(`document.querySelector('.entry-form .totp-input input')`, 5000, '添加表单（带两步验证）');
    const totpUri = `otpauth://totp/E2E%20Issuer:e2e%40example.com?secret=${TOTP_SECRET}&issuer=E2E%20Issuer`;
    await ev(`(() => { const f = document.querySelector('.entry-form'); const q = s => f.querySelector(s); window.__set(q('input[placeholder="登录账号"]'), 'e2e@example.com'); window.__set(q('.password-input input'), 'TotpEntry#77y'); window.__set(q('.totp-input input'), ${JSON.stringify(totpUri)}); return 'ok'; })()`);
    await shot('entry-form-totp');
    // 粘贴后不离开输入框，直接点保存：保存前必须自己解析一遍。
    await ev(`document.querySelector('.entry-form button.primary').click(); 'ok'`);
    const rowSel = `[...document.querySelectorAll('.entry-row')].find(r => r.textContent.includes(${JSON.stringify(TOTP_TITLE)}))`;
    await waitFor(`!!${rowSel}`, 8000, '带验证码的记录出现');
    const stored = await ev(`window.safeVault.list().then(l => JSON.stringify(l.find(e => e.title === ${JSON.stringify(TOTP_TITLE)})?.totp))`);
    assert(stored === JSON.stringify({ secret: TOTP_SECRET, algorithm: 'SHA1', digits: 6, period: 30 }), '链接里的密钥解析成规范设置后保存，名称由发行方和账户名填上', stored);
    assert(await ev(`${rowSel}.querySelector('.entry-mark')?.textContent.includes('验证码')`), '记录行带验证码标记');
    await ev(`${rowSel}.querySelector('button.entry-main').click(); 'ok'`);
    await waitFor(`/^\\d{3} \\d{3}$/.test(document.querySelector('.totp-code')?.textContent || '')`, 8000, '详情面板显示 6 位验证码');
    // 靠近周期末尾时等下一轮再比，免得比对途中跨过周期边界。
    for (let i = 0; (await ev(remainingExpr)) <= 3 && i < 2; i++) await sleep(1500);
    const shown = await ev(`(() => { const el = document.querySelector('.totp-code'); return { code: el.textContent.replace(' ', ''), remaining: Number(el.title.match(/\\d+/)[0]) }; })()`);
    assert(shown.remaining > 3 && shown.code === refTotp(TOTP_KEY), '显示的验证码与参照实现一致', JSON.stringify(shown));
    // 面板上方有标题、统计卡和筛选行，默认窗口高度下可用的地方不多：验证码必须不滚动就能看到。
    const inView = await ev(`(() => { const r = document.querySelector('.totp-code').getBoundingClientRect(); return { bottom: Math.round(r.bottom), viewport: window.innerHeight, scrollY: window.scrollY }; })()`);
    assert(inView.scrollY === 0 && inView.bottom <= inView.viewport, '验证码不用滚动就能看到', JSON.stringify(inView));
    // 倒计时圆环的弧长要与剩余秒数对得上，最后 5 秒换成警示色。
    const ring = await ev(`(() => { const c = document.querySelector('.totp-ring .left'); return { offset: Number(c.getAttribute('stroke-dashoffset')), dash: Number(c.getAttribute('stroke-dasharray')), remaining: Number(document.querySelector('.totp-code').title.match(/\\d+/)[0]), low: document.querySelector('.totp-ring').classList.contains('low') }; })()`);
    const expectedOffset = ring.dash * (1 - ring.remaining / 30);
    assert(Math.abs(ring.offset - expectedOffset) < 0.01 && ring.low === (ring.remaining <= 5), '倒计时圆环的弧长与剩余秒数一致', JSON.stringify({ ...ring, expectedOffset }));
    const keyShown = await ev(`(() => { const b = document.querySelector('.totp-key b'); return { masked: b.classList.contains('masked'), text: b.textContent }; })()`);
    assert(keyShown.masked && !keyShown.text.includes(TOTP_SECRET), '验证码密钥默认打码', JSON.stringify(keyShown));
    await ev(`document.querySelector('.totp-key button[title="显示密钥"]').click(); 'ok'`);
    assert(await ev(`document.querySelector('.totp-key b').textContent`) === TOTP_SECRET, '点“显示密钥”后看到明文');
    await ev(`document.querySelector('.totp-key button[title="隐藏密钥"]').click(); 'ok'`);
    // 读验证码和点复制在同一次页面调用里完成，保证比对的是点下去那一刻的验证码。
    const copied = await ev(`(() => { const code = document.querySelector('.totp-code').textContent.replace(' ', ''); document.querySelector('.totp-row button[title="复制验证码"]').click(); return code; })()`);
    if (process.platform === 'win32') {
      // 提示条 2 秒多就消失，而读剪贴板要等 PowerShell 启动，所以先读提示条再读剪贴板。
      const copyToast = await ev(`new Promise(r => setTimeout(() => r([...document.querySelectorAll('.toast')].map(t => t.textContent).join('|')), 300))`);
      assert(copyToast.includes('验证码已复制') && copyToast.includes('30 秒'), '提示说明验证码已复制、30 秒后清空', copyToast);
      // 更早的「复制密码」武装过 30 秒自动清空计时器：本段耗时让它恰好落在点复制与读剪贴板之间时，
      // 剪贴板已被清空（实测踩过）。重读一次竞态窗口：重新点复制会重置计时器，立即读必然在窗口内。
      let clip = readClipboard();
      if (clip !== copied) {
        await ev(`document.querySelector('.totp-row button[title="复制验证码"]').click(); 'ok'`);
        clip = readClipboard();
      }
      assert(clip === copied, '点复制后，系统剪贴板里是这 6 位验证码', JSON.stringify({ clip, copied }));
    }
    await shot('totp-detail-light');
    await ev(`document.querySelector('.top-actions button.avatar').click(); 'ok'`);
    await sleep(300);
    await shot('totp-detail-dark');
    await ev(`document.querySelector('.top-actions button.avatar').click(); 'ok'`);
    await sleep(300);
    // 锁定：界面上的验证码和密钥都不在了，剪贴板里的验证码立即清空。
    await lockNow();
    await waitFor(`document.querySelector('.auth-wrap')`, 5000, '锁定');
    const lockState15 = await ev(`({ code: !!document.querySelector('.totp-code'), text: document.body.innerText })`);
    assert(!lockState15.code && !lockState15.text.includes(TOTP_SECRET) && !lockState15.text.includes(copied), '锁定后界面上没有验证码和密钥', JSON.stringify({ code: lockState15.code }));
    if (process.platform === 'win32') assert(readClipboard() === '', '锁定时立即清空剪贴板里的验证码', readClipboard());
    // 搜索：能用“验证码”这个词找到，但密钥本身搜不到。
    await unlockWith(MASTER);
    await waitFor(`document.querySelector('.app-shell')`, 30000, '解锁');
    const rowsFor = q => ev(`(() => { window.__set(document.querySelector('.search input'), ${JSON.stringify(q)}); return new Promise(r => setTimeout(() => r([...document.querySelectorAll('.entry-row .entry-info b')].map(b => b.textContent).join('|')), 300)); })()`);
    const byKeyword = await rowsFor('验证码');
    assert(byKeyword === TOTP_TITLE, '搜索“验证码”只列出带验证码的记录', byKeyword);
    const bySecret = await rowsFor(TOTP_SECRET.slice(0, 8));
    assert(bySecret === '', '密钥本身搜不到', bySecret);
    await rowsFor('');
    // 编辑：带着已有的设置；改成无效密钥后离开输入框会提示，保存被拦下；可以移除。
    await ev(`${rowSel}.querySelector('.entry-actions button[title="编辑"]').click(); 'ok'`);
    await waitFor(`document.querySelector('.entry-form .totp-input input')`, 5000, '编辑表单');
    const editState = await ev(`({ value: document.querySelector('.entry-form .totp-input input').value, status: document.querySelector('.entry-form .totp-status')?.textContent || '' })`);
    assert(editState.value === TOTP_SECRET && editState.status.includes('每 30 秒'), '编辑时带着已有的验证码设置', JSON.stringify(editState));
    await ev(`(() => { const i = document.querySelector('.entry-form .totp-input input'); window.__set(i, 'not-a-key!'); i.dispatchEvent(new FocusEvent('focusout', { bubbles: true })); return 'ok'; })()`);
    await waitFor(`document.querySelector('.entry-form .totp-status.warn') !== null`, 5000, '无效密钥的提示');
    await ev(`document.querySelector('.entry-form button.primary').click(); 'ok'`);
    await sleep(700);
    const stillOpen = await ev(`document.querySelector('.entry-form') !== null`);
    const storedAfterReject = await ev(`window.safeVault.list().then(l => l.find(e => e.title === ${JSON.stringify(TOTP_TITLE)})?.totp?.secret)`);
    assert(stillOpen && storedAfterReject === TOTP_SECRET, '无效密钥保存被拦下，库里的设置没变', JSON.stringify({ stillOpen, storedAfterReject }));
    await ev(`document.querySelector('.entry-form .totp-clear').click(); 'ok'`);
    await ev(`document.querySelector('.entry-form button.primary').click(); 'ok'`);
    await waitFor(`!document.querySelector('.modal-backdrop')`, 8000, '移除验证码后保存');
    assert(await ev(`window.safeVault.list().then(l => l.find(e => e.title === ${JSON.stringify(TOTP_TITLE)})?.totp === undefined)`), '移除后记录不再带验证码');
    assert(!(await ev(`${rowSel}?.querySelector('.entry-mark') ?? null`)), '记录行的验证码标记随之消失');
    // 备份往返：带上验证码导出 → 删掉这条记录 → 恢复，验证码设置跟着回来。
    await ev(`window.safeVault.list().then(l => window.safeVault.save({ ...l.find(e => e.title === ${JSON.stringify(TOTP_TITLE)}), totp: { secret: ${JSON.stringify(TOTP_SECRET)} } }))`);
    const totpId = await ev(`window.safeVault.list().then(l => l.find(e => e.title === ${JSON.stringify(TOTP_TITLE)}).id)`);
    await ev(nav('设置'));
    await waitFor(`document.querySelector('.backup-card input[placeholder="设置独立的备份口令"]')`, 5000, '设置页的备份卡片');
    await ev(`window.__set(document.querySelector('.backup-card input[placeholder="设置独立的备份口令"]'), 'BackupPass!2026'); 'ok'`);
    await ev(`[...document.querySelectorAll('.backup-actions button')].find(b => b.textContent.includes('导出加密备份')).click(); 'ok'`);
    await waitFor(`[...document.querySelectorAll('.toast')].some(t => t.textContent.includes('已导出'))`, 20000, '导出成功提示');
    assert(!fs.readFileSync(backupFile, 'utf8').includes(TOTP_SECRET), '备份文件里没有验证码密钥明文');
    await ev(`window.safeVault.remove(${JSON.stringify(totpId)}); 'ok'`);
    await ev(`window.confirm = () => true; 'ok'`);
    await ev(`window.__set(document.querySelector('.backup-card input[placeholder="输入创建备份时使用的口令"]'), 'BackupPass!2026'); 'ok'`);
    const restoreBtn15 = `[...document.querySelectorAll('.backup-card button')].find(b => b.textContent.includes('选择备份文件并恢复'))`;
    await waitUntil(`!${restoreBtn15}.disabled`, 8000, '恢复按钮可用');
    await ev(`${restoreBtn15}.click(); 'ok'`);
    await waitUntil(`[...document.querySelectorAll('.toast')].some(t => t.textContent.includes('恢复成功')) || document.querySelector('.backup-card .error')`, 20000, '恢复结束');
    const restored = await ev(`window.safeVault.list().then(l => JSON.stringify(l.find(e => e.id === ${JSON.stringify(totpId)})?.totp))`);
    assert(restored === JSON.stringify({ secret: TOTP_SECRET, algorithm: 'SHA1', digits: 6, period: 30 }), '备份恢复后，验证码设置跟着回来', restored);
    // --- 16. 1.3 之前的记录没有密码修改时间：详情里只显示“未知”，不断言原因 ---
    // 这类记录现在只能来自旧数据和旧备份，应用自己已经造不出来，所以用一个辅助进程直接往测试保险箱里写一条。
    const seeded = spawnSync(require('electron'), [path.join(ROOT, 'tests', 'legacy-seed.cjs')], { env: { ...process.env, ELECTRON_RUN_AS_NODE: '1', SAFEVAULT_SEED_DIR: dataDir, SAFEVAULT_SEED_PW: MASTER }, encoding: 'utf8' });
    assert(seeded.status === 0, '往测试保险箱里写入一条没有密码修改时间的旧记录', (seeded.stderr || '').slice(-400));
    await ev(nav('密码库'));
    await ev(`document.querySelector('.toolbar button[title="刷新"]').click(); 'ok'`);
    const legacyRow = `[...document.querySelectorAll('.entry-row')].find(r => r.textContent.includes('E2E 旧记录'))`;
    await waitFor(`!!${legacyRow}`, 8000, '旧记录出现在列表里');
    await ev(`${legacyRow}.querySelector('button.entry-main').click(); 'ok'`);
    await waitFor(`document.querySelector('.detail-panel')`, 5000, '旧记录的详情面板');
    assert(await ev(fieldText('.detail-panel', '密码修改时间')) === '未知', '没有密码修改时间的旧记录只显示“未知”');
    // --- 17. 回收站：删除 → 还原 / 彻底删除 / 清空；锁定后不残留；解锁时清掉到期记录 ---
    const TRASH_TITLE = 'E2E 回收站记录', TRASH_PW = 'TrashPass#2026xyz', TRASH_NOTES = '回收站里的备注';
    const trashId = await ev(`window.safeVault.save(${JSON.stringify({ title: TRASH_TITLE, username: 'trash-user', password: TRASH_PW, url: '', category: '网站', notes: TRASH_NOTES, favorite: false })}).then(r => r.id)`);
    const trashApi = expr => ev(`window.safeVault.listTrash().then(t => ${expr})`);
    const trashSeed = env => spawnSync(require('electron'), [path.join(ROOT, 'tests', 'trash-seed.cjs')], { env: { ...process.env, ELECTRON_RUN_AS_NODE: '1', SAFEVAULT_SEED_DIR: dataDir, SAFEVAULT_SEED_PW: MASTER, ...env }, encoding: 'utf8' });
    // 走界面删除按钮（与真实用户同一入口）。确认框换成记录文案的版本，顺便核对它写了什么。
    await ev(nav('密码库'));
    await ev(`document.querySelector('.toolbar button[title="刷新"]').click(); 'ok'`);
    await ev(`window.confirm = m => { window.__confirm = m; return true; }; 'ok'`);
    const trashRowSel17 = `[...document.querySelectorAll('.entry-row')].find(r => r.textContent.includes(${JSON.stringify(TRASH_TITLE)}))`;
    await waitFor(`!!${trashRowSel17}`, 8000, '回收站测试记录出现在列表里');
    await ev(`${trashRowSel17}.querySelector('button[title="删除"]').click(); 'ok'`);
    await waitFor(`[...document.querySelectorAll('.toast')].some(t => t.textContent.includes('已移到回收站'))`, 8000, '删除后的提示');
    const confirmText17 = await ev(`window.__confirm`);
    assert(confirmText17.includes('回收站') && confirmText17.includes('30 天'), '删除确认框写明可在回收站恢复、保留 30 天', confirmText17);
    assert(await trashApi(`t.some(x => x.id === ${JSON.stringify(trashId)})`), '删除后记录进了回收站');
    assert(!(await ev(`window.safeVault.list().then(l => l.some(e => e.id === ${JSON.stringify(trashId)}))`)), '删除后记录不在密码库列表里');
    // 回收站页：只有摘要，没有密码、备注和验证码密钥
    await ev(nav('回收站'));
    // 回收站里还有前面小节通过界面删掉的记录，所以一律按 id 只认这一条。
    const trashItemSel17 = JSON.stringify(`.trash-row[data-id="${trashId}"]`); // 带引号的字面量，可以直接拼进页面表达式
    await waitFor(`!!document.querySelector(${trashItemSel17})`, 8000, '回收站页出现这条记录');
    const trashText17 = await ev(`document.querySelector(${trashItemSel17}).textContent`);
    assert(trashText17.includes(TRASH_TITLE) && trashText17.includes('trash-user') && trashText17.includes('还有 30 天彻底删除'), '回收站行显示名称、用户名和剩余天数', trashText17);
    assert(!trashText17.includes(TRASH_PW) && !trashText17.includes(TRASH_NOTES), '回收站页面不显示密码和备注');
    const trashKeys17 = await trashApi('t.map(x => Object.keys(x).join(","))');
    const summaryKeys17 = ['id', 'title', 'username', 'category', 'deletedAt', 'expiresAt'].join(',');
    assert(trashKeys17.every(k => k === summaryKeys17), '回收站接口只返回摘要字段', JSON.stringify(trashKeys17));
    await shot('trash-light');
    // 还原：回到密码库，内容完整
    await ev(`document.querySelector(${trashItemSel17} + ' .trash-actions button').click(); 'ok'`);
    await waitFor(`[...document.querySelectorAll('.toast')].some(t => t.textContent.includes('已还原「' + ${JSON.stringify(TRASH_TITLE)} + '」'))`, 8000, '还原后的提示');
    await waitFor(`!document.querySelector(${trashItemSel17})`, 8000, '还原后这条记录离开回收站');
    const restoredEntry17 = await ev(`window.safeVault.list().then(l => JSON.stringify(l.find(e => e.id === ${JSON.stringify(trashId)})) || '')`);
    assert(restoredEntry17.includes(TRASH_PW) && restoredEntry17.includes(TRASH_NOTES), '还原后记录回到密码库，密码和备注都在', restoredEntry17.slice(0, 60));
    // 彻底删除：只能删回收站里的，删掉后无法还原
    await ev(`window.safeVault.remove(${JSON.stringify(trashId)}); 'ok'`);
    await ev(nav('回收站'));
    await waitFor(`!!document.querySelector(${trashItemSel17})`, 8000, '记录再次进入回收站');
    await ev(`document.querySelectorAll(${trashItemSel17} + ' .trash-actions button')[1].click(); 'ok'`);
    await waitFor(`[...document.querySelectorAll('.toast')].some(t => t.textContent.includes('已彻底删除'))`, 8000, '彻底删除后的提示');
    const confirmDestroy17 = await ev(`window.__confirm`);
    assert(confirmDestroy17.includes('无法恢复'), '彻底删除的确认框写明无法恢复', confirmDestroy17);
    assert(!(await trashApi(`t.some(x => x.id === ${JSON.stringify(trashId)})`)), '彻底删除后这条记录不在回收站里');
    const afterDestroy17 = await ev(`window.safeVault.restoreEntry(${JSON.stringify(trashId)}).then(r => JSON.stringify(r))`);
    assert(afterDestroy17 === JSON.stringify({ ok: true, restored: 0 }), '彻底删除后无法还原', afterDestroy17);
    // 清空回收站
    await ev(`(async () => { for (const i of [1, 2]) { const r = await window.safeVault.save({ title: 'E2E 待清空 ' + i, username: 'u' + i, password: 'BulkPass#2026xyz' }); await window.safeVault.remove(r.id); } return 'ok'; })()`);
    await ev(nav('回收站'));
    await waitFor(`[...document.querySelectorAll('.trash-row')].some(r => r.textContent.includes('E2E 待清空 1')) && [...document.querySelectorAll('.trash-row')].some(r => r.textContent.includes('E2E 待清空 2'))`, 8000, '新删的两条记录在回收站里');
    const beforeEmpty17 = await trashApi('t.length');
    await ev(`[...document.querySelectorAll('.heading-actions button')].find(b => b.textContent.includes('清空回收站')).click(); 'ok'`);
    await waitFor(`[...document.querySelectorAll('.toast')].some(t => t.textContent.includes('已清空回收站，共 ${beforeEmpty17} 条'))`, 8000, '清空后的提示');
    await waitFor(`!!document.querySelector('.trash-empty')`, 8000, '清空后回收站为空');
    // 锁定后：回收站内容不留在页面上，回收站相关接口一律拒绝
    await ev(`(async () => { const r = await window.safeVault.save({ title: 'E2E 保留期内', username: 'kept-user', password: 'KeptPass#2026xyz' }); await window.safeVault.remove(r.id); return 'ok'; })()`);
    await ev(nav('回收站'));
    await waitFor(`document.querySelectorAll('.trash-row').length === 1`, 8000, '保留期内的记录在回收站里');
    await ev(`document.querySelector('button[title="切换到暗色主题"]').click(); 'ok'`);
    await waitUntil(`document.documentElement.dataset.theme === 'dark'`, 8000, '切到暗色主题');
    await sleep(500); // 等主题切换的过渡动画结束再截图，否则截到的是半明半暗的中间状态
    await shot('trash-dark');
    await ev(`document.querySelector('button[title="切换到明亮主题"]').click(); 'ok'`);
    await waitUntil(`document.documentElement.dataset.theme === 'light'`, 8000, '切回明亮主题');
    await ev(`document.querySelector('button[title="锁定保险箱"]').click(); 'ok'`);
    await waitFor(`!document.querySelector('.app-shell')`, 8000, '锁定后回到认证页');
    assert(!(await ev(`document.body.innerText`)).includes('E2E 保留期内'), '锁定后页面上没有回收站记录的名称');
    for (const [name, call] of [['取回收站列表', 'listTrash()'], ['还原', `restoreEntry('x')`], ['彻底删除', `destroyEntry('x')`], ['清空', 'emptyTrash()']]) {
      assert(await ev(`window.safeVault.${call}.then(() => 'resolved', e => 'rejected')`) === 'rejected', `锁定后不能${name}`);
    }
    // 解锁时清掉到期记录：趁锁定时直接往库里写一条 31 天前删除的，解锁后直接读库核对（不经过会顺带清理的回收站接口）。
    const seededTrash17 = trashSeed({});
    assert(seededTrash17.status === 0, '往测试保险箱里写入一条 31 天前删除的记录', (seededTrash17.stderr || '').slice(-400));
    await ev(`(() => { const i = document.querySelector('.auth-form input[type=password]'); window.__set(i, ${JSON.stringify(MASTER)}); return 'ok'; })()`);
    await ev(`document.querySelector('.auth-form button.primary').click(); 'ok'`);
    await waitFor(`document.querySelector('.app-shell')`, 30000, '重新解锁');
    const trashedInDb17 = trashSeed({ SAFEVAULT_TRASH_REPORT: '1' });
    assert(trashedInDb17.status === 0 && JSON.parse(trashedInDb17.stdout).length === 1 && !trashedInDb17.stdout.includes('e2e-expired-trash'), '解锁时清掉已到期的记录，保留期内的还在', (trashedInDb17.stdout || trashedInDb17.stderr || '').slice(0, 200));
    assert(await ev(`window.safeVault.list().then(l => l.some(e => e.title === 'E2E 过期待清'))`) === false, '到期记录没有回到密码库');
    assert(await trashApi('JSON.stringify(t.map(x => x.title))') === JSON.stringify(['E2E 保留期内']), '解锁后回收站里只剩保留期内的记录');
    // 剪贴板 30 秒自动清理：复制后等满 30 秒再读。期间别的程序改过剪贴板就无从判断，只记录不判失败。
    await ev(nav('密码库'));
    await ev(`${rowSel}.querySelector('button.entry-main').click(); 'ok'`);
    await waitFor(`document.querySelector('.totp-row button[title="复制验证码"]') !== null`, 8000, '详情面板的验证码');
    await ev(`(() => { document.querySelector('.totp-row button[title="复制验证码"]').click(); return 'ok'; })()`);
    await sleep(31500);
    const clipLater = readClipboard();
    if (clipLater === '') ok('复制 30 秒后剪贴板被清空');
    else if (/^\d{6}$/.test(clipLater || '')) fail('复制 30 秒后剪贴板被清空', '剪贴板里仍是 6 位验证码');
    else console.log('# 未判断“复制 30 秒后清空”：这个平台读不了剪贴板，或期间已被其他程序改动');
    ws.close();
  } finally {
    killApp();
    await sleep(800);
    try { fs.rmSync(dataDir, { recursive: true, force: true }); } catch (_) { /* 临时目录清理失败不影响结果 */ }
  }

  await recoveryScenario(exe);

  console.log(`\n# tests ${passed + failed} · pass ${passed} · fail ${failed}`);
  process.exit(failed === 0 ? 0 : 1);
}

// --- 数据库损坏后的恢复（独立场景：自己的数据目录、自己的应用实例） ---
// 主流程的保险箱是好的，这个场景需要「数据目录里只有一个损坏的数据库」，所以另起一个实例。
// 自动锁定阈值设为应用提供的最小值 1 分钟：恢复必须刷新「上次活动时间」，否则应用已闲置超过阈值时，
// 恢复成功的下一秒就会被空闲监视锁上（这个 bug 在手动验证时出现过）。
async function recoveryScenario(exe) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'safevault-e2e-recovery-'));
  const dialogDir = path.join(dir, 'dialog');
  fs.mkdirSync(dialogDir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'ui-settings.json'), JSON.stringify({ autoLockMinutes: 1, minimizeToTray: true, globalShortcutEnabled: true }));
  const dbPath = path.join(dir, 'safevault.sqlite');
  const GARBAGE = 'this is not a sqlite file at all, just garbage bytes';
  fs.writeFileSync(dbPath, GARBAGE);
  const garbageHash = crypto.createHash('sha256').update(GARBAGE).digest('hex');

  // 一份真实的加密备份：两条记录，其中一条在自定义分类里。用导出函数生成，不绕过任何校验。
  const NEW_MASTER = 'Recovered!Vault#2027';
  const BACKUP_PW = 'BackupPass!2026';
  const backupPath = path.join(dialogDir, 'test-export.svbackup'); // pickOpenPath 在测试模式下固定读这个名字
  await makeBackupWith(backupPath, BACKUP_PW);

  const child = spawn(exe, [...(process.env.E2E_EXE ? [] : ['.']), '--remote-debugging-port=0', ...(SHOTS ? ['--disable-features=CalculateNativeWinOcclusion'] : [])], {
    cwd: ROOT,
    env: (() => { const e = { ...process.env, SAFEVAULT_DATA_DIR: dir, SAFEVAULT_TEST_DIALOG_DIR: dialogDir }; delete e.ELECTRON_RUN_AS_NODE; return e; })(),
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const killApp = () => {
    if (child.exitCode !== null) return;
    if (process.platform === 'win32') spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F']);
    else child.kill('SIGTERM');
  };
  process.on('exit', killApp);

  const t0 = Date.now();
  try {
    const port = await new Promise((resolve, reject) => {
      let buf = '';
      const onData = d => {
        buf += d.toString();
        const m = buf.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)/);
        if (m) resolve(+m[1]);
      };
      child.stdout.on('data', onData);
      child.stderr.on('data', onData);
      child.on('exit', code => reject(new Error(`Electron 提前退出（code=${code}）`)));
      setTimeout(() => reject(new Error('等待 CDP 端口超时')), 30000);
    });
    const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    const page = list.find(t => t.type === 'page');
    const ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('CDP WebSocket 连接失败')); });
    let msgId = 0; const pending = new Map();
    ws.onmessage = e => { const m = JSON.parse(e.data); if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); } };
    const call = (method, params = {}) => Promise.race([
      new Promise(res => { const i = ++msgId; pending.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); }),
      new Promise((_, rej) => setTimeout(() => rej(new Error(`CDP 调用超时：${method}`)), 20000)),
    ]).then(m => { if (m.error) throw new Error(`CDP 返回错误（${method}）：${m.error.message}`); return m; });
    const ev = async expression => {
      const r = (await call('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true })).result.result;
      if (r.type === 'object' && r.subtype === 'error') throw new Error('页面错误: ' + r.description);
      return r.value;
    };
    const waitFor = async (expr, timeout, label) => {
      const s = Date.now();
      for (;;) {
        if (await ev(`!!(${expr})`)) return true;
        if (Date.now() - s > timeout) throw new Error('timeout: ' + (label || expr));
        await sleep(250);
      }
    };
    const shot = async name => {
      if (!SHOTS) return;
      const r = await call('Page.captureScreenshot', { format: 'png' });
      if (!r.result || !r.result.data) throw new Error('截图失败：' + name);
      fs.writeFileSync(path.join(SHOTS, `${name}.png`), Buffer.from(r.result.data, 'base64'));
    };
    await waitFor(`document.querySelector('.recovery-card')`, 20000, '恢复页');
    await ev(`window.__set = (el, v) => { Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })); }; 'ok'`);
    const state = () => ev(`(() => { const q = s => document.querySelector(s); const start = [...document.querySelectorAll('.recovery-dialog button')].find(b => b.textContent.includes('开始恢复')); return {
      recoveryPage: !!q('.recovery-card'), authPage: !!q('.auth-form'), shell: !!q('.app-shell'), dialog: !!q('.recovery-dialog'),
      h1: q('h1') ? q('h1').textContent : null, lead: q('.recovery-lead') ? q('.recovery-lead').textContent : null,
      dataDir: q('.recovery-path code') ? q('.recovery-path code').textContent : null,
      error: q('.recovery-dialog .error') ? q('.recovery-dialog .error').textContent : null,
      hint: q('.recovery-dialog .pw-hint') ? q('.recovery-dialog .pw-hint').textContent : null,
      file: q('.recovery-filename') ? q('.recovery-filename').textContent : null,
      startDisabled: start ? start.disabled : null,
      titles: [...document.querySelectorAll('.entry-row .entry-info b')].map(b => b.textContent),
    }; })()`);

    // --- 恢复页 ---
    let s = await state();
    assert(s.recoveryPage && !s.authPage && !s.shell, '数据库损坏时主窗口出现，停在恢复页而不是解锁页', JSON.stringify(s));
    assert(s.h1 === '数据库无法打开' && /无法读取|损坏/.test(s.lead || ''), '恢复页写明失败原因', JSON.stringify({ h1: s.h1, lead: s.lead }));
    assert(path.resolve(s.dataDir || '') === path.resolve(dir), '恢复页显示数据目录的完整路径', s.dataDir);
    const fileHashNow = () => crypto.createHash('sha256').update(fs.readFileSync(dbPath)).digest('hex');
    assert(fileHashNow() === garbageHash && !fs.readdirSync(dir).some(f => f.includes('.corrupt-')), '启动和显示恢复页期间，损坏文件一个字节都没动');
    await sleep(400); // 等主题切换之类的过渡结束再截图
    await shot('recovery-page');

    // --- 对话框：弱主密码 ---
    await ev(`[...document.querySelectorAll('.recovery-card button')].find(b => b.textContent.includes('从备份恢复')).click(); 'ok'`);
    await waitFor(`document.querySelector('.recovery-dialog')`, 5000, '恢复对话框');
    s = await state();
    assert(s.dialog && s.startDisabled === true && (s.file === null || s.file === '尚未选择'), '对话框打开时还没选备份，「开始恢复」不可点', JSON.stringify(s));
    await ev(`[...document.querySelectorAll('.recovery-dialog button')].find(b => b.textContent.includes('选择备份')).click(); 'ok'`);
    await waitFor(`document.querySelector('.recovery-filename') && document.querySelector('.recovery-filename').textContent !== '尚未选择'`, 8000, '选中备份文件');
    const fill = (a, b, c) => ev(`(() => { const i = document.querySelectorAll('.recovery-dialog input'); window.__set(i[0], ${JSON.stringify(a)}); window.__set(i[1], ${JSON.stringify(b)}); window.__set(i[2], ${JSON.stringify(c)}); return i.length; })()`);
    assert(await fill(BACKUP_PW, 'password123456', 'password123456') === 3, '对话框有备份口令、新主密码、确认三个输入框');
    await sleep(300);
    s = await state();
    assert(/常见|容易/.test(s.hint || '') && s.startDisabled === true, '弱主密码即时提示，「开始恢复」不可点', JSON.stringify({ hint: s.hint, startDisabled: s.startDisabled }));
    await shot('recovery-dialog-weak');

    // --- 对话框：备份口令错误 ---
    await fill('WrongBackupPw!2026', NEW_MASTER, NEW_MASTER);
    await sleep(300);
    await ev(`[...document.querySelectorAll('.recovery-dialog button')].find(b => b.textContent.includes('开始恢复')).click(); 'ok'`);
    await waitFor(`document.querySelector('.recovery-dialog .error')`, 20000, '备份口令错误的提示');
    s = await state();
    assert(/备份口令错误/.test(s.error || '') && s.dialog && s.recoveryPage, '备份口令错误时报错并停在对话框', JSON.stringify({ error: s.error, dialog: s.dialog }));
    assert(fileHashNow() === garbageHash && !fs.readdirSync(dir).some(f => f.includes('.corrupt-')), '备份口令错误时，损坏文件原名原内容都不变');

    // --- 等应用闲置超过自动锁定阈值（1 分钟）：恢复必须刷新「上次活动时间」 ---
    const idleLeft = 65 * 1000 - (Date.now() - t0);
    if (idleLeft > 0) await sleep(idleLeft);

    // --- 恢复成功 ---
    await fill(BACKUP_PW, NEW_MASTER, NEW_MASTER);
    await sleep(300);
    await ev(`[...document.querySelectorAll('.recovery-dialog button')].find(b => b.textContent.includes('开始恢复')).click(); 'ok'`);
    await waitFor(`document.querySelector('.app-shell')`, 30000, '恢复后进入主界面');
    s = await state();
    assert(s.shell && !s.recoveryPage && !s.dialog, '恢复后直接进入密码库，不用再解锁一次', JSON.stringify(s));
    assert(JSON.stringify(s.titles) === JSON.stringify(['GitHub', 'Netflix']), '备份里的两条记录都回来了', JSON.stringify(s.titles));
    // 空闲监视每秒跑一次。恢复若没有刷新「上次活动时间」，下面这几次读取之间就会被锁（回到解锁页）。
    for (const ms of [2000, 2000, 3000]) {
      await sleep(ms);
      s = await state();
      assert(s.shell && !s.authPage, '恢复后仍处于已解锁（应用已闲置超过自动锁定阈值，恢复必须刷新「上次活动时间」）', JSON.stringify(s));
    }
    const st = await ev(`window.safeVault.status()`);
    assert(st.needsRecovery === false && st.exists === true && st.unlocked === true, '主进程状态：不再需要恢复、保险箱存在、已解锁', JSON.stringify(st));
    await shot('recovery-done');
    // 损坏文件的副本留在旁边，内容与原文件相同；新库能用新主密码解开。
    const saved = fs.readdirSync(dir).filter(f => f.startsWith('safevault.sqlite.corrupt-'));
    assert(saved.length === 1 && fs.readFileSync(path.join(dir, saved[0]), 'utf8') === GARBAGE, '损坏文件被改名保留在旁边，内容不变', JSON.stringify(saved));
    // 如果回归发生了（上面已记失败），此刻已经在解锁页，没有锁定按钮可点；直接往下走，
    // 让「新主密码能解锁」「没有明文」这两条照样得出结论，而不是在这里中断。
    if (await ev(`!!document.querySelector('.app-shell')`)) {
      await ev(`document.querySelector('.sidebar-bottom .nav-item').click(); 'ok'`);
      await waitFor(`document.querySelector('.auth-form')`, 5000, '锁定');
    }
    await ev(`(() => { window.__set(document.querySelector('.auth-form input[type=password]'), ${JSON.stringify(NEW_MASTER)}); return 'ok'; })()`);
    await ev(`document.querySelector('.auth-form button.primary').click(); 'ok'`);
    await waitFor(`document.querySelector('.app-shell')`, 30000, '用新主密码解锁');
    ok('恢复后设的新主密码可以解锁');
    const raw = fs.readFileSync(dbPath).toString('latin1');
    assert(!raw.includes(NEW_MASTER) && !raw.includes('Recover-Me#2027'), '新数据库文件里没有主密码和记录密码的明文');
    ws.close();
  } finally {
    killApp();
    await sleep(800);
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) { /* 临时目录清理失败不影响结果 */ }
  }
}

// 用 backup.cjs 的导出函数生成一份真实的加密备份（两条记录，一条在自定义分类「订阅」里）。
// 走 Electron 的运行时：better-sqlite3 是按 Electron 的 ABI 编译的，普通 Node 加载不了。
function makeBackupWith(file, password) {
  const script = `
    const path = require('node:path'); const fs = require('node:fs'); const os = require('node:os'); const crypto = require('node:crypto');
    const root = ${JSON.stringify(ROOT)};
    const { openDatabase } = require(path.join(root, 'electron', 'db-safety.cjs'));
    const { encryptObject } = require(path.join(root, 'electron', 'vault-crypto.cjs'));
    const { writeBackupFile } = require(path.join(root, 'electron', 'backup.cjs'));
    const { listCategories } = require(path.join(root, 'electron', 'categories.cjs'));
    (async () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'safevault-e2e-mkbk-'));
      try {
        const db = openDatabase(path.join(dir, 'src.sqlite'));
        const key = crypto.randomBytes(32);
        db.prepare("INSERT INTO meta(key,value) VALUES('salt','x')").run();
        db.prepare("INSERT INTO meta(key,value) VALUES('verifier','x')").run();
        const at = '2026-06-01T00:00:00.000Z';
        const add = db.prepare('INSERT INTO entries(id,nonce,ciphertext,tag,created_at,updated_at) VALUES(@id,@nonce,@ciphertext,@tag,@created_at,@updated_at)');
        const rows = [['r1', '网站', 'GitHub', 'octocat', 'Recover-Me#2027'], ['r2', '订阅', 'Netflix', 'ren@example.com', 'Stream-Pw!5511']];
        for (const [id, category, title, username, password] of rows) {
          add.run({ id, ...encryptObject(id, { title, username, password, url: '', category, notes: '', favorite: false }, key), created_at: at, updated_at: at });
        }
        listCategories(db, key);
        await writeBackupFile(db, key, ${JSON.stringify(password)}, ${JSON.stringify(file)});
        db.close(); key.fill(0);
        console.log('BACKUP_OK');
      } finally { fs.rmSync(dir, { recursive: true, force: true }); }
    })().catch(e => { console.error(e && e.message); process.exit(1); });
  `;
  const r = spawnSync(require('electron'), ['--eval', script], { cwd: ROOT, encoding: 'utf8', env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' } });
  if (r.status !== 0 || !String(r.stdout).includes('BACKUP_OK')) throw new Error('生成测试备份失败：' + (r.stderr || r.stdout));
}

main().catch(err => {
  console.error(`\n# e2e 异常终止：${err.message}`);
  process.exit(1);
});
