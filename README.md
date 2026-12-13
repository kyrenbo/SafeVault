# SafeVault Desktop（Windows 优先）

一个本地优先的密码保险箱 Demo，采用 Electron + React + SQLite。

## 功能
- 首次启动创建保险箱；后续使用主密码解锁
- Argon2id 派生 256-bit 主密钥
- AES-256-GCM 加密每条密码记录，随机 96-bit nonce，记录 ID 作为 AAD
- SQLite 仅保存密文、nonce、认证标签和时间戳
- 添加、编辑、删除、收藏、搜索、分类
- 本机随机密码生成器
- 本地基础安全检查（短密码、重复密码）
- 5 分钟无操作自动锁定；系统休眠时自动锁定
- 剪贴板复制后 30 秒尝试清理，且不会清除已被其他内容替换的剪贴板
- 启动时检查数据库完整性与结构，异常时安全停止，不静默重建或覆盖数据库
- 备份恢复为事务性原子替换，任一步失败自动回滚

## 环境
- Node.js 20 LTS 或更新的 LTS
- Windows 10/11（macOS/Linux 也可尝试）

## 运行
```bash
npm install
npm run dev
```

## 构建前端
```bash
npm run build
npm start
```

## 数据位置
数据库存放于 Electron `app.getPath("userData")/safevault.sqlite`。
Windows 通常位于 `%APPDATA%/safevault-desktop/safevault.sqlite`。

## 重要安全说明
这是可运行的学习/原型项目，不应未经独立安全审计就存放真实的高价值凭据。
- 主密码不会被保存；主密码丢失意味着数据不可恢复。
- 当前实现使用 Argon2id（timeCost=3, memoryCost=64 MiB, parallelism=1）。正式发布前应在目标硬件上做参数校准，并增加限速/延迟策略。
- Node/Electron 进程内解密的密码会短暂存在内存；JavaScript 字符串无法可靠擦除。锁定会释放密钥引用，但不能保证物理内存清零。
- 自动锁定会清除保险箱密钥引用，但 JavaScript 字符串和运行时内存无法保证被物理擦除。剪贴板清理也受操作系统剪贴板实现限制。
- 当前不提供云同步；尚未实现浏览器自动填充、MFA/TOTP、泄露库查询、自动更新和可配置锁定时间。
- 应使用可信来源安装依赖，锁定 lockfile，审计 Electron/Node 依赖，并签名发布包。
- Electron 窗口启用 contextIsolation、sandbox、nodeIntegration=false，并使用窄接口 preload bridge。
- 内容安全策略在 `index.html` 中；开发服务器规则仅用于本地开发。
- 不要把数据库文件、主密码或解密密钥提交到版本控制。

## 当前数据模型
`meta`: salt、HMAC verifier、版本号。
`entries`: id、nonce、ciphertext、tag、created_at、updated_at。
每条记录的 JSON（名称、用户名、密码、网址、分类、备注、收藏状态）整体加密。


## 1.0.1 更新说明

新增密码库右侧详情面板、内置分类浏览页和设置说明页。当前版本仍属于开发原型，未经独立安全审计前，不建议存放真实高价值凭据。

### 1.0.2 加密备份
在设置页输入至少 12 个字符的独立备份口令，可导出 `.svbackup` 加密备份；恢复时选择备份文件并输入原备份口令。恢复会替换当前保险箱的全部密码记录，恢复前请先导出当前数据。备份口令不会保存，遗失后无法解密备份。恢复后的记录由当前保险箱主密码重新加密。请将备份文件和口令分别妥善保管。

### 1.0.3 自动锁定与剪贴板保护
连续 5 分钟无键盘或鼠标操作时，主进程自动锁定保险箱；系统进入休眠时也会锁定。复制到系统剪贴板的内容在 30 秒后尝试清理，仅当剪贴板仍保留 SafeVault 最近复制的内容时才清理。锁定时也会清理该内容。自动锁定时长暂不可配置。

### 1.0.4 备份校验与安全回归
备份解析现在独立为 `electron/backup-format.cjs`，对格式版本、KDF 参数、Base64 规范编码、salt/nonce/tag 长度、密文大小、记录 ID、字段长度和时间字段进行校验。导出端限制明文备份大小，避免生成超过导入上限的文件。解密临时 Buffer 和备份派生密钥会在完成后尝试清零。

运行自动化格式与认证加密回归测试：
```bash
npm test
```
这些测试不代替 Electron/SQLite/Argon2 端到端测试或 Windows 实机测试。

### 1.0.5 数据库启动安全检查
`electron/db-safety.cjs` 在启动时校验数据库完整性与表结构，空文件、损坏文件、缺表或缺字段时安全停止并提示，不再静默重建。备份恢复改为事务内原子替换（删除、插入、完整性检查），任一步失败自动回滚。`npm test` 以 `ELECTRON_RUN_AS_NODE=1 electron --test` 运行，与 Electron 共用原生模块 ABI，并包含真实 SQLite 集成测试。

### 1.0.6 端到端测试与字体可读性
新增 `npm run test:e2e`：在真实 Electron 中以隔离数据目录跑端到端断言（创建、锁定、错误口令、解锁、记录管理、密码显隐、锁定清空、加密落盘、字体 token）。界面建立 typography tokens 并全局放大一档。5 分钟自动锁定、休眠锁定与剪贴板清理仍需人工实测。

### 1.0.7 主题切换
界面色板 token 化（30 个语义色变量），新增暗色主题：顶栏太阳/月亮图标一键切换，设置页“外观”可选跟随系统（默认，联动 Windows 深浅色）/明亮/暗色，选择持久化保存。`test:e2e` 增至 22 项断言（含主题切换、背景色计算值、localStorage 持久化）。
