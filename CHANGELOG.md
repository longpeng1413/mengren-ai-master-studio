# 版本更新日志（CHANGELOG）

本仓库完整记录「土豆姐 AI 大师研发体系」跨机部署与分享套件的每一次公开演进，方便随时在多台电脑一键同步更新，也方便任意 AI 或开发者审阅历史变更。

## [v1.3.2] - 2026-12-21（物理级防绕过三联铁门 + 全功能验收机器人强制锁，核心基线 `c58860d78a25` 保持不变）

### 根治“AI 绕过插件/跳过全功能验收机器人/交付未验半成品”的 14 道物理硬锁
- **新增物理级三联生命周期钩子引擎（`02-全局自动化配套层/tools/studio-delivery-gate-hook.mjs` + `hooks.fragment.json`）**：
  - **`PreToolUse` 工具前硬拦截**（覆盖 `run_command`、`mcp_agy-fast_fast_run_checks` 及全部文件编辑/写入工具）：
    1. 拦截 Tauri 项目裸跑 `cargo build --release` / `-r` / `--profile release`（防止漏掉 `custom-protocol` 编出连本地开发端口的黑屏空壳）；
    2. 拦截未拿到本轮最终构建后真机回执、官方全功能验收机器人全绿凭证与 `freeze-and-verify` 绿灯前，向桌面/交付目录拷贝可执行产物（`.exe` / `.apk` 等）；
    3. 拦截未跑通项目全功能验收机器人前直接执行正式发版/正式打包/上线部署命令；
    4. 物理防篡改与自保护：禁止 AI 直接手写/修改 `.audit/verify-pass-*`、`delivery-qualified-*`、`runtime-verify-*`、`studio-gate-states`、删除 `.agents/studio-project.json`，或直接修改全局 `~/.gemini/config/hooks.json` 关闭监管。
  - **`PostToolUse` 工作区级黑匣子账本 + Git 真实变更指纹**：
    - 跨子智能体、跨 Shell 改码与跨 `/compact` 压缩共享工作区账本，改码或重编立刻废止旧验证通关印章；
    - 免疫后台任务秒返“假通过”：不凭工具无报错就信以为真，只认磁盘真实防伪回执与有效 `exitCode === 0` 证据。
  - **`Stop` 停机物理防盗门（`decision: "continue"` / Claude `decision: "block"`）**：
    - AI 改码/构建/投放产物后试图停机交差时，强制核验建单、冻结单测、整单终审（`verify-delivery`）、受影响全端真机实测与官方全功能验收机器人全部绿灯；缺任一项直接物理打回返工（纯问答/只读零误伤，设 3 次防死循环熔断）。
  - **不可伪造真机执行签发器（`--run-verified`）与全功能验收机器人强制锁**：
    - 自动发现任意项目 `package.json` / `scripts/` / `.agents/studio-project.json` 中的官方全功能验收机器人（如 `npm run verify:accept`、`test:e2e`、`e2e-robot`），拒签 `doctor` / `--help` 与临时局部小探针（`probe-*.mjs`）顶替全功能机器人，并绑定源码指纹、产物 SHA-256 与 HMAC 防伪签名。
- **全局铁律与跨宿主同步升级**：
  - 全局规则（`studio-lifecycle-and-bootstrap.md`、`GEMINI.recommended.md`）与项目初始化模板（`studio-project-bootstrap.mjs`）强制写入「任何软件项目都必须设计并维护全功能验收机器人，发布测试版后必须全绿通过方可发布正式版，严禁让老板在中间测试反馈」；
  - `scripts/install-universal.mjs` 同步为 Claude Code 接入 `PreToolUse` + `PostToolUse` + `Stop` 完整防绕过物理门禁；
  - 新增 `tests/delivery-gate-hook.test.mjs`（14 项红队攻防场景全覆盖）及安装自检 `deliveryGateHooks`，`npm test` 13/13 全绿。

## [v1.3.1] - 2026-12-21（15 大口令离线手册、多 AI 部署命令与 Release 零滞后全仓对齐，核心基线 `c58860d78a25` 保持不变）

### 文档与发布同步补齐（核心插件 28 文件纯 LF 基线 `c58860d78a25` 与 33/33 官方回归 100% 保持一致）
- **离线一站式 HTML 实战手册全面补齐**：
  - 顶部新增「v1.3.0+ 使用方式变化一句话说明」；
  - 派活口令库扩容至 **15 大一键复制口令**（新增「🧪 盲审 / 漂移 / 回滚」标签与反拍马屁先挑刺、失忆金鱼盲审、文档-代码漂移巡检、按任务安全 `git revert` 回滚 4 条一键复制口令）；
  - 第七节部署区补齐 `一键同步全部AI软件.bat`、`install-universal.mjs` 与 `export-web` 一键复制命令卡片。
- **GitHub 首页、讲义与防滞后发版规则同步**：
  - `README.md`、《核心方法论与设计原理-分享讲义.md》与《快速开始导览》全面对齐 15 大口令与 5 大新内功说明；
  - `AGENTS.md` 新增 Release 零滞后硬铁律，确保 `origin/main` 与 Latest Release 压缩包永远指向完全相同的最新 `HEAD`。

## [v1.3.0] - 2026-12-21（猛字官标 + 金鱼盲审/反拍马屁/TRIZ破局/漂移巡检/安全回滚五大升级基线 `c58860d78a25`）

### 核心升级（保留全部 33/33 官方防作弊与多语言安全回归 + 10 平台多 AI 通用安装器）
- **核心插件升级（28 文件，纯 LF）**：
  - 整树 SHA-256：`c58860d78a25e8cb1836163abe573538ffa4718e13cfd7f6809f1e390400d659`
  - 核心引擎 `studio-engine.mjs` SHA-256：`1f56877764e8952eb4e12363bf07802357456d9d44d27582829ea4bfba92fa4c`（零改动稳态保持）
- **1. 失忆金鱼盲审（Stateless Goldfish Audit，升级 `pstack-architect` 与 `pstack-arena`）**：
  - 跨模块大改/核心架构拍板前，派不带历史聊天上下文的全新只读子智能体冷眼盲审（按 `Blocker / Major / Nit` 分级）；
  - 审稿或盲评子智能体超时/失败一律明确记为 `not run` 并拦截/重试，严禁当成“0 缺陷通过”。
- **2. 反拍马屁与先挑刺压力测试（升级 `pstack-clarify`）**：
  - 严禁空洞夸奖与滑跪道歉；任何新思路或草案先摆出最致命反方论据、边界盲区、成本上限与翻车风险，扛住拷打再开工。
- **3. TRIZ 破局催化与落地就绪双审（升级 `pstack-architect` 技能与架构师智能体）**：
  - 破局催化识破“鱼和熊掌不可兼得”的伪妥协，提供经典架构破局模式并强制明示附带运维副作用；
  - 落地就绪审查在动笔前逐行核对精确改动文件、数据结构/接口签名、迁移回滚与验证断言，杜绝把设计决策甩给编码环节。
- **4. 文档-代码漂移巡检（Drift Audit，升级 `pstack-no-prose`）**：
  - 核查设计文档/`README.md` 与真实源码，只报缺失功能、字段不一致、动态逻辑写死、实现偏航 4 类真实差异。
- **5. 按逻辑任务安全 Git 回滚（Safe Revert，升级 `pstack-mode`）**：
  - 梳理某逻辑任务关联的全部代码与文档提交（历史改写时反查幽灵提交），默认无损 `git revert --no-edit` 逆序撤销并复跑门禁，严禁未经老板二次确认直接 `git reset --hard`。
- **6. 全新朱砂红锻金「猛」字官方图标**：
  - 将插件 `assets/logo.svg` 与离线 HTML 实战手册的品牌图标、浏览器标签页 `favicon` 全部统一升级为朱砂红锻金「猛」字图标（纯 LF 矢量封装，兼顾暗黑界面高辨识度与跨平台纯 LF 校验）。
- **离线 HTML 手册体验修正与多平台安装器同步**：
  - 修正「③ 进度条、后台大师和流程图在哪看？」说明，明确标出“派 3 步以上正式干活任务时，对话进度区才会自动弹出带 ✓ / 进行中 / ○ 的步骤打勾清单（简单问答不弹）”；
  - 同步升级 `scripts/install-universal.mjs` 指向 `v1.3.0` 新核心基线，并新增第 7 项仓库契约回归测试。

## [v1.2.0] - 2026-12-21（一份源码、全平台多 AI 软件一键同步升级）

### 新增能力（100% 保持核心毕业插件基线 `3ef5e4629792` 逐字节无损）
- **全平台多 AI 软件一键安装器（`scripts/install-universal.mjs` + `一键同步全部AI软件.bat`）**：
  - 自动探测并一键同步至 **Antigravity、Claude Code、Codex、Cursor、DeepSeek Harness、Kimi（CLI & Desktop/Work）、Trae CN、WorkBuddy AI、GitHub Copilot、通用 `.agents` 标准** 共 10 类 AI 宿主；
  - Windows 下默认采用目录联接（Directory Junction）共享唯一源码，修改一份源码所有软件实时同步；卸载时自动识别联接点安全解除挂载，绝不递归损伤源码原件；
  - 对既有配置文件（`CLAUDE.md`、`AGENTS.md`、`copilot-instructions.md`、`settings.json`、`hooks.json`）采用起止标记块与按项过滤的幂等增量融合，绝不覆盖用户原有规则与 hooks。
- **跨宿主通用门禁脚本（`02-全局自动化配套层/tools/studio-universal-guard.mjs`）**：
  - 原生适配 `--host antigravity`、`--host claude`（`PreToolUse` `permissionDecision` 标准协议）与 `--host cursor`（`beforeShellExecution` `permission` 标准协议）。
- **网页/桌面聊天 AI 一键导出（`--action export-web`）**：
  - 由唯一源码动态编译生成 3 份专属即贴即用系统指令：`exports/mengren-master-studio-web-prompt.md`（ChatGPT / Claude / 豆包等）、`exports/deepseek-master-studio.md`（DeepSeek 专属）与 `exports/kimi-master-studio.md`（Kimi 专属）。
- **自动化验证扩展**：
  - 新增 `tests/universal-installer.test.mjs` 并纳入 `npm test`，在隔离沙箱完整覆盖 10 类宿主安装、幂等性、原配置零覆盖、Junction 安全卸载、三家门禁协议与网页导出验证。

## [v1.1.0] - 2026-12-21（接入加固与独立复审通过基线 `3ef5e4629792`）

### 核心升级（保留原 V1 全部 28 项毕业回归，新增 5 项接入/安全/多语言回归，共 33/33 全绿）
- **核心插件升级（28 文件，纯 LF）**：
  - 整树 SHA-256：`3ef5e46297920baa43c04ddac4d3fcd6bb596a945cf391ae22a6855e757550ec`
  - 核心引擎 `studio-engine.mjs` SHA-256：`1f56877764e8952eb4e12363bf07802357456d9d44d27582829ea4bfba92fa4c`
  - 新增 `tests/v1-1-access-fixes.test.mjs`，与原有 `a3-graduation-matrix.test.mjs`、`studio-e2e-drill.test.mjs` 共同构成 **33 项官方回归矩阵**（0 fail / 0 skipped / 0 todo）。
- **1. 可信私密路径排除与全路径段级链接/Junction 阻断**：
  - 引擎在枚举、读文件、源文件指纹、首败快照、断点、外部结果核验、临时副本和打包校验前统一执行路径安全策略，段级 `lstatSync` + `realpathSync` 阻断父目录符号链接与 Windows Junction 绕入敏感目录，同时完整保留普通源码变更检测。
  - `latest.json`、`history.jsonl`、`targetPath`、`receiptPath` 在引擎与 `SessionStart` 钩子侧执行一致的防绕入拦截；外部结果路径受阻时保留待核验状态（`blockedByPathPolicy: true, doNotRepeat: true`），不判完成、不重复执行。
- **2. 跨窗口断点读写契约全面统一**：
  - 引擎、`SessionStart` 钩子、全局规则、项目初始化工具与项目治理模板统一对齐 `.audit/checkpoints/latest.json`；支持未完结任务脱敏提醒续跑、已完结不误续、损坏或旧格式错位显式告警，且绝不跨窗继承旧窗口权限、令牌或敏感内容。
- **3. 多语言原生测试逐条需求绑定验收**：
  - 打通 Rust (`cargo test`)、Flutter (`flutter test`)、Python (`python -m pytest` / `python -m unittest`) 与 `npm run test:*` 原生测试解析与反事实重引入拦截；
  - 废除“一条测试通过即整单放行”漏洞，改为按每条需求绑定真实执行的用例、输入、预期与可核验结果（无关测试或只测一半一律拒交），同时严拒 `py_compile`、`cargo check`、`flutter analyze` 等仅语法检查与纯文本阅读冒充业务验收。
- **安装器与自检同步升级**：
  - `scripts/install.mjs`、`scripts/verify-install.mjs` 与 `tests/portable-kit.test.mjs` 全面升级校验 `3ef5e4629792`（28 文件 + 33 项官方回归）。

## [v1.0.0] - 2026-12-21（毕业基线 `225899b6e283`）

### 核心包含
- **核心毕业冻结插件（27 文件，纯 LF）**：
  - 整树 SHA-256：`225899b6e283cee1dc1b57a5a48e427fca604140fef9de9e291c5a23ca5886a9`
  - 核心引擎 `studio-engine.mjs` SHA-256：`320f035f58b81955a18c9d6710693d514fbd308c17a8c5c974878e3e03112d9f`
  - 内含五岗大师编制（主会话总管 + 4 个专岗子智能体）、12 个专业技能、`PreToolUse` 安全护栏与 28 项官方防假通过回归矩阵。
- **跨电脑自动化配套层（零硬编码路径、零本机隐私）**：
  - `studio-project-bootstrap.mjs`：支持 Node/TS、Python、Rust、Flutter/Dart、Tauri、Go、Java、Obsidian 插件等通用多技术栈无侵入初始化；
  - `studio-session-start-hook.mjs`：动态路径定位，自动识别新项目并统一按 `.audit/checkpoints/latest.json` 读取断点状态（支持未完结脱敏提示、已完结不误续、损坏告警）。
- **跨平台一键安装 / 更新 / 自检 / 卸载回滚**：
  - `scripts/install.mjs`、`scripts/update.mjs`、`scripts/verify-install.mjs`、`scripts/uninstall.mjs`、`scripts/bootstrap-batch.mjs`；
  - Windows 双击快捷入口：`一键安装.bat`、`一键更新并重装.bat`、`一键检查环境.bat`、`一键卸载与回滚.bat`。
- **可选推荐全局体验规则包**（绝不覆写既有 `GEMINI.md`）：
  - 难度与模型思考强度动态推荐、斜杠指令中文零门槛翻译、本地成品自动高亮定位、脱敏版中文协作规则模板。
- **完整部署教程与方法论传授资料**：
  - 离线交互网页《一图看懂-AI大师独立接管体系实战手册.html》（带 8 大一键复制派活模板与 5 步传授大纲）；
  - 《跨电脑与跨AI工具部署教程.md》与《核心方法论与设计原理-分享讲义.md》。
- **强制纯 LF 保护与公开级隐私扫描**：
  - 通过 `.gitattributes` 保证任何 Windows 机器 `git clone` 后核心毕业插件仍保持纯 LF 与精确基线哈希。
