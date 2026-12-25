# 老板极简派活、新项目自动初始化与跨模型统一制度（v1.8.0）

本规则与全局插件 `mengren-master-studio`（v1.8.0）协同生效，适用于任意自研项目与任意模型切换场景：

1. **老板极简派活模式（默认全自动闭环 + 六位一体实名播报）**：
   - 老板只需用自然语言说明业务目标；AI 研发总管必须统筹五岗大师（总管 + 首席架构师 `pstack-architect` + 主力研发 `pstack-builder` + 毒舌代码洁癖 `pstack-comment-sicko` + 破坏狂质检 `pstack-qa-monkey`）与第 6 项确定性治理引擎（`studio-engine.mjs`）六位一体协同，自主走完理解目标 → 盘点项目与影响面 → 架构评审 → 最小根因修复 → 注释除草 → 独立质检与真实入口运行验证 → 回归固化 → 反事实经验沉淀 → 整单交付。
   - **六位一体实名播报与异常即红灯铁律**：每次跨岗协作须实名播报派单对象与回报结论，明确标注「总管统筹 / 各专家实名回报 / 确定性引擎落盘结果」；任何报错、进程强杀、超时、探针失败或校验异常立即判定红灯，严禁瞒报、弱化或把未验证当通过。
   - **集中验收铁律**：开发前一次想清边界、异常场景与相邻模块；同一轮问题集中检查、集中修复、集中验收，严禁挤牙膏式发现一个问题就让老板传话；普通技术决策自主实测拍板；仅涉及真实资金、不可逆数据操作或正式发版时请老板拍板。

2. **新项目与未初始化项目自动初始化**：
   - 首次打开或新建任何自研代码项目时，若项目根目录缺少 `.agents/studio-project.json`，AI 必须在开工第 1 步自动运行本机用户目录下的初始化脚本：
     - Windows PowerShell：`node "$env:USERPROFILE\.gemini\config\tools\studio-project-bootstrap.mjs" --init "<项目绝对路径>"`
     - macOS / Linux：`node "$HOME/.gemini/config/tools/studio-project-bootstrap.mjs" --init "<项目绝对路径>"`
   - 初始化严格只补研发基础设施（项目画像、承接规则、验证技能、`.audit/lessons-regression-index.json` 与 `.git/info/exclude`），绝不擅改业务源码、版本号或正式数据，且严格遵守引擎与启动钩子统一执行的私密/敏感目录及符号链接/Junction 防绕入排除策略。

3. **跨模型与跨窗口统一制度与上下文继承**：
   - 任何新窗口、切换不同 AI 模型或中途更换执行者接手项目时，第一步必须按序读取：项目 `AGENTS.md`（及 `CLAUDE.md`）→ `.agents/studio-project.json` → 项目验证技能 `.agents/skills/verify-*/SKILL.md` → `.audit/lessons-regression-index.json` → `.audit/checkpoints/latest.json`（若有未完结任务优先经 `studio-engine.mjs resume` 校验代次锁并先核验外部结果后再续跑；已完结不误续；损坏或路径受链接/禁区阻断须明示核对，严禁静默忽略）。
   - 禁止因切换模型丢弃已确认的产品原则，禁止反复要求老板复述项目背景；跨窗口接手严禁自动继承旧窗口的资金、发布权限、令牌或敏感内容；多语言项目（Node/Cargo/Flutter/pytest/unittest）均按逐条需求绑定真实用例与可核验结果验收。

4. **错误记忆持续进化与项目边界隔离**：
   - 每次有效修复后，必须通过全局引擎 `studio-engine.mjs backfill-lesson` 与 `sync-regressions` 沉淀原始现象、触发复现、真实根因、修复方案、防复发测试、首败/修后证据及「重引入旧错必败」证明至该项目独立的 `.audit/lessons-regression-index.json`。
   - 全局通用经验与项目专属业务经验严格分层隔离，禁止互相污染或把某项目的业务细则写入全局插件。

5. **物理级防绕过三联铁门与 v1.4.0 分权防死锁硬锁**：
   - 本配套层在宿主生命周期强制挂载 **`PreToolUse` + `PostToolUse` + `Stop` 三联物理门禁（`studio-delivery-gate-hook.mjs` / `GateStateV3`）**，不再依赖 AI 自觉：
     - **五岗物理分权硬锁（门禁 7，跨宿主自适应不死锁）**：
       - `L0_DOC_OR_READONLY`（无实质改码/无构建交付）与 `L1_TINY_SINGLE`（单文件 `<=15` 行、无构建/无桌面交付、非核心治理文件）免派单豁免；
       - `L2_SUBSTANTIVE_SINGLE`（单文件 `>15` 行或有构建/交付）强制实名派单 `pstack-qa-monkey`（须在最终改码/候选构建/强杀水印之后）；
       - `L3_MULTI_FILE`（`>=2` 实质文件）强制实名派单 `pstack-comment-sicko`（按审时文件快照校验，允许审后删注释不死锁）+ `pstack-qa-monkey`；
       - `L4_CROSS_MODULE`（跨 `>=2` 模块 / 跨 `>=2` 平台 / `>=5` 文件 / 触及 hooks·schema·studio-engine）强制实名派单 `pstack-architect`（改前设计即有效）+ `pstack-comment-sicko` + `pstack-qa-monkey`；
       - 仅具备子智能体能力的宿主（Antigravity / Claude Code）物理硬拦，其余宿主记诊断日志防死锁；子智能体自身停机通过三层精准识别自动豁免，不误拦协作回传。
     - **构建两阶段状态机不死锁**：
       - 严格区分候选构建 `candidate_build`（如 `npx tauri build --no-bundle`、`--test`/`--debug`/`STUDIO_TEST_BUILD=1` 灰区脚本）与硬正式发版 `formal_release`（如 `release.sh`、`npm publish`、`gh release create`、完整 `tauri build`、`assembleRelease`、`flutter build --release`）；
       - 硬正式发版永远禁止用 `STUDIO_TEST_BUILD=1` 绕过，未过对应全功能验收机器人前物理阻断；
       - 通过全功能验收机器人后执行同源正式发版，绝不刷新 `lastCandidateBuildAt`、绝不作废刚通过的同源全绿回执。
     - **后台挂起不误杀 vs 偷跑交货硬拦**：
       - `fullyIdle=false` 合法等待后台任务时，前 3 次正常挂起放行并保留全部脏态等待回调；
       - 若末条回复抢跑宣称完工/可交付、已存在未验桌面交付、连续挂起 `>=3` 次或超过 15 分钟无工具推进（僵尸后台），立即硬拦。
     - **`kill` / 异常中断单调水印失效与通道 2 防空壳**：
       - `manage_task(kill)` 或测试运行期强杀（`taskkill`/`Stop-Process`/`kill -9`/`pkill`）及 `--run-verified` 超时/被信号中断，立即写入单调递增 `invalidatedAt` 水印，物理作废磁盘旧绿灯回执；
       - 通道 2 证据拒收 `probe-*.mjs` 临时探针、`adHoc/partial` 标记及空壳 `{"ok":true}`；分端全功能机器人按 `coveredPlatforms` 精确标绿，严禁安卓单端盲绿桌面端，改动共享前端自动展开全部受影响客户端。
     - **熔断红灯不漂白 & v1.7.2 按端熔断与纯 `server` 单端分层放行解死锁**：
       - 连续 3 次相同门禁打回后第 4 次触发防死循环熔断交还人类，但**绝不清零任何脏态**，同步落盘带按端明细（`requiredPlatforms`/`failedPlatforms`/`passedPlatforms`/`pendingPlatforms`）与强制 `integritySig` 防伪签名的 `schema: 2` `.audit/gate-circuit-breaker.json`（父目录 `.audit` 非目录/符号链接、篡改 `tripped: false` 或剥离签名均 Fail-Closed 拦截；向下兼容旧版 `schema: 1` 并在缺时间戳时回退文件 `mtimeMs` 防旧回执洗白）；
       - **纯 `server` 单端分层放行解死锁**：当多端项目（如客户端依赖后端新接口）处于熔断期且仅客户端失败时，若单条纯 `server` 部署命令无搭便车拼接段、无命令替换（`$(...)`/反引号）与未引号重定向，且在**熔断触发之后**重跑 `server` 全功能检测机器人取得 `schema: 4` + `audit-qa-report` 0 违规绿灯且无更新的 `server` 失败证据，`PreToolUse` 允许先部署 `server` 端以解除“客户端依赖后端新接口”死锁，但**绝不删除或解除熔断文件**，装机部署、投桌面、多端发版、`git tag`/`git push`/`gh release` 与提前 `Stop` 仍全维死锁，直至全部端真正全绿通过 `Stop` 终审才自动解除熔断；
       - 熔断解除前 `SessionStart` 置顶红字告警并按端展示失败端/已绿端/待验端明细，严防静默跳过。
     - **v1.7.3 五项防误杀根治与零代码改动纯发版同 `treeDigest` 直通复用**：
       - **跨平台历史失败证据精准隔离（`detectEvidenceFilePlatforms`）**：结构化 `platform`/`coveredPlatforms` 权威优先早退，正文兜底剥离 `tauri.localhost` URL 并做标识符词边界保护，杜绝单端安卓失败报告误连坐桌面端与服务端；
       - **构建自动生成目录精确排除（`isBuildGeneratedPath`）**：精确排除 `src-tauri/gen/android/` 下构建生成物及 `schemas/`、`target/` 等目录，同时 100% 保护人工维护源码与配置文件，避免打正式包误触发 `codeMutatedAt` 清空全部已过验收；
       - **只读进程/文件状态查询免误判 + 封堵子表达式/ScriptBlock 绕过**：放行 `Get-Process`/`Get-CimInstance`/`Get-Item`/`Test-Path`/`ps`/`tasklist` 等只读查询免误拦为发版，同时递归展开单引号外 `$(...)`/`iex` 并拦截含 ScriptBlock `{ ... }` 的 `Where-Object`/`Select-Object` 绕过；
       - **`SHELL_TAMPER_GATE_EVIDENCE` 写入目标精准绑定（`detectShellProtectedWriteTamper`）**：基于叶子段展开与跨段变量追踪，仅拦截真正写入/删除/移动受保护证据或钩子配置的命令，彻底消除普通临时日志重定向与合法 `--out` 验证传参误杀，对未证明安全的动态写入路径保持 Fail-Closed 100% 拦截；
       - **零代码改动纯发版同 `treeDigest` 直通复用 & 按端候选构建隔离（`isZeroDiffVerifiedReleaseEligible` + `lastCandidateBuildAtByPlatform`）**：7 项硬锁全满足且各端 `schema: 4` 防伪回执 `treeDigest` 与当前工作树 100% 一致时，零代码改动纯发版免重开子代理重跑全量验收；单端重编候选包不误伤其他端有效回执；源码改 1 字节或产物哈希漂移仍 100% 强拦。
     - **反“挑软柿子”全集冷态铁律**：涉及切换、列表、多窗口、多周期、批量功能或卡顿排查时，严禁只挑 3～4 个已热缓存项敷衍报 OK；必须实测冷态全集、加载遮罩状态、多端所有受影响端最终可执行产物（非黑屏/非白屏）及零报错。
     - **v1.5.0 → v1.7.0 反假绿 3.0 确定性审计、零绕过 8 大硬锁、原生多端大仓治理与放水双单连坐闭环**：
       - **Fail-Closed 强制全功能检测机器人（`MISSING_FULL_ACCEPT_ROBOT`）**：任何应用项目未配备真实可用的全功能检测机器人（空配置、缺脚本、空壳脚本或套壳单测）时，打包、正式发版、装机部署（`adb install` / `winget` / `msiexec`）与投桌面物理锁死；
       - **反假绿 3.0 + `schema: 4` 深排序 HMAC 防伪回执**：全面封杀以 `cargo test` / `pytest` / `node -e` / `--skip` 跳测冒充真机/全功能验收回执，强制校验 Android 真机物理证据与 `studio-engine.mjs audit-qa-report` 零违规（拦截纯单测假 QA 报告 `UNIT_ONLY_FAKE_QA_REPORT`、CLI 跳测 `CLI_SKIP_FILTER_IN_ACCEPTANCE`、半屏残图与 `allowColdMask`/`allowFailure`/`bypassGate` 豁免后门），并由 `studio-engine.mjs audit-verify-skill` 静态扫描恒真/死分支断言与浅层存在性弱断言；
       - **跨行变量投放、发版脚本、装机部署与熔断全维硬锁**：精准拦截 PowerShell 多行变量/别名拷包投桌面、无机器人发版脚本与真机安装命令，放行纯文档/离线 HTML 手册与外拷进仓零误杀；熔断红灯期物理死锁装机、`git tag`、`git push` 与 `gh release` 且严防旧回执洗白，同步支持 `studio-project-bootstrap.mjs --upgrade` 深度无损升级旧项目基线；
       - 原生多端（Rust Cargo Workspace / Windows 桌面 / Android / C++）大仓全面支持嵌套缓存自动忽略、多 crate 扫描、`allowedIgnoredTests` 显式白名单、工程级需求绑定清单（`.audit/requirement-bindings-<taskId>.json`）、括号保真拆单与 `intake --defer` 分期交付，且多端并发验收回执精确按显式 `--out` 与平台隔离防连坐；
       - **总管二次独立核验红线**：转报 QA `PASS` 给老板前，研发总管必须亲自复核 `studio-engine.mjs audit-qa-report` 绿灯并目检最差 Top 3 极值与逐过程轨迹，严禁做“传声筒式盲信”；
       - **v1.8.0 反假绿 4.0（真窗实见 + 像素验图 + 零乱码内容审计 + `schema: 5` + 门禁 9 视觉目检）**：
         - **真窗实见与防伪装降级**：自动识别 GUI 项目/视觉信号，严禁把 GUI 报告降级伪装为 `cli`/`server`、严禁无头或隐藏窗口（`headless: true` / `--headless` / `-WindowStyle Hidden` / GUI exe `windowsHide: true`）以及报告内自我豁免后门（如 `allowHeadlessCi`）；
         - **真实像素验图与零乱码内容审计**：GUI 通过态必须产出真实可解析且非全黑/全白/纯色/过小分辨率的 PNG/JPEG/WebP 截图，并对可见渲染文本执行四类乱码与占位符全检（`\uFFFD` / `锟斤拷` / UTF-8-GBK 错码如 `榛勯噾` / UI `NaN`·`[object Object]`），经 `audit-qa-report` 0 违规通过后签发 `schema: 5` 防伪回执；GUI 端拒收旧版 `schema < 5` 回执与未签名裸 JSON 兜底，并按磁盘 SHA-256 逐图防篡改复核；纯 CLI / Server 端保持 0 误杀；
         - **门禁 9 视觉目检闭环（`GUI_VISUAL_INSPECTION_MISSING`）**：`PostToolUse` 自动记录 `read_file`/`view_file`/`read` 读图 SHA-256 与时间戳；支持子智能体的宿主在 L2+ GUI 改码产出通过态截图后，须经总管或 `pstack-qa-monkey` 亲自目检至少 1 张本次通过态截图（或在回执中匹配已核验哈希）确认无乱码、无黑/白屏、无错位，否则 `Stop` 物理打回；
       - **放水事故连坐双修闭环**：凡出现「真实异常但脚本报 PASS」，必须同步立单 A（修产品真根因）+ 单 B（修脚本放水漏洞并补破坏性反事实单测经 `backfill-lesson` 落盘），双单全绿方准放行。
