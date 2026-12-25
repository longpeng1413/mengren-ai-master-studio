# 老板极简派活、新项目自动初始化与跨模型统一制度（v2.1.0）

本规则与全局插件 `mengren-master-studio`（v2.1.0 微内核确定性状态机研发操作系统）协同生效，适用于任意自研项目与任意模型切换场景：

1. **老板极简派活模式（默认全自动闭环 + 六位一体实名播报）**：
   - 老板只需用自然语言说明业务目标；AI 研发总管统筹五岗大师（总管 `pstack-mode` + 首席架构师 `pstack-architect` + 主力研发 `pstack-builder` + 毒舌代码洁癖 `pstack-comment-sicko` + 真机混乱猴子 `pstack-qa-monkey`）与第 6 项确定性治理引擎（`studio-engine.mjs` + `core/` / `hooks/` / `probes/`）六位一体协同，自主走完立合同 → 根因修复 → 门禁与真机验收 → 经验沉淀 → 整单交付。
   - **六位一体实名播报与异常即红灯铁律**：跨岗协作与终交简报必须实名播报 1～6 号角色工作与过关门禁（Quick 单端轨免派岗位标明“Quick 轨按规免派”）；任何报错、强杀、超时、探针失败或校验异常立即判定红灯，严禁瞒报或把未验证当通过。
   - **集中验收铁律**：一次想清边界与异常，集中检查、集中修复、集中验收；普通技术决策自主实测拍板；仅涉及真实资金、不可逆删数据、大改核心布局或正式发版上线时请老板拍板。

2. **新项目与未初始化项目自动初始化**：
   - 首次打开或新建任何自研代码项目时，若缺少 `.agents/studio-project.json`，开工第 1 步自动运行：
     - Windows PowerShell：`node "$env:USERPROFILE\.gemini\config\tools\studio-project-bootstrap.mjs" --init "<项目绝对路径>"`
     - macOS / Linux：`node "$HOME/.gemini/config/tools/studio-project-bootstrap.mjs" --init "<项目绝对路径>"`
   - 初始化严格只补研发基础设施（项目画像、承接规则、验证技能、`.audit/lessons-regression-index.json`、`.audit/agent_collab_log.md`、`.audit/decisions.tsv` 与 `.git/info/exclude`），绝不擅改业务源码，且永久跳过私密敏感目录及符号链接/Junction。

3. **跨模型与跨窗口统一制度、自动经验注入与极简断点接力**：
   - 新窗口或换模型接手项目，第一步按序读取：项目 `AGENTS.md`（及 `CLAUDE.md`）→ `.agents/studio-project.json` → `.agents/skills/verify-*/SKILL.md` → `.audit/lessons.jsonl` & `.audit/lessons-regression-index.json` → `.audit/handoff-latest.md` & `.audit/checkpoints/latest.json`。
   - **零摩擦红→绿自动经验沉淀**：测试/真机验收从红灯修到绿灯时，全局钩子自动提炼去重经验卡写入 `.audit/lessons.jsonl`；下次开窗由 `SessionStart` 自动注入最近 10 条历史避坑经验（严重放水事故仍须经 `studio-engine.mjs backfill-lesson` 做反事实校验入库）。
   - **极简断点接力（`.audit/handoff-latest.md`）**：工具调用或读图偏重时自动落盘 `<=15` 行极简交接卡并提醒 `/compact` 或换窗续跑；涉及多窗口写权或外部副作用仍配合 `studio-engine.mjs resume` 校验代次锁，且跨窗绝不继承资金/发布令牌或权限。

4. **v2.1.0 三道硬底线 + 五大确定性状态机 + Quick / Release 双轨 + 三层指纹隔离（`studio-delivery-gate-hook.mjs` / `GateStateV4`）**：
   - 本配套层通过轻薄壳动态加载核心插件 `skills/pstack-mode/hooks/gate-entry.mjs`，在 `PreToolUse` + `PostToolUse` + `Stop` 强制执行 **3 道硬底线**：
     - **底线 1 · 真入口运行态验收 + 反假绿 4.0 + 内置 `studio-probes` 一行接入**：
       - 应用项目未配备有效全功能检测机器人时，打包、正式发版、装机部署（`adb install`/`winget`/`msiexec`）与投桌面物理锁死（`MISSING_FULL_ACCEPT_ROBOT`）；严禁 `cargo test`/`node --test`/`node -e`/`--skip` 冒充真机回执（`UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY`）；
       - GUI 端验收严禁无头/隐藏窗口、严禁 `allowHeadlessCi`/`allow*Mask` 自我豁免、严禁仅失败态截屏；推荐使用内置标准探针 **`tools/studio-probes.mjs`**（支持 `file` / `cdp` / `adb` / `playwright` 四模）一行抓拍并输出合规 JSON、零依赖 PNG/JPEG/WebP 像素验图（防黑/白/纯色/小图）与四类乱码 `contentIntegrity` 审计（含 UTF-8→GBK 逆向还原），经 `audit-qa-report` 0 违规签发 **`schema: 5`** 防伪回执（GUI 端封杀旧 `schema < 5` 并复核截图 SHA-256 防篡改；纯 CLI / Server 零误杀）。
     - **底线 2 · 源码冻结与三层指纹隔离**：
       - 工作区指纹拆为 `productCodeDigest`（产品源码）、`testScriptDigest`（测试/机器人脚本）、`docsDigest`（文档说明）三层独立摘要；精确排除 `src-tauri/gen/android/`、`schemas/`、`target/` 等构建生成物；
       - 修改产品代码 1 字节立即作废旧产品回执，而改文档或调试测试脚本绝不连坐作废已有产品回执；零代码改动纯发版在 7 项硬锁与同 `productCodeDigest` 全满足时直通复用。
     - **底线 3 · 门禁 9 视觉目检 + 五岗分权（Quick / Release 双轨）+ 自治止损**：
       - **Quick 轨道（日常默认）**：聚焦受影响主端 10~20 分钟闭环；`L0`/`L1`（`<=15` 行单文件无构建交付）免派单；`L2_QUICK_SINGLE_PLATFORM` 单端实质改码仅必派 `pstack-qa-monkey`（仍强制真窗截图+零乱码）；
       - **Release 轨道（正式发版 / `git push` / 跨多端 / 核心治理）**：覆盖全部受影响端，强制五岗全编制（`pstack-architect` + `pstack-comment-sicko` + `pstack-qa-monkey`）；仅具备子智能体能力的宿主（Antigravity / Claude Code）物理硬拦，其余宿主记诊断日志防死锁；
       - **门禁 9 视觉目检（`GUI_VISUAL_INSPECTION_MISSING`）**：L2+ GUI 产出 `schema: 5` 通过态真图后，交付前须由研发总管或 `pstack-qa-monkey` 调用 `read_file`/`view_file`/`Read` 亲眼目检至少 1 张通过态截图确认无黑/白屏、无乱码与无错位（封杀 `pstack-builder` 自看与报告自填旁路）；
       - **连败 2 次早停（语义身份防换壳/防双记）& 合法阻塞直通车（免 Stop 误熔断）**：按语义身份提取剥离动态噪声/包装壳，同一目标在代码与脚本零改动下连败 2 次自动拦截第 3 次盲重试且不双记；遇到真实外部环境/缺权/需老板拍板/连败升级阻塞，经 `studio-engine.mjs report-blocker` 落盘真实报错证据（`>=16` 字）与 `>=2` 个选项即可免触发 Stop 熔断直接向老板汇报（严禁无证据装病、存在未验桌面交付偷跑或抢跑宣称完工）；
       - **五大确定性状态机根治与严禁打补丁铁律**：落地三层部署状态机（`candidate_build` → `preprod_deploy` → `prod_release` 反绕过锁）、目标绑定防篡改与脚本变量路径追踪、熔断单一真源协调器（`reconcileCircuitBreaker` 支持纯目检/条件全齐即时自解锁）、后台任务身份表精准区分定时器/验证任务与跨会话干净边界自动归位（严禁同会话 `git commit` 洗白红灯）；凡遇状态漂移或边界漏判必须系统级状态机根治，严禁按单项目/单命令叠 `if` 补丁；
       - **僵尸进程清理与两阶段构建不死锁**：支持 `studio-engine.mjs sweep-zombies` 精准清理当前项目超时孤儿测试进程；区分候选构建（按端隔离 `lastCandidateBuildAtByPlatform`）、预发部署（`lastPreprodDeployAtByPlatform`）与硬正式发版；`kill` 验证任务/强杀/超时触发单调 `invalidatedAt` 水印作废旧绿灯；按端熔断（`schema: 2` 强制 HMAC 防篡改）支持全齐即时自解锁与纯 `server` 单端重验分层放行；
       - **总管二次独立核验 & 放水事故双单连坐**：转报 QA `PASS` 前总管须亲核 `audit-qa-report` 绿灯、最差 Top 3 极值、逐过程轨迹并完成门禁 9 视觉目检；出现「真实异常但脚本报 PASS」时同步立单 A（修产品真根因）+ 单 B（修脚本放水漏洞并补反事实单测经 `backfill-lesson` 落盘）。
