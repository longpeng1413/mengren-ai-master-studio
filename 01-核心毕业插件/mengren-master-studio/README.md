# 猛人大师研发工坊 (`mengren-master-studio` · v3.0.4)

基于土豆姐（Lauren Tan / Poteto）开源的 `pstack` 工程方法论，深度汉化并演进为 **v3.0.4 微内核确定性状态机研发操作系统**：将治理引擎与门禁钩子拆解为高内聚 `core/` + `hooks/` + `probes/` + `profiles/` 微内核，并以强类型辨识联合、单一真源协调器与静态路径不变量彻底根治五大启发式边界问题，做到「老板只管定品味与验收，AI 团队快速、自治、零假绿、零补丁闭环交付」。

## v3.0.4 核心机制（微内核自治 + 分层信任根 + 通用内核零垂类词）

1. **3 道硬底线（9 合 3 去繁就简）**：只卡最关键的三条红线——① 真入口/全功能检测机器人实测 + 反假绿 4.0（GUI 真窗截图非黑/白/纯色 + 零乱码 `contentIntegrity` + `schema:5` 防伪回执）；② 源码冻结零漂移与三层指纹隔离；③ 门禁 9 视觉目检（总管或 QA 亲看真图）与高危动作授权。
2. **三层部署环境状态机 & Quick / Release 双轨制**：部署模型升级为 `candidate_build → preprod_deploy → prod_release`（支持 `commands.stagingDeploy` / `commands.preprodDeploy` 声明优先与语义识别，放行热备/预发部署后强制重验，同时死守 `prod_release` 与独立 `git push` 反绕过硬锁）；日常默认 **Quick 单端轨**，正式发版/`git push`/多端自动升 **Release 全端轨**。
3. **三层指纹隔离 & 跨会话归位**：工作区拆分为 `productCodeDigest`、`testScriptDigest`、`docsDigest` 三层独立摘要（改文档/测脚本不连坐产品回执）；跨会话/新 `HEAD` 零改动自动归位幽灵残留，严禁同会话 `git commit` 洗白红灯。
4. **语义身份连败早停 & 合法阻塞直通车**：早停升级为语义身份追踪（剥离动态外壳/`--run-id`/`--out`/`bash -c`/目标机切换参数，并防 `--run-verified` 双记），代码零改动连败 2 次立即阻断第 3 次盲跑；真实外部阻塞经 `studio-engine.mjs report-blocker` 免误熔断直通汇报。
5. **单一真源熔断状态机（`reconcileCircuitBreaker`）**：签名持久化 `reasonKinds` 与 `missingRoles`——纯缺门禁 9 视觉目检经 `read_file` 看图即免重跑当场自解锁，硬失败待回执/合同/角色/目检全齐后即时自动清零，损坏/篡改/缺角色绝不洗白。
6. **目标绑定防篡改 & 任务 ID 精准绑定 & 零补丁铁律**：脚本写/删按 4 条静态路径不变量精准绑定（不误伤常规日志/构建，Fail-Closed 拦截拆段/穿越/未知动态写）；`schedule` 定时器与后台验证任务按 `TaskId` 4-Case 精准隔离，取消定时器不误废已绿回执；全栈固化「严禁打补丁・系统级根治防复发」铁律与内置 `studio-probes` 四模探针、`.audit/lessons.jsonl` 自动沉淀及 `.audit/handoff-latest.md` 极简断点接力。

## 五岗大师编制与双挡位

1. **研发总管（主会话默认担当 + `pstack-mode`）**：听懂老板大白话需求，自动选定剧本、Quick/Release 轨道与日常/重装挡位，统筹派活、二次独立核验与三行大白话汇报。
2. **首席架构师（`pstack-architect`）**：跨模块/Release 改动前定强类型数据结构与状态机，内置 TRIZ 破局催化、落地就绪审查与失忆金鱼盲审（超时/失败记 `not run`）。
3. **主力研发大师（`pstack-builder`）**：先减后加、修根因不贴创可贴、零杂草注释、小步可验证闭环。
4. **真机混乱猴子（`pstack-qa-monkey` + 项目 `.agents/skills/verify-*`）**：驱动真实入口与 `studio-probes` 实机压测取证，强制出具反假绿自证四栏并经 `studio-engine.mjs audit-qa-report` 零违规核验。
5. **代码除草园丁（`pstack-comment-sicko` + `pstack-correct` / `pstack-no-prose`）**：清扫废话注释、死代码与文档-代码漂移，将高频痛点固化为硬护栏。
6. **确定性治理引擎（`studio-engine.mjs` + `core/` / `hooks/` / `probes/`）**：六位一体实名播报第 6 项，代码级铁面守护 3 道硬底线与反假绿 4.0，全程自动写入 `.audit/agent_collab_log.md` 微信群聊剧本对话体与 `.audit/decisions.tsv`。

- **🟢 日常稳健档（默认 · Quick 单端轨）**：日常功能、UI 调整、普通排障。单端聚焦三步闭环（编码 + 门禁 + `pstack-qa-monkey` 真窗截图与零乱码验收），快准稳省额度。
- **🔴 极致重装档（自动或口令触发 · Release 全端轨）**：资金/核心风控、跨端重构、顽固卡顿或「上重火力 / 通宵死磕」，激活 `pstack-arena`、`pstack-swarm`、`pstack-audit-log` 与全端全编制验收。
