# 猛人大师研发工坊 (`mengren-master-studio` · v2.0.0)

基于土豆姐（Lauren Tan / Poteto）开源的 `pstack` 工程方法论，深度汉化并重构为 **v2.0.0 微内核自治研发操作系统**：将治理引擎与物理钩子拆解为高内聚 `core/` + `hooks/` + `probes/` 微内核（总行数瘦身超 40%），做到「老板只管定品味与验收，AI 团队快速、自治、零假绿闭环交付」。

## v2.0.0 六大核心机制

1. **3 道硬底线（9 合 3 去繁就简）**：只卡最关键的三条红线——① 真入口/全功能检测机器人实测 + 反假绿 4.0（GUI 真窗截图非黑/白/纯色 + 零乱码 `contentIntegrity` + `schema:5` 防伪回执）；② 源码冻结零漂移与三层指纹隔离；③ 门禁 9 视觉目检（总管或 QA 亲看真图）与高危动作授权。
2. **Quick / Release 双轨制**：日常开发默认走 **Quick 轨道**（聚焦受影响主端，10~20 分钟快速闭环，仍强制真窗截图与零乱码）；正式发版、`git push`/打 tag、跨多端发布或显式声明时自动切换 **Release 轨道**（全受影响端 + 完整五岗编制）。
3. **三层指纹隔离**：将工作区变更拆为 `productCodeDigest`（产品代码）、`testScriptDigest`（测试/机器人脚本）、`docsDigest`（文档说明）三层独立摘要——修改文档或调试测试脚本绝不连坐作废已有产品回执。
4. **连败 2 次早停 & 合法阻塞直通车**：同一命令在代码与脚本零改动下连败 2 次自动拦截第 3 次盲重试；遇到外部环境故障、缺凭证权限或需老板业务拍板时，调用 `studio-engine.mjs report-blocker` 附带真实报错证据与 `>=2` 个选项即可免 Stop 熔断直接向老板汇报（严禁无证据装病或抢跑宣称完工）。
5. **内置标准探针 `studio-probes` 一行接入**：提供 `probes/gui-evidence.mjs`（全局同步至 `~/.gemini/config/tools/studio-probes.mjs`），支持 `file` / `cdp` / `adb` / `playwright` 四模抓拍，一行自动产出合规 QA JSON、零依赖 PNG/JPEG/WebP 像素验图、零乱码审计与 `STUDIO_QA_REPORT=` 标记。
6. **零摩擦经验自动沉淀 & 极简断点接力**：测试/验收从红灯修到绿灯时自动提炼去重经验卡写入 `.audit/lessons.jsonl`，下次开窗由 `SessionStart` 注入最近 10 条历史避坑；工具调用或读图偏重时自动落盘 `<=15` 行 `.audit/handoff-latest.md` 供 `/compact` 或新窗口无缝续跑。

## 五岗大师编制与双挡位

1. **研发总管（主会话默认担当 + `pstack-mode`）**：听懂老板大白话需求，自动选定剧本、Quick/Release 轨道与日常/重装挡位，统筹派活、二次独立核验与三行大白话汇报。
2. **首席架构师（`pstack-architect`）**：跨模块/Release 改动前定强类型数据结构与状态机，内置 TRIZ 破局催化、落地就绪审查与失忆金鱼盲审（超时/失败记 `not run`）。
3. **主力研发大师（`pstack-builder`）**：先减后加、修根因不贴创可贴、零杂草注释、小步可验证闭环。
4. **真机混乱猴子（`pstack-qa-monkey` + 项目 `.agents/skills/verify-*`）**：驱动真实入口与 `studio-probes` 实机压测取证，强制出具反假绿自证四栏并经 `studio-engine.mjs audit-qa-report` 零违规核验。
5. **代码除草园丁（`pstack-comment-sicko` + `pstack-correct` / `pstack-no-prose`）**：清扫废话注释、死代码与文档-代码漂移，将高频痛点固化为硬护栏。
6. **确定性治理引擎（`studio-engine.mjs` + `core/` / `hooks/` / `probes/`）**：六位一体实名播报第 6 项，代码级铁面守护 3 道硬底线与反假绿 4.0，全程自动写入 `.audit/agent_collab_log.md` 微信群聊剧本对话体与 `.audit/decisions.tsv`。

- **🟢 日常稳健档（默认 · Quick 单端轨）**：日常功能、UI 调整、普通排障。单端聚焦三步闭环（编码 + 门禁 + `pstack-qa-monkey` 真窗截图与零乱码验收），快准稳省额度。
- **🔴 极致重装档（自动或口令触发 · Release 全端轨）**：资金/核心风控、跨端重构、顽固卡顿或「上重火力 / 通宵死磕」，激活 `pstack-arena`、`pstack-swarm`、`pstack-audit-log` 与全端全编制验收。
