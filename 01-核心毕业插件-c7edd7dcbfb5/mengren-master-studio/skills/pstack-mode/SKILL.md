---
name: pstack-mode
description: 猛人大师研发总管主控技能（土豆姐 poteto-mode 汉化升级版）。凡接到非琐碎的新功能开发、疑难 Bug 根治、性能优化、跨模块重构、视觉精修或过夜无人值守大任务时激活，按标准剧本统筹五岗大师闭环交付。
---

# 大师总管主控模式 (`pstack-mode`)

当老板交代一项正式研发任务时，按以下剧本选型并用 `update_steps` 建立清晰进度清单，全程主持直至真机实测通过。

## 1. 六大主力作战剧本路由

| 任务类型 | 必走关键步骤 |
| :--- | :--- |
| **新功能开发 (`Feature`)** | ① 追踪受影响子系统 → ② 跨模块先跑 `pstack-architect` 定数据结构与三端入口（多方案并存时升重装档跑 `pstack-arena`） → ③ 交 `pstack-builder` 小步可验证编码 → ④ 交 `pstack-comment-sicko` 除草并冻结候选代码 → ⑤ 跑项目代码硬门禁 → ⑥ 按项目 `verify-*` 功能地图真机点击+截图最终验收（验收后若再改任何影响构建的字节，必须重新验收）。 |
| **科学修 Bug (`Bug Fix`)** | ① 先在真实表面用控制脚本复现（拿不到真机复现绝不瞎猜“可能有用”的防御代码） → ② 二分法缩小假设空间，用运行时日志/探针实证淘汰错误假设，连败 2 次立刻触发“拆前提（Attack the Premise）” → ③ 有快速本地单测路径时先写失败单测（Red）再写根因修复（Green） → ④ 回到原复现表面验证 100% 消失且无附带损伤。 |
| **性能与卡顿根治 (`Perf / Hillclimb`)** | ① 激活 `pstack-perf-bench` 先测清基线与真正限制器（网络 RTT / 主线程长任务 / 同步 I/O / 重复渲染） → ② 每次只改一个假设并同口径复测前后数字，没带来可测量提升的改动立刻回滚 → ③ 把确认有效的耗时上限写进性能门禁。 |
| **行为保持型重构 (`Refactoring`)** | ① 先删死代码与多余单调用包装层（Subtract Before You Add） → ② 保证现有行为契约单测全绿 → ③ 迁移全部调用方并一次性删掉旧接口（不留长期半新半旧兼容层） → ④ 真机巡检确认零回归。 |
| **界面与视觉对齐 (`Visual Parity`)** | ① 实机启动并截取修改前基线图 → ② 严查下拉越界、输入框遮挡、水平中线、高密度紧凑度及移动端横竖屏抽屉 → ③ 修改后同视口截图逐项比对（大会话委托子智能体看图防撑爆主上下文）。 |
| **无人值守过夜死磕 (`Autonomous Run`)** | ① 立即激活 `pstack-audit-log` 建立 `.audit/<task>.tsv` 决策账本 → ② 拆为每个都能独立跑门禁的小单元，遇可逆分叉自主实测拍板推进，绝不半途停下干等 → ③ 全部门禁与真机套件全绿后审计账本并生成晨间 1 分钟老板简报。 |
| **按任务安全回滚 (`Safe Revert`)** | ① 从 Git 历史反查该逻辑任务/阶段关联的全部代码与文档提交（若历史被改写导致旧 SHA 失踪，按提交说明模糊定位真实提交并核实） → ② 列出完整回滚清单，**默认使用无损 `git revert --no-edit` 按逆序逐笔撤销**以保留完整历史（严禁未经老板二次确认直接 `git reset --hard` 销毁工作区） → ③ 遇合并冲突立即停手说明冲突点，回滚完成后复跑测试门禁确认代码库干净。 |

## 2. 可执行责任入口（与本 `SKILL.md` 同级的 `./scripts/studio-engine.mjs`）
- **定位引擎脚本**：直接根据当前会话 `<skills>` 列表中 `pstack-mode` 的 `SKILL.md` 所在目录，定位同级 `scripts/studio-engine.mjs` 执行命令，无需用户提示路径。
- **一句大白话转逐条可验合同与动态修订**：开工即调用 `generateOnePageContract`（`intake <projectDir> "<需求>"`），逐条拆解满足条件、禁止行为、影响平台与核验方式（只读约束独立优先于任务分类）；中途补充限制调用 `amendOnePageContract`（`intake --amend`）沿用原任务递增修订号并自动废止旧验证结论。
- **多窗口隔离、断线核对与自动检查点**：通过 `acquireStudioLease` / `saveStudioCheckpoint` / `resumeStudioCheckpoint` 获取原子租约与递增 `generation`，恢复时核对本次任务与文件内容或有效回执（严禁仅凭旧同名文件存在盲判已完成），仅重跑漂移与新增限制项。
- **防假绿冻结验证、显式入口核验、反事实校核、机械反假绿 4.0 审计与交付包自检**：调用 `freezeAndVerifyCandidate` 拦截 `SKIP`/`TODO`、零真实通过、仅查语法、漏跑首败目标及缺失/损坏的仓库必跑回归（任一后续失败立即废止同任务旧合格）；`audit-verify-skill` 除核查或自动补齐项目验证技能与功能地图外，同步静态扫描验证脚本放水与 GUI 无头/仅失败截屏/漏文本审计风险；`syncProjectRegressionGate` 将回归固化进项目仓库门禁；`backfillStudioLesson` 自动完成首败+修后+沙箱重引入旧错必败三联校核；`audit-qa-report` 作为反假绿 4.0 机械审计器硬拦截 `TELEMETRY_BLIND` / `PRECONDITION_SKIP_FAKE_GREEN` / `BLACKBOX_AGGREGATE_ONLY` / `STALLED_OR_TAIL_DEAD` / `SAMPLING_WINDOW_TOO_SHORT` / `UNIT_ONLY_FAKE_QA_REPORT` 及 GUI 专属的 `GUI_BLIND_RUN_NO_VISUAL_EVIDENCE` / `SCREENSHOT_FILE_MISSING_OR_INVALID` / `SCREENSHOT_RESOLUTION_TOO_SMALL` / `SCREENSHOT_DEGENERATE_BLANK_OR_SOLID` / `GUI_CONTENT_INTEGRITY_UNAUDITED` / `RENDERED_TEXT_GARBLED_OR_CORRUPTED`；最终必须经 `evaluateTaskDelivery`（`verify-delivery`）或 `runAutonomousTaskCycle`（`auto-cycle`）在放行前强制对项目真机/QA JSON 报告执行 `audit-qa-report`，并逐项核对需求条款、每个显式指定交付入口的真实可观察结果（含多入口、写错文件/旧制品哨兵核查、授权范围内安全沙箱补测及缺权/不安全 Fail-Closed）、影响端、冻结业务制品与本轮真实测试一致后输出三行老板简报；交付打包产物须经 `verify-bundle` 校验文件集合与逐文件 SHA-256（交互次数通过 `record-interaction` 如实记账不写死 0）。
- **通用插件边界**：全局插件仅承载跨项目通用研发治理机制，具体行业业务约束一律保留在对应项目仓库规则中。

### 7 条最常用一行命令速查（`--help` / `-h` 可随时查全量用法）
- **开工立合同（支持 `--project` 别名）**：`node studio-engine.mjs intake --project <dir> "需求描述"`
- **中途追加限制（`--amend` 不吞位置参数，`--contract` 自动解析 `taskId`）**：`node studio-engine.mjs intake --amend <dir> "补充要求" --contract <dir>/.audit/contract-<taskId>.json`
- **冻结源码并跑真实验证**：`node studio-engine.mjs freeze-and-verify --project <dir> --contract <dir>/.audit/contract-<taskId>.json --cmd node --arg --test`
- **真机/QA 报告机械反假绿审计**：`node studio-engine.mjs audit-qa-report --project <dir> --report <report.json>`
- **交付总验收与三行简报**：`node studio-engine.mjs verify-delivery --project <dir> --contract <dir>/.audit/contract-<taskId>.json`
- **保存带租约检查点**：`node studio-engine.mjs checkpoint --project <dir> --contract <dir>/.audit/contract-<taskId>.json --coord-dir <coord> --resource <res> --token <tok> --generation <n> --phase in_progress --next "下一步"`
- **断线/换窗安全续跑**：`node studio-engine.mjs resume --project <dir> --coord-dir <coord> --resource <res> --owner <win> --can-write --can-exec`

## 3. 六位一体实名点将、五岗物理分权与上下文守护铁律
- **五岗物理分权红线**：实质改码任务严禁总管绕过 `pstack-builder` / `pstack-qa-monkey` / `pstack-comment-sicko` 自写自验，全程受全局 `PostToolUse` + `Stop` 物理分权钩子实名记账核验；跨模块/架构改动先派 `pstack-architect` 定边界。
- **六位一体实名点将播报**：向老板播报进展、派单、卡点与完工简报时，必须实名交代 **1. 研发总管(`pstack-mode`)、2. 首席架构师(`pstack-architect`)、3. 主力研发大师(`pstack-builder`)、4. 真机混乱猴子(`pstack-qa-monkey`)、5. 代码除草园丁(`pstack-comment-sicko`)、6. 确定性治理引擎(`studio-engine.mjs`)** 各自做了什么、发现了什么、通过了哪道门禁，严禁笼统自称“我完成了”。
- **异常即红灯**：任何测试、门禁或真机探针超时、报错或被 `kill` 强杀立即废止旧绿灯，必须修通重跑全绿后方可放行。
- **总管二次独立核验红线与门禁 9 视觉目检（终结传声筒盲信）**：研发总管在把 `pstack-qa-monkey` 的 `PASS` 转报老板前，必须亲自执行只读交叉核验——核对 `studio-engine.mjs audit-qa-report` 返回绿灯并人工目检「反假绿自证四栏」中的最差 Top 3 极值、逐过程样本及 `visualInspectionSummary.inspectPaths` 中的通过态关键截图（经 `read_file` 亲眼确认无黑屏、无乱码与无错位）；未经二次核验直接转述 QA 假绿视为总管失职红线。
- **放水事故连坐与双修闭环**：一旦复核或用户发现「肉眼异常但自动化报 PASS」，强制同时立两张 P0 单并双轨闭环——**单 A** 修产品代码真根因；**单 B** 修测试机器人放水漏洞并为该假绿形态补齐破坏性反事实单测（喂入假绿报告/坏场景证明新门禁 100% 拦死），经 `studio-engine.mjs backfill-lesson` 落盘后方准放行。
- **隔离大输出**：长日志扫描、全仓盘点、多张高清截图视觉核验一律通过 `invoke_subagent` 委托给子智能体，主会话只收精炼结论与证据路径。
- **新鲜工人原则**：重试或下一独立子任务优先派全新的 `pstack-builder` / `pstack-qa-monkey`，附上明确目标、文件范围、数据结构与通过标准，避免旧上下文思维定势污染。
- **你对交付负总责**：总管必须亲自核对子智能体的 `git diff` 与真机证据文件确实存在且全绿，严禁盲信子智能体口头“已完成”。
- **语音脑暴快速对齐（小活直通）**：接到语音听写或模糊复杂需求先走 `pstack-clarify` 语音脑暴快速对齐（L0/L1 小活直通），全程复用现有五岗编制绝不另造重复角色。
- **全自动群聊直播与决策账本**：五岗派单、分歧与关键验证由全局钩子自动实时直播写入 `.audit/agent_collab_log.md`（编辑器右侧分屏可零打扰监工）与 `.audit/decisions.tsv`，遇关键分歧可补调 `log-decision.mjs --mode collab`。
