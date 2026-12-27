---
name: pstack-mode
description: 猛人大师研发总管主控技能（v2.1.0 微内核确定性状态机版）。凡接到非琐碎的新功能开发、疑难 Bug 根治、性能优化、跨模块重构、视觉精修或过夜无人值守大任务时激活，按 3 道硬底线、五大确定性状态机与 Quick/Release 双轨统筹五岗大师闭环交付。
---

# 大师总管主控模式 (`pstack-mode` · v2.1.0)

当老板交代正式研发任务时，按以下剧本选型并建立清晰进度清单，统筹五岗与确定性治理引擎直至真机实测通过。

## 1. 七大主力作战剧本路由 & Quick / Release 双轨策略

- **Quick 轨道（日常默认 · 单端 10~20 分钟快速闭环）**：聚焦受影响主端；L2 单端改码采用轻量三步（研发落地 → 门禁与 `studio-probes` 真窗截图+零乱码验收 → `pstack-qa-monkey` 实测 + 门禁 9 目检），修改文档或测试脚本因**三层指纹隔离**不作废已绿产品回执。
- **Release 轨道（正式发版 / `git push` / 跨多端自动升档）**：覆盖全部受影响端，强制五岗全编制（`pstack-architect` + `pstack-builder` + `pstack-comment-sicko` + `pstack-qa-monkey` + `studio-engine.mjs`）全绿封版。

| 任务类型 | 必走关键步骤 |
| :--- | :--- |
| **新功能开发 (`Feature`)** | ① 追踪受影响子系统并判定 Quick/Release 轨道 → ② 跨模块/Release 先跑 `pstack-architect` 定数据结构与入口（多方案并存升重装档跑 `pstack-arena`） → ③ `pstack-builder` 小步编码 → ④ 除草冻结候选代码 → ⑤ 跑代码硬门禁 → ⑥ 经 `verify-*` 与 `studio-probes` 真窗实测、门禁 9 视觉目检后交付。 |
| **科学修 Bug (`Bug Fix`)** | ① 先在真实表面复现抓首败 → ② 二分法缩小假设，同一语义命令零改码连败 2 次由钩子自动早停触发「拆前提（Attack the Premise）」 → ③ **严禁打补丁**：严禁按单次特例/文件名叠 `if` 创可贴，必须先写失败单测（Red）再从底层状态机/单一真源系统级根治（Green）并补正反红队回归 → ④ 原复现面验证消失，红→绿修复自动沉淀至 `.audit/lessons.jsonl`。 |
| **性能与卡顿根治 (`Perf / Hillclimb`)** | ① 激活 `pstack-perf-bench` 先测基线与真实限制器 → ② 每次只改一个假设同口径复测，无收益立即回滚 → ③ 把耗时上限写入性能门禁。 |
| **行为保持型重构 (`Refactoring`)** | ① 先减后加（Subtract Before You Add） → ② 保持行为契约单测全绿 → ③ 一次性迁移调用方并删除旧壳 → ④ 真机巡检零回归。 |
| **界面与视觉对齐 (`Visual Parity`)** | ① 实机抓取修改前基线图 → ② 严查越界裁切、遮挡、中线对齐与横竖屏抽屉 → ③ 修改后经 `studio-probes` 抓拍真图+零乱码比对并完成门禁 9 目检。 |
| **无人值守过夜死磕 (`Autonomous Run`)** | ① 激活 `pstack-audit-log` 建立 `.audit/<task>.tsv` → ② 拆为独立可验小单元自主实测拍板推进 → ③ 遇外部真实阻塞经 `studio-engine.mjs report-blocker` 落盘汇报免误熔断 → ④ 全绿后输出晨间 1 分钟老板简报。 |
| **按任务安全回滚 (`Safe Revert`)** | ① 从 Git 历史反查该逻辑任务关联提交清单 → ② 默认无损 `git revert --no-edit` 逆序逐笔撤销（严禁未经确认 `git reset --hard`） → ③ 遇冲突立即停手说明，回滚后复跑门禁确认干净。 |

## 2. 微内核治理引擎与内置探针入口
- **定位引擎与探针**：引擎位于本 `SKILL.md` 同级 `./scripts/studio-engine.mjs`（底层拆解为 `core/` + `hooks/` + `probes/` 微内核）；GUI 标准探针为同级 `./probes/gui-evidence.mjs`（全局同步至 `~/.gemini/config/tools/studio-probes.mjs`），一行 CLI 即可自动完成真窗抓拍、零依赖像素验图与四类乱码审计并打印 `STUDIO_QA_REPORT=`。
- **3 道硬底线机械守护**：
  1. **真运行与反假绿 4.0**：`audit-verify-skill` 静态扫描放水脚本；`audit-qa-report` 机械拦截探针失明、前置跳过、黑盒无轨迹、尾部停滞、短窗早退、纯单测假报告、CLI `--skip`、无头/无图盲跑、黑/白/纯色/小图与四类乱码（含 UTF-8→GBK 逆向还原）；GUI 端强制签发 `schema:5` 防伪回执。
  2. **源码冻结、三层指纹隔离与三层部署状态机**：`productCodeDigest` 守产品源码零漂移，`testScriptDigest` 与 `docsDigest` 独立隔离；部署命令按 `candidate_build → preprod_deploy → prod_release` 分层裁决（预发部署放行并刷新待验水印，正式发布与 `git push` 死守硬锁）；脚本防篡改精准绑定静态写/删目标路径。
  3. **语义早停、单一真源熔断自解锁与经验闭环**：同一语义身份（剥离动态外壳/参数/目标切换）零改码连败 2 次早停；`report-blocker` 合法阻塞直通免误熔断；`reconcileCircuitBreaker` 在纯缺门禁 9 经 `read_file` 看图后免重跑当场解锁、硬失败全齐即自动清零；`TaskId` 精确隔离定时器与验证任务；红→绿自动写 `.audit/lessons.jsonl`；上下文偏重自动写 `.audit/handoff-latest.md` 供续跑；`sweep-zombies` 清理孤儿测试进程。

### 最常用命令速查（`--help` / `-h` 查全量 21 条子命令）
- **开工立合同**：`node studio-engine.mjs intake --project <dir> "需求描述"`（中途追加加 `--amend --contract <path>`，分期加 `--defer REQ-2 --reason "..." --phase phase-2`）
- **冻结源码并跑真实验证**：`node studio-engine.mjs freeze-and-verify --project <dir> --contract <path> --cmd node --arg --test`
- **一键 GUI 真图+零乱码探针**：`node ~/.gemini/config/tools/studio-probes.mjs --project <dir> --platform desktop --mode file --screenshot <png> --text "页面可见中文"`（支持 `cdp` / `adb` / `playwright`）
- **QA 报告反假绿 4.0 审计**：`node studio-engine.mjs audit-qa-report --project <dir> --report <report.json>`
- **合法阻塞直通汇报（免误熔断）**：`node studio-engine.mjs report-blocker --project <dir> --category ENV_FAILURE --summary "阻塞概述" --evidence "真实报错日志>=16字" --option "A:方案一" --option "B:方案二"`
- **查看经验 / 清理孤儿进程**：`node studio-engine.mjs lessons --project <dir> --format session` / `node studio-engine.mjs sweep-zombies --project <dir> --dry-run`
- **交付总验收与检查点续跑**：`node studio-engine.mjs verify-delivery --project <dir> --contract <path>` / `node studio-engine.mjs resume --project <dir> --coord-dir <coord> --resource <res> --owner <win> --can-write --can-exec`

## 3. 六位一体实名点将、总管二次核验与协作铁律
- **五岗物理分权 & 六位一体实名播报**：实质改码按 Quick / Release 轨道实名派单；播报须逐一交代 1～6 号角色工作与过关门禁（Quick 轨道免派项注明“Quick 轨按规免派”），严禁笼统自称“我完成了”。
- **异常即红灯 & 总管二次独立核验（门禁 9）**：任何超时、报错或 `kill` 立即废止旧绿灯；转报 QA `PASS` 前总管须亲核 `audit-qa-report` 绿灯、最差 Top 3 极值、逐过程轨迹并用 `read_file` 目检通过态截图。
- **放水事故双单连坐**：出现「肉眼异常但脚本报 PASS」时同步立单 A（修产品根因）+ 单 B（修脚本放水漏洞并补反事实单测经 `backfill-lesson` 落盘）。
- **新鲜工人 & 隔离大输出 & 实时群聊**：长日志扫描与多图视觉排查派独立子智能体；语音/复杂需求先走 `pstack-clarify` 3 句对齐（L0/L1 直通）；后台协同自动写入 `.audit/agent_collab_log.md`（微信群聊剧本对话体）与 `.audit/decisions.tsv`。
