---
name: pstack-handoff
description: 跨窗口与跨模型（ChatGPT / DeepSeek）应急无缝交接技能（v2.0.0）。上下文偏重、额度临时用尽或需换新窗口/换外援模型接力时激活，结合 .audit/handoff-latest.md 极简断点与 studio-engine.mjs 检查点实现零失忆续跑。
---

# 跨窗口与跨模型无缝交接 (`pstack-handoff` · v2.0.0)

交接的灵魂是用**自动落盘的极简断点 + 代码库物理硬护栏（`AGENTS.md` + `verify-*` + `studio-probes` + 门禁测试）**无缝接力，不让老板重复讲背景！

## 1. v2.0.0 极简断点自动接力（`.audit/handoff-latest.md`）
- **自动触发落盘**：`PostToolUse` 钩子持续跟踪会话健康度（工具调用次数、读图次数与 transcript 体积）；当达到提醒阈值时自动写入 `<=15` 行的 `.audit/handoff-latest.md`，记录当前健康等级、Quick/Release 轨道、Git HEAD、改动文件数、已构建端、连败计数与最近失败摘要。
- **开窗自动承接**：新窗口打开项目时，`SessionStart` 钩子自动检测 `.audit/handoff-latest.md` 并注入接手提醒，同时注入最近 10 条 `.audit/lessons.jsonl` 历史避坑经验；接班 AI 第一步读完该文件即可继续收口。
- **多窗口强隔离检查点**：涉及跨窗口写权交接或带未定外部副作用的长任务时，继续配合 `studio-engine.mjs checkpoint` / `resume` 校验租约代次锁（`generation`），纯聊天无本地工具时保持 `advisory_only` / `UNEXECUTED` 严禁虚报通过，且绝不跨窗继承资金或生产发布高危权限。

## 2. 按外援模型特点裁剪任务粒度
- **ChatGPT（额度紧、推理稳）**：切出最核心的单个疑难决策或单文件补丁，附精确文件路径与行号，避免全仓盲搜；
- **DeepSeek（额度宽松、擅长按规格施工）**：给出清晰数据结构签名、改动文件清单与**硬性验收命令**（含 `--run-verified` 或项目测试门禁），看到 `PASS` 才准停手。

## 3. 输出「一键复制接手口令」四要素
1. **一句话目标与当前轨道**（Quick 单端或 Release 全端）；
2. **已完成进度与精确卡点**（指明先读 `.audit/handoff-latest.md`、`.audit/lessons.jsonl` 与相关源码绝对路径）；
3. **安全红线**（禁裸 `rm -rf`、禁覆盖未提交改动、遇外部真实阻塞走 `studio-engine.mjs report-blocker`）；
4. **硬性验收命令**（跑通对应门禁与 `studio-probes` 真图/零乱码校验才准交差）。
