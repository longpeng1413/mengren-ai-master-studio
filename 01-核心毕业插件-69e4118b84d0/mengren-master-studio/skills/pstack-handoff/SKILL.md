---
name: pstack-handoff
description: 跨模型（ChatGPT / DeepSeek）应急无缝交接包生成技能。当 Antigravity 顶配额度临时用尽、老板准备切到 ChatGPT（普通会员）或 DeepSeek 继续推进某项任务，或上下文过满需开新窗口接力时激活。
---

# 跨模型应急无缝交接 (`pstack-handoff`)

因为 ChatGPT 普通会员与 DeepSeek 没有直接挂载 Antigravity 的内置插件，交接的灵魂是**依靠已沉淀在项目代码库里的物理硬护栏（`AGENTS.md` + `scripts/verify-*.mjs` + `lint-check` + `.agents/skills/verify-*/`）管住外援模型**！

## 交接动作标准流程
1. **自动检查点与能力判定（`studio-engine.mjs`）**：
   - 每步自动通过 `saveStudioCheckpoint` 原子写入脱敏检查点（含文件指纹、已证/未证、待定外部状态与回退命令，跨模型绝不自动继承资金或生产发布授权）。
   - 接班先调 `resumeStudioCheckpoint` 判定工具能力：纯聊天无本地工具时返回 `advisory_only` 且状态保持 `UNEXECUTED`（严禁虚报实测通过）；具备本地读写与执行工具时核对指纹、递增 `generation` 剥夺旧窗口写权，并优先核实 `UNKNOWN` 待定操作。
2. **按外援模型特点裁剪任务粒度**：
   - 发给 **ChatGPT（普通会员，额度少但推理稳）**：只切最核心的单个疑难决策或单文件关键补丁，附精确文件路径与行号，省去全仓盲搜消耗；
   - 发给 **DeepSeek（额度宽松，擅长按明确规格写代码和跑脚本）**：给出明确的数据结构签名、要改的文件清单，并**强制要求它改完后必须运行项目统一门禁命令**（如 `npm run verify:gate`），看到 `PASS` 才准停手。
3. **输出「一键复制外援接手口令」代码块**：
   在代码块中包含四要素：① 一句话目标；② 已完成进度与当前精确卡点文件（绝对路径）；③ 严禁触碰的安全红线（如禁裸 `rm -rf`、禁关混淆、禁破坏已有未提交文件）；④ **硬性验收命令**（跑不过不准交差）。
