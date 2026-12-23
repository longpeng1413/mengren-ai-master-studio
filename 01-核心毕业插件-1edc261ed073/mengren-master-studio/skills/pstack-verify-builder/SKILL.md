---
name: pstack-verify-builder
description: 项目真机验证技能与用户功能地图生成及维护器（融合土豆姐 create-verification-skill 与 maintain-verification-skill）。为任何本地软件项目搭建或更新 `.agents/skills/verify-<app>/`（含确定性一键控制 CLI 与用户视角 Feature Map）。
---

# 真机验证技能生成与维护 (`pstack-verify-builder`)

每个严肃项目都必须有一套让任何新接手 AI 无需问人就能**拉起真实软件 → 像真实用户一样操作 → 抓拍客观证据 → 干净收尾**的标准验证技能。

## 1. 盘点仓库五要素（不拿代码里能查到的问题烦老板）
- **触达表面（Surface）**：桌面 WebView2/原生 GUI、Web 页面、CLI 工具还是后端 API？
- **启动方式（Run）**：精确本地启动命令、调试端口（如 CDP `9222`）、环境变量与就绪标志（页面核心 DOM 渲染完成，而非仅进程存活）。
- **驱动手段（Drive）**：优先复用并整合项目已有测试机器人/CDP 脚本，其次使用 `cua-driver` 或 HTTP/CLI。优先绑定稳定 ID / `data-*` / ARIA 选择器，不绑脆弱屏幕死坐标。
- **取证标准（Observe）**：运行日志增量零报错、高清截图、网络/IPC 计数、耗时与内存指标。
- **安全隔离（Isolate）**：能否多开？不能多开时如何优雅退出保存数据（如通过应用自带 `--quit` / IPC 正常退出命令，严禁粗暴按进程名强杀用户正式实例），以及如何在临时标签页或临时数据目录测试以零污染用户真实资产。

## 2. 生成标准项目技能结构
在目标项目根目录创建 `.agents/skills/verify-<app>/`：
1. **`SKILL.md`**：必须包含 `Launch`（启动与真就绪判定）、`Doctor`（一键只读诊断当前实例是否健康可测）、`Drive`（真实控制命令）、`Evidence`（证据存放目录与零放水标准）、`Cleanup`（只清测试实例与临时标签，**严禁误删证据文件**）、`Helpers`（可执行统一入口 CLI 如 `scripts/verify-<app>.mjs`）。
2. **`features/` 用户视角功能地图**：
   - `features/README.md` 索引表 + 核心用户旅程单文件（每个文件包含四节：`子功能清单`、`用户怎么点进去`、`自动化怎么驱动`、`常见踩坑与防呆红线`）。

## 3. 反假绿验证机器人四大铁律骨架
新建或更新任何 `.agents/skills/verify-<app>/` 与全功能巡检机器人时，必须强制内建以下四条结构骨架：
1. **负向断言必绑正向探针活性**：所有负向断言（0 报错、0 泄漏、轮询 `<= N`、禁止请求 `=== 0`）必须先硬断言正向观测基线 `observed > 0` 且未解析占比 `<= 10%`，防止探针失明导致全绿；
2. **前置条件与效果拆两步硬断言**：所有交互断言必须拆成 `assert(targetPresent)` → `assert(actionEffectVerified)` 两步硬断言，严禁合并写成 `if (targetPresent && !effect) fail` 造成目标控件缺失时静默跳过；
3. **连续交互必落盘逐过程轨迹**：连续拖拽、翻页、滚动、长按、多轮切换等操作必须输出 `perStep` / `perPan` / `samples` 逐次轨迹数组并核验有效推进率、连续停滞上限与非起手欠充，严禁只存起止值或区间汇总；
4. **观测与等待窗口显式大于真实 UI 延迟**：稳定性、遮罩延迟与防抖观测窗口必须显式覆盖目标 UI 的防抖、延迟渲染与重绘周期，优先等待真实状态机就绪信号而非盲 sleep，严禁写死极小步数提前 `break` 绕过延迟窗口。

## 4. 交付前自证（Prove the Skill）
生成或更新验证技能后，**必须亲自按文档从头跑通一次 `doctor` → `gate/drive` → 核实证据文件存活**，且必须同时通过 `studio-engine.mjs audit-verify-skill` 静态反假绿扫描与 `studio-engine.mjs audit-qa-report` 实测报告审计。没跑通的验证技能只是草稿，严禁交差。当软件新增或改版功能后，同步更新对应 `features/*.md`，防止地图与现网脱节。
