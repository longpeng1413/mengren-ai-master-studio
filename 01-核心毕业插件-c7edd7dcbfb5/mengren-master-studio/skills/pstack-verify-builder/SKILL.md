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

## 5. 原生多端（Rust / C++ / Windows 桌面 / Android）三层检测机器人规范与反假绿 2.0 红线
针对 Rust Cargo Workspace、C++ / JNI、Windows 桌面原生组件（含输入法 / 托盘 / WebView2 / IPC）与 Android 端等多端工程，验证机器人必须落实三层闭环并严守反假绿 2.0 红线：
1. **L1 原生逻辑与协议层**：按 crate / 模块运行真实原生测试（支持 `cargo test -p <crate>`、`--manifest-path` 多 crate 扫描），对依赖真机或大模型文件的重型用例仅允许在 `.agents/studio-project.json` 的 `allowedIgnoredTests` 中显式登记精确名/前术后缀白名单（禁止通配符 `*` 或 `<4` 字符泛化规则）。
2. **L2 真机/进程驱动与状态回读层**：拉起真实桌面进程、模拟器或真机入口执行端到端操作并读回真实状态/日志/回执，将多条款需求与测试/运行回执/QA 报告经 `.audit/requirement-bindings-<taskId>.json`（`schema: 1`，锁定 `taskId` 与 `contractRevision`）逐条显式绑定，禁止仅写 `note` 放行。
3. **L3 视口铺满与零放水审计（反假绿 2.0 红线）**：
   - **禁止视口欠充与左留白假绿**：图表/列表/分页场景必须上报并硬断言 `filledRatio >= 0.90`、`leftBlankRatio <= 0.15`（仅合法到顶且 `prematureAtStart !== true` 豁免），严禁用 `barCount > 0` 或 `barCount >= 20` 等弱下界充数；
   - **禁止放水豁免后门**：严禁在脚本或报告中留存 `allowColdMask`、`allowMask`、`allowFailure`、`ignoreFailure`、`bypassGate`、`skipMaskCheck` 等豁免开关或默认 `true`，异常遮罩（`maskDelta > 0`、`maskVisible`）一律按红灯拦截；
   - **禁止恒真与死分支断言**：严禁 `assert(true)`、`if (false) { assert... }`、同变量自比（`x <= x`）以及视口区间恒真比较（`vr.to - vr.from <= barCount`）。
   - **反假绿 4.0 真窗实见 + 像素验图 + 零乱码内容审计（GUI 端硬锁）**：GUI 验收严禁 `headless: true` / 隐藏窗口 / 伪装成 `cli` 降级绕过，也严禁“仅失败才截屏、通过态 `shot: null`”；每个核心通过态步骤必须落盘真实 PNG/JPEG/WebP 截图（通过 `audit-qa-report` 魔数/分辨率/像素防黑屏纯色验图并纳入门禁 9 `read_file` 目检），同时在报告中输出 `contentIntegrity` 或可见文本样本并确保全链路零 `\uFFFD`、零 UTF-8→GBK/Latin-1 乱码、零 `NaN`/`undefined`/`[object Object]`（纯 CLI / Server 项目零误杀）。
   - **分期交付显式申报**：多端/多阶段任务中暂缓项须通过 `intake --defer REQ-x --reason "..." --phase phase-2` 显式标记 `DEFERRED`，禁止全量延后零交付。
