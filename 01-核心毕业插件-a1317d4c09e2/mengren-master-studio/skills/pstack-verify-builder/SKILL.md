---
name: pstack-verify-builder
description: 项目真机验证技能与用户功能地图生成及维护器（v2.0.0）。为任何本地软件项目搭建或更新 `.agents/skills/verify-<app>/`（含确定性一键控制 CLI、studio-probes 一行接入骨架与用户视角 Feature Map）。
---

# 真机验证技能生成与维护 (`pstack-verify-builder` · v2.0.0)

每个严肃项目都必须有一套让任何新接手 AI 无需问人就能**拉起真实软件 → 像真实用户一样操作 → 抓拍客观证据 → 干净收尾**的标准验证技能。

## 1. 盘点仓库五要素（不拿代码里能查到的问题烦老板）
- **触达表面（Surface）**：桌面 WebView2/原生 GUI、Web 页面、CLI 工具还是后端 API？
- **启动方式（Run）**：精确本地启动命令、调试端口（如 CDP `9222`）、环境变量与页面核心 DOM 就绪标志。
- **驱动手段（Drive）**：优先复用项目已有测试机器人/CDP/ADB/Playwright 脚本并一行接入内置 `studio-probes`，绑定稳定 ID / `data-*` / ARIA 选择器，不绑脆弱屏幕死坐标。
- **取证标准（Observe）**：日志增量零报错、真实通过态非纯色截图、可见文本零乱码 `contentIntegrity`、网络/IPC 计数与耗时指标。
- **安全隔离（Isolate）**：使用临时标签页或测试沙箱数据目录零污染用户资产；通过优雅退出指令收尾，异常孤儿进程可用 `studio-engine.mjs sweep-zombies` 清理。

## 2. 内置标准探针 `studio-probes` 一行接入（v2.0.0 核心提效）
无需在每个项目里重复手写像素解析与乱码检测！直接调用插件内置 `probes/gui-evidence.mjs`（安装后全局统一入口 `~/.gemini/config/tools/studio-probes.mjs`）：
- **CLI 一行调用（支持 `file` / `cdp` / `adb` 四模）**：
  - 已有截图与页面文本：`node ~/.gemini/config/tools/studio-probes.mjs --project <dir> --platform desktop --mode file --screenshot .audit/evidence/pass.png --text "界面标题正常"`
  - WebView2 / Electron / Chrome CDP 直连抓拍：`node ~/.gemini/config/tools/studio-probes.mjs --project <dir> --platform desktop --mode cdp --cdp http://127.0.0.1:9222`
  - Android 真机 ADB 截屏 + UI 文本导出：`node ~/.gemini/config/tools/studio-probes.mjs --project <dir> --platform android --mode adb`
- **Node API 编程接入（含 `playwright` 模式）**：从 `~/.gemini/config/tools/studio-probes.mjs` 导入 `captureAndVerifyGuiEvidence` 或 `verifyGuiSnapshotSync`，自动输出合规 JSON 报告、零依赖像素验图（防黑/白/纯色/小图）、四类乱码审计并打印 `STUDIO_QA_REPORT=<path>`，一步直通 `audit-qa-report` 与 `schema:5` 防伪回执。
- **双轨与三层指纹隔离**：验证脚本支持 Quick（单端快速真窗截图+零乱码）与 Release（全端全量）两种入口；由于 v2.0.0 实行三层指纹隔离，修改测试脚本（`testScriptDigest`）不会连坐作废产品代码回执（`productCodeDigest`）。

## 3. 生成标准项目技能结构
在目标项目根目录创建 `.agents/skills/verify-<app>/`：
1. **`SKILL.md`**：包含 `Launch`、`Doctor`、`Drive`（区分 Quick 单端与 Release 全端命令）、`Evidence`（接入 `studio-probes` 与零放水标准）、`Cleanup`（只清测试实例与临时标签，不删证据）、`Helpers`。
2. **`features/` 用户视角功能地图**：`features/README.md` 索引表 + 核心用户旅程单文件（含 `子功能清单`、`用户怎么点进去`、`自动化怎么驱动`、`常见踩坑与防呆红线`）。

## 4. 反假绿 4.0（兼容 2.0/3.0）验证机器人四大铁律骨架
1. **负向断言必绑正向探针活性**：所有负向断言（0 报错、0 泄漏、禁连请求 `=== 0`）必先硬断言 `observed > 0` 且未解析占比 `<= 10%`；
2. **前置条件与效果拆两步硬断言**：拆成 `assert(targetPresent)` → `assert(actionEffectVerified)`，严禁缺失控件时静默跳过；
3. **连续交互必落盘逐过程轨迹**：拖拽/翻页/切换输出 `perStep` / `samples` 轨迹数组并核验推进率、连续停滞上限与视口铺满（`filledRatio >= 0.90`、`leftBlankRatio <= 0.15`）；
4. **观测窗口显式覆盖真实 UI 延迟 + 禁止放水豁免**：严禁 `allowColdMask`/`allowFailure`/`bypassGate`/`allowHeadlessCi` 豁免后门与恒真/死分支断言；GUI 端严禁无头/隐藏窗口或 `shot: null` 盲跑，必须产出真实通过态截图、零乱码 `contentIntegrity` 并完成门禁 9 `read_file` 目检。

## 5. 交付前自证与原生多端三层规范
- 生成或更新验证技能后必须实跑 `doctor` → `drive` → `studio-engine.mjs audit-verify-skill` 静态扫描 + `studio-engine.mjs audit-qa-report` 实测零违规；
- 原生多端工程（Rust Cargo Workspace / Windows 桌面 / Android / C++）落实 L1 原生逻辑与协议层（重型 `#[ignore]` 仅允许在 `.agents/studio-project.json` 的 `allowedIgnoredTests` 精准白名单登记）、L2 真实进程驱动与状态回读层（多条款经 `.audit/requirement-bindings-<taskId>.json` 绑定，分期项经 `intake --defer` 申报）、L3 视觉与零乱码实见层。
