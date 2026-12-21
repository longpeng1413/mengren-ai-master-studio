# 版本更新日志（CHANGELOG）

本仓库完整记录「土豆姐 AI 大师研发体系」跨机部署与分享套件的每一次公开演进，方便随时在多台电脑一键同步更新，也方便任意 AI 或开发者审阅历史变更。

## [v1.0.0] - 2026-12-21（毕业基线 `225899b6e283`）

### 核心包含
- **核心毕业冻结插件（27 文件，纯 LF）**：
  - 整树 SHA-256：`225899b6e283cee1dc1b57a5a48e427fca604140fef9de9e291c5a23ca5886a9`
  - 核心引擎 `studio-engine.mjs` SHA-256：`320f035f58b81955a18c9d6710693d514fbd308c17a8c5c974878e3e03112d9f`
  - 内含五岗大师编制（主会话总管 + 4 个专岗子智能体）、12 个专业技能、`PreToolUse` 安全护栏与 28 项官方防假通过回归矩阵。
- **跨电脑自动化配套层（零硬编码路径、零本机隐私）**：
  - `studio-project-bootstrap.mjs`：支持 Node/TS、Python、Rust、Flutter/Dart、Tauri、Go、Java、Obsidian 插件等通用多技术栈无侵入初始化；
  - `studio-session-start-hook.mjs`：动态路径定位，自动识别新项目并统一按 `.audit/checkpoints/latest.json` 读取断点状态（支持未完结脱敏提示、已完结不误续、损坏告警）。
- **跨平台一键安装 / 更新 / 自检 / 卸载回滚**：
  - `scripts/install.mjs`、`scripts/update.mjs`、`scripts/verify-install.mjs`、`scripts/uninstall.mjs`、`scripts/bootstrap-batch.mjs`；
  - Windows 双击快捷入口：`一键安装.bat`、`一键更新并重装.bat`、`一键检查环境.bat`、`一键卸载与回滚.bat`。
- **可选推荐全局体验规则包**（绝不覆写既有 `GEMINI.md`）：
  - 难度与模型思考强度动态推荐、斜杠指令中文零门槛翻译、本地成品自动高亮定位、脱敏版中文协作规则模板。
- **完整部署教程与方法论传授资料**：
  - 离线交互网页《一图看懂-AI大师独立接管体系实战手册.html》（带 8 大一键复制派活模板与 5 步传授大纲）；
  - 《跨电脑与跨AI工具部署教程.md》与《核心方法论与设计原理-分享讲义.md》。
- **强制纯 LF 保护与公开级隐私扫描**：
  - 通过 `.gitattributes` 保证任何 Windows 机器 `git clone` 后核心毕业插件仍保持纯 LF 与精确基线哈希。
