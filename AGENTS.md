# mengren-ai-master-studio · 项目开发与 GitHub 实时同步规则

本仓库（`mengren-ai-master-studio`）是一个独立的正式开源项目，对应远程 GitHub 仓库 `https://github.com/longpeng1413/mengren-ai-master-studio.git`。任何 AI（Antigravity / Codex / Claude Code）或开发者在本项目内做任何改动，必须严格遵守以下铁律：

## 1. 本地更新必须实时同步推送到远程 GitHub（硬性规定）
- 凡是对本项目完成任何已验收的更新（包括核心插件升级、全局自动化配套层修复、安装/更新/回滚脚本改造、离线 HTML 手册、README、导览或文档修订），**在本地验证通过后必须立即同步提交并推送到远程 GitHub（`git push origin main`）**，绝不允许只改本地文件而让远端滞后。
- 推送前必过 3 项本地硬检查（缺一不可）：
  1. 重新生成最新全仓校验清单 `05-校验清单与安全声明/PACKAGE-SHA256SUMS.txt`；
  2. 运行 `npm test` 必须 **100% 全绿通过**（验证核心插件纯 LF 与精确 SHA-256、开源隐私脱敏 0 违规、跨机安装与无损回滚、批量接入）；
  3. 严禁使用 `git push --force`，仅正常 fast-forward 推送至 `origin main`。
- **版本发布与 Release 零滞后同步（硬铁律）**：
  1. 当 `package.json` 版本号、核心插件基线指纹升级，**或发版后又向 `main` 补充了用户可见的手册/口令/脚本/教程改动**时，严禁让 GitHub 右侧 Latest Release 的 `Source code (zip)` 滞留在旧提交上！
  2. 必须同步更新 `CHANGELOG.md`、权威哈希清单及 `README.md` / 离线 HTML 手册，在**最新 `HEAD`** 上创建并推送对应 Git Tag（如 `v1.3.1`），同步发布 GitHub Latest Release 与更新仓库 About 简介；
  3. 推送完成后必须执行实测校验 `git rev-parse origin/main === git rev-parse <latest-tag>^{}`，保证用户无论从首页、`git clone`、`Code → Download ZIP` 还是右侧 Releases 压缩包下载，拿到的 100% 是完全一致的最新版。

## 2. 核心冻结原件与开源隐私红线
- `01-核心毕业插件/mengren-master-studio/` 保留经测试验证的纯 LF 原件；改动核心插件后必须通过 `node scripts/rebaseline.mjs` 统一重签基线指纹。
- 仓库所有脚本、规则、文档与 HTML 手册必须保持 **彻底脱敏**：严禁写入本机绝对用户名路径、私人项目名称、私人盘符路径、API Key、Token 或个人邮箱。

## 3. 文档与离线 HTML 手册改版保真规则
- 更新 `README.md` 与 `04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html` 时，必须保证两者口径完全一致。
- **单源同步铁律**：每次修改离线权威 HTML 手册 `04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html` 后，必须同步运行 `npm run sync:docs` 刷新 `docs/index.html`（及 0 字节 `docs/.nojekyll`），并经 `npm run check:docs` 校验与 GitHub Pages 零漂移。
- **桌面 `.html` 手册副本实时同步铁律**：每次发布新版本或更新离线权威 HTML 手册 `04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html` 时，必须同步实时覆盖更新当前用户桌面目录（`$HOME/Desktop/一图看懂-AI大师独立接管体系实战手册.html`）上的 `.html` 文件并校验 SHA-256 逐字节一致，严禁只更新仓库或在线版而让桌面残留过期旧版（仅替换该精确文件名，严禁触碰桌面其他文件）。
- **严禁借“精简排版”之名删除或默认折叠隐藏核心展示内容**：五岗大师编制、**第 6 项「代码级硬门禁 · 确定性治理引擎（`studio-engine.mjs`）」**、**12 个内置专业技能全景**、**6 大防假通过代码硬锁**、**9 个常用斜杠命令大白话速查表**、**🔍 实战照妖镜**与**全部一键复制派活口令**均必须完整保留并默认直接展开可见。

## 4. 系统级状态机根治与 D4 字节预算规范
- 凡在微内核、门禁钩子、探针或跨机脚本中发现启发式误杀、状态漂移或绕过漏洞，**严禁按单个项目名、单个命令名或单次报错叠 `if` 特判补丁**。
- 必须下沉到强类型辨识联合、单一真源协调器、事后快照比对或服务端 CI 终审做系统级治理。
- 每项修复必须同步补齐**正例 + 反例红队回归测试**；废除诱发压行的行数红线，改为统一 Prettier 格式化 + 微内核 gzip 字节预算（`<= 340 KiB / 348,160 B`）+ 无压行超长行/单文件 `<= 4,000` 行/0 空壳转发守卫，核心插件保持纯 LF。
