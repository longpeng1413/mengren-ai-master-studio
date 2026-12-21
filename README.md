# 土豆姐 AI 大师研发体系 · 跨电脑一键部署与开源方法论（`mengren-ai-master-studio`）

> **一句话介绍**：灵感源自 Lauren Tan（土豆姐 / Poteto）的 `pstack` 工程方法论，经过深度汉化、本土化与**确定性代码门禁引擎**硬化。装好以后，你（老板）只需用大白话提业务需求和最后验货，AI 五岗大师团队自动完成架构、开发、除草、防假通过实测与错误经验沉淀。
>
> **跨电脑同步 & 直接传授他人**：本仓库已彻底脱敏（零私人密钥、零本机硬编码路径、零私人业务数据），随时可在任意新电脑 `git clone` 一键装好、日后一键 `git pull` 升级，也可直接把仓库链接分享给朋友或团队学习使用。

---

## 一、3 分钟在任意电脑安装（Windows / macOS / Linux）

### 前置要求
- **Node.js 20+**（`node -v` 确认）
- **Git**（用于克隆与后续一键更新）
- **Antigravity** 客户端

### 方式 1：命令行一行克隆安装（推荐，支持 Windows / macOS / Linux）

```bash
git clone https://github.com/longpeng1413/mengren-ai-master-studio.git
cd mengren-ai-master-studio
node scripts/install.mjs --with-recommended-rules --yes
```

> 仅安装核心研发体系（不含可选中文协作体验规则）：
> ```bash
> node scripts/install.mjs --core-only --yes
> ```

### 方式 2：Windows 双击小白版

1. 点击本页右上角绿色按钮 **`Code` → `Download ZIP`**（或 `git clone` 下来）；
2. 解压到本地普通文件夹，双击 **`一键安装.bat`**；
3. 脚本自动完成：**验核心插件 28 文件指纹（`3ef5e4629792`） → 备份本机原配置 → 自动适配本机用户名路径 → 安全合并 `hooks.json` → 实跑 33/33 官方防作弊与多语言安全回归测试**（全程约 2～3 分钟，任何异常自动回滚）；
4. **彻底关闭并重新打开 Antigravity** 即可生效！

### 后续一键拉取 GitHub 更新并重装

- **Windows**：双击 **`一键更新并重装.bat`**
- **命令行**：`node scripts/update.mjs --with-recommended-rules --yes`

### 给已有旧项目批量接入（零修改业务代码）

```bash
# 先只读预览发现哪些项目
node scripts/bootstrap-batch.mjs --dry-run "<你的开发总目录>"

# 确认后一键无侵入初始化（补齐 .agents/、验证技能与 .audit/ 经验库）
node scripts/bootstrap-batch.mjs "<你的开发总目录>"
```

---

## 二、为什么它能杜绝普通 AI“骗你说修好了”？

普通 AI 编程最怕“只靠提示词口头自觉”。本套件内置通过独立红队终审与两轮接入独立复审的确定性引擎 **`studio-engine.mjs`**（v1.1.0 基线指纹 `3ef5e4629792`，引擎 `1f56877764e8`），把高发假通过与安全漏洞做成代码级硬拦截：

1. **大白话转逐条可验合同（`intake` / `intake --amend`）**：中途追加新限制会自动递增修订号并作废旧合格凭证；
2. **修前必抓首败红灯**：杜绝没复现就瞎改代码；
3. **代码先除草后冻结防漂移 + 可信私密路径排除（`freeze-and-verify`）**：在枚举/读文件/复制前拦截私密目录及父目录符号链接/Windows Junction 绕入；拦截 `SKIP`/`TODO`/零通过/仅查语法（`py_compile` / `cargo check` / `flutter analyze`）；验完后哪怕再改 1 个字节，旧通过记录立即作废；
4. **多语言逐条需求绑定验收 + 打包产物空目录解压校验（`verify-delivery` / `verify-bundle`）**：Node、Rust (`cargo test`)、Flutter (`flutter test`)、Python (`pytest` / `unittest`) 均按每条需求绑定真实执行的用例、输入、预期与可核验结果，无关测试或只测一半一律拒交；绝不允许库函数测试顶替坏掉的用户入口；
5. **反事实经验沉淀（`backfill-lesson`）**：每次修复必须经沙箱“故意放回旧错代码 → 必现红灯拦截”验证，才准写入 `.audit/lessons-regression-index.json`；
6. **两败拆前提 + 跨窗原子租约断点接力**：同类连败 2 次强制停手证伪前提；换新窗口或换模型时 `SessionStart` 钩子与引擎统一校验 `.audit/checkpoints/latest.json`、`history.jsonl` 及外部结果路径（防链接绕入），已完结不误续、损坏显式告警且不继承高危资金/发布权限或令牌。

---

## 三、五岗大师编制 & 12 个内置技能

- **研发总管**（主会话默认担当 + `pstack-mode`）：统筹剧本与日常稳健 / 极致重装（口令“上重火力”）双挡切换；
- **首席架构师**（`pstack-architect`）：跨模块前先定强类型数据结构与状态机；
- **主力研发大师**（`pstack-builder`）：先减后加、修根因禁创可贴、零杂草注释；
- **真机混乱猴子**（`pstack-qa-monkey`）：按用户视角功能地图实机压测与取证；
- **代码除草园丁**（`pstack-comment-sicko`）：清扫废话注释、推动五级防复发硬化（`pstack-correct`）。

> **强烈推荐新手直接打开离线交互网页手册**：
> 下载仓库后双击 [`04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html`](04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html)，内含 12 技能卡片、8 大一键复制派活模板与 30 分钟 5 步传授他人大纲。

---

## 四、仓库目录导览

| 路径 | 说明 |
| :--- | :--- |
| `00-先读我-快速开始与目录导览.md` | 3 分钟快速上手说明 |
| `一键安装.bat` / `一键更新并重装.bat` / `一键检查环境.bat` / `一键卸载与回滚.bat` | Windows 双击快捷入口 |
| `scripts/` | 跨平台 `install.mjs` / `update.mjs` / `verify-install.mjs` / `uninstall.mjs` / `bootstrap-batch.mjs` |
| `01-核心毕业插件-3ef5e4629792/` | 原封不动保留独立复审通过的 v1.1.0 核心插件 28 文件（纯 LF，整树 SHA-256 `3ef5e4629792...`，引擎 `1f56877764e8...`，含 33 项官方回归） |
| `02-全局自动化配套层/` | 跨平台动态路径 `SessionStart` 钩子、全技术栈项目初始化工具与全局治理规则 |
| `03-可选推荐全局体验规则/` | 脱敏版通用中文协作体验规则（绝不覆写用户已有 `GEMINI.md`） |
| `04-安装指南与方法论传授手册/` | 离线交互 HTML 实战手册、跨电脑与跨 AI 工具（Antigravity / Codex / Claude Code）部署教程、方法论分享讲义 |
| `05-校验清单与安全声明/` | 官方 28 文件权威 SHA-256 清单、全包文件校验表、隐私脱敏与已知使用边界声明 |
| `tests/portable-kit.test.mjs` | 面向任意开发者的本地全套隔离自测（运行 `npm test` 即可验证） |

---

## 五、安全承诺、卸载回滚与已知边界

- **安装前必备份、异常自动回滚**：随时可运行 `node scripts/uninstall.mjs --restore-backup`（或双击 `一键卸载与回滚.bat`）无损恢复原环境。
- **跨工具协作边界**：Antigravity 原生支持全局插件与 `SessionStart` 钩子；Codex / Claude Code 通过仓库根目录 `AGENTS.md` / `CLAUDE.md` 与本地验证脚本标准兼容共享，**绝不修改**其他 AI 工具的全局配置或权限。
- **透明技术边界**：详阅 [`05-校验清单与安全声明/隐私脱敏与已知边界声明.md`](05-校验清单与安全声明/隐私脱敏与已知边界声明.md)。

---

## 致谢与协议

- 方法论灵感致谢 **Lauren Tan (Poteto)** 的开源 [`pstack`](https://github.com/cursor/plugins/tree/main/pstack) 工程思想。
- 本仓库采用 [MIT License](LICENSE) 开源，欢迎自由学习、部署、二次定制与分享传授。
