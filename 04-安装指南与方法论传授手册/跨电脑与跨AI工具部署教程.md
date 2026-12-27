# 跨电脑与跨 AI 工具部署教程

本教程面向两类人群：
- **给自己部署第二台电脑**（Windows / macOS / Linux）；
- **把这套 AI 研发体系分享给朋友或团队成员部署**。

全程**不依赖本机旧环境、不硬编码用户名路径、不覆盖目标电脑已有的其他插件与配置**。

---

## 一、安装前准备

1. **Node.js 20 或以上版本**（内置 `node --test` 与 ESM 支持）：
   - 检查命令：`node -v`
   - 官网下载：`https://nodejs.org/`（选 LTS 长期支持版）
2. **Antigravity 客户端**（已安装并可正常登录使用）。
3. **解压完整压缩包**：请先右键把 `.zip` 完整解压到本地普通文件夹（如桌面或文档目录），不要在压缩软件预览窗口内直接运行脚本。

---

## 二、标准安装步骤

### 方式 A：Windows 一键双击（最推荐）

1. 打开解压后的文件夹，双击 **`一键安装.bat`**。
2. 命令行出现提示：
   > 是否一并安装「推荐中文体验规则」（模型难度建议 / 斜杠指令中文翻译 / 成品定位，绝不覆盖已有 GEMINI.md）？[Y/n]
   - 希望拥有全中文大白话播报、难度选模型建议与斜杠指令翻译：直接按 **回车**（或输入 `Y` 回车）。
   - 如果对方已有自己的全局交流习惯，只想装核心研发体系：输入 `N` 回车。
3. 等待约 2～3 分钟（脚本会完整跑完官方防作弊、原生多端、多语言安全、反假绿 4.0 全栈视觉/零乱码、自治微内核/标准探针、五大确定性状态机与 v3.0.0 分层信任根正反红队回归测试，黑框中会实时显示进度），安装器会自动完成全部 6 件事：
   1. **验源码指纹**：逐字节核对 `01-核心毕业插件/` 全部冻结文件与 `05-校验清单与安全声明/approved-plugin-files-sha256.json` 整树哈希，防传输损坏；
   2. **自动备份旧环境**：把目标电脑原有的同名插件、`hooks.json`、同名规则与工具完整备份到 `~/.gemini/antigravity/backups/studio-portable-pre-install-<时间戳>/`（首次备份自动标记为 `pristine` 永久保留用于无损回滚）；
   3. **安装并自动适配本机用户路径**：把核心插件装入 `~/.gemini/config/plugins/mengren-master-studio/`。若当前电脑路径与模板占位符不同（例如不同 Windows 用户名或 macOS/Linux），安装器会自动适配目标副本里的 `${PLUGIN_ROOT}` 路径，其余核心微内核与 `studio-engine.mjs` 均与基线清单逐字节一致；
   4. **部署全局自动化配套层**：写入 `tools/studio-resolve-root.mjs`、`tools/studio-project-bootstrap.mjs`、`tools/studio-session-start-hook.mjs`、`tools/studio-delivery-gate-hook.mjs`、`tools/studio-probes.mjs`、`tools/studio-universal-guard.mjs`、`rules/studio-lifecycle-and-bootstrap.md`，并以**安全合并**方式把 `mengren-studio-session-context` 与 `mengren-studio-delivery-gate` 写入 `~/.gemini/config/hooks.json`（保留用户原本的其他 hooks），并生成随机 32 字节签名密钥 `~/.gemini/config/.studio-seal.key`；
   5. **按需写入推荐规则**：若选择了 `Y`，安装 3 条体验规则；仅当目标电脑原本**没有** `~/.gemini/config/GEMINI.md` 时才写入推荐模板，**已有 `GEMINI.md` 绝不覆盖**；
   6. **运行安装后全量自检**：核对核心引擎与整树 SHA-256 与清单一致、校验内置 `studio-probes.mjs` 与微内核加载、实测 `PreToolUse` 护栏、实测 `GateStateV4` 3 道硬底线与 `schema: 5` 视觉回执攻防自检、实测 `SessionStart` 钩子与断点状态、以及实跑官方全量回归测试！任何一步不通过会自动回滚。
4. 看到 `[成功] 安装并全部自检通过！` 后，**完全关闭并重新打开 Antigravity** 即可生效。

### 方式 B：命令行 / macOS / Linux 安装

在解压目录打开终端执行：

```bash
# 1. 先做只读预演（不改任何文件，查看将安装的位置）
node scripts/install.mjs --dry-run

# 2. 正式安装（含推荐中文体验规则）
node scripts/install.mjs --with-recommended-rules --yes

# 或：仅安装核心研发体系（不含推荐中文体验规则）
node scripts/install.mjs --core-only --yes

# 3. 随时单独复查本机环境健康度
node scripts/verify-install.mjs
```

---

## 三、给新电脑上的已有项目一键接入

装好全局体系后，任意项目可以通过两种方式接入：

### 1. 打开即自动接入（推荐日常使用）
直接用 Antigravity 打开一个尚未初始化的代码项目文件夹。新会话启动时，全局 `SessionStart` 钩子会自动向 AI 注入 `[Studio Auto-Init Required]`；当你用自然语言提第一个需求时，AI 会先自动运行初始化脚本补齐：
- `.agents/studio-project.json`（技术栈、入口、命令画像）
- `.agents/rules/studio-governance.md`（项目级承接规则与边界）
- `.agents/skills/verify-<项目名>/SKILL.md` 与 `features/README.md`（专属验证入口与功能地图）
- `.audit/lessons-regression-index.json`（本项目独立的历史错误经验库）
- `.audit/agent_collab_log.md` 与 `.audit/decisions.tsv`（微信群聊剧本对话体实时监工台与 6 列常驻决策审计账本，右侧分屏实时看五岗真实对话、派单原话与门禁交锋，升级时 100% 保留既有记录）
- `.git/info/exclude` 写入 `.audit/`（防止本地审计账本污染 Git 仓库，且不改动原 `.gitignore`）
- 若项目原本无 `AGENTS.md`，自动生成兼容 Antigravity / Codex / Claude Code 的通用 `AGENTS.md`。

> **零侵入保证**：以上过程不修改项目一行原有业务代码、不改版本号、不碰 `private/` / `private-signing/` / `secrets/` 等敏感目录。

### 2. 全盘项目一键体检与深度无损升级（v1.7.0 新增）
如果电脑上已有多个旧项目需要盘点基线是否滞后、是否缺少全功能检测机器人、是否存在旧版可疑回执，或需要批量无损升级至最新基线（100% 保留手写规则与私密边界、零触碰 `private/` 与链接），可以运行：

```bash
# 1. 只读全盘体检（不写盘，区分活跃源码仓 / 纯文档仓 / 快照外壳）
npm run audit:projects -- "<你的开发总目录>"

# 2. 深度无损一键升级（支持先加 --dry-run 预览）
npm run upgrade:projects -- "<你的开发总目录>"

# 3. 也可在安装或更新体系时一键联动升级旧项目
node scripts/update.mjs --with-recommended-rules --yes --upgrade-projects "<你的开发总目录>"

# 4. 运行本仓官方全功能检测机器人（8 大真进程闭环用例 C1~C8 + audit-qa-report 0 违规）
npm run verify:accept
```

### 3. 一次性批量初始化整盘新/旧项目
如果另一台电脑上已经有十几个旧项目放在某个总目录（如 `D:\Projects` 或 `~/workspace`），也可以运行：

```bash
# 先预览会发现哪些项目（不写入任何文件）
node scripts/bootstrap-batch.mjs --dry-run "D:\Projects"

# 确认无误后一键批量初始化并逐项自检
node scripts/bootstrap-batch.mjs "D:\Projects"
```

---

## 四、一键同步到 Claude Code / Codex / Cursor / DeepSeek / Kimi / Trae / WorkBuddy / Copilot（v1.2.0 新增）

从 `v1.2.0` 起，本套件自带**一份源码、多软件一键安装器**（`scripts/install-universal.mjs` 与 `一键同步全部AI软件.bat`），在**绝对不覆盖用户原有规则、技能和 Hooks** 的前提下，按各软件原生规范精准增量挂载：

| 工具 | 接入方式 | 实际共享的能力 | 安全保障 |
| :--- | :--- | :--- | :--- |
| **Antigravity（全部模型）** | 原生全自动插件 + `SessionStart` 钩子 + 全局规则 | 五岗大师、12 技能、确定性引擎、`PreToolUse` 安全护栏、开窗自动注入上下文与断点 | 装前自动备份，异常自动回滚 |
| **Claude Code** | `~/.claude/skills` 目录联接 + `agents/` + `CLAUDE.md` 标记块 + `settings.json` `PreToolUse`/`PostToolUse`/`Stop` 三联门禁 | 共享唯一源码 12 技能、4 子智能体、总章程与五岗物理分权硬锁 | 完整保留原有中文规矩、代理与其他 Hooks |
| **Codex** | `~/.codex/skills` 目录联接 + `AGENTS.md` 标记块 | 共享 12 技能、总章程与确定性引擎路径 | 不动 `.system` 与原有配置 |
| **Cursor** | 全局 `~/.cursor` 或项目 `.cursor/`（`.mdc` 常驻规则 + 12 技能 + 4 子智能体 + `beforeShellExecution` 护栏） | 原生 `alwaysApply: true` 规则与官方 Shell 护栏 | 幂等合并用户原有 `hooks.json` |
| **DeepSeek Harness / 网页版** | `~/.dsh/skills` + `AGENTS.md` + 专属导出 `exports/deepseek-master-studio.md` | 本地工作区技能共享 + 对话预设即贴即用 | 保留原有配置与工作区 |
| **Kimi（Desktop / CLI / 网页版）** | `~/.kimi` & `~/.kimi-work` 双目录联接 + 专属导出 `exports/kimi-master-studio.md` | 本地技能同步 + Kimi+ 提示词即贴即用 | 不动自带工具目录 |
| **Trae CN / WorkBuddy AI / GitHub Copilot / 通用 `.agents`** | 各软件原生 `skills/` 目录联接 + 独立规则文件 / 标记块 | 共享唯一 12 技能与总调度规则 | 不动内置技能与个人档案 |

```bash
# 自动检测本机已安装的全部 AI 软件并一键同步（默认采用共享源码目录联接）
node scripts/install-universal.mjs --action install --target auto

# 查看全部 10 类宿主的挂载状态
node scripts/install-universal.mjs --action status

# 安全卸载（仅移除本插件内容，绝不删除源码原件与用户原有配置）
node scripts/install-universal.mjs --action uninstall --target claude,codex
```

---

## 五、随时卸载与无损回滚

如果不满意或想还原电脑原来的配置：
- **Windows**：双击 **`一键卸载与回滚.bat`**，选 `[1]` 精确恢复安装前备份，或选 `[2]` 干净卸载本套件（保留您原有的其他插件、其他 `hooks.json` 条目与原有 `GEMINI.md`）。
- **macOS / Linux**：
  ```bash
  # 恢复安装前原始备份
  node scripts/uninstall.mjs --restore-backup

  # 或仅干净卸载本套件
  node scripts/uninstall.mjs
  ```

---

## 六、常见问题排查（FAQ）

1. **双击 `.bat` 提示找不到 `node`？**
   - 安装 Node.js 20+ LTS（`https://nodejs.org/`），安装完**关闭旧窗口重新双击**即可。
2. **安装报 `EXISTING_HOOKS_JSON_INVALID`？**
   - 说明目标电脑原本的 `~/.gemini/config/hooks.json` 存在手写语法错误（比如多了末尾逗号）。为防止覆盖损坏您的原文件，安装器主动拒写并保留原件；修好该 JSON 语法后重新安装即可。
3. **安装成功但提示 `mengren-master-studio` 在 `config.json` 中曾被设为 `disabled`？**
   - 打开 Antigravity 的插件管理面板，把 `mengren-master-studio` 重新拨回启用状态即可。
4. **为什么新开窗口不绑定文件夹时，没有自动弹出项目上下文？**
   - Antigravity 的 `SessionStart` 钩子只有在会话绑定了真实项目工作区目录时，启动瞬间才知道你打开了哪个项目；未绑定工作区时，由全局规则 `studio-lifecycle-and-bootstrap.md` 兜底，你在对话里说出项目位置后 AI 一样会自动读取并接入。
5. **怎样验证两台电脑装的核心引擎完全一致？**
   - 分别运行 **`一键检查环境.bat`**（或 `node scripts/verify-install.mjs`），核对输出的 `pluginTreeSha256` 与 `engineSha256` 均与本仓 `05-校验清单与安全声明/approved-plugin-files-sha256.json` 完全一致，且 `officialRegressionTests.fail === 0`。
