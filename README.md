# 土豆姐 AI 大师研发体系 · 跨电脑一键部署与开源方法论（`mengren-ai-master-studio`）

> **当前正式版本**：**`v1.8.0`**（核心插件冻结基线 **`v1.8.0 / c7edd7dcbfb5`** · 核心引擎 `studio-engine.mjs` 指纹 `882fba01074a`（`20000+ 行`）· **30 文件** · **64/64** 官方防作弊回归 + **v1.8.0 反假绿 4.0 全栈视觉与零乱码硬锁（GUI 端强制真窗实见严禁无头/隐藏窗口 + 零依赖 PNG/JPEG/WebP 像素验图拦截黑屏/白屏/纯色/截断/16-bit 退化图与通过态无图盲跑 + 四类乱码与 UTF-8→GBK 逆向还原内容审计 + `schema: 5` 视觉防伪回执封杀旧 `schema: 4` 与截图 1 字节篡改 + 门禁 9 `read_file` 视觉目检闭环；21 组反假绿 4.0 专项红队回归 + 51 组三联铁门回归，全仓 7 套件 `npm test` 113/113 全绿）** + **v1.7.3 五项防误杀根治与零改码纯发版同 `treeDigest` 直通复用** + **v1.7.2 按端熔断（`schema: 2` 强制 HMAC 防伪签名）与纯 `server` 单端分层放行解死锁** + **`.audit/agent_collab_log.md` 微信群聊剧本对话体实时监工** + **v1.7.0 零绕过 8 大硬锁（Fail-Closed `MISSING_FULL_ACCEPT_ROBOT` 强制全功能检测机器人）** + **反假绿 3.0** + **语音脑暴快速对齐与常驻决策账本** + **全盘项目一键体检与无损升级器（`audit:projects` / `upgrade:projects`）** + **本仓全功能检测机器人（`verify:accept`）** + **原生 Rust Cargo Workspace / 多端大仓治理与反假绿 2.0** + **实战照妖镜 & 五岗物理分权硬锁** + **全平台 10 类 AI 软件一键同步**）
>
> **🌐 免下载在线直看交互手册**：👉 [**https://longpeng1413.github.io/mengren-ai-master-studio/**](https://longpeng1413.github.io/mengren-ai-master-studio/)（GitHub Pages 托管，与本仓库离线 HTML 逐字节单源同步，电脑/手机点开即看 16 大一键复制口令与「🔍 实战照妖镜」！）
>
> **一句话介绍**：灵感源自 Lauren Tan（土豆姐 / Poteto）的 `pstack` 工程方法论，经过深度汉化与**确定性代码门禁引擎**硬化。它**不只是改了几份提示词规则**，而是由「系统钩子门禁 + 确定性治理引擎（`studio-engine.mjs`）+ 五岗大师编制 + 项目独立档案」组成的 4 层自动研发工厂——**你（老板）只需在 1 个窗口用大白话提需求和最后 30 秒验货，其余全自动闭环。**
>
> **跨电脑同步 & 直接传授他人**：本仓库已彻底脱敏（零私人密钥、零本机硬编码路径、零私人业务数据），随时可在任意新电脑 `git clone` 一键装好、日后一键 `git pull` 升级，也可直接分享给朋友或团队使用。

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
3. 脚本自动完成：**验核心插件 30 文件指纹（`c7edd7dcbfb5`） → 备份本机原配置 → 自动适配本机用户名路径 → 安全合并 `hooks.json` → 实跑 64/64 官方防作弊、原生多端与反假绿 4.0 全栈视觉/零乱码回归测试 + 15 项物理铁门攻防自检**（全程约 2～3 分钟，任何异常自动回滚）；
4. **彻底关闭并重新打开 Antigravity** 即可生效！

### 方式 3：一份源码，一键同步到电脑里的全部 AI 软件（v1.2.0 新增）

除了 Antigravity，现在支持把同一份核心插件源码通过目录联接（Windows Junction / POSIX Symlink）自动同步到本机已安装的 **Claude Code、Codex、Cursor、DeepSeek Harness、Kimi（Desktop/CLI）、Trae CN、WorkBuddy AI、GitHub Copilot 与通用 `.agents` 标准**（绝不覆盖用户原有配置，重复安装幂等，支持安全卸载且不伤源码），并同步在 `exports/` 生成 **通用网页版、DeepSeek 专属版、Kimi 专属版**三份即贴即用提示词：

- **Windows 双击**：直接双击根目录 **`一键同步全部AI软件.bat`**
- **命令行（Windows / macOS / Linux）**：
  ```bash
  # 自动识别本机已安装的所有 AI 软件并一键同步
  node scripts/install-universal.mjs --action install --target auto

  # 查看全部 10 类 AI 宿主的挂载状态
  node scripts/install-universal.mjs --action status

  # 为单个项目单独同步 Cursor / Trae / Copilot / .agents 规则与技能
  node scripts/install-universal.mjs --target cursor,trae,copilot,agents --project "<项目路径>"

  # 单独导出网页/桌面版系统指令（通用版 + DeepSeek 版 + Kimi 版）
  node scripts/install-universal.mjs --action export-web
  ```

### 后续一键拉取 GitHub 更新 / 全盘项目体检与深度无损升级（v1.7.0 新增）

- **Windows 一键更新并重装**：双击 **`一键更新并重装.bat`**（或命令行 `node scripts/update.mjs --with-recommended-rules --yes`；可附带 `--upgrade-projects "<你的开发总目录>"` 同步升级全部旧项目）
- **全盘项目一键体检 & 深度无损升级（只读扫描滞后基线、缺机器人发版锁死与可疑历史回执，100% 保留自定义边界、零触碰私密目录与链接）**：
  ```bash
  # 只读全盘体检（绝不写盘：区分活跃源码仓 / 纯文档仓 / 快照外壳）
  npm run audit:projects -- "<你的开发总目录>"

  # 确认后深度无损一键升级至最新基线（保留手写规则、私密边界与白名单）
  npm run upgrade:projects -- "<你的开发总目录>"

  # 运行本仓官方全功能检测机器人（7 大真进程闭环用例 + audit-qa-report 0 违规）
  npm run verify:accept
  ```
- **给已有旧项目批量初始化（零修改业务代码）**：
  ```bash
  # 先只读预览发现哪些项目
  node scripts/bootstrap-batch.mjs --dry-run "<你的开发总目录>"

  # 确认后一键无侵入初始化（补齐 .agents/、验证技能与 .audit/ 经验库）
  node scripts/bootstrap-batch.mjs "<你的开发总目录>"
  ```

---

## 二、五岗大师编制 + 确定性治理引擎 & 12 个内置核心技能全景

装完插件后全自动挂载，不需要老板手动点名，AI 总管会按任务性质自动调度：

| # | 角色 / 核心部件 | 定位 | 核心职责 |
| :-: | :--- | :--- | :--- |
| **1** | **研发总管（`pstack-mode`）** | 主会话默认担当 | 听懂老板需求、拆解验收合同、切换日常稳健 / 极致重装（“上重火力”）挡位、调用确定性引擎把关并输出三行大白话简报 |
| **2** | **首席架构师（`pstack-architect`）** | 专岗子智能体 | 跨模块改动前先定强类型数据结构与状态机，内置 **TRIZ 破局催化（反伪妥协）、落地就绪审查与失忆金鱼盲审（超时/失败记 `not run` 严禁放行）** |
| **3** | **主力研发大师（`pstack-builder`）** | 专岗子智能体 | 先减后加、修根因不贴创可贴、零杂草注释，用小步可验证单元稳妥写代码 |
| **4** | **真机混乱猴子（`pstack-qa-monkey`）** | 专岗子智能体 | 代表最挑剔的真实用户，按功能地图实机狂点、边界挤压、查日志截屏取证；**v1.5.0 → v1.8.0 升级机器人自检优先（放水即报 `QA_SCRIPT_DEFECT`）、反假绿自证三栏（探针活性铁证 + 最差 Top 3 极值原貌 + 前置条件命中率）与 GUI 真窗实见像素截图/零乱码文本核验 + 门禁 9 `read_file` 视觉目检** |
| **5** | **代码除草园丁（`pstack-comment-sicko`）** | 专岗子智能体 | 交付前清剿废话注释、历史日记和死代码，抓出试图掩盖坏设计的借口并推动根治 |
| **6** | **确定性治理引擎（`studio-engine.mjs`）** | **代码级硬门禁（最核心）** | 不靠 AI 口头自觉，用 **20000+ 行**确定性代码铁面检查合同条款（括号保真拆单与 `DEFERRED` 分期交付）、首败红灯、源码冻结指纹（递归跳过嵌套构建缓存）、私密禁区与防链接绕入、原生 Rust Cargo Workspace 多 crate 与工程级需求绑定清单、反事实复发拦截（大仓聚焦沙箱）、打包哈希，以及 **v1.5.0 → v1.8.0 反假绿 4.0（兼容 2.0/3.0：GUI 端强制真窗实见、零依赖 PNG/JPEG/WebP 像素验图拦截黑/白/纯色/截断/16-bit 退化图与通过态无图盲跑、四类乱码与 UTF-8→GBK 逆向还原内容审计，同时封杀纯单测假 QA 报告 `UNIT_ONLY_FAKE_QA_REPORT`、CLI `--skip` 跳测、缺机器人 `MISSING_FULL_ACCEPT_ROBOT`、半屏残图与放水豁免开关）** |
| **7** | **零绕过 8 大硬锁 + v1.8.0 反假绿 4.0（`schema: 5` 视觉回执 + 门禁 9 视觉目检）+ v1.7.3 五项防误杀与零改码纯发版复用 + 按端熔断分层放行 + 五岗物理分权三联铁门（`studio-delivery-gate-hook.mjs`，v1.8.0 升级）** | **宿主生命周期强制锁** | 挂载 `PreToolUse` + `PostToolUse` + `Stop` 钩子：**v1.8.0 反假绿 4.0 全栈视觉门禁**——升级签发 `schema: 5` 视觉防伪回执（GUI 端封杀旧 `schema: 4`、强制绑定通过态截图 SHA-256 防 1 字节篡改/删图，CLI/纯 `server` 端零误杀）并在 `Stop` 终审新增**门禁 9 视觉目检（`GUI_VISUAL_INSPECTION_MISSING`）**，仅认研发总管或 `pstack-qa-monkey` 经 `read_file` 真看截图后放行（封杀 `pstack-builder` 自看与报告自填旁路）；延续 **Fail-Closed 强制全功能检测机器人（`MISSING_FULL_ACCEPT_ROBOT`）**、**v1.7.3 五项防误杀根治与零改码纯发版同 `treeDigest` 直通复用 & 按端候选构建隔离**、**v1.7.2 按端熔断（`schema: 2` 强制 HMAC 签名）与纯 `server` 单端分层放行解死锁**、`L0`～`L4` 五岗真派单、两阶段构建不死锁、并发防连坐与原生 `.ps1`/`.py` 机器人执行 |

### 内置 12 个专业技能速查

| 技能名 | 名称 | 核心作用 |
| :--- | :--- | :--- |
| `pstack-mode` | 研发总管主控 | 七大作战剧本路由（含按逻辑任务无损 `git revert` 安全回滚），全程统筹闭环交付 |
| `pstack-architect` | 架构与金鱼盲审 | 波及半径实证、TRIZ 破局催化、落地就绪审查与无历史上下文失忆金鱼盲审 |
| `pstack-clarify` | 老板意图锐化 | 反拍马屁先挑暗坑与最狠反方论据，把模糊灵感锻造成扛打的专业方案 |
| `pstack-arena` | 多方案比武（重装） | 并发多路独立方案同题竞技 + 无偏见交叉盲评（失败记 `not run`），择优嫁接 |
| `pstack-swarm` | 混乱猴子军团（重装） | 多视口、多极端破坏场景并行压测巡检 |
| `pstack-audit-log` | TSV 决策账本 | 长耗时或过夜跑通时留存可一键审阅决策轨迹 |
| `pstack-correct` | 五级防复发硬化 | 把反复犯的错从文档升级为 Lint/类型/架构护栏 |
| `pstack-no-prose` | 文档瘦身与漂移巡检 | 清扫杂草注释、防规则膨胀，并巡检设计文档/README 与真实源码货不对板差异 |
| `pstack-perf-bench` | 科学性能基准 | 查卡顿/提速前先抓基线与真正瓶颈，拒拍脑袋 |
| `pstack-verify-builder` | 项目验证技能生成器 | 为每个软件项目建立专属 `verify-*` 与功能地图 |
| `pstack-boss-brief` | 老板 1 分钟简报 | 随时把复杂改动翻译成清爽大白话进度汇报 |
| `pstack-handoff` | 跨模型应急交接包 | 额度紧张或换新窗口/换工具时一键打包上下文 |

---

## 三、它不只是改规则文件：4 层联动自动工厂 & 6 大防假通过硬锁

很多普通 AI 玩法只是贴一张“请认真测试”的规则纸，模型一忙照样糊弄。本套件靠 **4 层真程序联动**把自动化和防作弊焊死在底层：

1. **第 1 层 · 门口自动打卡与安检门（Hooks 真脚本，AI 关不掉）**
   - `SessionStart`（`studio-session-start-hook.mjs`）：每次开新窗口还没开口，自动注入当前项目画像、验证入口、错题数与最新断点（`.audit/checkpoints/latest.json`），新项目自动提醒初始化；
   - `PreToolUse`（`studio-pre-tool-guard.mjs`）：AI 执行终端命令前先过安检，硬拦截 `git push --force`、危险删库等破坏操作。
2. **第 2 层 · 铁面无私的确定性治理引擎（`studio-engine.mjs`，20000+ 行确定性代码）**
   - **括号保真拆单、合同修订与 `DEFERRED` 分期交付（`intake` / `--amend` / `--defer`）**：保护中英文括号内容不被切碎；中途追加新限制立即作废旧合格记录；多阶段任务支持 `intake --defer` 显式申报分期项并拒收“全量延后零交付”；
   - **修前必抓首败红灯**：杜绝没复现就瞎改代码；
   - **源码铅封防漂移 + 嵌套缓存跳过 + 私密防绕入（`freeze-and-verify`）**：自动跳过嵌套 `.gradle`/`.cxx`/`.next`/`.turbo`/`.pytest_cache` 缓存，段级真实路径检查死锁私密目录及父目录符号链接/Windows Junction 绕入；验完后哪怕再改 1 个字节源码，旧合格当场作废；严拒 `SKIP`/`TODO`/未登记 `#[ignore]`/仅语法检查；
   - **多语言原生大仓与工程级需求绑定验收（`verify-delivery` / `verify-bundle`）**：原生支持 Node、Rust **Cargo Workspace 多 crate（`-p`/`--manifest-path` + `allowedIgnoredTests` 显式白名单）**、Flutter (`flutter test`)、Python (`pytest` / `unittest`)，支持 `.audit/requirement-bindings-<taskId>.json` 工程级需求绑定清单与大仓聚焦沙箱复制；打包产物强制空目录解压逐文件核验 SHA-256；
   - **反假绿 4.0 全栈视觉与零乱码确定性审计器 + 零绕过全功能检测机器人硬锁（v1.5.0 → v1.8.0 升级：`audit-qa-report` / `audit-verify-skill` / `verify-delivery`）**：`verify-delivery` 自动核验 QA JSON 报告，机械拦截观测探针失明（`TELEMETRY_BLIND`）、前置条件静默跳过（`PRECONDITION_SKIP_FAKE_GREEN`）、黑盒无轨迹（`BLACKBOX_AGGREGATE_ONLY`）、后半段停滞（`STALLED_OR_TAIL_DEAD`）、早退短窗（`SAMPLING_WINDOW_TOO_SHORT`）、v1.6.0 半屏残图/视口欠充（`filledRatio < 0.90` / `leftBlankRatio > 0.15`）与 `allowColdMask`/`allowFailure`/`bypassGate` 豁免开关、v1.7.0 纯单测假 QA 报告（`UNIT_ONLY_FAKE_QA_REPORT`）、CLI `--skip` 跳测过滤（`CLI_SKIP_FILTER_IN_ACCEPTANCE` / `VERIFY_CLI_SKIP_FILTER_REJECTED`）与缺机器人 Fail-Closed 硬锁（`MISSING_FULL_ACCEPT_ROBOT` / `DELIVERY_MISSING_FULL_ACCEPT_ROBOT`），并在 **v1.8.0 反假绿 4.0 全面落地 GUI 端真窗实见与零乱码硬门禁**：封杀无头/隐藏窗口与 `allowHeadlessCi` 自我豁免、拦截伪装成 CLI/server 降级、强制通过态真实像素截图（`NO_PASSING_SCREENSHOT_FOUND` / `SCREENSHOT_FILE_MISSING_OR_INVALID` / `SCREENSHOT_RESOLUTION_TOO_SMALL` / `SCREENSHOT_DEGENERATE_BLANK_OR_SOLID`，零依赖解码 PNG/JPEG/WebP 拦截黑屏/白屏/纯色/截断/非法色彩类型与 16-bit 退化图）、全链路四类乱码内容审计（`RENDERED_TEXT_GARBLED_OR_CORRUPTED`，覆盖 `\uFFFD` / UTF-8→GBK 逆向还原含 `0x80` 欧元符号 / Latin-1 / `NaN` 与 `[object Object]`）及 `audit-verify-skill` 静态防无头/仅失败截屏/零文本校验扫描；
   - **总管二次独立核验红线 + 放水事故双单连坐闭环（v1.5.0 新增）**：转报 QA `PASS` 前总管必须核实 `audit-qa-report` 绿灯并目检最差 Top 3 极值与逐过程轨迹，严禁“传声筒式盲信”；凡出现“真实异常但脚本报 PASS”，同步立单 A（修产品真根因）+ 单 B（修脚本放水漏洞并补反事实单测经 `backfill-lesson` 落盘），双单全绿方准放行；
   - **反事实经验入库（`backfill-lesson`）**：沙箱故意放回旧错代码重跑，只有真的亮红灯拦截才准写入错题本；同类连败 2 次触发「两败拆前提」；
   - **跨窗断点安全接力**：统一读写 `.audit/checkpoints/latest.json`，已完结不误续、损坏明示告警，且绝不跨窗继承资金/发布高危权限或令牌。
3. **第 3 层 · 前台总管 + 后台 4 专岗大师（全局插件 + 12 个技能）**
   - 老板永远只在 **1 个窗口**说话，后台自动调度 4 位专岗大师流水线协作，日常稳健档与极致重装档自动切换。
4. **第 4 层 · 每个项目门口独立的病历本（`.agents/` & `.audit/`）**
   - 零修改项目原有业务代码，每个项目各自保管身份证（`studio-project.json`）、专属体检手册（`verify-*`）、专属错题本与交接班断点，多项目并行绝对不串味。

---

## 四、9 个常用斜杠命令「大白话速查表」（不用背，扫一眼就行）

普通需求直接说人话即可；需要触发平台专属底层能力时，在消息最开头加上对应命令：

| 斜杠命令 | 大白话含义 | 什么时候最顺手 |
| :--- | :--- | :--- |
| **`/grill-me`** | **深度访谈抠细节** | 把脑子里的模糊想法或主观经验规则化、流程化，一轮轮追问榨出严密方案 |
| **`/plan`** | **先出计划再动手** | 复杂大改动，先把方案、波及范围和风险全摊开、你点头同意后再动代码 |
| **`/boost`** | **火力全开严密施工** | 硬核架构升级、棘手 Bug 根治，让 AI 深度思考 + 多角度严查，质量拉满 |
| **`/goal`** | **死磕到底不半途停** | 耗时很久（甚至过夜跑）的大目标，不彻底达标绝不收工 |
| **`/teamwork`** | **多智能体组队并行** | 大工程能拆成好几个独立大块同时分头干的时候 |
| **`/compact`** | **一键瘦身提速** | 一个窗口聊太久变慢或费额度时，把前面聊天压成精华总结继续聊 |
| **`/schedule`** | **定时/周期自动跑** | 需要隔几分钟盯一次进度，或每天固定时间自动跑的任务 |
| **`/browser`** | **操控网页浏览器** | 需要真实打开网页去点按钮、查动态页面或填表 |
| **`/learn`** | **永久记住新规矩** | 刚纠正了 AI 的毛病或定下新习惯，想让以后所有窗口都永远记住 |

---

### 🎙️ 语音指挥 + 后台群聊实时监工（Antigravity 原生闭环）

日常完全不用敲长篇大论，直接配合 Antigravity 原生语音输入与多智能体面板，零打扰看清后台五岗怎么协同：

1. **语音脑暴先对齐再开工（复用五岗，绝不另造重复角色）**：
   - 在 Antigravity 直接开启 **`Voice Mode`（或按 `F5`）** 用口语说想法。面对长段语音听写、疑似同音错字或复杂模糊构想，研发总管自动走 `pstack-clarify` 语音脑暴快速对齐：**先用 3 句大白话复述「目标 / 改哪里 / 怎么验」→ 有歧义每次只抛 1 个关键拍板题（附推荐项）→ 对齐后才调 `studio-engine.mjs intake` 正式开工**；
   - 边界清晰的 **L0/L1 小活直接跳过啰嗦访谈、直通开工**；全流程 100% 复用既有五岗大师编制，绝不额外堆砌重复角色。
2. **后台群聊实时监工四件套（零打扰围观）**：
   - **`/agents` 面板**：一眼看到后台正在干活的架构师、研发大师、混乱猴子与除草园丁卡片状态；
   - **`/swarm` / `/teamwork`**：复杂大工程或并行压测时拉起多路子智能体分头攻坚；
   - **编辑器右侧分屏打开 `.audit/agent_collab_log.md`（v1.7.1 升级为微信群聊剧本对话体）**：全局 `PostToolUse` / `Stop` 钩子自动把五岗派单原话、子智能体真实发言、分歧去重高亮与门禁交锋实时脱敏渲染为带中文角色头像与状态徽标的**微信群聊剧本对话体**（右侧分屏实时看五岗真实对话、派单原话与门禁交锋，无缝兼容旧表追加）；
   - **常驻 6 列决策审计快照 `.audit/decisions.tsv`**：同步自动记录 `timestamp | agent | task | decision | verification_cmd | result`，自动脱敏密钥/路径、防公式注入、零污染未初始化仓且绝不漂移 Git 指纹（过夜长任务继续保留 `.audit/<task-slug>.tsv`）。

> **强烈推荐打开全新升级的一站式交互速查手册（在线直看 & 离线双击完全同步）**：
> - **在线免下载直看**：[**https://longpeng1413.github.io/mengren-ai-master-studio/**](https://longpeng1413.github.io/mengren-ai-master-studio/)
> - **本地离线双击**：[`04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html`](04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html)
>
> 所有内容全部直接展开可见，内含 **顶部关键词实时搜索、老板 3 秒上手问答、9 大斜杠命令一键复制、16 大分类筛选派活口令库（含第 16 条「实战照妖镜」偷懒与反假绿质问纠偏口令 + 盲审/先挑刺/漂移巡检/安全回滚/DeepSeek&ChatGPT 外援顶班）、五岗 + 确定性治理引擎 + 12 技能全景、11 大防假通过硬锁（含 v1.5.0 反假绿审计 + v1.6.0 原生多端大仓/反假绿 2.0 + v1.7.0~v1.7.3 8 大零绕过硬锁/反假绿 3.0/按端熔断/五项防误杀 + v1.8.0 反假绿 4.0 真窗实见/像素验图/零乱码/`schema: 5`/门禁 9 视觉目检）、全新「🔍 实战照妖镜（L0～L4 分级速查 + 9 项红绿体检 + 左绿右红真实对话示范 + 10 秒排障 4 步法）」、30 秒验货法与 30 分钟 5 步传授大纲**！

### v1.8.0 反假绿 4.0（真窗实见 + 像素验图 + UTF-8/GBK 逆向乱码审计 + `schema: 5` + 门禁 9 视觉目检，叠加 v1.7.3～v1.4.0 全部硬锁）后，怎么一眼看出 AI 或测试脚本有没有放水？

- **日常使用零改变，视觉盲跑与乱码假绿物理清零且零误杀**：你依然只在 **1 个窗口说大白话**。核心引擎与物理钩子（当前正式版 **`v1.8.0`** · 核心插件基线 **`c7edd7dcbfb5`**，完整继承 `v1.7.3` 五项防误杀与零改码纯发版同 `treeDigest` 复用、`v1.7.2` 按端熔断分层放行、`v1.7.0` 零绕过 8 大硬锁、`v1.4.0` 五岗物理分权硬锁、`v1.4.1` 实战照妖镜、`v1.5.0` 反假绿审计器与 `v1.6.0` 原生多端 Cargo Workspace 治理与反假绿 2.0）强制执行：**① v1.8.0 反假绿 4.0 全栈视觉与零乱码硬锁**——GUI 端严禁无头/隐藏窗口与 `allowHeadlessCi` 自我豁免，零依赖解码 PNG/JPEG/WebP 像素直接封杀通过态无图盲跑（`NO_PASSING_SCREENSHOT_FOUND`）、小图/损坏图/16-bit 退化图与全黑/全白/纯色屏（`SCREENSHOT_DEGENERATE_BLANK_OR_SOLID`）；全链路内容完整性审计自动检测并还原四类乱码（`\uFFFD` / UTF-8→GBK 逆向还原含 `0x80` / Latin-1 / `NaN`）；`--run-verified` 升级签发 `schema: 5` 视觉防伪回执（GUI 端封杀旧 `schema: 4` 并锁定截图 SHA-256 防篡改，CLI/纯 `server` 端零误杀），交付 `Stop` 终审新增**门禁 9 视觉目检（`GUI_VISUAL_INSPECTION_MISSING`）**，仅认研发总管或 `pstack-qa-monkey` 经 `read_file` 亲眼目检通过态真图后放行；**② Fail-Closed 强制全功能检测机器人（`MISSING_FULL_ACCEPT_ROBOT`）与反假绿 3.0**——凡应用项目没配真机器人（或空壳/套壳单测），打包、正式发版、本机/真机装机与投桌面全部物理锁死，彻底封杀 `cargo test` / `node -e` / `--skip` 冒充真机验证与纯单测假 QA 报告（`UNIT_ONLY_FAKE_QA_REPORT`）；**③ v1.7.3 五项防误杀根治 + 零改码纯发版同 `treeDigest` 直通复用 & 按端候选构建隔离**——跨平台历史失败证据按结构化 `platform`/`coveredPlatforms` 权威早退并剥离 `tauri.localhost` 防跨端连坐；精确排除 `src-tauri/gen/android/`、`schemas/`、`target/` 构建自动生成物同时 100% 保护人工维护源码；放行只读进程/文件查询同时封堵 `$(...)`/`iex`/ScriptBlock 绕过；`SHELL_TAMPER_GATE_EVIDENCE` 精准绑定真实写入目标零误杀临时日志与合法 `--out` 传参；7 项硬锁全满足且同 `treeDigest` 时零改码纯发版直通复用并按端隔离候选构建时间戳（`lastCandidateBuildAtByPlatform`）；**④ 多行跨变量桌面投放、装机部署与 v1.7.2 按端熔断分层放行解死锁**——精准拦截 PowerShell 多行变量/别名拷包投桌面与 `adb install`/`winget`/`msiexec` 装机部署；`schema: 2` 按端熔断强制 HMAC 签名防篡改，仅在熔断后单端重验 `server` 全绿且无搭便车/命令替换/重定向时分层放行纯 `server` 部署解开客户端依赖死锁；**⑤ 全盘项目一键体检与深度无损升级（`npm run audit:projects` / `npm run upgrade:projects`）+ 本仓机器人（`npm run verify:accept`）+ 语音脑暴快速对齐与微信群聊剧本对话体实时监工（`.audit/agent_collab_log.md`）**！
- **沿用 v1.4.1「🔍 实战照妖镜」与强化版第 16 条一键纠偏口令**：只要发现 AI 通篇只说“我”、L3/L4 大改全程 0 专岗折叠卡、测试报告混入 `SKIP`/`TODO`、只报聚合区间藏起最差样本、跳过 `studio-engine.mjs` 或把未验半成品丢桌面让你充当测试员，立刻复制手册 **第 16 条质问纠偏口令** 发回当前窗口，强制补派专岗、出示 `audit-qa-report` 审计结果与最差 Top 3 轨迹并重跑全绿！
- **沿用 v1.3.0 新增 5 大能力，想主动点名召唤时随口说这 4 句就行**（离线/在线手册第 12～15 条支持一键复制）：
  1. **方案先挑刺（反拍马屁）**：「先别急着同意也别夸我，拿最狠的反方视角帮我挑这个方案的暗坑、盲区和翻车风险」
  2. **失忆金鱼盲审 + TRIZ 破局**：「动笔前派一个不带历史聊天的只读架构师做金鱼盲审，查伪妥协并逐行核对落地就绪」
  3. **文档-代码漂移巡检**：「帮我做一次文档-代码漂移巡检，只报货不对板的地方和修复清单」
  4. **按任务安全回滚**：「按任务安全回滚刚才 XX 功能相关提交，用无损 `git revert` 逆序撤销并复跑测试确认干净」

---

## 五、老板 30 秒验货法 & 放权红线

- **30 秒验货三看**：① 看三行简报有无“未验证”且必须 `0 SKIP / 0 TODO`；② 看真机截图或真实边界输出（不轻信“编译通过”）；③ 遇错直接报现象打回，让 AI 修完并经反事实检验写入错题本。
- **放权红线**：查代码、定架构、修 Bug、连败 2 次拆前提、跑回归全由 AI 自动闭环；涉及**真实资金/实盘、正式发版上线、不可逆删数据、大改既有核心操作布局**时必须带实测证据请老板拍板。

---

## 六、仓库目录导览

| 路径 | 说明 |
| :--- | :--- |
| `AGENTS.md` | 本仓库开发与实时同步 GitHub 铁律（Antigravity / Codex / Claude Code 通用） |
| `00-先读我-快速开始与目录导览.md` | 3 分钟快速上手说明与全仓导览 |
| `一键安装.bat` / `一键同步全部AI软件.bat` / `一键更新并重装.bat` / `一键检查环境.bat` / `一键卸载与回滚.bat` | Windows 双击快捷入口 |
| `scripts/` | 跨平台 `install.mjs` / `install-universal.mjs` / `update.mjs` / `verify-install.mjs` / `uninstall.mjs` / `bootstrap-batch.mjs` / **`audit-projects.mjs`（全盘项目只读体检与无损升级器）** / **`full-accept-robot.mjs`（本仓全功能 7 项真进程验收机器人）** / **`sync-docs-manual.mjs`（GitHub Pages 手册单源同步与零漂移门禁）** |
| `docs/` | GitHub Pages 静态托管发布目录（`index.html` + 0 字节 `.nojekyll`），由 `npm run sync:docs` 与离线权威 HTML 逐字节单源同步，支撑免下载在线直看 |
| `01-核心毕业插件-c7edd7dcbfb5/` | 原封不动保留独立复审与升级通过的 v1.8.0 核心插件 **30 文件**（纯 LF，整树 SHA-256 `c7edd7dcbfb5...`，引擎 `882fba01074a...` `20000+ 行`，含猛字官标、六位一体实名播报、语音脑暴快速对齐与微信群聊剧本对话体/决策账本、原生 Cargo Workspace / 多端大仓治理、**反假绿 4.0 真窗实见/零依赖像素验图/UTF-8→GBK 逆向乱码审计**与 **64 项**官方回归） |
| `02-全局自动化配套层/` | 跨平台动态路径 `SessionStart` 钩子（含滞后基线/缺机器人/熔断红灯告警与段级链接/Junction 阻断）、`GateStateV3` 零绕过 8 大硬锁、**v1.8.0 反假绿 4.0（`schema: 5` 视觉防伪回执 + 截图防篡改 + 门禁 9 视觉目检）**与五岗物理分权三联铁门（并发防连坐、按端熔断分层放行、五项防误杀与原生 `.ps1`/`.py` 机器人支持）、全技术栈（含原生 Cargo Workspace 与 `--upgrade` 无损升级）项目初始化工具与全局治理规则 |
| `03-可选推荐全局体验规则/` | 脱敏版通用中文协作体验规则（绝不覆写用户已有 `GEMINI.md`） |
| `04-安装指南与方法论传授手册/` | 新版离线一站式 HTML 速查手册（朱砂红猛字官标 + 实时搜索 + 9 大斜杠 + **16 大口令** + 五岗/引擎/12 技能全展开 + **11 大防假通过硬锁（含反假绿 4.0）** + **🔍 实战照妖镜**）、部署教程、方法论讲义 |
| `05-校验清单与安全声明/` | 官方 **30 文件**权威 SHA-256 清单、全包文件校验表、隐私脱敏与已知使用边界声明 |
| `tests/` | `portable-kit.test.mjs` / `universal-installer.test.mjs` / `delivery-gate-hook.test.mjs`（51 组红队与防误杀回归）/ `bootstrap-native-workspace.test.mjs` / `audit-projects.test.mjs` / `collab-audit-ledger.test.mjs` / **`anti-fake-green-v4.test.mjs`（21 组反假绿 4.0 真窗实见/像素验图/零乱码/门禁 9 红队回归）** **七套件**全量沙箱与红队攻防自测（运行 `npm test` 共 **113/113** 回归验证） |

---

## 七、安全承诺、卸载回滚与已知边界

- **安装前必备份、异常自动回滚**：随时可运行 `node scripts/uninstall.mjs --restore-backup`（或双击 `一键卸载与回滚.bat`）无损恢复原环境。
- **跨工具协作边界**：Antigravity 与 Claude Code 原生支持全套 `PreToolUse` / `PostToolUse` / `Stop` 五岗物理分权铁门；Cursor 原生挂载 `beforeShellExecution` 护栏并自动放行分权防死锁；Codex / DeepSeek / Kimi / Trae / WorkBuddy / Copilot 通过目录联接与规则标记块零覆盖同步。
- **透明技术边界**：详阅 [`05-校验清单与安全声明/隐私脱敏与已知边界声明.md`](05-校验清单与安全声明/隐私脱敏与已知边界声明.md)。

---

## 致谢与协议

- 方法论灵感致谢 **Lauren Tan (Poteto)** 的开源 [`pstack`](https://github.com/cursor/plugins/tree/main/pstack) 工程思想。
- 本仓库采用 [MIT License](LICENSE) 开源，欢迎自由学习、部署、二次定制与分享传授。
