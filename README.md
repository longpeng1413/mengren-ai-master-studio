# 土豆姐 AI 大师研发体系 · 跨电脑一键部署与开源方法论（`mengren-ai-master-studio`）

> **当前正式版本**：**`v1.6.0`**（核心插件冻结基线 **`v1.6.0 / 6c509b05fac6`** · 核心引擎 `studio-engine.mjs` 指纹 `10494a894171`（`18000+ 行`）· **30 文件** · **50/50** 官方防作弊回归 + **原生 Rust Cargo Workspace / 多端大仓治理与工程级需求绑定** + **括号保真拆单与 `DEFERRED` 分期交付** + **反假绿 2.0（封杀半屏残图与放水豁免开关）** + **跨平台并发回执防连坐与三层检测机器人规范** + **实战照妖镜** + **五岗物理分权硬锁 & 六位一体实名播报** + **全平台 10 类 AI 软件一键同步**）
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
3. 脚本自动完成：**验核心插件 30 文件指纹（`6c509b05fac6`） → 备份本机原配置 → 自动适配本机用户名路径 → 安全合并 `hooks.json` → 实跑 50/50 官方防作弊、原生多端与反假绿 2.0 回归测试**（全程约 2～3 分钟，任何异常自动回滚）；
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

### 后续一键拉取 GitHub 更新 / 给旧项目批量接入

- **Windows 一键更新并重装**：双击 **`一键更新并重装.bat`**（或命令行 `node scripts/update.mjs --with-recommended-rules --yes`）
- **给已有旧项目批量接入（零修改业务代码）**：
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
| **4** | **真机混乱猴子（`pstack-qa-monkey`）** | 专岗子智能体 | 代表最挑剔的真实用户，按功能地图实机狂点、边界挤压、查日志截屏取证；**v1.5.0 升级机器人自检优先（发现放水即报 `QA_SCRIPT_DEFECT`）与反假绿自证三栏（探针活性铁证 + 最差 Top 3 极值原貌 + 前置条件命中率）** |
| **5** | **代码除草园丁（`pstack-comment-sicko`）** | 专岗子智能体 | 交付前清剿废话注释、历史日记和死代码，抓出试图掩盖坏设计的借口并推动根治 |
| **6** | **确定性治理引擎（`studio-engine.mjs`）** | **代码级硬门禁（最核心）** | 不靠 AI 口头自觉，用 **18000+ 行**确定性代码铁面检查合同条款（支持括号保真拆单与 `DEFERRED` 分期交付）、首败红灯、源码冻结指纹（递归跳过嵌套构建缓存）、私密禁区与防链接绕入、原生 Rust Cargo Workspace 多 crate 与工程级需求绑定清单、反事实复发拦截（大仓聚焦沙箱）、打包哈希，以及 **v1.5.0 / v1.6.0 反假绿 2.0（`audit-qa-report` 拦截半屏残图与豁免后门 + `audit-verify-skill` 静态扫描恒真/放水开关）** |
| **7** | **五岗物理分权 + 防绕过三联铁门（`studio-delivery-gate-hook.mjs`，v1.6.0 升级）** | **宿主生命周期强制锁** | 挂载 `PreToolUse` + `PostToolUse` + `Stop` 钩子：按 `L0`～`L4` 变更分级物理强锁五岗真派单（防总管一人包办自批，子智能体 Stop 自动豁免不死锁）、构建两阶段防死锁、后台挂起双态防抢跑、`kill`/超时单调作废旧绿灯、**跨平台并发验收显式 `--out` 与平台隔离防连坐**、原生 Cargo Workspace / `.ps1` / `.py` 全功能验收机器人硬锁与熔断红灯不漂白 |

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
2. **第 2 层 · 铁面无私的确定性治理引擎（`studio-engine.mjs`，18000+ 行确定性代码）**
   - **括号保真拆单、合同修订与 `DEFERRED` 分期交付（`intake` / `--amend` / `--defer`）**：保护中英文括号内容不被切碎；中途追加新限制立即作废旧合格记录；多阶段任务支持 `intake --defer` 显式申报分期项并拒收“全量延后零交付”；
   - **修前必抓首败红灯**：杜绝没复现就瞎改代码；
   - **源码铅封防漂移 + 嵌套缓存跳过 + 私密防绕入（`freeze-and-verify`）**：自动跳过嵌套 `.gradle`/`.cxx`/`.next`/`.turbo`/`.pytest_cache` 缓存，段级真实路径检查死锁私密目录及父目录符号链接/Windows Junction 绕入；验完后哪怕再改 1 个字节源码，旧合格当场作废；严拒 `SKIP`/`TODO`/未登记 `#[ignore]`/仅语法检查；
   - **多语言原生大仓与工程级需求绑定验收（`verify-delivery` / `verify-bundle`）**：原生支持 Node、Rust **Cargo Workspace 多 crate（`-p`/`--manifest-path` + `allowedIgnoredTests` 显式白名单）**、Flutter (`flutter test`)、Python (`pytest` / `unittest`)，支持 `.audit/requirement-bindings-<taskId>.json` 工程级需求绑定清单与大仓聚焦沙箱复制；打包产物强制空目录解压逐文件核验 SHA-256；
   - **反假绿 2.0 确定性审计器 + 静态防放水扫描（v1.5.0 → v1.6.0 升级：`audit-qa-report` / `audit-verify-skill`）**：`verify-delivery` 自动核验 QA JSON 报告，机械拦截观测探针失明（`TELEMETRY_BLIND`）、前置条件静默跳过（`PRECONDITION_SKIP_FAKE_GREEN`）、黑盒无轨迹（`BLACKBOX_AGGREGATE_ONLY`）、后半段停滞（`STALLED_OR_TAIL_DEAD`）、早退短窗（`SAMPLING_WINDOW_TOO_SHORT`），以及 **v1.6.0 新增半屏残图/视口欠充（`filledRatio < 0.90` / `leftBlankRatio > 0.15`）与 `allowColdMask`/`allowFailure`/`bypassGate` 放水豁免开关封杀**；`audit-verify-skill` 同步静态拦截放水豁免开关、恒真/死分支断言与浅层存在性弱断言；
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

> **强烈推荐打开全新升级的一站式交互速查手册（在线直看 & 离线双击完全同步）**：
> - **在线免下载直看**：[**https://longpeng1413.github.io/mengren-ai-master-studio/**](https://longpeng1413.github.io/mengren-ai-master-studio/)
> - **本地离线双击**：[`04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html`](04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html)
>
> 所有内容全部直接展开可见，内含 **顶部关键词实时搜索、老板 3 秒上手问答、9 大斜杠命令一键复制、16 大分类筛选派活口令库（含第 16 条「实战照妖镜」偷懒与反假绿质问纠偏口令 + 盲审/先挑刺/漂移巡检/安全回滚/DeepSeek&ChatGPT 外援顶班）、五岗 + 确定性治理引擎 + 12 技能全景、9 大防假通过硬锁（含 v1.5.0 反假绿审计 + v1.6.0 原生多端大仓/反假绿 2.0/并发防连坐）、全新「🔍 实战照妖镜（L0～L4 分级速查 + 9 项红绿体检 + 左绿右红真实对话示范 + 10 秒排障 4 步法）」、30 秒验货法与 30 分钟 5 步传授大纲**！

### v1.6.0 原生多端大仓 + 反假绿 2.0 升级（叠加 v1.5.0 / v1.4.1 / v1.4.0）后，怎么一眼看出 AI 或测试脚本有没有放水？

- **日常使用零改变，多端工程直接原生起飞**：你依然只在 **1 个窗口说大白话**。核心引擎与物理钩子（基线 **`v1.6.0 / 6c509b05fac6`**，沿用 `v1.4.0` 五岗物理分权硬锁、`v1.4.1` 实战照妖镜与 `v1.5.0` 反假绿确定性审计器）强制执行：**① 五岗物理分权硬锁（`L0`～`L4` 分级）**——凡实质改码（`L2+`）、多文件（`L3+`）或跨模块/核心治理大改（`L4`），总管无法自编自批，必须真正派单给架构师、除草园丁和混乱猴子（缺岗直接物理打回）；**② 六位一体实名播报**——总管必须按 1～6 号逐一实名交代干了啥、查出啥、过了啥门禁；**③ 反假绿 2.0 与自证三栏（v1.5.0 → v1.6.0）**——QA 脚本先自检防放水（`QA_SCRIPT_DEFECT`），真机/E2E 报告须过 `studio-engine.mjs audit-qa-report` 零违规校验（封杀半屏残图与 `allowColdMask`/`allowFailure`/`bypassGate` 豁免后门）并曝光「探针活性铁证 + 最差 Top 3 极值原貌 + 前置条件命中率」，总管执行二次独立核验严禁盲信，遇放水事故同步立单 A+B 连坐双修；**④ 原生多端大仓与并发防连坐（v1.6.0 新增）**——纯 Rust Cargo Workspace / Windows / Android 工程自动接入多 crate 扫描、工程级需求绑定、`DEFERRED` 分期交付、原生三层检测机器人与按显式 `--out`/平台隔离的并发回执签发，一端失败绝不误杀并行通过的另一端！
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
| `scripts/` | 跨平台 `install.mjs` / `install-universal.mjs` / `update.mjs` / `verify-install.mjs` / `uninstall.mjs` / `bootstrap-batch.mjs` / **`sync-docs-manual.mjs`（GitHub Pages 手册单源同步与零漂移门禁）** |
| `docs/` | GitHub Pages 静态托管发布目录（`index.html` + 0 字节 `.nojekyll`），由 `npm run sync:docs` 与离线权威 HTML 逐字节单源同步，支撑免下载在线直看 |
| `01-核心毕业插件-6c509b05fac6/` | 原封不动保留独立复审与升级通过的 v1.6.0 核心插件 **30 文件**（纯 LF，整树 SHA-256 `6c509b05fac6...`，引擎 `10494a894171...` `18000+ 行`，含猛字官标、六位一体实名播报、原生 Cargo Workspace / 多端大仓治理、反假绿 2.0 确定性审计器与 **50 项**官方回归） |
| `02-全局自动化配套层/` | 跨平台动态路径 `SessionStart` 钩子（含熔断告警与段级链接/Junction 阻断）、`GateStateV3` 五岗物理分权三联铁门（含并发 `--out`/平台隔离防连坐与原生 `.ps1`/`.py` 机器人支持）、全技术栈（含原生 Cargo Workspace）项目初始化工具与全局治理规则 |
| `03-可选推荐全局体验规则/` | 脱敏版通用中文协作体验规则（绝不覆写用户已有 `GEMINI.md`） |
| `04-安装指南与方法论传授手册/` | 新版离线一站式 HTML 速查手册（朱砂红猛字官标 + 实时搜索 + 9 大斜杠 + **16 大口令** + 五岗/引擎/12 技能全展开 + **9 大防假通过硬锁** + **🔍 实战照妖镜**）、部署教程、方法论讲义 |
| `05-校验清单与安全声明/` | 官方 **30 文件**权威 SHA-256 清单、全包文件校验表、隐私脱敏与已知使用边界声明 |
| `tests/` | `portable-kit.test.mjs` / `universal-installer.test.mjs` / `delivery-gate-hook.test.mjs` / `bootstrap-native-workspace.test.mjs` 四套件全量沙箱与红队攻防自测（运行 `npm test` 即可验证） |

---

## 七、安全承诺、卸载回滚与已知边界

- **安装前必备份、异常自动回滚**：随时可运行 `node scripts/uninstall.mjs --restore-backup`（或双击 `一键卸载与回滚.bat`）无损恢复原环境。
- **跨工具协作边界**：Antigravity 与 Claude Code 原生支持全套 `PreToolUse` / `PostToolUse` / `Stop` 五岗物理分权铁门；Cursor 原生挂载 `beforeShellExecution` 护栏并自动放行分权防死锁；Codex / DeepSeek / Kimi / Trae / WorkBuddy / Copilot 通过目录联接与规则标记块零覆盖同步。
- **透明技术边界**：详阅 [`05-校验清单与安全声明/隐私脱敏与已知边界声明.md`](05-校验清单与安全声明/隐私脱敏与已知边界声明.md)。

---

## 致谢与协议

- 方法论灵感致谢 **Lauren Tan (Poteto)** 的开源 [`pstack`](https://github.com/cursor/plugins/tree/main/pstack) 工程思想。
- 本仓库采用 [MIT License](LICENSE) 开源，欢迎自由学习、部署、二次定制与分享传授。
