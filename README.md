# 土豆姐 AI 大师研发体系 · 跨电脑一键部署与开源方法论（`mengren-ai-master-studio`）

> **当前正式版本**：**`v2.1.0`（微内核确定性状态机研发操作系统 · 核心基线 `1d6630f9e23a` · 54 文件纯 LF · 87/87 官方回归全绿 · 微内核 17,649 行 `<= 17,900`）** —— 在 `v2.0.0` 将近 3 万行巨石单体拆解为 **25 个高内聚微内核模块**（29,862 行 → **16,710 行，瘦身 44.0%**）、**9 合 3 硬底线**、**Quick/Release 双轨制**、**三层指纹隔离**、**内置 `studio-probes` 四模探针**、**`report-blocker` 合法阻塞直通车**、**反假绿 4.0（`schema: 5` + 门禁 9 视觉目检）**与 **六位一体实名播报与五岗物理分权**基础上，完成**五大底层确定性状态机系统级根治**（**三层部署状态机 `candidate_build` / `preprod_deploy` / `prod_release` 反绕过锁** + **目标绑定防篡改与脚本变量路径追踪** + **语义身份早停防换壳与防双记** + **熔断单一真源协调器 `reconcileCircuitBreaker` 纯目检/全齐即时自解锁** + **跨会话干净归位防 `git commit` 洗白红灯 & 定时器/验证任务身份隔离**），并全仓固化 **「严禁打补丁・系统级根治防复发」** 永久铁律！
>
> **🌐 免下载在线直看交互手册**：👉 [**https://longpeng1413.github.io/mengren-ai-master-studio/**](https://longpeng1413.github.io/mengren-ai-master-studio/)（GitHub Pages 托管，与本仓库离线 HTML 逐字节单源同步，电脑/手机点开即看 16 大一键复制口令、v2.1.0 五大确定性状态机根治、v2.0.0 六大架构手术对比与「🔍 实战照妖镜」！）
>
> **一句话介绍**：灵感源自 Lauren Tan（土豆姐 / Poteto）的 `pstack` 工程方法论，经过深度汉化与**微内核确定性治理引擎**硬化。它**不只是改了几份提示词规则**，而是由「三联系统钩子 + 微内核确定性治理引擎（`studio-engine.mjs` + `core/` / `hooks/` / `probes/`）+ 五岗大师编制 + 项目独立档案」组成的 4 层自动研发工厂——**你（老板）只需在 1 个窗口用大白话提需求和最后 30 秒验货，其余全自动闭环。**
>
> **跨电脑同步 & 直接传授他人**：本仓库已彻底脱敏（零私人密钥、零本机硬编码路径、零私人业务数据），随时可在任意新电脑 `git clone` 一键装好、日后一键 `git pull` 升级，也可直接分享给朋友或团队使用。

---

## v2.1.0 五大确定性状态机根治 & v2.0.0 微内核架构对比

- **v2.1.0 系统级根治（核心基线 `1d6630f9e23a` · 54 文件纯 LF · 87/87 官方回归 · 微内核 17,649 行 `<= 17,900`）**：针对跨项目高强度实战暴露的 5 类启发式误杀与状态漂移，坚持 **「严禁打补丁・系统级状态机根治防复发」**（严禁按单项目/单命令叠 `if` 特判），全部下沉为确定性状态机：① **三层部署环境状态机（`candidate_build` / `preprod_deploy` / `prod_release`）**：允许备机预发先部署再实测并推进按端水印，同时用 `PROD_OVERRIDE_LOCK_RE` / `NEVER_PREPROD_RE` 死锁一切 `--prod`、安装包/发布脚本与 `git push` 复合绕过；② **目标绑定防篡改**：区分删移与普通写入，放行 `.audit/*.jsonl` 日志同时靠脚本变量多声明/数组 `.join()` 追踪 100% 拦截 `.audit/evidence` 伪造与动态未知基址写入；③ **语义身份早停（`extractEarlyStopIdentity`）**：剥离 `bash -c`/`pwsh -Command` 外壳、动态噪声参数并消除 `--run-verified` 与 `post-tool` 双记；④ **熔断单一真源协调器（`reconcileCircuitBreaker`）**：纯 `VISUAL_INSPECTION_ONLY` 熔断在 `read_file` 看图后当场自解锁免重跑，硬失败熔断自动加载合同并核验 `missingRoles` 全齐即时清零；⑤ **跨会话干净边界归位（`reconcileCrossSessionState`）+ 后台任务身份表（含 `schedule` 钩子）+ 三层只读语义裁决**：取消定时器不再误废回执，且严禁同会话 `git commit` 洗白红灯。

### v2.0.0 微内核底座：六大架构手术量化对比

基于**典型多端桌面/移动/插件实战项目集群（1,021 条真实决策日志）**的深度审计，v2.0.0 对系统实施了六大架构手术，在不松动任何一道反假绿防线的前提下彻底消除流程摩擦：

| 手术项目 | v1.8.0（重构前） | v2.0.0（重构后） | 实际收益 |
| :--- | :--- | :--- | :--- |
| **1. 微内核瘦身解耦** | 2 个单体巨石脚本（共 **29,862 行**） | 25 个精准微内核模块（16 `core/` + 5 `hooks/` + 1 `probes/` + 轻薄壳，精确 **16,710 行**） | **代码瘦身 44.0%**，C8 机器人硬守 `<= 17,900` 行防反弹 |
| **2. 9 合 3 硬底线** | 9 项分散门禁层层叠加 | 收敛为 **3 道硬底线**：① 真运行与反假绿 4.0；② 源码冻结与三层指纹隔离；③ 门禁 9 视觉目检与高危授权 | 规则一目了然，防作弊零降级 |
| **3. Quick / Release 双轨 + 三层指纹隔离** | 日常改码易触发全端重跑；改测试脚本误废产品回执 | 默认 **Quick 单端轨（10~20 分钟真窗截图+零乱码）**，正式发版切 **Release 全端轨**；`productCodeDigest` / `testScriptDigest` / `docsDigest` 三层隔离 | 改测试/文档 0 连坐，改产品码 1 字节即作废 |
| **4. 连败 2 次早停 + 合法阻塞直通车** | 失败易盲目重试；外部环境阻塞易连撞 Stop 触发误熔断 | 同代码连败 2 次物理早停；`studio-engine.mjs report-blocker` 附真报错（`>=16`字）与 `>=2` 选项免误熔断（装病必拦） | 杜绝死循环与 0 误熔断，支持 `sweep-zombies` 清理孤儿进程 |
| **5. 内置 `studio-probes` 一行接入** | 各 GUI 项目重复手写截屏/像素/乱码审计脚本 | 内置 `probes/gui-evidence.mjs` 与全局 `tools/studio-probes.mjs`，支持 `file`/`cdp`/`adb`/`playwright` 四模一行产出合规报告 | 零外部依赖，开箱直通 `audit-qa-report` 与 `schema:5` |
| **6. 零摩擦自动经验沉淀 & 极简断点接力** | 手工沉淀经验门槛高；长会话换窗靠人工整理 | 红→绿自动写入 `.audit/lessons.jsonl`，`SessionStart` 自动注入最近 10 条避坑；偏重会话自动写 `<=15` 行 `.audit/handoff-latest.md` | 越用越聪明，换窗/压缩无缝续跑 |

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
3. 脚本自动完成：**校验核心插件纯 LF 与权威指纹 → 备份本机原配置 → 自动适配本机用户名路径 → 部署全局钩子与内置 `studio-probes.mjs` 并安全合并 `hooks.json` → 实跑官方全量回归矩阵与物理三联铁门/探针微内核自检**（全程约 2～3 分钟，任何异常自动回滚）；
4. **彻底关闭并重新打开 Antigravity** 即可生效！

### 方式 3：一份源码，一键同步到电脑里的全部 AI 软件（10 类宿主）

支持把同一份核心插件源码通过目录联接（Windows Junction / POSIX Symlink）自动同步到本机已安装的 **Antigravity、Claude Code（含 `PreToolUse` / 含 `read_file|view_file|Read` 视觉目检的 `PostToolUse` / `Stop` 三联铁门 + `studio-probes.mjs`）、Codex、Cursor、DeepSeek Harness、Kimi（Desktop/CLI）、Trae CN、WorkBuddy AI、GitHub Copilot 与通用 `.agents` 标准**（绝不覆盖用户原有配置，重复安装幂等，支持安全卸载且不伤源码），并同步在 `exports/` 生成 **通用网页版、DeepSeek 专属版、Kimi 专属版**三份即贴即用提示词：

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

### 后续一键拉取 GitHub 更新 / 全盘项目体检与深度无损升级

- **Windows 一键更新并重装**：双击 **`一键更新并重装.bat`**（或命令行 `node scripts/update.mjs --with-recommended-rules --yes`；可附带 `--upgrade-projects "<你的开发总目录>"` 同步升级全部旧项目）
- **全盘项目一键体检 & 深度无损升级（只读扫描滞后基线、缺机器人发版锁死与可疑历史回执，100% 保留自定义边界、零触碰私密目录与链接）**：
  ```bash
  # 只读全盘体检（绝不写盘：区分活跃源码仓 / 纯文档仓 / 快照外壳）
  npm run audit:projects -- "<你的开发总目录>"

  # 确认后深度无损一键升级至 v2.1.0 最新基线（保留手写规则、私密边界与白名单）
  npm run upgrade:projects -- "<你的开发总目录>"

  # 运行本仓官方全功能检测机器人（8 大真进程闭环用例 C1~C8 + audit-qa-report 0 违规）
  npm run verify:accept
  ```
- **给已有旧项目批量初始化（零修改业务代码）**：
  ```bash
  # 先只读预览发现哪些项目
  node scripts/bootstrap-batch.mjs --dry-run "<你的开发总目录>"

  # 确认后一键无侵入初始化（补齐 .agents/、验证技能、probesEntry 提示与 .audit/ 经验库）
  node scripts/bootstrap-batch.mjs "<你的开发总目录>"
  ```

---

## 二、五岗大师编制 + 确定性治理引擎 & 12 个内置核心技能全景

装完插件后全自动挂载，不需要老板手动点名，AI 总管会按任务性质与 Quick/Release 轨道自动调度：

| # | 角色 / 核心部件 | 定位 | 核心职责 |
| :-: | :--- | :--- | :--- |
| **1** | **研发总管（`pstack-mode`）** | 主会话默认担当 | 听懂老板需求、拆解验收合同、自动切换 Quick/Release 轨道与日常/重装挡位、调用确定性引擎把关并输出三行大白话简报 |
| **2** | **首席架构师（`pstack-architect`）** | 专岗子智能体 | 跨模块/Release 改动前定强类型数据结构与状态机，内置 **TRIZ 破局催化（反伪妥协）、落地就绪审查与失忆金鱼盲审（超时/失败记 `not run` 严禁放行）** |
| **3** | **主力研发大师（`pstack-builder`）** | 专岗子智能体 | 先减后加、修根因不贴创可贴、零杂草注释，用小步可验证单元稳妥写代码 |
| **4** | **真机混乱猴子（`pstack-qa-monkey`）** | 专岗子智能体 | 代表最挑剔的真实用户，按功能地图与内置 **`studio-probes`** 实机狂点、边界挤压、查日志截屏取证；强制机器人自检优先（放水即报 `QA_SCRIPT_DEFECT`）、反假绿自证四栏（探针活性 + 最差 Top 3 极值 + 前置命中率 + GUI 真窗像素截图/零乱码）与门禁 9 `read_file` 视觉目检 |
| **5** | **代码除草园丁（`pstack-comment-sicko`）** | 专岗子智能体 | 交付前清剿废话注释、历史日记和死代码，抓出试图掩盖坏设计的借口并推动根治 |
| **6** | **确定性治理引擎（`studio-engine.mjs` + `core/` / `hooks/` / `probes/`）** | **代码级硬门禁（最核心）** | 不靠 AI 口头自觉，以 **25 个微内核模块（16,710 行，瘦身 44.0%）**铁面守护 **3 道硬底线**：电子合同（括号保真拆单、`--amend`、`--defer`）、三层指纹隔离与源码铅封、原生 Rust Cargo Workspace 多 crate 与工程级需求绑定、反假绿 4.0（GUI 真窗实见 + 零依赖 PNG/JPEG/WebP 像素验图 + UTF-8→GBK 四类乱码审计 + 封杀纯单测假报告/`--skip`/缺机器人 `MISSING_FULL_ACCEPT_ROBOT`）、内置 `studio-probes` 四模探针、合法阻塞直通（`report-blocker`）、孤儿进程清理（`sweep-zombies`）、红→绿自动经验查询（`lessons`）与反事实检验（`backfill-lesson`） |
| **7** | **v2.1.0 三道硬底线 + 五大确定性状态机 + Quick/Release 双轨 + 零绕过三联铁门（`studio-delivery-gate-hook.mjs` / `GateStateV4`）** | **宿主生命周期强制锁** | 轻薄外层壳动态加载 `hooks/gate-entry.mjs`，挂载 `PreToolUse` + `PostToolUse`（含 `schedule`）+ `Stop`：**① 底线 1**：Fail-Closed 缺机器人禁发版（`MISSING_FULL_ACCEPT_ROBOT`）、封杀单测假回执、签发 `schema: 5` 视觉防伪回执（封杀旧 `schema < 5` 与截图篡改）；**② 底线 2**：三层指纹隔离（改文档/测试不连坐产品回执）、零改码纯发版同 `productCodeDigest` 复用、三层部署（`candidate_build` / `preprod_deploy` / `prod_release` 反绕过锁）与目标绑定防篡改；**③ 底线 3**：Quick/Release 五岗物理分权、门禁 9 `read_file` 视觉目检、`reconcileCircuitBreaker` 熔断单一真源协调器即时自解锁、语义早停防换壳与防双记、`reconcileCrossSessionState` 跨会话干净归位（严禁同会话 `git commit` 洗白红灯）、`report-blocker` 合法阻塞直通车（0 误熔断且拒装病）、红→绿自动写 `.audit/lessons.jsonl` 与 `.audit/handoff-latest.md` |

### 内置 12 个专业技能速查

| 技能名 | 名称 | 核心作用 |
| :--- | :--- | :--- |
| `pstack-mode` | 研发总管主控 | 七大作战剧本路由（含无损 `git revert` 安全回滚）、Quick/Release 双轨与微内核引擎 21 命令调度 |
| `pstack-architect` | 架构与金鱼盲审 | 波及半径实证、TRIZ 破局催化、落地就绪审查与无历史上下文失忆金鱼盲审 |
| `pstack-clarify` | 老板意图锐化 | 反拍马屁先挑暗坑与最狠反方论据，含语音脑暴 3 句极简对齐（L0/L1 直通） |
| `pstack-arena` | 多方案比武（重装） | 并发多路独立方案同题竞技 + 无偏见交叉盲评（失败记 `not run`），择优嫁接 |
| `pstack-swarm` | 混乱猴子军团（重装） | 多视口、多极端破坏场景并行压测巡检 |
| `pstack-audit-log` | TSV 决策账本 | 长耗时或过夜跑通时留存可一键审阅决策轨迹与微信群聊剧本对话体 |
| `pstack-correct` | 五级防复发硬化 | 把反复犯的错从文档升级为 Lint/类型/架构护栏 |
| `pstack-no-prose` | 文档瘦身与漂移巡检 | 清扫杂草注释、防规则膨胀，并巡检设计文档/README 与真实源码货不对板差异 |
| `pstack-perf-bench` | 科学性能基准 | 查卡顿/提速前先抓基线与真正瓶颈，拒拍脑袋 |
| `pstack-verify-builder` | 项目验证技能生成器 | 为每个软件项目建立专属 `verify-*`、内置 `studio-probes` 一行接入骨架与功能地图 |
| `pstack-boss-brief` | 老板 1 分钟简报 | 随时把复杂改动翻译成清爽大白话进度汇报 |
| `pstack-handoff` | 跨窗/跨模型交接 | 结合 `.audit/handoff-latest.md` 极简断点与 `resume` 代次锁实现零失忆续跑 |

---

## 三、它不只是改规则文件：4 层联动自动工厂 & 3 道硬底线（含 6 大防假通过硬锁）

很多普通 AI 玩法只是贴一张“请认真测试”的规则纸，模型一忙照样糊弄。本套件靠 **4 层真程序联动**把自动化和防作弊焊死在底层：

1. **第 1 层 · 门口自动打卡与安检门（Hooks 真脚本，AI 关不掉）**
   - `SessionStart`（`studio-session-start-hook.mjs`）：每次开新窗口还没开口，自动注入当前项目画像、验证入口、最近 10 条 `.audit/lessons.jsonl` 历史避坑经验、`.audit/handoff-latest.md` 断点接力提示、滞后基线/缺机器人/按端熔断红灯告警；
   - `PreToolUse` / `PostToolUse` / `Stop`（`studio-delivery-gate-hook.mjs` → `hooks/gate-entry.mjs`）：硬拦 `git push --force`、删库、同命令零改码连败 2 次早停、未过真机器人禁止发版/装机/投桌面、红→绿自动经验沉淀与门禁 9 视觉目检，并允许合法阻塞 via `report-blocker` 免误熔断直通汇报。
2. **第 2 层 · 铁面无私的微内核确定性治理引擎（`studio-engine.mjs` + `core/` / `probes/`）**
   - **括号保真拆单、合同修订与 `DEFERRED` 分期交付（`intake` / `--amend` / `--defer`）**：保护中英文括号内容不被切碎；中途追加新限制立即作废旧合格记录；多阶段任务支持 `intake --defer` 显式申报分期项并拒收“全量延后零交付”；
   - **源码铅封防漂移 + 三层指纹隔离 + 嵌套缓存跳过 + 私密防绕入（`freeze-and-verify`）**：按 `productCodeDigest` / `testScriptDigest` / `docsDigest` 三层独立摘要（调测试或改文档不连坐产品回执）；自动跳过嵌套构建缓存，段级真实路径检查死锁私密目录及符号链接/Junction 绕入；产品源码验后再改 1 字节旧合格当场作废；严拒 `SKIP`/`TODO`/未登记 `#[ignore]`/仅语法检查；
   - **内置 `studio-probes` 四模 GUI 探针 + 反假绿 4.0 机械审计（`probes/gui-evidence.mjs` / `tools/studio-probes.mjs` / `audit-qa-report` / `audit-verify-skill`）**：支持 `file` / `cdp` / `adb` / `playwright` 四模一行抓拍并自证像素与文本；机械拦截探针失明、前置跳过、黑盒无轨迹、后半段停滞、短窗早退、半屏残图、`allow*Mask`/`allowHeadlessCi` 放水开关、纯单测假报告、CLI `--skip`、缺机器人硬锁、GUI 无头/无图盲跑、黑/白/纯色/截断/16-bit 退化图与四类乱码（含 UTF-8→GBK 逆向还原）；
   - **多语言原生大仓与工程级需求绑定验收（`verify-delivery` / `verify-bundle`）**：原生支持 Node、Rust Cargo Workspace 多 crate、Flutter、Python，支持工程级需求绑定清单与空目录解压逐文件校验 SHA-256；
   - **零摩擦自动经验沉淀 + 反事实入库（`.audit/lessons.jsonl` / `backfill-lesson`）**：日常红→绿自动沉淀去重避坑卡；放水事故双单连坐并在沙箱放回旧错确认必现红灯；
   - **自治止损与极简断点接力（`report-blocker` / `sweep-zombies` / `.audit/handoff-latest.md` / `resume`）**：外部真实阻塞带真报错与多选项合法直通汇报；超时孤儿进程可安全清理；偏重会话自动落盘 `<=15` 行交接卡且跨窗绝不继承资金/发布高危权限。
3. **第 3 层 · 前台总管 + 后台 4 专岗大师（全局插件 + 12 个技能）**
   - 老板永远只在 **1 个窗口**说话，日常 Quick 单端轨轻量快跑，正式 Release 轨与极致重装档全编制上阵。
4. **第 4 层 · 每个项目门口独立的病历本（`.agents/` & `.audit/`）**
   - 零修改项目原有业务代码，每个项目各自保管身份证（`studio-project.json`，含 `probesEntry` 提示）、专属体检手册（`verify-*`）、自动避坑本（`lessons.jsonl`）与交接断点，多项目并行绝对不串味。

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
   - 开启 **`Voice Mode`（或按 `F5`）** 用口语说想法。面对长段语音听写或复杂构想，研发总管自动走 `pstack-clarify` 语音脑暴快速对齐：**3 句大白话复述「目标 / 改哪里 / 怎么验」→ 有歧义每次只抛 1 个关键拍板题（附推荐项）→ 对齐后才调 `studio-engine.mjs intake` 开工**；
   - 边界清晰的 **L0/L1 小活直接跳过访谈、直通开工**。
2. **后台群聊实时监工四件套（零打扰围观）**：
   - **`/agents` 面板**与 **`/swarm` / `/teamwork`** 查看后台多专岗状态；
   - **编辑器右侧分屏打开 `.audit/agent_collab_log.md`（微信群聊剧本对话体）**：实时脱敏直播五岗派单原话、子智能体真实发言、门禁 9 目检记录、合法阻塞直通与门禁交锋；
   - **常驻 6 列决策审计快照 `.audit/decisions.tsv`**：自动记录 `timestamp | agent | task | decision | verification_cmd | result`，自动脱敏并防公式注入。

> **强烈推荐打开全新升级的一站式交互速查手册（在线直看 & 离线双击完全同步）**：
> - **在线免下载直看**：[**https://longpeng1413.github.io/mengren-ai-master-studio/**](https://longpeng1413.github.io/mengren-ai-master-studio/)
> - **本地离线双击**：[`04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html`](04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html)
>
> 所有内容全部直接展开可见，内含 **顶部关键词实时搜索、v2.1.0 五大确定性状态机根治、v2.0.0 六大架构手术对比卡片、老板 3 秒上手问答、9 大斜杠命令一键复制、16 大分类筛选派活口令库（含第 16 条「实战照妖镜」质问纠偏口令）、五岗 + 微内核引擎 + 12 技能全景、防假通过硬锁与三道硬底线、「🔍 实战照妖镜」、30 秒验货法与 30 分钟 5 步传授大纲**！

### 升级 v2.1.0 后，日常使用有变化吗？怎么一眼看出 AI 或测试脚本有没有放水？

- **日常使用更丝滑、防假绿更硬核**：你依然只在 **1 个窗口说大白话**。日常改单端默认走 **Quick 轨道（10~20 分钟真窗截图+零乱码闭环）**，调测试/改文档不再误伤产品回执，遇到真实外部环境故障 AI 会走 **`report-blocker`** 带着真报错和 2+ 个选项清晰找你拍板而不是撞死熔断；正式发版自动升 **Release 全端轨道**，依然 100% 执行 **反假绿 4.0（真窗实见 + 像素验图 + UTF-8/GBK 逆向乱码审计 + `schema: 5` + 门禁 9 `read_file` 视觉目检）**与 **Fail-Closed 强制全功能检测机器人**！
- **随时打开「🔍 实战照妖镜」与第 16 条纠偏口令**：发现 AI 通篇只说“我”、应该派专岗却 0 折叠卡、混入 `SKIP`/`TODO`、只报区间藏最差样本、不看截图瞎报 PASS 或把未验半成品丢桌面，直接复制手册 **第 16 条质问纠偏口令** 发回当前窗口当场打回！

---

## 五、老板 30 秒验货法 & 放权红线

- **30 秒验货三看**：① 看三行简报与六岗实名（Quick 轨免派项明注“按规免派”），必须 `0 SKIP / 0 TODO`；② 看真窗截图（含门禁 9 目检与零乱码）或真实边界输出；③ 遇错直接报现象打回，修绿后自动写入 `.audit/lessons.jsonl` 下次开窗自带记忆。
- **放权红线**：查代码、定架构、修 Bug、连败 2 次拆前提、跑回归全由 AI 自动闭环；涉及**真实资金/实盘、正式发版上线、不可逆删数据、大改既有核心操作布局**时必须带实测证据请老板拍板。

---

## 六、仓库目录导览

| 路径 | 说明 |
| :--- | :--- |
| `AGENTS.md` | 本仓库开发与实时同步 GitHub 铁律（Antigravity / Codex / Claude Code 通用） |
| `00-先读我-快速开始与目录导览.md` | 3 分钟快速上手说明与全仓导览 |
| `一键安装.bat` / `一键同步全部AI软件.bat` / `一键更新并重装.bat` / `一键检查环境.bat` / `一键卸载与回滚.bat` | Windows 双击快捷入口 |
| `scripts/` | 跨平台 `install.mjs` / `install-universal.mjs`（含 Claude `read_file\|view_file\|Read` + `studio-probes.mjs`） / `update.mjs` / `verify-install.mjs` / `uninstall.mjs` / `bootstrap-batch.mjs` / **`audit-projects.mjs`** / **`full-accept-robot.mjs`（8 项真进程闭环 C1~C8）** / **`sync-docs-manual.mjs`** |
| `docs/` | GitHub Pages 静态托管发布目录（`index.html` + 0 字节 `.nojekyll`），由 `npm run sync:docs` 与离线权威 HTML 逐字节单源同步 |
| `01-核心毕业插件-1d6630f9e23a/` | v2.1.0 微内核确定性状态机核心插件包（**54 文件纯 LF**，整树短指纹 `1d6630f9e23a`，16 `core/` + 5 `hooks/` + 1 `probes/` + 284 行 `studio-engine.mjs` 入口，微内核 + 外层壳精确 **17,649 行** `<= 17,900` 红线；内含 3 道硬底线、五大确定性状态机根治、Quick/Release 双轨、三层指纹隔离、语义早停与合法阻塞直通车、内置 `studio-probes`、零摩擦 `.audit/lessons.jsonl`、反假绿 4.0、严禁打补丁铁律与 **87/87** 官方回归） |
| `02-全局自动化配套层/` | 跨平台 `SessionStart` 钩子（自动注入项目画像 + 最近 10 条避坑经验 + `.audit/handoff-latest.md` + 滞后基线/缺机器人/按端熔断告警）、轻薄微内核加载壳 `studio-delivery-gate-hook.mjs`（`GateStateV4`）、**内置 GUI 标准探针全局入口 `studio-probes.mjs`**、全技术栈项目初始化与 `--upgrade` 无损升级工具及全局治理规则 |
| `03-可选推荐全局体验规则/` | 脱敏版通用中文协作体验规则（绝不覆写用户已有 `GEMINI.md`） |
| `04-安装指南与方法论传授手册/` | 离线一站式 HTML 速查手册（朱砂红猛字官标 + 实时搜索 + **v2.1.0 五大确定性状态机 & v2.0.0 六大架构手术对比** + 9 大斜杠 + **16 大口令** + 五岗/引擎/12 技能全展开 + **防假通过硬锁 & 3 道硬底线** + **🔍 实战照妖镜**）、部署教程、方法论讲义 |
| `05-校验清单与安全声明/` | 官方权威 SHA-256 清单、全包文件校验表、隐私脱敏与已知使用边界声明 |
| `tests/` | 覆盖跨机安装回滚、10 宿主同步、三联铁门与红队防误杀、原生多端 Workspace 引导、全盘体检升级、群聊与决策账本、反假绿 4.0 与 v2.0 自治/探针全套沙箱回归 |

---

## 七、安全承诺、卸载回滚与已知边界

- **安装前必备份、异常自动回滚**：随时可运行 `node scripts/uninstall.mjs --restore-backup`（或双击 `一键卸载与回滚.bat`）无损恢复原环境（含 `studio-probes.mjs` 与全部钩子配置）。
- **跨工具协作边界**：Antigravity 与 Claude Code 原生支持全套 `PreToolUse` / `PostToolUse`（含 `read_file|view_file|Read` 门禁 9 视觉目检）/ `Stop` 物理分权铁门与 `studio-probes.mjs`；Cursor 原生挂载 `beforeShellExecution` 护栏并自动放行分权防死锁；Codex / DeepSeek / Kimi / Trae / WorkBuddy / Copilot 通过目录联接与规则标记块零覆盖同步。
- **透明技术边界**：详阅 [`05-校验清单与安全声明/隐私脱敏与已知边界声明.md`](05-校验清单与安全声明/隐私脱敏与已知边界声明.md)。

---

## 致谢与协议

- 方法论灵感致谢 **Lauren Tan (Poteto)** 的开源 [`pstack`](https://github.com/cursor/plugins/tree/main/pstack) 工程思想。
- 本仓库采用 [MIT License](LICENSE) 开源，欢迎自由学习、部署、二次定制与分享传授。
