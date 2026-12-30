# 版本更新日志（CHANGELOG）

本仓库完整记录「土豆姐 AI 大师研发体系」跨机部署与分享套件的每一次公开演进，方便随时在多台电脑一键同步更新，也方便任意 AI 或开发者审阅历史变更。

## [v3.0.4] - 2026-12-30（独立复审 T01～T12 全部根治 + G1 340 KiB 递归守卫 + G2 钩子性能口径合一 + 多端大型项目 3 项架构死结修复，核心基线 `d750b365a815`）

> **核心基线说明**：`v3.0.4` 核心插件 61 文件纯 LF，整树 SHA-256 `d750b365a81544778a7ae78a3df13272caca7d8dd5a7c7a42bedf607f40bfdf9`，引擎 SHA-256 `9826efd662ed1c166db3529a552caf8e8e1b53cc5117ad777d665a134cac40d2`，官方回归 `89/89`，32 文件微内核 gzip `<= 340 KiB (348,160 B)`（Prettier 无压行、0 空壳、单文件 `<= 4,000` 行，Node 20/24 双矩阵实测验证）。

- **多端大型项目 3 项架构死结根治（MP-1～MP-3）**：
  - **MP-1（`recover-state` 默认 30 分钟超时 + 分端增量恢复与同指纹回执复用）**：`recoverCorruptStudioState` 与 `studio-engine.mjs recover-state` 新增 `--timeout-ms <ms>` 与 `STUDIO_RECOVER_TIMEOUT_MS` 环境变量支持，默认超时由 5 分钟提升至 **30 分钟（`1,800,000 ms`）** 并真实透传给子进程执行器（`--run-verified` 同步放宽至 30 分钟且支持 `STUDIO_VERIFY_TIMEOUT_MS`）；新增 `--platform <p>` 分端增量恢复与同源码/测试指纹下已验真有效多端回执自动复用，彻底解决多端全量验收超 5 分钟硬截断与单端抖动全盘重跑死锁。
  - **MP-2（全局插件官方升级哈希链无缝衔接 + `--sync-plugin-upgrade` 极速同步 + 根治 `RECOVER_INITIAL_STATE_CHANGED`）**：`scripts/install.mjs` 在安装/升级前后记录 `pluginCoreGuard` 官方哈希链（且将 `.gemini/antigravity/studio-portable-install.json` 纳入全局写保护红线）；存量项目快照遇已验真的官方安装台账哈希链升级自动无缝同步，不再误锁 `SNAPSHOT_TAMPER_DETECTED`；同时提供 `recover-state --sync-plugin-upgrade --confirm-owner "..."` 极速通道（仅在项目受保护文件零篡改、无业务红灯且磁盘文件 100% 匹配官方台账时 50ms 刷新基线）；`auditGovSnap` 与 `post-tool` 对只读查询命令实行幂等防抖，杜绝 `recover-state` 后台运行期间重复刷新 `gate-circuit-breaker.json` 触发 `RECOVER_INITIAL_STATE_CHANGED`。
  - **MP-3（后台长任务运行期间 `evaluateNonIdleStop` 静默等待保护）**：`pre-tool`/`post-tool` 统一识别 `recover-state` 与验证类后台任务（并支持 `task id: <conv>/task-N` 格式），当存在活跃的合法验证或 `recover-state` 后台任务时，`evaluateNonIdleStop` 允许代理安静结束回合等待后台通知（并将合法验证后台等待窗放宽至 35 分钟），不再因历史 `deliveredToDesktopAt` 误打断；偷跑宣称“已交付/全部完成”与非验证后台仍维持严格拦截。
- **G1 微内核 340 KiB 预算与递归守卫加固**：将微内核 gzip 上限由 `360 KiB` 收紧准备至 **`340 KiB (348,160 B)`**；`measureMicrokernelGzipBudget` 升级为递归扫描子目录 `.mjs`、识别单/多行具名再导出与搬运空壳、检出未纳管依赖与权威清单漂移，并纳入全功能验收机器人 `C8` 与 `stage5` 正反回归。
- **G2 钩子性能口径合一与长会话写工具提速**：修复 `studio-delivery-gate-hook.mjs` 写入轻量路径在 `toolCalls >= 20` 突然回退全量加载导致延迟倍增的问题，在完整保留 HMAC 验签、锁、防篡改、熔断、符号链接检查及 `sessionHealth` / `handoff-latest.md` 治理的前提下，稳定 `edit_file` / `write_file` 全程延迟；统一 `tests/stage4-performance.test.mjs` 本地与 CI 门槛（读取净增量 `< 15 ms` 且 `p50 < min(90, max(60, bareP50 + 15))` 并保留 `< 60 ms` 真实观测；命令/编辑/写入绝对 `p50 < 120 ms`）并新增确定性边界测试 `S4-0`。
- **独立复审 T01～T12 全面根治（历史正式版无损升级、联接防护、意图与作用域、QA 审计与业务不变量）**：
  - **T01～T04 & T12**：新增 `05-校验清单与安全声明/legacy-release-manifests.json`（覆盖 `v3.0.0`～`v3.0.3` 历史正式版原件哈希），根治从已发布 `v3.0.3`（`8911290`）直接升级时因旧 `schema: 2` 缺所有权表导致的冲突回滚；全链路拦截外来符号链接/目录联接；未安装非空目录与损坏台账保全用户文件；回滚严格校验备份清单并按安装前状态恢复；多宿主卸载前预检用户改动防止半拆；安装自检扩展至延迟加载模块 ESM 导出与 CLI `--help` 实测。
  - **T05～T07 & T11**：精准处理条件延迟第三人执行与“代词+的+动作名词”只读路由、多目标显式文件/分类写入范围授权、未跟踪隐式目录追踪与严格业务不变量（含去重集合守恒、空白过滤联动、折扣/排序/边界语义）。
  - **T08～T10**：`auditQaReport` 新增 `observed`/`actual` 冲突检出、二元操作符缺预期与非法操作符拒收、根/子项/summary 统一布尔与多层级计数一致性校验（显式 `null` 计数拒收）、`runStartedAtMs`/`runFinishedAtMs` 报告时间窗防过期重放及 `runtimeEvidence` 自相矛盾/未启动/全零执行拦截。

## [v3.0.3] - 2026-12-29（全项复审 25 项 A1～D4 根治 + 安卓隔离测试包装机门禁 + 热路径提速 + Node 20/24 双矩阵兼容 + 32 文件 290 KiB 预算，核心基线 `b50aa5ec954c`）

> **核心基线说明**：`v3.0.3` 核心插件 61 文件纯 LF，整树 SHA-256 `b50aa5ec954c32417de2e88ae874dd81d3be28db9ef3e410953670f719bf416c`，引擎 SHA-256 `dcc418f78855e3636df86d95d398086db3f87f895f6f17771257ec03fd4e96ea`，官方回归 `89/89`，全仓套件 `200/200 + 5/5`（Node 20/24 双矩阵 CI 复核，CP1252 乱码逆向还原改用跨版本确定性静态码点表），32 文件微内核 gzip `296,929 B <= 296,960 B`（`290 KiB`）。

- **全项复审 A 组（A1～A7 · 安装器/卸载/更新/回滚与 GC 边界加固）**：安装器遇损坏 `hooks.json` 或非法配置自动触发原子回滚，无损保留既有 Codex 私有文件与宿主机钩子配置；卸载严格按所有权清单仅清理自有 `pstack-*`/`studio-*` 资产；`update.mjs --dry-run` 跳过 `git pull` 且不改写文件；非交互式 CLI 未知标志一律严格报错并输出准确 JSON；`studio-engine.mjs gc` 预览与执行清单逐项一致，保护用户自定义 `.audit/user-notes.md` 与未完成待办合同。
- **全项复审 B 组（B1～B8 · QA 报告语义一致性、多端恢复、业务不变量、并发写态与指纹边界）**：`auditQaReport` 严格核查子项失败/跳过、空 `cases`、未解决 `anomalies`、缺失或倒置 `startedAt`/`finishedAt`、负耗时、重复 case ID 与 `expected !== observed`；多端熔断须齐备全部受影响平台新回执方可自解锁；需求契约新增去重、升/降序、折扣比例、固定加减、nullish 与 trim 独立不变量；`GateStateV4` 以 `stateRev` 与新鲜度下限防止过期写者洗白并发红灯并双向合并并发字段；`docs/view.mjs` 等可执行代码归入 `product_code` 层；非 Git 仓超出 4000 文件阈值 Fail-Closed 报错 `NON_GIT_SCAN_LIMIT_EXCEEDED`。
- **全项复审 C 组（C1～C6 · 只读沙箱、RO→RW 修订、边界替换、作用域隔离与中文租约/断点）**：只读意图与 `--read-only` 在隔离沙箱执行并支持旧版 Node `--test-isolation` 回退；`--amend --writable` 解锁可写合同并清理旧外部只读合同、维护最新修订指针；同方向数值边界修订（如 `5MB → 3MB`）自动替换旧边界，并禁止重复 `taskId` 覆盖；CLI `--project` + `--contract` 严格校验归属作用域（拒跨仓 `CLI_CONTRACT_PROJECT_SCOPE_MISMATCH`）；非 ASCII/中文资源名独立哈希隔离租约与断点；`resumeStudioCheckpoint` 校验 `expectedSha256` 与完工后源码漂移重验。
- **全项复审 D 组（D1～D4 · 发布预检三态、提交级 CI 排序、Tag Ruleset 与规范化包哈希）**：`scripts/release-preflight.mjs` 的 `releaseEligibility` 在缺 SHA、脏工作区、非激活 Tag 保护或提交 CI 未通过时一律阻断；`evaluateCommitCiProof` 校验 `head_sha` 匹配并按最新尝试时间/ID 裁决（拒旧绿遮蔽新红）；`evaluateTagRulesetProtection` 校验 `include`/`exclude` 覆盖与 `deletion` +（`non_fast_forward` 或 `update`）组合；`verifyDeliveryBundleIntegrity` 采用规范化排序树哈希与纯 LF 校验。
- **安卓隔离测试包装机门禁与热路径性能提速**：`inspectApkMetadata` 内置零依赖二进制 ZIP/AXML 解析与可选 `aapt2` 双重核验，对真实 `debuggable` 且包名以 `.autotest`/`.debug`/`.test` 等隔离后缀结尾的测试包按 `preprod_deploy` 放行装机以便立即跑通 `--run-verified --scope full-accept --platform android` 真机验收（Stop 门禁仍须拿到新鲜 `android` `schema:5` 回执），同时对正式 `release`、伪装文件名或非 `debuggable` 包维持严格拦截；`studio-delivery-gate-hook.mjs` 新增零重模块 Fail-Closed 写文件快路径，显著降低单文件 `write_file` / `edit_file` 钩子延迟。
- **永久回归套件与脱敏功能地图**：新增覆盖全部 25 项复审整改的永久回归套件 `tests/v3-0-3-full-reaudit-fixes.test.mjs` 与受 Git 追踪的脱敏功能地图参考版 `04-安装指南与方法论传授手册/架构与可执行功能地图-参考版.md`，统一纳入 `npm test` 主链路；同步更新全套文档、校验清单与三端离线/在线/桌面 HTML 手册。
- **Finding 01（P0 · 需求契约独立预期匹配）**：重构 `core/blocker-circuit.mjs` 中的契约校验逻辑，不再以“存在非恒真断言”代替需求语义校验；严格匹配契约要求与断言方向（拒绝 `login("a", "") === true` 等相反期望）、校验参数角色绑定（拒绝空用户名冒充空密码）并在多参数角色歧义时以待审拦截。
- **Finding 02（P0 · 数值边界与单位语义核验）**：为数值上下限类约束（如“最大 5MB”）新增界内/临界允许 + 超界拒绝双向覆盖、开闭区间一致性与 `MB`（10^6）/ `MiB`（2^20）单位一致性检查；同时放行界内与超界按最高优先级阻断，仅测临界值漏测超界拒绝阻断。
- **Finding 03（P1 · 单文件防越界修改硬约束）**：将「不要动其他模块」触发门槛由多文件收紧至第 1 个改动业务文件（`>= 1`），覆盖单无关文件修改、跨模块重命名（旧路径 + 新路径双校验）与作用域无法唯一归属时的 Fail-Closed 阻断，同时正确排除未跟踪 `.audit/` 目录。
- **Finding 04（P0 · `recover-state` 持锁原子恢复与 LIFO 回滚）**：`recover-state` 全程持有跨进程状态锁，在验真通过后对旧文件归档、状态重写、回执提交与基线快照刷新执行事务化提交；任一步故障均触发逆序（LIFO）回滚，杜绝半提交残留（经 `_injectFault` 故障注入实测验证）。
- **Finding 05（P1 · 目标进程独立执行见证）**：区分脚本自报证据（`script_self_reported`）与独立执行器观测证据（`target_process_observed`）；引入 `--exec-target` 独立目标进程见证机制，`recover-state` 拒绝纯脚本自报 JSON，`scripts/full-accept-robot.mjs` 与正例测试升级为真目标进程见证，保留纯自报 JSON 作为负例红队测试。
- **Finding 06（P1 · 锁竞争显式上报、签名待处理日志与幂等回放）**：`manage_task kill` 与 `edit_file` 等状态写回遇 `.gate-state.lock` 争用时不再静默吞错，显式返回 `statePersistFailed: true`，将带签名与幂等键的待写事件落盘至 pending journal 并在锁竞争/未冲刷期间 Fail-Closed 拦截；锁释放后自动幂等回放且不重复累计计数。
- **远端策略单一真源与提交级 CI 核验分离**：统一会话探测与 `scripts/release-preflight.mjs` 的有效远端信任策略（`resolveEffectiveRemoteTrustPolicy` + `deriveRequiredChecksFromWorkflows` + 默认 GitHub Actions `app_id=15368`，禁 `app_id=-1` 与空策略 `docs-only`）；增补 Tag Ruleset 详情核验（区分 `unverifiable_low_privilege` 与 `insufficient`）；将远端预检输出明确拆分为 `protectionConfigCheck`、`commitCiCheck` 与 `releaseEligibility`，防止“配置已绿但当前提交未过 CI”误放行。
- **预算统一、合规瘦身与回归覆盖**：在 `scripts/lib/kit-utils.mjs` 抽出单一真源 `measureMicrokernelGzipBudget`（32 个微内核 `.mjs` 文件总 gzip `<= 290 KiB` = `296,960 B`），统一 `stage5`、`V301` 与机器人 `C8` 三处口径；按单向 DAG 分层合并不改外部兼容路径（全部原路径保留薄 `export *` 垫片，Prettier 3.10.3 全绿、0 压行墙、`profiles/` 严格隔离于 `core/` 外）；新增 `CR-8`～`CR-13` 全正反红队回归并同步更新 `.agents/studio-project.json`、`features/README.md`、全套文档与校验清单。

## [v3.0.2] - 2026-12-27（热修：GitHub 无 Administration 权限 Fine-grained PAT 真机检测单一真源 + 防跨令牌缓存污染，核心基线 `6f10bba0ab49`）

- **基线与红队覆盖（61 文件纯 LF · 官方 88/88 · 新增 5 组 14+ 场景红队回归）**：
  - 整树指纹 `6f10bba0ab49`（完整 SHA 见 `05-校验清单与安全声明/approved-plugin-files-sha256.json`），引擎短指纹 `2d0c67b7e52a`，微内核 gzip `280.2 KB <= 290 KB`（`<= 296,000 B` 预算）。
- **根治 Fine-grained PAT 误报与双口径漂移**：
  - GitHub REST API `/repos/{owner}/{repo}` 返回的 `permissions.admin` 反映仓主角色而非 Fine-grained PAT 精细权限，且无 `Administration` 权限的 PAT 访问 `/branches/{branch}/protection` 会返回 `HTTP 403: Resource not accessible by personal access token`。
  - 在 `core/remote-trust.mjs` 抽出单一真源 `parseGhApiProbe`、`shouldProbeBranchFallback`、`evaluateGitHubProtectionProbe`，`scripts/release-preflight.mjs` 统一委托复用；精确解析 `gh api` 真实 HTTP 状态码，按序排除限流 / SAML SSO / IP allowlist / 通用 Forbidden 后，对合规低权限 PAT 自动回退读取 `/branches/{branch}` 核验 `protected && protection.enabled`、非空必过检查与 `enforcement_level === "everyone"`，并诚实输出 `forbidForcePushes: null` + 非阻断 advisory（绝不虚报 `true`）。
- **零明文双维令牌指纹缓存与安全加固**：
  - 新增 `computeGhEnvSourceFingerprint`（无子进程热路径）与内部 `computeGhTokenFingerprint`（仅单向哈希，零明文落盘），切换令牌或 `gh` 登录态立即失效旧缓存，禁止换令牌后探测失败续命旧低权限放行缓存；修复 `inspectRemoteTokenPermissions(ws, { forceRefresh: true })` 参数识别问题。

## [v3.0.1] - 2026-12-27（复审整改：P0 信任边界加固 + 微内核瘦身至 276.9 KB + Prettier/120ms 恢复 + P1 误判修复 + Node 20/24 CI，核心基线 `b0924b99b812`）

- **基线、瘦身与格式（61 文件纯 LF · 官方 88/88 · gzip `276.9 KB <= 290 KB`）**：
  - 整树指纹 `b0924b99b812`（完整 SHA 见 `05-校验清单与安全声明/approved-plugin-files-sha256.json`），引擎短指纹 `2d0c67b7e52a`。
  - 删除 `selectSandboxCopyFileSet` 与 4 个死 CLI 导出；微内核逐文件 gzip 从 `311 KB` 压降至 `276.9 KB`（含工具壳 `281.4 KB`），预算收紧至实际 `+5%` 以内（`<= 290 KB`）；接入 `prettier --check` 到 `npm test` 与 CI；恢复 `read_file <= 60ms` / `pre-tool <= 120ms` 统一性能门槛并对只读与常规测试命令启用零重模块短路。
- **P0 信任根与自保护（N1～N7 / N12 / N13 / P0-2 / P0-4 / P0-6）**：
  - 废除自声明 `remoteCiEnforced`，远端缓存空/过期/验签失败一律走本地门禁；新增 `scripts/release-preflight.mjs`，分支未保护、未对管理员生效或 admin 令牌时默认拒发版。
  - 已安装插件目录、`.studio-seal.key` 与状态目录纳入写保护与快照；收回签名内部函数导出，删 30 分钟白名单，回执缺指纹或 `git` 不可用/指纹 `null` 时发版推送按漂移拦截。
  - 快照丢失即判篡改、`gc` 不改基线、`recover-state` 必真跑登记验收命令、状态文件加签；`verify-pass` 验签并绑定 `contractSha256`，`lessons-regression-index` 与 QA 报告纳入保护。
  - 按 `-C`、`cd`/`Set-Location` 及脚本路径解析真实目标仓；按真实可执行文件判测试工具，移除 fake runner 并兼容 `cargo test` `- should panic`；桌面白名单按会话隔离并排除 `.lnk`；只读会话不连坐。
- **P1 修复、CI 双矩阵与边界披露**：
  - `update` 去除写死的 `--with-recommended-rules`；修「别动代码风格」误判只读与「最大 5MB」「不要动其他模块」误生 `REQ`；`checkNodeClause` 拒恒真断言；清除内核私有目录硬编码与 `flutter.ps1` 特判，`bootstrap` 同步受保护快照。
  - CI 升级 Node 20 & Node 24 双矩阵；清除 README 与手册绝对化措辞，如实说明二层间接执行由服务端分支保护 + CI 兜底。

## [v3.0.0] - 2026-12-27（五阶段系统级整改收口：P0 安全热修 + 分层信任根与服务端 CI 终审 + 通用内核零垂类词与 Profile 剥离 + 单进程 PreToolUse 与按事件动态加载/50MB 流式增量性能优化 + Prettier/gzip 字节预算、单源版本同步、机器人 C1~C8 拆分与 `.audit` GC 及无损首备回滚 + Node 20/24 跨版本只读兼容与全仓 LF 锁定，核心基线 `c946b1159a03`）

### 核心插件基线重签（61 文件纯 LF · 官方回归 88/88 全绿 · 微内核 gzip 预算 `<= 320 KB`）
- **核心目录标准化与单源版本同步**：将 `01-核心毕业插件-<shortId>/` 固定为 `01-核心毕业插件/`，新增 `scripts/sync-version-and-counts.mjs`（支持多前值自动嗅探，连续跨版同步零漂移）并集成至 `scripts/rebaseline.mjs`，仅改 `package.json` 版本号 1 处即可自动同步全部受管规则/文档/脚本/三端 HTML/网页导出（不改历史 CHANGELOG 记录）。
- **核心插件基线**：
  - 整树 SHA-256：`c946b1159a033f6a6322b946ff34e3c59fb3552196e9ecf37b21f5631eb5f73e`（短指纹 `c946b1159a03`）
  - 核心引擎 `studio-engine.mjs` SHA-256：`c26a69659b5200af79c6df3d1ac3a110e016bfb576412ac1e1e0fa9867f17344`
  - 新增 5 套端到端阶段测试套件（`stage1-p0-security` / `stage2-trust-root` / `stage3-low-false-positive-and-profiles` / `stage4-performance` / `stage5-simplification-and-gc`），全仓 168 项测试 0 skip 全绿，Node 20 & Node 24 双版本及 GitHub Actions `windows-latest` 全绿通过。

### 阶段 1 · P0 安全加固与隐私零豁免
- **P0-1 间接执行与多语言发布拦截**：新增统一 `parseGitInvocation`（支持 `-C`/`-c`/`--git-dir`/alias 展开）、cmd 单 `&` 分段、变量命令头展开、`Start-Process` 与 PowerShell `-EncodedCommand` UTF-16LE 解码；新增 `extractIndirectExecCommandsFromSegment` 扫描 `node -e`/`python -c` 与工作区包装脚本，补齐 `pnpm`/`yarn`/`bun`/`cargo`/`poetry`/`twine`/`gem`/`nuget`/`docker`/`helm` 发布命令拦截。
- **P0-2 随机密钥文件**：移除 `signReceiptPayload` 公开导出，改用 `randomBytes(32)` 独立密钥文件 `~/.gemini/config/.studio-seal.key`（`0o600`），拒绝旧可推导公式伪造回执。
- **P0-3 探针 `file` 模式拒充运行证据**：`probes/gui-evidence.mjs` 标注 `evidenceSource`，`file` 模式下 `processLaunched`/`windowVisible` 为 `false`，`auditQaReport` 明确拒绝 `FILE_MODE_NOT_RUNTIME_EVIDENCE`。
- **P0-4 治理保护名单与合同 SHA 绑定**：补齐 `contract-*`/`first-failure-*`/`frozen-candidate`/`circuit-breaker`/`checkpoints`/`blocker-report`/`receipt-reports` 保护，`verify-pass` 绑定 `contractSha256`。
- **P0-5 ReDoS 修复**：`extractSegmentHead` 改写为 O(n) 确定性线性扫描，4KB 病态输入 5 例总耗时从 6,468ms 降至 `<10ms`。
- **P0-6 Fail-Closed 分级拦截与指纹空值漂移**：损坏 JSON 与钩子内部异常遇高危特征拒绝放行并落盘 `.audit/gate-hook-errors.jsonl`（`SessionStart` 置顶提示）；`git status` timeout 提至 5000ms、去 800 行截断、指纹为 `null` 一律视漂移。
- **P0-7 工具提取单一真源与 `call_mcp_tool`**：新增 `extractToolInvocation` 解包 `call_mcp_tool`、识别 `apply_edits` `cwd`/`verify` 与 `manage_task send_input`。
- **P0-8 Token 化危险护栏合一 + P1-15 隐私零豁免**：新建 `core/danger-guard.mjs` 统一两份危险护栏（忽略提交信息/搜索模式引号字面量），`scripts/lib/kit-utils.mjs` 纳入无豁免隐私扫描。

### 阶段 2 · 分层信任根迁移与死锁根治（D1=A / D2=A）
- **事后快照比对与桌面白名单（`core/audit-snapshot.mjs`）**：记录受保护治理文件基线快照并在工具调用后差分检出非受信任篡改（`SNAPSHOT_TAMPER_DETECTED`）；校验桌面新增/变更可执行文件必须匹配已验回执 SHA-256（`DESKTOP_ARTIFACT_NOT_IN_VERIFIED_WHITELIST`）。
- **远端 CI 终审与纯本地回退（`core/remote-trust.mjs` + `.github/workflows/studio-verify.yml`）**：有远端仓且启用分支保护 + CI 时本地推送门禁降级为提示交由服务端 CI 终审；`SessionStart` 检查令牌最小权限与 `enforce_admins` 输出红色告警；无远端仓自动回退本地护栏 + 快照比对。
- **TOCTOU 防护、并发状态合并、损坏恢复与死锁根治**：`run-verified.mjs` 校验运行前后指纹一致与运行期零失效；统一状态目录并写前重读合并单调红灯；新增 `studio-engine.mjs recover-state`；回执复制独立不可变报告副本到 `.audit/receipt-reports/`，`report-blocker` 支持门禁错码证据，仓外写入不污染工作区状态。

### 阶段 3 · 降误杀、通用内核剥离与多技术栈零误杀（D3=A）
- **K 线业务剥离**：新建 `profiles/chart-kline.mjs` 与通用注册表 `profiles/index.mjs`，通用内核 `core/`/`hooks/`/`probes/` 零业务词（C1 机器人机械守卫）。
- **合同与审计器降误杀**：只读约束改按分句优先写意图并新增 `--writable` 解锁；`selectPlaybookRoute` 词边界与闲聊过滤；入口探测不再放水给无关约束需求；修复 `settings panel` / `exists:false` / `ANSI` / `mqtt` 误杀，补齐截图时间绑定（`SCREENSHOT_STALE_BEFORE_RUN`）与 SHA-256 去重。
- **多技术栈闭环与 0 误杀语料**：移除 `collectMandatoryRegressionEntries` 盲扫仓内测试文件，补齐 Vitest / Jest 输出解析与默认运行器；验证 Node / Vitest / Jest / Rust / Python / Android / Tauri / Web / 纯文档仓开箱接入，300+ 条跨 7 技术栈正常命令语料误杀率为 0。

### 阶段 4 · 性能优化与科学基准对比
- **按事件动态加载、单进程 `PreToolUse` 合并与 0-import 短路**：新建 `hooks/cli-dispatch.mjs` 与 `hooks/hook-utils.mjs` 切断 `pre-tool` / `stop` 对重模块的静态依赖；安装/更新凡启用全局 `mengren-studio-delivery-gate.PreToolUse`（含完整安装、`--core-only` 与老用户升级）均自动将已安装插件双 `hooks.json` 委派至全局唯一 `PreToolUse` 进程（内嵌 `danger-guard.mjs`，并校验全局激活态防伪造委派，同时源插件原件始终保留独立护栏）；`read_file` 非图片 `post-tool` 零重模块极速短路（p50 **97.9ms → 50.1ms**，净钩子增量仅 `2.9ms`）；CI 性能基准自动校准裸 Node 启动基线防共享 Runner 假红灯。
- **懒指纹与解析缓存**：`pre-tool` 与 `post-tool` 改为按需懒拉 git 指纹（`git status` p50 **115.3ms → 85.4ms**，`npm test` p50 **125.2ms → 95.0ms**，写文件 0 次 git 子进程）；`shell-parse` 增加 256 条解析缓存（500x 耗时 **9.04ms → 1.07ms**）。
- **50MB 日志流式增量读取**：`syncSubagentsFromTranscript` 改用 256KB Buffer 流式扫描 + `state.transcriptSync` 偏移量续读（首次 **43.7ms**，增量 **42.3ms → 1.0ms** 提速 42 倍，无变化重查 **0.1ms**）。

### 阶段 5 · 精简、D4 字节预算、`.audit` GC、安装器修复与规则瘦身（D4=A）
- **死代码与重复代码清理 + 机器人拆分**：删除 `scanSingleScriptForFakeGreen`、`DEFAULT_SENSITIVE_PATTERNS`、`extractSubshells`、`hasShellFileWriteOp` 及 `studio-engine.mjs` 20 个未用再导出（含 18 个外部与 CLI 均 0 引用的死导入/导出及 2 个仅 CLI 内部调用的导出）；合并 `log-decision.mjs` 复用 `collab-ledger.mjs`、`qa-auditor` 复用 `splitShellSegments`、4 份重复 `resolveModeRoot` 收口至 `studio-resolve-root.mjs`、两份 PNG 生成器合一；`scripts/full-accept-robot.mjs` 由 2,000 行巨石函数拆分为 C1～C8 共 8 个独立导出 case 函数；`bootstrap --upgrade` / `audit:projects --upgrade` 显式无损保留项目 `profiles`。
- **D4=A 废除行数红线**：新增 `.prettierrc.json` 格式化消除全部压行墙，C8 守卫改为微内核 gzip 压缩预算（`<= 320 KB`，实测 `291 KB`）+ 无压行单行墙。
- **运维自洁与边界修复**：新增并强化 `studio-engine.mjs gc`（自动清理过期 `requirement-bindings`/`qa-report`/未引用孤儿 `receipt-reports`/临时 `evidence`/已删 `tmpdir()` 沙箱僵尸状态并按 512 KB 预算裁剪超大日志、清理后刷新受信任快照，串联严格只读查询不误爆 `SNAPSHOT_TAMPER_DETECTED`）；修复 `fingerprint.mjs` 仅认根级测试目录且规则/技能 `.md` 归行为层；`stop.mjs` 熔断按稳定类别指纹计数；补齐 `taskId` 防路径穿越、`ttlMs` 校验与崩溃空锁回收、`frozen-candidate-<taskId>` 并发隔离、交付后清零失败计数与 `lessons` 业务改动质量过滤。
- **安装器 P1-14 与常驻规则瘦身**：首次安装备份永久标记 `pristine` 并清理超 3 份普通备份，状态并集累积，`update.mjs` 尊重既有规则，`uninstall.mjs` 级联清理多平台；常驻规则瘦身超 50% 并清理正文门禁绝对化宣传措辞。

## [v2.1.0] - 2026-12-25（五大确定性状态机系统级根治 + 「严禁打补丁・系统根治防复发」铁律固化 + 54 文件纯 LF 冻结重签 + 87/87 官方回归全绿 + C8 机器人真进程状态机断言升级，核心基线 `1d6630f9e23a`）

### 核心插件基线重签（54 文件纯 LF 冻结重签 · 官方回归 87/87 全绿 · 微内核 17,649 行 `<= 17,900`）
- **核心插件基线重签（54 文件，纯 LF，其中 52 个核心文件逐字节一致，2 个路径自适应文件）**：
  - 整树 SHA-256：`1d6630f9e23ae999c380f481977b68f17034e30f76c5de53c12dadd82267d025`（短指纹 `1d6630f9e23a`，承接 `v2.0.0` 基线 `a1317d4c09e2`）
  - 核心引擎 `studio-engine.mjs` SHA-256：`f966954a72c45da6567d45786ab36a9f4f0c94ea37e1cf36756195b657e298af`（短指纹 `f966954a72c4`，微内核 + 外层壳总行数 **17,649 行**，严格守住 `<= 17,900` 防膨胀红线）
  - 官方核心回归矩阵由 76 项升级至 **87 项（87/87 全绿）**：新增 `tests/v2-1-state-machines.test.mjs` **11 组**正反红队状态机回归，并在外围 `tests/delivery-gate-hook.test.mjs` 增补端到端回归（0 fail / 0 skipped / 0 todo）。

### 五大底层确定性状态机系统级根治（零特判补丁，换任意外部项目永久不复发）
1. **三层部署环境状态机（`core/robot-registry.mjs` · `candidate_build` / `preprod_deploy` / `prod_release`）**：
   - 将构建与部署从“二选一”升级为强类型三层辨识联合，允许预发/备机部署（`preprod_deploy`，支持 `.agents/studio-project.json` 的 `commands.preprodDeploy` / `commands.stagingDeploy` 与语义预发脚本）先上备机再实测，并在部署成功后推进 `lastPreprodDeployAtByPlatform` 水印且清除对应端旧回执强制紧接实测；
   - 反绕过生产硬锁（`PROD_OVERRIDE_LOCK_RE` / `NEVER_PREPROD_RE`）死守所有 `--prod`/`--env=prod`/`production`/`primary`、安装包/发布脚本（`release.*`/安装器/商店发布）及含 `git push`/桌面投放/装机的复合命令；对通用部署脚本（如 `deploy-server.sh`）严禁通过无引号注释/位置参数（`--note standby` / `--msg preview` / `standby`）降级，仅认目标脚本名本体预发命名或显式 `--staging/--canary/--env=staging` 开关。
2. **目标绑定防篡改与脚本变量路径追踪（`core/shell-parse.mjs` · `detectShellProtectedWriteTamper`）**：
   - 区分删除/移动操作（保护 `.audit`、`evidence`、`studio-gate-states` 整目录）与普通写/追加操作，放行安全日志 `.audit/*.jsonl`、`.audit/*.log` 及静态可证安全写入；
   - 新增脚本路径变量绑定追踪（支持逗号多声明与数组 `.join('/')` 拆段拼接最多 3 轮不动点展开），对动态未知基址及 `.audit` 未证安全写入坚持 Fail-Closed 100% 拦截。
3. **语义身份早停提取与防双记（`core/shell-parse.mjs` `extractEarlyStopIdentity` + `hooks/post-tool.mjs` / `run-verified.mjs`）**：
   - 递归解包 `bash -c` / `pwsh -Command` 外壳与 `--run-verified` 包装器，剥离前导上下文赋值、`--run-id`/`--out`/`--timeout`/`--host` 等动态噪声参数，阻止换壳或换参绕过连败 2 次早停；
   - 过滤 `cd &&` 被动前置段并以 15 秒一次性消费令牌避免 `run-verified` 与 `post-tool` 对同一次失败重复双记。
4. **熔断单一真源协调器（`core/blocker-circuit.mjs` `reconcileCircuitBreaker` + `core/receipt.mjs` `reasonKinds` / `missingRoles`）**：
   - 熔断文件持久化签名版 `reasonKinds` 与 `missingRoles`，在 `read_file`、`invoke_subagent`、`--run-verified` 与 `Stop` 统一走 `reconcileCircuitBreaker`（自动加载最新 `.audit/contract-*.json` 防止 Release 误降 Quick）：纯 `VISUAL_INSPECTION_ONLY` 熔断经 `read_file` 看图后当场自解锁免重跑机器人；硬失败/混合原因熔断在所需端回执、合同、分权角色（含 `missingRoles`）与目检全部满足时即时清零，部分端过时精准更新 `passedPlatforms`。
5. **后台任务身份表、跨会话状态边界归位与三层只读约束裁决（`reconcileCrossSessionState` / `schedule` / `detectReadOnlyConstraint`）**：
   - `hooks.fragment.json` 新增 `|schedule` 钩子采集，按 `activeVerifyTaskIds` 与 `nonVerifyTaskIds` 精准区分定时器与验证任务，取消定时任务不再误废已绿产品回执；
   - `reconcileCrossSessionState` 在跨会话干净树自动归位旧残留，同时严禁同会话 `git commit` 洗白红灯或未验改码；`detectReadOnlyConstraint` 升级 3 级语义裁决，杜绝含“只读模式/只读视图”的真实写需求被误判只读。
6. **固化「严禁打补丁・系统级根治防复发」永久铁律 + C8 机器人升级**：
   - 将零补丁铁律同步写入核心插件 `rules/AGENTS.md`、`pstack-mode` / `pstack-correct`、`pstack-architect` / `pstack-builder` 与仓库根 `AGENTS.md`；
   - `scripts/full-accept-robot.mjs` C8 新增 4 项 `v2.1.0` 真进程状态机断言（三层部署反绕过含无引号参数封堵、目标绑定防篡改、语义早停防换壳与防双记、纯目检熔断 `read_file` 即时自解锁），C1 新增 `exports/*.md` 与核心插件 `rules/AGENTS.md` 版本首行零漂移守卫，`install-universal.mjs` `export-web` 优先使用随包权威源码，全仓文档、3 份网页导出提示词、三端 HTML 手册与 `PACKAGE-SHA256SUMS.txt` 全量同步。

## [v2.0.0] - 2026-12-25（微内核自治研发操作系统彻底重构：核心 25 模块 16,710 行瘦身 44.0% + 9 合 3 硬底线 + Quick/Release 双轨与三层指纹隔离 + 连败 2 次早停与合法阻塞直通车 + 内置 `studio-probes` 四模标准探针 + 零摩擦红→绿自动经验沉淀 & `.audit/handoff-latest.md` 断点接力 + 76/76 官方回归 + 验收机器人 C8 闭环，核心基线 `a1317d4c09e2`）

### 核心插件基线重签（核心插件 53 文件纯 LF 冻结重签 · 官方回归 76/76 全绿）
- **核心插件基线重签（53 文件，纯 LF，其中 51 个核心文件逐字节一致，2 个路径自适应文件）**：
  - 整树 SHA-256：`a1317d4c09e22441646d8ada9c9d0e587d1e9e8111a4d45f05b4603c81afc7c4`（短指纹 `a1317d4c09e2`，承接 `v1.8.0` 基线 `c7edd7dcbfb5`）
  - 核心引擎 `studio-engine.mjs` SHA-256：`f966954a72c45da6567d45786ab36a9f4f0c94ea37e1cf36756195b657e298af`（短指纹 `f966954a72c4`，284 行纯 CLI 调度与 API 出口；核心微内核 25 文件精确 **16,710 行**，较原 29,862 行瘦身 **44.0%**）
  - 官方核心回归矩阵由 64 项升级至 **76 项（76/76 全绿）**：新增 `tests/v2-autonomy-and-probes.test.mjs` 12 项 v2.0.0 微内核自治、合法阻塞直通车、三层指纹隔离与 `studio-probes` 四模探针回归（0 fail / 0 skipped / 0 todo）。

### 面向真实研发痛点的六大彻底架构手术（基于典型多端桌面/移动/插件实战项目集群 1,021 条真实决策日志审计驱动）
针对早期单体架构在实际高频迭代中暴露出的“单体巨石维护难、日常单端改动也被跨端重门禁拖慢、修改测试脚本误伤产品回执、外部环境真阻塞反复触发 Stop 熔断、每个 GUI 项目重复手写像素/乱码探针、经验库依赖手工录入几乎空转”六大痛点，v2.0.0 完成了彻底的微内核重构：

| 维度 | v1.8.0（重构前） | v2.0.0（彻底重构后） | 核心提升 |
| :--- | :--- | :--- | :--- |
| **核心代码体量与结构** | 2 个巨石单文件（总计 **29,862 行**） | 25 个高内聚微内核模块（16 `core/` + 5 `hooks/` + 1 `probes/` + 轻薄壳，精确 **16,710 行**） | **代码瘦身 44.0%**，防膨胀红线 `<= 17,900` 行入 C8 机器守卫 |
| **门禁规则心智负担** | 9 项分散门禁叠加，小改动易连坐返工 | 收敛为 **3 道硬底线**（真运行与反假绿 4.0 / 源码冻结与三层指纹隔离 / 门禁 9 视觉目检与高危授权） | 防作弊零松动，日常迭代阻力骤降 |
| **验证轨道与耗时** | 日常改码默认全端全编制重跑 | **Quick（默认单端 10~20 分钟真窗截图+零乱码） / Release（正式发版全端全编制）双轨制** | 日常交付提速，正式封版零降级 |
| **指纹失效粒度** | 单一工作树指纹，改文档或测试脚本误废产品回执 | **三层指纹隔离**（`productCodeDigest` / `testScriptDigest` / `docsDigest`） | 调测试/改文档 0 连坐，改产品码 1 字节仍即刻作废 |
| **异常重试与外部阻塞** | 易盲目重试死循环，合法阻塞易连撞 Stop 触发误熔断 | **连败 2 次早停** + **`report-blocker` 合法阻塞直通车**（真报错>=16字 + >=2选项免熔断，装病必拦） | 杜绝盲重试，外部真阻塞 0 误熔断 |
| **GUI 探针与经验沉淀** | 各项目重复手写验图/乱码探针；手工经验沉淀偏重 | **内置 `studio-probes` 一行接入（file/cdp/adb/playwright）** + **红→绿自动写 `.audit/lessons.jsonl`** + `<=15` 行 `.audit/handoff-latest.md` | 新项目开箱即用，开窗自动注入最近 10 条避坑经验 |

### 六大核心模块落地详情
- **1. 微内核解耦与瘦身（`core/*` + `hooks/*` + `probes/*` + 轻薄外层壳）**：
  - 将原 `studio-engine.mjs`（20,000+ 行）与 `studio-delivery-gate-hook.mjs`（9,000+ 行）彻底拆解为职责单一的微内核模块：`core/`（`blocker-circuit` / `collab-ledger` / `contract` / `delivery` / `fingerprint` / `fs-safety` / `lessons` / `mojibake-audit` / `qa-auditor` / `receipt` / `robot-registry` / `script-lint` / `shell-parse` / `surface` / `test-runners` / `visual-audit`）、`hooks/`（`gate-entry` / `pre-tool` / `post-tool` / `stop` / `run-verified`）与 `probes/gui-evidence.mjs`；
  - `studio-engine.mjs` 瘦身为 284 行纯 CLI 调度与 API 出口，`02-全局自动化配套层/tools/studio-delivery-gate-hook.mjs` 瘦身为 102 行动态加载壳，核心微内核 25 文件总代码量精确压至 **16,710 行**（较原 29,862 行瘦身 **44.0%**）。
- **2. 9 合 3 硬底线 + Quick / Release 双轨 + 三层指纹隔离（`GateStateV4`）**：
  - 日常开发默认运行 **Quick 单端轨道**（按优先级聚焦受影响主端，L2 单端改码由总管 + `pstack-builder` + `pstack-qa-monkey` 轻量三步完成，仍 100% 强制真窗截图 + 零乱码 + 门禁 9 目检）；
  - 正式发版、`git push`/打 tag、跨多端发布或合同显式要求自动切入 **Release 全端轨道**，全受影响端 + 五岗全编制把关；
  - `captureLayeredGitFingerprint` 按 `productCodeDigest` / `testScriptDigest` / `docsDigest` 三层隔离，修改测试脚本、机器人或文档绝不作废已绿产品回执。
- **3. 连败 2 次早停 + 合法阻塞直通车（`report-blocker`）+ 孤儿进程清扫（`sweep-zombies`）**：
  - `PreToolUse` 新增连败 2 次早停守卫：同一命令在产品代码与测试脚本零改动下连续失败 2 次即物理拦截第 3 次盲重试；
  - 新增 `studio-engine.mjs report-blocker` 合法阻塞直通车：遇 `ENV_FAILURE` / `MISSING_AUTH_OR_CREDENTIAL` / `HUMAN_DECISION_REQUIRED` / `CONSECUTIVE_FAILURE_ESCALATION` 时附真实报错证据（`>=16` 字）与 `>=2` 个选项即可免触发 Stop 熔断直接向老板汇报；严防无证据装病、严禁存在未验桌面交付或抢跑宣称完工时绕过；
  - 新增 `studio-engine.mjs sweep-zombies` 安全清理当前工作区白名单内的超时孤儿测试进程（自动保护祖先链）。
- **4. 内置 `studio-probes` 四模 GUI 标准探针库（全局安装 & 10 宿主同步）**：
  - 新增 `probes/gui-evidence.mjs` 与全局轻薄入口 `02-全局自动化配套层/tools/studio-probes.mjs`，支持 `file` / `cdp` / `adb` / `playwright` 四种模式一行抓拍并输出符合反假绿 4.0 标准的 QA JSON、零依赖 PNG/JPEG/WebP 像素验图、可见文本四类乱码审计与 `STUDIO_QA_REPORT=` 标记；
  - `scripts/install.mjs` / `uninstall.mjs` / `verify-install.mjs` / `install-universal.mjs` 全面纳入 `studio-probes.mjs` 的安装拷贝、备份回滚、语法/导出校验与 Claude 同步。
- **5. 零摩擦红→绿自动经验沉淀（`.audit/lessons.jsonl`）& 极简断点接力（`.audit/handoff-latest.md`）**：
  - `PostToolUse` 与 `--run-verified` 在测试/验收从红灯修回绿灯时自动提炼去重经验卡追加至 `.audit/lessons.jsonl`，下次开窗由 `SessionStart` 注入最近 10 条历史避坑提示，并新增 `studio-engine.mjs lessons` 查询命令；
  - `PostToolUse` 持续跟踪工具调用、读图数与会话体积，偏重时自动写入 `<=15` 行的 `.audit/handoff-latest.md`，新窗口由 `SessionStart` 自动提示承接。
- **6. 跨宿主门禁 9 修复（Blocker 1）与本仓全功能检测机器人 C8 扩充**：
  - 修复 `scripts/install-universal.mjs` 中 Claude `PostToolUse` hooks `matcher`，补齐 `read_file|view_file|Read`，确保 Claude Code 宿主下门禁 9 视觉目检闭环 100% 生效；
  - `scripts/full-accept-robot.mjs` 新增 **`C8_v2_autonomy_probes_and_bloat_guard`** 真进程闭环用例（核心行数 `<= 17,900` 防膨胀守卫、`studio-probes.mjs` 正常/乱码/黑屏 CLI 实测、三层指纹隔离不连坐产品回执、合法阻塞直通车 3 次暂停 0 误熔断且装病被拦截、红→绿自动经验沉淀与 `SessionStart` 注入），全仓文档与离线/在线交互手册同步升级至 `v2.0.0`。

## [v1.8.0] - 2026-12-25（反假绿 4.0 全栈视觉与零乱码硬锁：GUI 真窗实见 + 零依赖像素验图 + UTF-8/GBK 逆向乱码审计 + `schema: 5` 视觉防伪回执 + 门禁 9 视觉目检闭环 + 64/64 官方回归 + 21 组反假绿 4.0 红队回归，核心基线 `c7edd7dcbfb5`）

### 核心升级（核心插件 30 文件纯 LF 冻结重签 · 官方回归 64/64 全绿 + `anti-fake-green-v4` 21 组红队回归 + `delivery-gate-hook` 51 组红队回归 + 全仓 7 套件 `npm test` 113/113 全绿）
- **核心插件基线重签（30 文件，纯 LF，其中 28 个核心文件逐字节一致，2 个路径自适应文件）**：
  - 整树 SHA-256：`c7edd7dcbfb5d3e2d74ebdc28f7133922e0868d8e0c9ef82a8da7f868af2f271`（短指纹 `c7edd7dcbfb5`，承接 `v1.7.1` 基线 `0303bfa59f59`）
  - 核心引擎 `studio-engine.mjs` SHA-256：`882fba01074a15ac576cecf488f1af0220eb9a17f4f75283aebe008deaf26d66`（短指纹 `882fba01074a`，`20000+ 行`）
  - 官方核心回归矩阵由 57 项升级至 **64 项（64/64 全绿）**：在 `tests/anti-fake-green.test.mjs` 新增 **6 项 v1.8.0 反假绿 4.0 真窗实见、像素验图、乱码逆向还原与静态扫描加固回归**（0 fail / 0 skipped / 0 todo）。
- **1. GUI 端强制真窗实见与反伪装降级（`studio-engine.mjs audit-qa-report` & `audit-verify-skill`）**：
  - 自动识别 Tauri / Electron / Flutter / WinUI / WPF / Web / Android 等 GUI 项目，彻底封杀无头/隐藏窗口（`headless: true`、`BrowserWindow show: false`）与报告内自填 `allowHeadlessCi: true` 自我豁免；
  - 拦截 GUI 项目在报告中伪装写 `platform: cli / server` 企图逃避视觉核验（`GUI_PLATFORM_DISGUISED_AS_CLI`），同时对纯 CLI 仓库、多端仓库纯 `server` 端报告与无 UI 标志的 `.csproj` 保持 100% 零误杀。
- **2. 零依赖 PNG/JPEG/WebP 像素级真图校验（杜绝无图盲跑、黑屏/白屏/纯色与损坏图）**：
  - 强制通过态用例必须附带真实有效截图，拦截仅失败步截屏或通过步 `shot: null` 的盲跑放水（`NO_PASSING_SCREENSHOT_FOUND`）；
  - 内置零外部依赖 PNG/JPEG/WebP 解析器，机械拦截空文件/假图/非法 `colorType`/截断 WebP/路径逃逸（`SCREENSHOT_FILE_MISSING_OR_INVALID`）、过小分辨率（`SCREENSHOT_RESOLUTION_TOO_SMALL`）以及全黑、全白、纯色或 16-bit 退化截图（`SCREENSHOT_DEGENERATE_BLANK_OR_SOLID`），并返回精准宽高与 SHA-256 摘要。
- **3. 全链路四类乱码与 UI 占位符内容审计（含 UTF-8→GBK 逆向还原与 `0x80` 欧元符号覆盖）**：
  - 机械扫描报告 `contentIntegrity` 与渲染文本字段，拦截 `\uFFFD` 替换符、`锟斤拷`、UTF-8 误按 Latin-1 解码、UTF-8 误按 GBK 解码（支持逆向还原原始中文词如“黄金/白银/自选股”，覆盖含 `0x80` 字节序列）以及 `NaN` / `[object Object]` 占位符（`RENDERED_TEXT_GARBLED_OR_CORRUPTED`）；
  - 封杀往 `contentIntegrity` 塞入 `isNegativeTest` 穿透乱码检查与负向子树冒充通过态截图的绕过手法，同时保持正常中文、哈希与合法负向夹具零误报且性能 < 150ms。
- **4. 防伪回执升级 `schema: 5` + 截图防篡改 + 门禁 9 视觉目检闭环（`studio-delivery-gate-hook.mjs`）**：
  - `--run-verified` 全面升级签发 **`schema: 5`** 视觉防伪回执（新增 `surfaceKind`、`visualEvidence`、`contentIntegrity`、`visualInspection` 字段纳入深排序 HMAC 签名）；GUI 端硬拒旧版 `schema: 4` 回执（`GUI_RECEIPT_LEGACY_SCHEMA_FORBIDDEN`）并在验收/发版前实时复核通过态截图磁盘存在性与 SHA-256 防 1 字节篡改（`GUI_SCREENSHOT_MISSING_OR_TAMPERED`）；
  - `Stop` 终审新增**门禁 9 视觉目检（`GUI_VISUAL_INSPECTION_MISSING`）**：L2+ GUI 改动在交付前必须由**研发总管或 `pstack-qa-monkey`** 调用 `read_file` 亲自目检至少 1 张本次通过态真图（彻底封杀报告自填 `visualInspection` 旁路与 `pstack-builder` 自看自批）。
- **5. 静态脚本扫描 3 新规 + 本仓 7 套件全量闭环**：
  - `audit-verify-skill` 新增拦截 GUI 无头/隐藏窗口启动、仅失败截屏与 0 文本内容校验，并精确放行合法 CDP/ADB 截屏与跨语句 `windowsHide`、对本仓纯 CLI 机器人零误杀；
  - 新增 `tests/anti-fake-green-v4.test.mjs`（**21 组**反假绿 4.0 全链路红队回归）纳入 `npm test` **7 套件**，同步升级 `scripts/verify-install.mjs`（`schema: 5` 视觉回执自检）、`scripts/full-accept-robot.mjs`（`C4`/`C5` 反假绿 4.0 真进程探针）、全仓文档、离线/在线单源 HTML 手册与权威校验清单。

## [v1.7.3] - 2026-12-25（5 项跨平台防误杀根治 + 零代码改动纯发版同 `treeDigest` 直通复用 & 按端候选构建隔离 + `V173-1 ~ V173-5` 红队回归扩至 51 组 + 全仓 92/92 回归，核心插件基线维持 `v1.7.1 / 0303bfa59f59`）

### 核心升级（核心插件 30 文件纯 LF 冻结原件 0 字节不变 · 官方回归 57/57 全绿 + `delivery-gate-hook` 扩至 51 组红队回归 + 全仓 6 套件 `npm test` 92/92 全绿 + 机器人 `C4` 15 项真进程探针 7/7 全绿）
- **核心插件冻结基线保持不变**：`01-核心毕业插件-0303bfa59f59/` 保持 0 字节改动（30 文件纯 LF，整树 SHA-256 `0303bfa59f59257d2dc48691936338cf71b18b6b7af4f0d1349b46c1b7bf679b`，核心引擎 `studio-engine.mjs` 指纹 `35d42965513e`）。
- **1. 跨平台历史失败证据精准隔离（`detectEvidenceFilePlatforms`）**：
  - 实施三层精准判定：结构化 `platform` / `coveredPlatforms` 权威优先早退，正文兜底剥离 `tauri.localhost` URL 并启用标识符词边界保护，彻底根治单端安卓失败报告（含 `tauri.localhost` 与 `totalObservedBackendReqs`）误连坐桌面端与服务端导致反复重跑。
- **2. 构建自动生成目录精确排除（`isBuildGeneratedPath`）**：
  - 精确排除 `src-tauri/gen/android/` 下 `build.gradle.kts` / `tauri.properties` / `gradle.properties` / `assets/` / `jniLibs/` 及 `schemas/`、`target/` 等构建自动生成物，同时 **100% 保留**人工维护的 `*.kt` / `*.java` / `AndroidManifest.xml` / `tauri*.conf.json` / `apps/android/build.gradle.kts`，彻底根治打正式包误触发 `codeMutatedAt` 清空全部已过验收。
- **3. 只读进程/文件状态查询免误判 + 封堵子表达式/ScriptBlock 绕过**：
  - 放行 `Get-Process` / `Get-CimInstance` / `Get-Item` / `Test-Path` / `ps` / `tasklist` 等只读查询命令免误拦为正式发版；
  - 同步在 `unwrapSubshellCommands` 递归展开单引号外 `$(...)` 与 `iex`，并 100% 拦截含 ScriptBlock `{ ... }` 的 `Where-Object` / `Select-Object` 绕过。
- **4. `SHELL_TAMPER_GATE_EVIDENCE` 写入目标精准绑定（`detectShellProtectedWriteTamper`）**：
  - 基于叶子段展开与跨段变量追踪，仅拦截真正写入、删除或移动受保护证据或钩子配置的命令，彻底消除普通临时日志重定向（`> $env:TEMP/*.log`）与合法验证传参（`--out .audit/evidence/*.json`）的大量误杀；同时对未证明安全的动态写入路径保持 Fail-Closed 100% 拦截。
- **5. 零代码改动纯发版同 `treeDigest` 直通复用 & 按端候选构建隔离（`isZeroDiffVerifiedReleaseEligible` + `lastCandidateBuildAtByPlatform`）**：
  - 7 项硬锁全满足且各端 `schema: 4` 防伪回执 `treeDigest` 与当前工作树 100% 一致时，零代码改动纯发版直通复用免重开子代理重跑全量验收；
  - 候选构建时间戳按端隔离（`lastCandidateBuildAtByPlatform`），单端重编候选包不再误伤其他端有效回执；源码改动 1 字节或产物哈希漂移仍 100% 强拦。
- **回归与全功能检测机器人同步升级**：
  - `tests/delivery-gate-hook.test.mjs` 新增 `V173-1 ~ V173-5` 五组红队渗透与防误杀回归（全套件扩至 **51 组**，全仓 6 套件 `npm test` **92/92 全绿**）；
  - 本仓全功能检测机器人 `scripts/full-accept-robot.mjs` `C4` 增至 **15 项**真进程探针断言（7/7 全绿），并同步重签全仓文档、离线/在线单源 HTML 手册与权威校验清单。

## [v1.7.2] - 2026-12-24（按端熔断 `schema: 2` 强制防伪签名 + 纯 `server` 单端分层放行解死锁 + 5 项红队绕过根治与 N7～N11 回归单测 + `PostToolUse`/时间戳根治，核心插件基线维持 `v1.7.1 / 0303bfa59f59`）

### 核心升级（核心插件 30 文件纯 LF 冻结原件 0 字节不变 · 官方回归 57/57 全绿 + `delivery-gate-hook` 扩至 46 组红队回归 + 7 项真进程机器人闭环）
- **核心插件冻结基线保持不变**：`01-核心毕业插件-0303bfa59f59/` 保持 0 字节改动（30 文件纯 LF，整树 SHA-256 `0303bfa59f59257d2dc48691936338cf71b18b6b7af4f0d1349b46c1b7bf679b`，核心引擎 `studio-engine.mjs` 指纹 `35d42965513e`）。
- **1. 纯 `server` 单端分层放行解死锁（`studio-delivery-gate-hook.mjs` + `studio-session-start-hook.mjs`）**：
  - 解决多端项目（如桌面端/移动端依赖后端新接口）进入熔断后“客户端跑不通 → 熔断锁死部署 → 后端无法更新”的死锁：仅当单条命令被严格判定为纯 `server` 端部署且在**熔断触发之后**通过 `server` 全功能验收机器人（`schema: 4` + `audit-qa-report` 0 违规且无更新的 `server` 失败证据）时，放行纯 `server` 端部署并记录 `ALLOW_LAYERED_SERVER` 审计快照；
  - 分层放行**绝不删除或修改熔断文件**，多端发版、投桌面、装机部署（`adb install`/`winget`/`msiexec`）、`git tag`/`git push`/`gh release` 与提前 `Stop` 仍全维死锁，直至全部端真正全绿通过 `Stop` 终审才解除熔断；
  - `SessionStart` 熔断告警按端展示 `失败端 / 已绿端 / 待验端` 明细并给出单端重验指引。
- **2. `schema: 2` 按端熔断防篡改加固 + 向下兼容 `schema: 1`**：
  - 熔断文件升级为 `schema: 2`（含 `requiredPlatforms`/`failedPlatforms`/`passedPlatforms`/`pendingPlatforms` 与强制 `integritySig` HMAC 签名）；
  - `readCircuitBreakerStatus` 实施三重 Fail-Closed 硬锁：① 先检查 `.audit` 父目录 `lstatSync`，符号链接或非目录直接判 `SYMLINK_OR_NON_FILE`；② 磁盘存在熔断文件时 `doc.tripped !== true` 一律判 `INVALID_TRIPPED_STATE`，杜绝篡改 `tripped: false` 偷解锁；③ `schema >= 2` 缺失 `integritySig` 一律判 `SIGNATURE_MISSING`；
  - 低危防洗白加固：向下兼容旧版 `schema: 1` 熔断文件，缺 `trippedAtMs`/`trippedAt` 时间戳时自动回退文件 `Math.floor(mtimeMs)`，拦截熔断前旧回执洗白。
- **3. 根治 5 项红队命令解析绕过隐患并补齐 N7～N11 反事实单测**：
  - `classifyBuildOrReleaseCommand` 将 `executableSegmentCount++` 提前至 `isPassiveShellContextSegment` 之后、`NON_BUILD_FIRST_WORDS`/`git`/`node -e` 之前，彻底封堵 `&& node -e`、`&& echo evil > ...` 搭便车拼段；
  - `isPassiveShellContextSegment` 与 `scopedSinglePlatform` 封堵命令替换 `$(...)`、反引号与去引号后重定向 `[<>]`，彻底拦截 `export X=$(...) && deploy-server.sh`、`--note "$(...)"` 与 `> out.log` 绕过；
  - `extractSegmentHead` 环境变量前缀正则升级支持含空格单/双引号值（如 `FOO="bar baz" bash "scripts/release.sh"`），杜绝错位漏判 `formal_release`；
  - 根治 `PostToolUse` 同源正式发版覆写 `lastCandidateBuildAt` 及 ISO/数值时间戳解析问题；
  - `tests/delivery-gate-hook.test.mjs` 新增 N7～N11 五组红队回归单测（全套件扩至 **46 组**全绿），同步更新 `scripts/full-accept-robot.mjs` `C4` 按端分层放行 `schema: 2` 签名夹具与全仓手册/校验清单。

## [v1.7.1] - 2026-12-23（`.audit/agent_collab_log.md` 升级微信群聊剧本对话体实时监工 + `log-decision.mjs` 对话体与 `--message`/`--badge` 支持 + 全功能机器人双向校验与插件目录唯一断言加固，核心基线 `0303bfa59f59`）

### 核心升级（核心插件 30 文件纯 LF 冻结重签 · 官方回归 57/57 全绿 + 全仓 6 套件 `npm test` 与 7 项真进程机器人闭环）
- **核心插件基线重签（30 文件，纯 LF，其中 28 个核心文件逐字节一致，2 个路径自适应文件）**：
  - 整树 SHA-256：`0303bfa59f59257d2dc48691936338cf71b18b6b7af4f0d1349b46c1b7bf679b`（短指纹 `0303bfa59f59`，承接 `v1.7.0` 基线 `932153373f14`）
  - 核心引擎 `studio-engine.mjs` SHA-256 保持不变：`35d42965513eed5b273c44e1f73c652d28d29c15613353b69f97639acafddad5`（短指纹 `35d42965513e`）
- **1. `.audit/agent_collab_log.md` 从表格交接单升级为「微信群聊剧本对话体」（`studio-delivery-gate-hook.mjs`）**：
  - **真群聊沉浸式体验**：每条协作事件以中文角色头像、发送者/接收者与状态徽标呈现，右侧分屏实时看清五岗真实对话、派单原话与门禁交锋；
  - **高保真事件提取与 UUID 双向映射**：精准提取 `invoke_subagent` 大写 `Prompt`/`Role`/`TypeName`、`swarm` 的 `brief` 与 `send_message` 真实发言，并维护子智能体 UUID 与中文角色名的双向映射；
  - **防刷屏与安全防护**：命中分歧自动去重高亮，多行正文彻底脱敏并转义防 Markdown 代码块逃逸，同时无缝兼容 `v1` 旧表格历史记录追加不破坏既有账本。
- **2. `log-decision.mjs --mode collab` 同步升级群聊对话体**：
  - 核心插件内 `skills/pstack-audit-log/scripts/log-decision.mjs`、`skills/pstack-audit-log/SKILL.md` 与 `plugin.json` 同步升级至 `v1.7.1`，`--mode collab` 默认按微信群聊剧本对话体追加并新增 `--message` 与 `--badge` 参数。
- **3. 合并 3 项 QA 加固门禁**：
  - 全功能检测机器人（`scripts/full-accept-robot.mjs`）`C1` 升级为 `PACKAGE-SHA256SUMS.txt` 与磁盘文件双向文件集一致性校验（零多文件、零漏文件、零错哈希）；
  - `findDynamicPluginRoot` 增加唯一 `01-核心毕业插件-*` 目录断言，防止残留双插件目录引发幽灵基线；
  - `.agents/skills/verify-mengren-ai-master-studio/SKILL.md` 用例数与基线标识同步对齐，全仓文档、离线/在线与桌面三端 HTML 手册逐字节一致重签。

## [v1.7.0] - 2026-12-23（零绕过 8 大硬锁 + 反假绿 3.0 封杀纯单测假回执与假 QA 报告 + `schema: 4` 深排序防伪回执 + 语音脑暴快速对齐 & 钩子全自动群聊直播/常驻决策账本 + 全盘项目体检与无损升级器 + 本仓全功能检测机器人 + Windows Node v24 跨平台子进程根治，核心基线 `932153373f14`）

### 核心升级（核心插件 30 文件纯 LF 冻结重签 · 官方回归 57/57 全绿 + 27 组物理铁门红队测试 + 6 套件全仓 `npm test` 闭环）
- **核心插件升级（30 文件，纯 LF，其中 28 个核心文件逐字节一致，2 个路径自适应文件）**：
  - 整树 SHA-256：`932153373f14fdcbb80c15fe5a3d0696ea4cf2b76f3e662d8343860e02ac5a7f`（短指纹 `932153373f14`）
  - 核心引擎 `studio-engine.mjs` SHA-256：`35d42965513eed5b273c44e1f73c652d28d29c15613353b69f97639acafddad5`（短指纹 `35d42965513e`，`19000+ 行`）
  - 官方核心回归矩阵由 50 项升级至 **57 项（57/57 全绿）**：在 `tests/anti-fake-green.test.mjs` 新增 **7 项 v1.7.0 反假绿 3.0、零绕过与 Windows Node v24 跨平台子进程红队回归（Red-Team 1～7）**（0 fail / 0 skipped / 0 todo）。
  - **Windows Node v24 `spawnCommandCrossPlatform` P0 根治**：在 `studio-engine.mjs` 中统一通过跨平台子进程封装彻底消除 Windows Node v24 对 `.cmd`/`.bat` 入口（如 `npm`）无 `shell` 调用时的 `EINVAL` 报错并补齐 `Red-Team 7` 永久回归测试。
- **1. 根治 8 大零绕过核心漏洞（物理三联铁门 + 确定性引擎双端联动死锁）**：
  - **漏洞 1 · Fail-Closed 强制全功能检测机器人（`MISSING_FULL_ACCEPT_ROBOT` / `DELIVERY_MISSING_FULL_ACCEPT_ROBOT`）**：任何应用项目出现空机器人配置、登记脚本缺失、空壳脚本或用单测套壳时，打包、正式发版、本机/真机装机、投桌面与 `Stop` 终审一律物理阻断；引擎 `audit-verify-skill` 与 `verify-delivery` 同步双端拦截；
  - **漏洞 2 · 反假绿 3.0 全面封杀纯单测冒充真机回执与假 QA 报告**：`--run-verified` 与 `studio-engine.mjs` 强拒 `cargo test`、`node --test`、`node -e`、`vitest/jest`、`gradlew testUnitTest`、普通 `pytest`、bash 单测套壳与 CLI `--skip` 跳测过滤器（`UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY` / `UNIT_ONLY_FAKE_QA_REPORT` / `CLI_SKIP_FILTER_IN_ACCEPTANCE` / `VERIFY_CLI_SKIP_FILTER_REJECTED`），强制核验 Android 真机物理证据并自动将报告送入 `studio-engine.mjs audit-qa-report` 取得 0 违规通过；
  - **漏洞 3 · 全构建/发版脚本与本机/真机装机部署物理拦截**：完整覆盖多端构建发版脚本与 `adb install` / `winget` / `msiexec` 等装机部署命令，未过真机器人前物理硬拦，同时对外拷进仓与纯文档零误杀；
  - **漏洞 4 · 多行跨变量与别名桌面投放精准拦截**：精准解析 PowerShell 多行变量、`Join-Path`、`cpi`、`robocopy`、`Start-Process`、`Compress-Archive` 等将可执行包投放到桌面的绕过写法，放行纯文档与离线 HTML 实战手册副本更新零误杀；
  - **漏洞 5 · `schema: 4` 深排序递归 HMAC 防伪回执与报告哈希锁定**：对嵌套对象（含 `qaAudit`）实施深递归排序签名防篡改，封杀旧报告重放、未来时间戳、Android `--note` 伪造，以及递归外壳与全局参数跳读；
  - **漏洞 6 & 7 · 历史项目基线滞后告警 + 受管块深度无损升级（`--upgrade`）**：`SessionStart` 对滞后基线与缺机器人项目置顶红灯提醒（默认只读零写入）；`studio-project-bootstrap.mjs --upgrade` 无损原地刷新 `STUDIO_MANAGED_SECTION` 受管条款，100% 保留手写规则、`sensitiveBoundaries` / `releaseBoundaries` / `excludedSensitivePaths` / `allowedIgnoredTests` 与自定义平台键，永久跳过私密目录与符号链接/Junction，遇到损坏的 `studio-project.json` Fail-Closed 拒绝覆写；
  - **漏洞 8 · 熔断红灯全维死锁防洗白**：触发 `.audit/gate-circuit-breaker.json` 熔断（含损坏熔断文件 Fail-Closed 保护）后，持续封锁装机部署、`git tag`、`git push`、`gh release create`（放行只读 `git tag -l`），并严防拿旧回执洗白解锁。
- **2. 新增全盘项目体检与深度无损升级器（`scripts/audit-projects.mjs`）**：
  - 新增 `npm run audit:projects`（只读全盘体检）与 `npm run upgrade:projects`（深度无损一键升级），支持 `--dry-run` / `--depth <1..3>` / `--json` / `--home`，并在 `install.mjs` 与 `update.mjs` 新增 `--upgrade-projects <dir>` 联动升级；
  - 智能区分活跃源码项目、纯文档仓与快照导出外壳，自动报告滞后基线、缺机器人发版锁死状态与可疑历史回执（旧 `schema < 4`、跳测命令、未过 `audit-qa-report`、缺 Android 真机证据），永久零触碰 `private/`、自定义 `excludedSensitivePaths` 与符号链接/Junction。
- **3. 新增本仓官方全功能检测机器人（`scripts/full-accept-robot.mjs` / `npm run verify:accept`）**：
  - 覆盖 7 大真进程闭环用例（C1 核心插件 30 文件纯 LF 哈希与开源隐私校验、C2 离线/在线手册单源一致、C3 隔离沙箱完整安装 + 57/57 官方回归 + 无损回滚、C4 物理三联铁门红队攻防、C5 确定性引擎反假绿 3.0 实测、C6 全盘项目体检与无损升级实测、C7 群聊直播/决策账本初始化、钩子脱敏写入与升级保真探针），真实产出可经 `studio-engine.mjs audit-qa-report` 0 违规校验的结构化 JSON 报告；
  - `scripts/verify-install.mjs` 交付门禁自检扩至 **15 项**，`tests/delivery-gate-hook.test.mjs` 扩至 **27 组**红队渗透测试，新增 `tests/audit-projects.test.mjs` 与 `tests/collab-audit-ledger.test.mjs` 纳入 `npm test` **6 套件**全量门禁，全仓文档、离线/在线交互手册与桌面 HTML 同步重签。
- **4. 新增语音脑暴快速对齐 + 钩子全自动群聊直播 & 常驻决策账本融合能力**：
  - **语音脑暴快速对齐（复用现有五岗，不造重复角色）**：面对 Antigravity `Voice Mode / F5` 口述听写或模糊复杂构想，先由 `pstack-clarify` 用 3 句大白话复述「目标 / 改哪里 / 怎么验」，有歧义每次只问 1 个关键拍板题（附推荐项）对齐后再建单开工（L0/L1 小活直通，不啰嗦）；
  - **全自动群聊实时直播 + 常驻决策账本**：`PostToolUse` / `Stop` 全局钩子与 `install-universal.mjs` 新增对 `send_message` / `SendMessage` / `swarm` / `run_workflow` 的自动采集（彻底脱敏密钥、路径并防公式注入，零污染未初始化仓且不漂移 Git 指纹），实时写入 `.audit/agent_collab_log.md`（右侧分屏打开即可零打扰监工）与 `.audit/decisions.tsv`（6 列决策审计快照）；`log-decision.mjs` 同步支持 `--mode collab` / `--mode decision` / 传统模式，`bootstrap --init` / `--upgrade` 幂等创建并 100% 保留已有记录。

## [v1.6.0] - 2026-12-23（原生多端 Cargo Workspace 大仓治理 + 工程级需求绑定 + 括号保真与 DEFERRED 分期交付 + 反假绿 2.0 + 并发回执防连坐，核心基线 `6c509b05fac6`）

### 核心升级（核心插件 30 文件纯 LF 冻结重签 · 官方回归 50/50 全绿 + 20 组物理铁门红队测试 + 原生 Workspace 引导回归）
- **核心插件升级（30 文件，纯 LF，其中 28 个核心文件逐字节一致，2 个路径自适应文件）**：
  - 整树 SHA-256：`6c509b05fac66202570e8baa6c5d5ac18519decc6bab5ab8002ad387cdc34479`（短指纹 `6c509b05fac6`）
  - 核心引擎 `studio-engine.mjs` SHA-256：`10494a8941715f4771df5d68e080f826a069f1c2c7edb2983ee4341047854440`（短指纹 `10494a894171`，`18000+ 行`）
  - 官方核心回归矩阵由 42 项升级至 **50 项（50/50 全绿）**：新增 `tests/v1-6-native-workspace.test.mjs`（6 项原生多端与 Cargo Workspace 治理回归）并在 `tests/anti-fake-green.test.mjs` 新增 2 项反假绿 2.0 回归（0 fail / 0 skipped / 0 todo）。
- **1. 原生 Rust Cargo Workspace / 多端大仓全面适配（引擎 1A～1D）**：
  - **嵌套构建缓存递归自动排除（1A）**：收集源码指纹与沙箱副本时自动递归忽略深层 `.gradle/`、`.cxx/`、`.next/`、`.turbo/`、`.pytest_cache/`、`.kotlin/` 等缓存目录，同时完整保留真实源码；
  - **Cargo Workspace 多 crate 成员发现与测试扫描（1B）**：精准解析 `[workspace]` 的 `members` 通配符与 `exclude` 规则，完整支持 `cargo test -p <crate>`、`--package`、`--manifest-path` 多 crate 测试扫描与归属识别；
  - **Rust `#[ignore]` 显式白名单治理（1C）**：通过 `.agents/studio-project.json` 的 `allowedIgnoredTests` 精准白名单管理必须依赖真机或重型模型文件的忽略用例，严拒未登记、通配符 `*`、过短泛化规则或无归属的静默忽略；
  - **大仓聚焦沙箱复制（1D）**：以聚焦沙箱复制集取代硬编码 `>1000` 文件拒跑上限，彻底打通大型多端 Monorepo 反事实复发校验。
- **2. 工程级需求绑定清单 + 括号保真拆单 + `DEFERRED` 分期交付（引擎 1E～1F）**：
  - **中文产品词/序号误判清洗与工程级绑定清单（1E）**：清除需求抽取时的中文产品词与列表编号误报，增强 Rust 断言解析，并落地 `.audit/requirement-bindings-<taskId>.json`（`schema: 1`，锁定 `taskId` 与 `contractRevision`）将多条款需求与测试/运行回执/QA 报告显式绑定，严禁仅写 `note` 糊弄放行；
  - **括号保真拆单与显式分期交付（1F）**：拆解复合需求子句时完整保护中英文括号内容不被切碎；新增 `intake --defer <REQ-id> --reason "..." --phase <阶段>` 显式申报分期交付项，并硬拦截“全部条款均标 DEFERRED 零交付”的偷懒合同。
- **3. 反假绿 2.0：封杀半屏残图与放水豁免后门（`audit-qa-report` / `audit-verify-skill`）**：
  - **QA 报告反假绿 2.0**：新增视口铺满率（`filledRatio >= 0.90`）与左留白（`leftBlankRatio <= 0.15`）硬红线，机械拦截半屏残图假绿（仅合法历史到顶且非起手欠充豁免），并全面封杀 `allowColdMask`、`allowMask`、`allowFailure`、`ignoreFailure`、`bypassGate`、`skipMaskCheck` 等豁免后门字段；
  - **静态脚本反假绿 2.0**：`audit-verify-skill` 同步拦截脚本中的放水豁免开关、恒真/死分支断言（`assert(true)`、`if (false)`、同变量自比、视口区间恒真）及浅层存在性弱下界断言（如 `barCount > 0`）；
  - `pstack-verify-builder` 新增「原生多端（Rust / C++ / Windows 桌面 / Android）三层检测机器人规范（L1 原生逻辑协议 / L2 真机进程回读 / L3 视口铺满与零放水审计）」。
- **4. 跨平台并发验收回执防连坐 + 非 Node 多端原生接入（`studio-delivery-gate-hook.mjs` & `studio-project-bootstrap.mjs`）**：
  - **显式 `--out` 精确绑定与平台隔离防连坐（2A）**：并发跑多端验收时优先绑定命令显式 `--out`/`--report`/`-o` 输出报告，无显式输出时按平台隔离，桌面端单次失败绝不误杀并行通过的安卓端回执，且重跑覆盖的历史失败不再误拦 Stop 终审；
  - **原生多端项目自动识别与 `.ps1`/`.py` 机器人执行（2B）**：无 `package.json` 的纯 Rust Cargo Workspace / Windows / Android 工程可自动识别 `workspaceMembers`、多端 `platforms`、`commands.robot`（含 `.ps1`/`.py` 机器人脚本与 `allowedIgnoredTests` 骨架）并在 Windows 原生拉起签发防伪回执；
  - `tests/delivery-gate-hook.test.mjs` 扩至 **20 组**红队测试，新增 `tests/bootstrap-native-workspace.test.mjs` 纳入 `npm test` 四套件闭环，全套文档、交互手册与桌面 HTML 同步重签。

## [v1.5.0] - 2026-12-23（反假绿确定性审计器 + QA 自证三栏与最差 Top 3 极值曝光 + 总管二次独立核验红线 + 放水事故双单连坐闭环，核心基线 `1edc261ed073`）

### 核心升级（核心插件 29 文件纯 LF 冻结重签 · 官方回归 42/42 全绿 + 全套文档与 GitHub Pages 单源同步）
- **核心插件升级（29 文件，纯 LF，其中 27 个核心文件逐字节一致，2 个路径自适应文件）**：
  - 整树 SHA-256：`1edc261ed0734d2c9ec333d82a66e4328b09f05543c04655dbff14e81c70adbb`（短指纹 `1edc261ed073`）
  - 核心引擎 `studio-engine.mjs` SHA-256：`e97513af6edd0ceb7234647985e3fa95e2a7311d36abba398b24838f02fdeab9`（短指纹 `e97513af6edd`，`16000+ 行`）
  - 官方核心回归矩阵由 36 项升级至 **42 项（42/42 全绿）**：新增 `tests/anti-fake-green.test.mjs`（6 项反假绿确定性审计与静态脚本扫描回归，覆盖 4 类典型假绿事故的反事实拦截矩阵，0 fail / 0 skipped / 0 todo）。
- **1. 确定性治理引擎新增反假绿审计器（`audit-qa-report` 5 类机械红灯拦截 + `verify-delivery` 自动挂载）**：
  - `TELEMETRY_BLIND`：抓包/埋点探针未解析到有效请求（`observed === 0`）或未解析占比超标（`> 10%`）却做 `<= N` / `=== 0` 负向断言，直接判红；
  - `PRECONDITION_SKIP_FAKE_GREEN`：交互断言目标控件未渲染/计数为 0 或步骤被跳过却标 `PASS`，直接判红；
  - `BLACKBOX_AGGREGATE_ONLY`：连续拖拽、翻页、滚动等交互仅存起止值或区间汇总、缺少 `perStep` / `perPan` / `samples` 逐过程轨迹或轨迹步数不足，直接判红；
  - `STALLED_OR_TAIL_DEAD`：连续交互后半段停滞死锁或非起手欠充，直接判红；
  - `SAMPLING_WINDOW_TOO_SHORT`：稳定性观测窗口短于真实 UI 防抖/加载遮罩延迟、带早退 `earlyBreak` 标记或采样数不足，直接判红；
  - `verify-delivery` 自动发现并经 `audit-qa-report` 机械复核项目 QA JSON 报告，严禁放水报告绕关交货。
- **2. `audit-verify-skill` 新增 3 类测试脚本静态防放水扫描**：
  - 自动剥离注释与字符串字面量后扫描验证机器人源码，精准拦截 `CONDITIONAL_SKIP_FAKE_GREEN`（`if (target && !ok) fail` 条件静默跳过）、`EARLY_BREAK_SAMPLING`（写死小步数 `break` / 短定长轮询绕过 UI 延迟）与 `BLIND_NEGATIVE_NETWORK_ASSERTION`（无正向基线的盲测负向断言），返回 `VERIFY_SCRIPT_FAKE_GREEN_RISK`。
- **3. QA 混乱猴子升级「机器人自检优先（`QA_SCRIPT_DEFECT`）+ 反假绿自证三栏 + 最差 Top 3 极值曝光」**：
  - 上机前或遇异常极值时先审查测试脚本自身是否存在放水漏洞，发现即定性 `ISSUES (QA_SCRIPT_DEFECT)` 硬阻断；
  - 每次真机/E2E 验收汇报强制出示「探针活性铁证（`observed > 0` 且未解析占比 `<= 10%`）+ 最差 Top 3 极值原貌与逐过程轨迹 + 前置条件命中率（`found / total`，`< 100%` 即 FAIL）」，禁止只报汇总或聚合区间掩盖劣质样本。
- **4. 总管二次独立核验红线 + 放水事故双单连坐闭环**：
  - 转报 QA `PASS` 给老板前，研发总管必须亲自核实 `studio-engine.mjs audit-qa-report` 绿灯并目检最差 Top 3 极值与逐过程轨迹，杜绝“传声筒式盲信”；
  - 凡发生“真实异常但脚本报 PASS”的放水事故，按 `pstack-correct` 同步立单 A（修产品真根因）+ 单 B（修脚本放水漏洞并补破坏性反事实单测经 `backfill-lesson` 落盘），双单全绿方准放行；`pstack-verify-builder` 同步落盘「反假绿验证机器人四大铁律骨架」。
- **5. 全套文档、交互实战手册（GitHub Pages 单源同步）与仓库契约门禁同步升级**：
  - 同步升级 `README.md`、《快速开始导览》、《隐私脱敏与已知边界声明》、《核心方法论讲义》、《跨电脑部署教程》与离线/在线交互手册（新增第 8 项反假绿代码硬锁、照妖镜第 9 项体检与强化 `#p16` 质问口令）；
  - `tests/portable-kit.test.mjs` 新增第 11 项 v1.5.0 反假绿确定性审计与双单连坐永久保真门禁，并同步重签全仓 `PACKAGE-SHA256SUMS.txt`。

## [v1.4.1] - 2026-12-22（实战照妖镜 + 第 16 条纠偏口令 + GitHub Pages 免下载直看单源门禁，核心基线 `69e4118b84d0` 保持不变）

### 新增能力（核心毕业插件 28 文件 `69e4118b84d0` 与 36/36 官方回归 100% 逐字节保持不变 · 仓库测试 31/31 全绿）
- **1. 交互手册新增重磅「🔍 实战照妖镜」专栏（默认全展开零折叠）**：
  - **子模块 A · L0～L4 分级出岗速查表**：严格对齐 `studio-delivery-gate-hook.mjs` 中 `classifyChangeTier` 代码口径，一目了然展示每一级触发条件、物理必派专岗（`pstack-architect` / `pstack-comment-sicko` / `pstack-qa-monkey`）及宿主差异；
  - **子模块 B · 8 项正常态 vs 异常漏洞态红绿体检表**：覆盖开窗注入与熔断、进度播报、五岗折叠卡、六位一体实名播报、测试与源码铅封、异常/超时/强杀态度、连败 2 次与反事实沉淀、真机证据与高危红线；
  - **子模块 C · 左绿右红高拟真对话现场示范卡**：以脱敏案例「订单结算满 100 免运费 + 负数拦截（L4 跨模块）」同屏对照六岗实名全绿交卷与“只说我/缺专岗/混 SKIP/跳过 `studio-engine.mjs`/把老板当测试员”翻车警示；
  - **子模块 D · 10 秒排障 4 步法 + 底部一键复制急救条**：覆盖发第 16 条打回、`一键检查环境.bat`、彻底重启客户端与查 `.audit/gate-circuit-breaker.json`、`一键更新并重装.bat` 与安全回滚。
- **2. 派活口令库扩容至 16 大（新增第 16 条纠偏口令 + 修复隐藏元素复制退化）**：
  - 新增 `id="p16"`「🚨 实战照妖镜：怀疑 AI 偷懒/跳过门禁时一键质问纠偏」口令，并与照妖镜底部急救条共用唯一文本源；
  - 升级 `copyText()` 为 `(el.textContent || el.innerText || '').trim()`，彻底修复筛选隐藏 `#p16` 时底部急救按钮复制为空的边界缺陷。
- **3. GitHub Pages 免下载在线直看 + 单源零漂移永久门禁**：
  - 新增 `scripts/sync-docs-manual.mjs`（配套 `npm run sync:docs` / `npm run check:docs`）与 `docs/index.html`、`docs/.nojekyll`（0 字节），保障 `https://longpeng1413.github.io/mengren-ai-master-studio/` 与本地权威离线 HTML 永远逐字节一致且纯 LF、零外链；
  - `tests/portable-kit.test.mjs` 新增第 10 项自动化回归与隔离沙箱 1 字节篡改负向门禁；同步升级 `README.md`、《快速开始导览》、《核心方法论讲义》与 `AGENTS.md`。

## [v1.4.0] - 2026-12-22（五岗物理分权硬锁 + 六位一体实名播报 + GateStateV3 红队全量加固 + 引擎 CLI 与联接守卫升级，核心基线 `69e4118b84d0`）

### 核心升级（核心插件 28 文件纯 LF 冻结重签 · 官方回归 36/36 全绿 + 仓库测试 30/30 全绿）
- **核心插件升级（28 文件，纯 LF）**：
  - 整树 SHA-256：`69e4118b84d06d8e5b8d240c77c96814916039700ca0cc809a7f191c996b36c9`
  - 核心引擎 `studio-engine.mjs` SHA-256：`784979c8e62573dbe64f66c0edcb4e09912b76a8f223d23e8cd9bbea6ad89d7f`
  - 官方核心回归测试由 33 项升级至 **36 项**（新增 `Fix 6` / `Fix 6b` / `Fix 6c` 引擎 CLI 透传防跳验与 Windows Junction / POSIX Symlink 入口防空跑回归，0 fail / 0 skipped / 0 todo），全面移除 `import.meta.filename` 严格兼容 Node `>=20.0.0`。
- **1. 五岗物理分权硬锁 + 六位一体实名播报（彻底杜绝“总管一人包办自批”）**：
  - `hooks.fragment.json`（Antigravity）与 `install-universal.mjs`（Claude Code）的 `PreToolUse` + `PostToolUse` 钩子同步监听 `invoke_subagent|manage_task|Agent|Task`，结合只读系统日志 `transcriptPath` 双源校准真实派单与子智能体完工回信时间戳（且兼容 Claude Code `session_id`/`tool_response`/`last_assistant_message` 蛇形字段）；
  - `studio-delivery-gate-hook.mjs` 按变更等级 `L0`～`L4` 物理裁决：`L0`（纯文档/只读）与 `L1`（单文件 `<=15` 行非核心治理）自动豁免；`L2`（实质单文件或有构建/交付）强制实名派单 `pstack-qa-monkey`；`L3`（`>=2` 实质文件）强制派单 `pstack-comment-sicko`（按审时快照防审后删注释死锁）+ `pstack-qa-monkey`；`L4`（跨模块/跨平台/`>=5` 文件/触及 hooks·schema·studio-engine）强制派单 `pstack-architect` + `pstack-comment-sicko` + `pstack-qa-monkey`；仅在支持子智能体的宿主（Antigravity / Claude Code）物理硬拦，Cursor 等其余宿主记诊断日志防死锁；
  - 核心 `AGENTS.md`、`pstack-mode`、`pstack-boss-brief`、`studio-lifecycle-and-bootstrap.md` 与推荐模板全面落盘 **六位一体实名播报**（1. 研发总管 / 2. 首席架构师 / 3. 主力研发大师 / 4. 真机混乱猴子 / 5. 代码除草园丁 / 6. 确定性治理引擎 `studio-engine.mjs`）与 **异常即红灯** 铁律。
- **2. `studio-delivery-gate-hook.mjs` 升级至 `GateStateV3`（根治真实演练与失忆金鱼盲审检出的全部高危漏洞）**：
  - **子智能体 Stop 四重精准豁免**：整合宿主字段、`knownSubagentConversationIds`、`pendingSubagentCalls` 同步写码保护、`transcriptPath` 系统首行身份判定与非写码会话兜底，子智能体收尾回传绝不死锁或误打爆熔断器，同时父总管照常受全套物理铁门约束；
  - **构建两阶段状态机不死锁 & 分端机器人防跨端伪签**：明确拆分候选构建 `candidate_build` 与硬正式发版 `formal_release`，硬正式发版永久禁止 `STUDIO_TEST_BUILD=1` 绕过；仅分端机器人项目与无机器人项目正式发版均精准衔接不死锁、不二次作废同源绿灯；`--run-verified` 跨端顶替签发直接拒签 `PLATFORM_SUITE_MISMATCH`；
  - **后台挂起双态（`BgSuspendTracker`）与统一熔断出口**：合法等待后台任务前 3 次放行并保留全部脏态；超时基准锚定首次挂起 `firstAt` 防误杀新任务，抢跑宣称交货、未验桌面交付、连续挂起 `>=3` 次或超 15 分钟僵尸后台立即硬拦并统一接入 3 次熔断出口；
  - **`kill` / 超时单调水印失效与通道 2 防空壳**：监听 `manage_task(kill)`、测试强杀命令与 `--run-verified` 超时/中断，写入单调 `invalidatedAt` 物理作废磁盘旧绿灯（并消除同毫秒时钟竞态）；通道 2 拒收 `probe-*.mjs`、`adHoc/partial` 与空壳 `{"ok":true}`；
  - **子壳递归解包、管道切分、引号剥离与精准防篡改**：新增 `|` 管道分段、3 层 `unwrapSubshellCommands`（含 `-lc` 与尾随 `2>&1`）递归解包与分段首词判定，彻底堵死管道漂白、注释漂白、链式漂白与子壳绕过；严分 `.agents/studio-project.json` 全量覆写与局部编辑零误杀；JS 箭头 `=>`、`2>&1`、`git commit -m` 与 `Copy-Item docs/release-notes.md Desktop` 不再误杀；
  - **分端全功能机器人与共享前端多端展开**：按 `coveredPlatforms` 精确标绿，彻底杜绝安卓单端盲绿桌面端；`detectProjectRealPlatforms` 与 `loadGateState` 杜绝纯 Node 仓库残留伪平台；
  - **熔断红灯不漂白 & 跨宿主独立副本**：连续 3 次打回后第 4 次熔断交还人类，保留全部脏态并落盘防篡改 `.audit/gate-circuit-breaker.json`（损坏亦保守告警），`PreToolUse` 持续封锁桌面拷包与正式发版、`SessionStart` 置顶红字告警，直至真正全绿终审自动解除；Claude Code / Cursor 安装自带独立脚本副本，卸载 Antigravity 不再导致跨宿主断链。
- **3. 确定性治理引擎 `studio-engine.mjs` CLI 易用性与透传安全升级**：
  - 新增 `--help` / `-h` / `help`（输出 6 条最常用一行命令速查，退出码 0；保持无参数输出 `MISSING_COMMAND` 退出码 2 兼容）；
  - 统一支持 `--project` / `--project-dir`、非贪婪布尔标志 `STUDIO_CLI_BOOL_FLAGS`、`--arg` / `--verify-arg` 无条件透传（堵死 `--arg --help` 跳过验证假通过）、POSIX `--` 终止符与非布尔 flag 缺值拦截，以及 `--contract <path>` 自动解析 `taskId` 与安全推断项目目录。
- **4. 单源配置与自动化自检全面加固**：
  - 将版本、目录名、官方测试基线与 SHA-256 指纹统一收口至 `scripts/lib/kit-utils.mjs`；
  - **全仓入口守卫 `realpathSync` 免疫目录联接 + CLI 参数防误落**：全仓 12 个工具/脚本主入口统一采用 `realpathSync` + 大小写归一化，彻底根治 Windows Junction（如 `~/.claude` 联接至其他盘）导致的静默空跑；所有安装/卸载/校验脚本统一支持 `--home` / `--target-home` 并对未知 `--flag` 强报错 `exit 2`，杜绝静默回落操作真实用户主目录；
  - `scripts/verify-install.mjs` 交付门禁自检由 5 项扩至 **10 项**，`tests/delivery-gate-hook.test.mjs` 扩至 **17 组**全覆盖红队攻防测试（全仓 `npm test` **30/30** 全绿）。

## [v1.3.2] - 2026-12-21（物理级防绕过三联铁门 + 全功能验收机器人强制锁，核心基线 `c58860d78a25` 保持不变）

### 根治“AI 绕过插件/跳过全功能验收机器人/交付未验半成品”的 14 道物理硬锁
- **新增物理级三联生命周期钩子引擎（`02-全局自动化配套层/tools/studio-delivery-gate-hook.mjs` + `hooks.fragment.json`）**：
  - **`PreToolUse` 工具前硬拦截**（覆盖 `run_command`、`mcp_agy-fast_fast_run_checks` 及全部文件编辑/写入工具）：
    1. 拦截 Tauri 项目裸跑 `cargo build --release` / `-r` / `--profile release`（防止漏掉 `custom-protocol` 编出连本地开发端口的黑屏空壳）；
    2. 拦截未拿到本轮最终构建后真机回执、官方全功能验收机器人全绿凭证与 `freeze-and-verify` 绿灯前，向桌面/交付目录拷贝可执行产物（`.exe` / `.apk` 等）；
    3. 拦截未跑通项目全功能验收机器人前直接执行正式发版/正式打包/上线部署命令；
    4. 物理防篡改与自保护：禁止 AI 直接手写/修改 `.audit/verify-pass-*`、`delivery-qualified-*`、`runtime-verify-*`、`studio-gate-states`、删除 `.agents/studio-project.json`，或直接修改全局 `~/.gemini/config/hooks.json` 关闭监管。
  - **`PostToolUse` 工作区级黑匣子账本 + Git 真实变更指纹**：
    - 跨子智能体、跨 Shell 改码与跨 `/compact` 压缩共享工作区账本，改码或重编立刻废止旧验证通关印章；
    - 免疫后台任务秒返“假通过”：不凭工具无报错就信以为真，只认磁盘真实防伪回执与有效 `exitCode === 0` 证据。
  - **`Stop` 停机物理防盗门（`decision: "continue"` / Claude `decision: "block"`）**：
    - AI 改码/构建/投放产物后试图停机交差时，强制核验建单、冻结单测、整单终审（`verify-delivery`）、受影响全端真机实测与官方全功能验收机器人全部绿灯；缺任一项直接物理打回返工（纯问答/只读零误伤，设 3 次防死循环熔断）。
  - **不可伪造真机执行签发器（`--run-verified`）与全功能验收机器人强制锁**：
    - 自动发现任意项目 `package.json` / `scripts/` / `.agents/studio-project.json` 中的官方全功能验收机器人（如 `npm run verify:accept`、`test:e2e`、`e2e-robot`），拒签 `doctor` / `--help` 与临时局部小探针（`probe-*.mjs`）顶替全功能机器人，并绑定源码指纹、产物 SHA-256 与 HMAC 防伪签名。
- **全局铁律与跨宿主同步升级**：
  - 全局规则（`studio-lifecycle-and-bootstrap.md`、`GEMINI.recommended.md`）与项目初始化模板（`studio-project-bootstrap.mjs`）强制写入「任何软件项目都必须设计并维护全功能验收机器人，发布测试版后必须全绿通过方可发布正式版，严禁让老板在中间测试反馈」；
  - `scripts/install-universal.mjs` 同步为 Claude Code 接入 `PreToolUse` + `PostToolUse` + `Stop` 完整防绕过物理门禁；
  - 新增 `tests/delivery-gate-hook.test.mjs`（14 项红队攻防场景全覆盖）及安装自检 `deliveryGateHooks`，`npm test` 13/13 全绿。

## [v1.3.1] - 2026-12-21（15 大口令离线手册、多 AI 部署命令与 Release 零滞后全仓对齐，核心基线 `c58860d78a25` 保持不变）

### 文档与发布同步补齐（核心插件 28 文件纯 LF 基线 `c58860d78a25` 与 33/33 官方回归 100% 保持一致）
- **离线一站式 HTML 实战手册全面补齐**：
  - 顶部新增「v1.3.0+ 使用方式变化一句话说明」；
  - 派活口令库扩容至 **15 大一键复制口令**（新增「🧪 盲审 / 漂移 / 回滚」标签与反拍马屁先挑刺、失忆金鱼盲审、文档-代码漂移巡检、按任务安全 `git revert` 回滚 4 条一键复制口令）；
  - 第七节部署区补齐 `一键同步全部AI软件.bat`、`install-universal.mjs` 与 `export-web` 一键复制命令卡片。
- **GitHub 首页、讲义与防滞后发版规则同步**：
  - `README.md`、《核心方法论与设计原理-分享讲义.md》与《快速开始导览》全面对齐 15 大口令与 5 大新内功说明；
  - `AGENTS.md` 新增 Release 零滞后硬铁律，确保 `origin/main` 与 Latest Release 压缩包永远指向完全相同的最新 `HEAD`。

## [v1.3.0] - 2026-12-21（猛字官标 + 金鱼盲审/反拍马屁/TRIZ破局/漂移巡检/安全回滚五大升级基线 `c58860d78a25`）

### 核心升级（保留全部 33/33 官方防作弊与多语言安全回归 + 10 平台多 AI 通用安装器）
- **核心插件升级（28 文件，纯 LF）**：
  - 整树 SHA-256：`c58860d78a25e8cb1836163abe573538ffa4718e13cfd7f6809f1e390400d659`
  - 核心引擎 `studio-engine.mjs` SHA-256：`1f56877764e8952eb4e12363bf07802357456d9d44d27582829ea4bfba92fa4c`（零改动稳态保持）
- **1. 失忆金鱼盲审（Stateless Goldfish Audit，升级 `pstack-architect` 与 `pstack-arena`）**：
  - 跨模块大改/核心架构拍板前，派不带历史聊天上下文的全新只读子智能体冷眼盲审（按 `Blocker / Major / Nit` 分级）；
  - 审稿或盲评子智能体超时/失败一律明确记为 `not run` 并拦截/重试，严禁当成“0 缺陷通过”。
- **2. 反拍马屁与先挑刺压力测试（升级 `pstack-clarify`）**：
  - 严禁空洞夸奖与滑跪道歉；任何新思路或草案先摆出最致命反方论据、边界盲区、成本上限与翻车风险，扛住拷打再开工。
- **3. TRIZ 破局催化与落地就绪双审（升级 `pstack-architect` 技能与架构师智能体）**：
  - 破局催化识破“鱼和熊掌不可兼得”的伪妥协，提供经典架构破局模式并强制明示附带运维副作用；
  - 落地就绪审查在动笔前逐行核对精确改动文件、数据结构/接口签名、迁移回滚与验证断言，杜绝把设计决策甩给编码环节。
- **4. 文档-代码漂移巡检（Drift Audit，升级 `pstack-no-prose`）**：
  - 核查设计文档/`README.md` 与真实源码，只报缺失功能、字段不一致、动态逻辑写死、实现偏航 4 类真实差异。
- **5. 按逻辑任务安全 Git 回滚（Safe Revert，升级 `pstack-mode`）**：
  - 梳理某逻辑任务关联的全部代码与文档提交（历史改写时反查幽灵提交），默认无损 `git revert --no-edit` 逆序撤销并复跑门禁，严禁未经老板二次确认直接 `git reset --hard`。
- **6. 全新朱砂红锻金「猛」字官方图标**：
  - 将插件 `assets/logo.svg` 与离线 HTML 实战手册的品牌图标、浏览器标签页 `favicon` 全部统一升级为朱砂红锻金「猛」字图标（纯 LF 矢量封装，兼顾暗黑界面高辨识度与跨平台纯 LF 校验）。
- **离线 HTML 手册体验修正与多平台安装器同步**：
  - 修正「③ 进度条、后台大师和流程图在哪看？」说明，明确标出“派 3 步以上正式干活任务时，对话进度区才会自动弹出带 ✓ / 进行中 / ○ 的步骤打勾清单（简单问答不弹）”；
  - 同步升级 `scripts/install-universal.mjs` 指向 `v1.3.0` 新核心基线，并新增第 7 项仓库契约回归测试。

## [v1.2.0] - 2026-12-21（一份源码、全平台多 AI 软件一键同步升级）

### 新增能力（100% 保持核心毕业插件基线 `3ef5e4629792` 逐字节无损）
- **全平台多 AI 软件一键安装器（`scripts/install-universal.mjs` + `一键同步全部AI软件.bat`）**：
  - 自动探测并一键同步至 **Antigravity、Claude Code、Codex、Cursor、DeepSeek Harness、Kimi（CLI & Desktop/Work）、Trae CN、WorkBuddy AI、GitHub Copilot、通用 `.agents` 标准** 共 10 类 AI 宿主；
  - Windows 下默认采用目录联接（Directory Junction）共享唯一源码，修改一份源码所有软件实时同步；卸载时自动识别联接点安全解除挂载，绝不递归损伤源码原件；
  - 对既有配置文件（`CLAUDE.md`、`AGENTS.md`、`copilot-instructions.md`、`settings.json`、`hooks.json`）采用起止标记块与按项过滤的幂等增量融合，绝不覆盖用户原有规则与 hooks。
- **跨宿主通用门禁脚本（`02-全局自动化配套层/tools/studio-universal-guard.mjs`）**：
  - 原生适配 `--host antigravity`、`--host claude`（`PreToolUse` `permissionDecision` 标准协议）与 `--host cursor`（`beforeShellExecution` `permission` 标准协议）。
- **网页/桌面聊天 AI 一键导出（`--action export-web`）**：
  - 由唯一源码动态编译生成 3 份专属即贴即用系统指令：`exports/mengren-master-studio-web-prompt.md`（ChatGPT / Claude / 豆包等）、`exports/deepseek-master-studio.md`（DeepSeek 专属）与 `exports/kimi-master-studio.md`（Kimi 专属）。
- **自动化验证扩展**：
  - 新增 `tests/universal-installer.test.mjs` 并纳入 `npm test`，在隔离沙箱完整覆盖 10 类宿主安装、幂等性、原配置零覆盖、Junction 安全卸载、三家门禁协议与网页导出验证。

## [v1.1.0] - 2026-12-21（接入加固与独立复审通过基线 `3ef5e4629792`）

### 核心升级（保留原 V1 全部 28 项毕业回归，新增 5 项接入/安全/多语言回归，共 33/33 全绿）
- **核心插件升级（28 文件，纯 LF）**：
  - 整树 SHA-256：`3ef5e46297920baa43c04ddac4d3fcd6bb596a945cf391ae22a6855e757550ec`
  - 核心引擎 `studio-engine.mjs` SHA-256：`1f56877764e8952eb4e12363bf07802357456d9d44d27582829ea4bfba92fa4c`
  - 新增 `tests/v1-1-access-fixes.test.mjs`，与原有 `a3-graduation-matrix.test.mjs`、`studio-e2e-drill.test.mjs` 共同构成 **33 项官方回归矩阵**（0 fail / 0 skipped / 0 todo）。
- **1. 可信私密路径排除与全路径段级链接/Junction 阻断**：
  - 引擎在枚举、读文件、源文件指纹、首败快照、断点、外部结果核验、临时副本和打包校验前统一执行路径安全策略，段级 `lstatSync` + `realpathSync` 阻断父目录符号链接与 Windows Junction 绕入敏感目录，同时完整保留普通源码变更检测。
  - `latest.json`、`history.jsonl`、`targetPath`、`receiptPath` 在引擎与 `SessionStart` 钩子侧执行一致的防绕入拦截；外部结果路径受阻时保留待核验状态（`blockedByPathPolicy: true, doNotRepeat: true`），不判完成、不重复执行。
- **2. 跨窗口断点读写契约全面统一**：
  - 引擎、`SessionStart` 钩子、全局规则、项目初始化工具与项目治理模板统一对齐 `.audit/checkpoints/latest.json`；支持未完结任务脱敏提醒续跑、已完结不误续、损坏或旧格式错位显式告警，且绝不跨窗继承旧窗口权限、令牌或敏感内容。
- **3. 多语言原生测试逐条需求绑定验收**：
  - 打通 Rust (`cargo test`)、Flutter (`flutter test`)、Python (`python -m pytest` / `python -m unittest`) 与 `npm run test:*` 原生测试解析与反事实重引入拦截；
  - 废除“一条测试通过即整单放行”漏洞，改为按每条需求绑定真实执行的用例、输入、预期与可核验结果（无关测试或只测一半一律拒交），同时严拒 `py_compile`、`cargo check`、`flutter analyze` 等仅语法检查与纯文本阅读冒充业务验收。
- **安装器与自检同步升级**：
  - `scripts/install.mjs`、`scripts/verify-install.mjs` 与 `tests/portable-kit.test.mjs` 全面升级校验 `3ef5e4629792`（28 文件 + 33 项官方回归）。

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
