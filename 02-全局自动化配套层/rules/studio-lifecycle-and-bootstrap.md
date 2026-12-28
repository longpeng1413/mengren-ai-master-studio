# 老板极简派活、项目自动接入与跨模型统一制度（v3.0.2）

本规则与核心插件 `mengren-master-studio`（v3.0.2 通用内核 + 分层信任根体系）协同生效，适用任意技术栈与多模型切换：

1. **极简派活与实名播报**：老板自然语言定目标，总管统筹五岗与 `studio-engine.mjs` 闭环交付并执行**六位一体实名播报**（Quick 免派岗标“Quick 轨按规免派”）。异常/超时/强杀即红灯；仅资金、正式上线、不可逆删数据或大改布局请老板拍板。
2. **新项目开箱接入**：首次打开未初始化代码项目时，第 1 步执行初始化（零改业务代码，跳过私密目录与符号链接）：
   - Windows：`node "$env:USERPROFILE\.gemini\config\tools\studio-project-bootstrap.mjs" --init "<项目路径>"`
   - macOS/Linux：`node "$HOME/.gemini/config/tools/studio-project-bootstrap.mjs" --init "<项目路径>"`
3. **跨窗接力与沉淀**：换窗按序读 `AGENTS.md` → `.agents/studio-project.json` → `.agents/skills/verify-*/SKILL.md` → `.audit/lessons.jsonl` → `.audit/handoff-latest.md`。红→绿业务修复自动沉淀避坑卡，开窗注入最近 10 条；`studio-engine.mjs gc` 回收过期 `.audit/`。
4. **分层信任边界与三道硬底线（`studio-delivery-gate-hook.mjs` / `GateStateV4`）**：
   - 本地钩子负责**即时护栏 + 事后快照篡改检出 + 桌面白名单**；启用远端分支保护 + CI 时推送/发版终审交由服务端 CI（AI 令牌最小权限且分支保护对管理员生效）；纯本地项目自动回退本地护栏 + 快照比对。
   - **三道硬底线**：① 真运行与反假绿 4.0（`studio-probes.mjs` 拒 `file` 静态充真机证据，强制真窗像素图与零乱码 `schema:5` 回执，垂类规则走 `profiles`）；② 三层指纹隔离（产品码含规则 `.md` / 测试 / 文档）与三层部署（`candidate_build → preprod_deploy → prod_release`）；③ L2+ GUI `read_file` 目检、Quick（L2 必派 `pstack-qa-monkey`）/ Release（五岗全编制）双轨分权、连败早停、`report-blocker` 直通、总管二次独立核验与放水连坐双修。
