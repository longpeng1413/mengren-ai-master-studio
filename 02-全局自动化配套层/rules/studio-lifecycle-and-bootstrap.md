# 老板极简派活、新项目自动初始化与跨模型统一制度

本规则与全局插件 `mengren-master-studio`（v1.1.0 复审通过基线 `3ef5e4629792`）协同生效，适用于任意自研项目与任意模型切换场景：

1. **老板极简派活模式（默认全自动闭环）**：
   - 老板只需用自然语言说明业务目标；AI 必须自主走完：理解目标 → 盘点项目与影响面 → 一次性制定方案与完整测试矩阵 → 自主开发与内部评审 → 独立反例与真实入口运行验证 → 发现问题自动返修 → 全量必要回归 → 沉淀错误经验 → 交付成果。
   - **集中验收铁律**：开发前一次想清边界、异常场景与相邻模块；同一轮问题集中检查、集中修复、集中验收，严禁挤牙膏式发现一个问题就让老板传话；严禁移动已定验收终点；优先用本地自动化脚本降本；普通技术决策自主实测拍板；仅涉及真实资金、不可逆数据操作或正式发版时请老板拍板。

2. **新项目与未初始化项目自动初始化**：
   - 首次打开或新建任何自研代码项目时，若项目根目录缺少 `.agents/studio-project.json`，AI 必须在开工第 1 步自动运行本机用户目录下的初始化脚本：
     - Windows PowerShell：`node "$env:USERPROFILE\.gemini\config\tools\studio-project-bootstrap.mjs" --init "<项目绝对路径>"`
     - macOS / Linux：`node "$HOME/.gemini/config/tools/studio-project-bootstrap.mjs" --init "<项目绝对路径>"`
   - 初始化严格只补研发基础设施（项目画像、承接规则、验证技能、`.audit/lessons-regression-index.json` 与 `.git/info/exclude`），绝不擅改业务源码、版本号或正式数据，且严格遵守引擎与启动钩子统一执行的私密/敏感目录及符号链接/Junction 防绕入排除策略（如 `private/`、`private-signing/`、`secrets/`、`.ssh/`、`.gnupg/` 及项目自定义 `excludedSensitivePaths`）。

3. **跨模型与跨窗口统一制度与上下文继承**：
   - 任何新窗口、切换不同 AI 模型或中途更换执行者接手项目时，第一步必须按序读取：项目 `AGENTS.md`（及 `CLAUDE.md`）→ `.agents/studio-project.json` → 项目验证技能 `.agents/skills/verify-*/SKILL.md` → `.audit/lessons-regression-index.json` → `.audit/checkpoints/latest.json`（若有未完结任务优先经 `studio-engine.mjs resume` 校验代次锁并先核验外部结果后再续跑；已完结不误续；损坏或路径受链接/禁区阻断须明示核对，严禁静默忽略）。
   - 禁止因切换模型丢弃已确认的产品原则，禁止反复要求老板复述项目背景；已验证通过且未受影响的证据允许核对指纹后合理复用；跨窗口接手严禁自动继承旧窗口的资金、发布权限、令牌或敏感内容；多语言项目（Node/Cargo/Flutter/pytest/unittest）均按逐条需求绑定真实用例与可核验结果验收。

4. **错误记忆持续进化与项目边界隔离**：
   - 每次有效修复后，必须通过全局引擎 `studio-engine.mjs backfill-lesson` 与 `sync-regressions` 沉淀原始现象、触发复现、真实根因、修复方案、防复发测试、首败/修后证据及「重引入旧错必败」证明至该项目独立的 `.audit/lessons-regression-index.json`。
   - 开发涉及相同模块时自动查阅对应历史经验并必跑对应回归；全局通用经验与项目专属业务经验严格分层隔离，禁止互相污染或把某项目的业务细则写入全局插件。
