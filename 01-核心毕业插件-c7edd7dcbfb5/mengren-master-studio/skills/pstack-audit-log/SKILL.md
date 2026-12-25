---
name: pstack-audit-log
description: 【重装/过夜档】无人值守 TSV 决策审计账本技能（土豆姐 show-me-your-work Windows 原生适配版）。在长耗时自主运行、多阶段大改造或老板交代“我去休息了你们自己跑通”时激活，全程留存可一键审阅的真实决策轨迹。
---

# 无人值守 TSV 决策审计账本 (`pstack-audit-log`)

日常全任务常驻双账本由全局钩子全自动实时维护（无需手工补记）：
- **群聊实时直播**（`.audit/agent_collab_log.md`）：以微信群聊剧本对话体记录五岗派单原话、分歧交锋与门禁实测结论，编辑器右侧分屏打开即可零打扰监工；
- **6 列决策审计快照**（`.audit/decisions.tsv`）：按 `timestamp | agent | task | decision | verification_cmd | result` 留存关键动作与门禁结果；
- **过夜独立账本**（`.audit/<task-slug>.tsv`）：长线无人值守任务仍保留独立追加式审计文件，供明早 1 分钟复盘。

## 1. 过夜独立账本 6 列格式（单行大白话，拒绝 AI 套话）
`ts`（ISO 时间） | `phase`（阶段） | `decision`（做了什么决定） | `why`（大白话原因） | `evidence`（证据指针：`文件:行号` / 截图路径 / 测试退出码 / commit） | `result`（结果：`门禁全绿` / `已回滚重做` / `真机 53/53 通过`）

## 2. 确定性写入命令（自动脱敏 + 防格式错乱与公式注入）
常规过程已由全局钩子自动留痕；仅在需要补记过夜独立账本、关键架构拍板或显式分歧裁决时，运行本技能自带脚本追加一行（不要记打开文件之类的小碎步）：

```powershell
# 过夜独立账本（默认 legacy 模式）
node "C:\Users\Administrator\.gemini\config\plugins\mengren-master-studio\skills\pstack-audit-log\scripts\log-decision.mjs" `
  --file "<项目路径>\.audit\<任务名>.tsv" `
  --phase "门禁硬化" `
  --decision "在 lint-check 新增部署脚本裸 rm -rf 拦截规则" `
  --why "防止任何 AI 手滑写出未校验前缀的递归删除命令" `
  --evidence "scripts/lint-check.mjs, scripts/lint-gates.test.mjs" `
  --result "破坏性测试成功拦截，全仓存量 0 误杀"

# 补记常驻决策账本（.audit/decisions.tsv）
node "C:\Users\Administrator\.gemini\config\plugins\mengren-master-studio\skills\pstack-audit-log\scripts\log-decision.mjs" `
  --mode decision --project "<项目路径>" --agent "pstack-architect" `
  --task "缓存淘汰策略" --decision "选用 LRU+TTL 双阈值" --verify-cmd "npm test" --result "PASS"

# 补记群聊直播分歧裁决（.audit/agent_collab_log.md，微信群聊剧本对话体，支持 --message 多行原话）
node "C:\Users\Administrator\.gemini\config\plugins\mengren-master-studio\skills\pstack-audit-log\scripts\log-decision.mjs" `
  --mode collab --project "<项目路径>" --from "pstack-architect" --to "pstack-builder" `
  --action "评审接口幂等键方案" --message "建议由后端基于请求指纹自动去重，不向前端暴露额外参数开关。" `
  --diff "是否暴露客户端自定义 key" --conclusion "后端生成请求指纹，不增前端参数"
```

## 3. 交差前诚实性自审
- **只追加不篡改**：前面走错了路，追加一行 `已推翻并回滚上一步` 说明真实原因，严禁删改历史行粉饰太平。
- **证据必可查**：账本里的每一个 `evidence` 文件路径或测试结果必须真实存在且与本次执行完全吻合；最终向老板汇报时附上账本点击链接，并主动指出任何值得老板留意的取舍点（`Attention`）。
