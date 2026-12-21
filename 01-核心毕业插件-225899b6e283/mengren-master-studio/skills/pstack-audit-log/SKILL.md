---
name: pstack-audit-log
description: 【重装/过夜档】无人值守 TSV 决策审计账本技能（土豆姐 show-me-your-work Windows 原生适配版）。在长耗时自主运行、多阶段大改造或老板交代“我去休息了你们自己跑通”时激活，全程留存可一键审阅的真实决策轨迹。
---

# 无人值守 TSV 决策审计账本 (`pstack-audit-log`)

当老板不在电脑前盯着、由大师团队长线自主推进时，维护唯一真实的追加式决策账本（默认存于项目 `.audit/<task-slug>.tsv`，不污染业务提交，供老板随时或明早 1 分钟复盘）。

## 1. 标准 6 列格式（单行大白话，拒绝 AI 套话）
`ts`（ISO 时间） | `phase`（阶段） | `decision`（做了什么决定） | `why`（大白话原因） | `evidence`（证据指针：`文件:行号` / 截图路径 / 测试退出码 / commit） | `result`（结果：`门禁全绿` / `已回滚重做` / `真机 53/53 通过`）

## 2. 确定性写入命令（自动防格式错乱与公式注入）
每次遇到关键分叉拍板、完成一个可验证单元、发现方案不行回滚重来、或新增一条硬门禁时，运行本技能自带脚本追加一行（不要记打开文件之类的小碎步）：

```powershell
node "C:\Users\Administrator\.gemini\config\plugins\mengren-master-studio\skills\pstack-audit-log\scripts\log-decision.mjs" `
  --file "<项目路径>\.audit\<任务名>.tsv" `
  --phase "门禁硬化" `
  --decision "在 lint-check 新增部署脚本裸 rm -rf 拦截规则" `
  --why "防止任何 AI 手滑写出未校验前缀的递归删除命令" `
  --evidence "scripts/lint-check.mjs, scripts/lint-gates.test.mjs" `
  --result "破坏性测试成功拦截，全仓存量 0 误杀"
```

## 3. 交差前诚实性自审
- **只追加不篡改**：前面走错了路，追加一行 `已推翻并回滚上一步` 说明真实原因，严禁删改历史行粉饰太平。
- **证据必可查**：账本里的每一个 `evidence` 文件路径或测试结果必须真实存在且与本次执行完全吻合；最终向老板汇报时附上账本点击链接，并主动指出任何值得老板留意的取舍点（`Attention`）。
