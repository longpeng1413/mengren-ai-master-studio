---
name: pstack-perf-bench
description: 性能取证与 Brendan Gregg 科学基准核查技能（土豆姐 benchmark-checklist 本土化版）。在排查软件卡顿、内存上涨、切图延迟，或汇报任何“提速 X 倍 / 耗时降低 X ms”数字前必须激活。
---

# 性能测量与科学爬坡核查 (`pstack-perf-bench`)

在信任、汇报或基于任何性能数字做决策前，逐条过完以下 6 项硬核核查，严禁报“假加速”：

1. **找准真瓶颈（Explain the Limiter）**：慢在海外网络 RTT、串行分页、主线程 `JSON.parse`/同步重排、磁盘重复读块，还是后台协程抢限流槽？拿计时跨度（Span）或日志证据说话，不盲猜。
2. **排除测错对象（Did It Measure Real Work?）**：确认变快不是因为命中了报错早退、返回了空数组 `[]`、跳过了必要校验或砍掉了首屏该有的数据量（例如把 160 根 K 线砍成 25 根伪造秒开）。
3. **区分冷启动与热缓存（Cold vs Warm）**：分别测量并标注**冷启动/冷缓存首拉**与**热内存二次切回**的 `p50 / p95 / max`，绝不用热缓存数字冒充冷启动性能。
4. **重复运行看抖动（Repeat & Distribution）**：至少连续采样多轮，同时关注均值与最差毛刺（`max` / 长任务 `>150ms` 次数）。
5. **端到端用户体感对齐（End-to-End Relevance）**：局部函数快 5ms 但用户切图仍等 3 秒毫无意义；必须以用户点击到画面完整可交互（`readyMs` / `switchMs` / `boot_first_paint`）为准。
6. **锁进性能门禁（Lock the Budget）**：性能优化验证有效后，将新的耗时或包体积红线固化进 `perf-gate` / `desktop-plan` 预算，防止后续改代码悄悄退化。
