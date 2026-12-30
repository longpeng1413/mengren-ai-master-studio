import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { appendFileSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { cpus, loadavg, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = resolve(__dirname, '..');
const HOOK_CLI = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-delivery-gate-hook.mjs');
const MODE_ROOT = join(KIT_ROOT, '01-核心毕业插件', 'mengren-master-studio', 'skills', 'pstack-mode');

const stopMod = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'stop.mjs')).href);
const shellParse = await import(pathToFileURL(join(MODE_ROOT, 'core', 'shell-parse.mjs')).href);

const IS_CI = String(process.env.CI || '').toLowerCase() === 'true';

function calcPercentile(values, ratio) {
  const sorted = [...values].sort((a, b) => a - b);
  if (!sorted.length) return 0;
  if (ratio === 0.5) return sorted[Math.floor(sorted.length / 2)];
  return sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * ratio) - 1)];
}

function summarizeSamples(rawSamples) {
  const sorted = [...rawSamples].sort((a, b) => a - b);
  return {
    samples: rawSamples.map((v) => Number(v.toFixed(2))),
    p50: calcPercentile(rawSamples, 0.5),
    p95: calcPercentile(rawSamples, 0.95),
    min: sorted[0],
    max: sorted[sorted.length - 1],
  };
}

function evaluateReadPerfGate(readP50, bareP50, { isCi = IS_CI } = {}) {
  const netMs = readP50 - bareP50;
  const strictLegacyBudgetMs = 60;
  const passesLegacy60ms = readP50 < strictLegacyBudgetMs;
  const effectiveCeiling = Math.min(90, Math.max(strictLegacyBudgetMs, bareP50 + 15));
  const ok = netMs < 15 && readP50 < effectiveCeiling;
  return {
    ok,
    isCi: Boolean(isCi),
    readP50,
    bareP50,
    netMs,
    strictLegacyBudgetMs,
    passesLegacy60ms,
    effectiveCeiling,
  };
}

function evaluateWriteOrCmdPerfGate(p50, { isCi = IS_CI } = {}) {
  const ceilingMs = 120;
  return {
    ok: p50 < ceilingMs,
    isCi: Boolean(isCi),
    p50,
    ceilingMs,
  };
}

function runSingleBareNode() {
  const t0 = performance.now();
  const r = spawnSync(process.execPath, ['-e', ''], { encoding: 'utf8', windowsHide: true });
  const dt = performance.now() - t0;
  assert.equal(r.status, 0, `bare node run failed: ${r.stderr}`);
  return dt;
}

function runSingleHook(args, input, env) {
  const t0 = performance.now();
  const r = spawnSync(process.execPath, [HOOK_CLI, ...args], {
    input,
    encoding: 'utf8',
    windowsHide: true,
    env,
  });
  const dt = performance.now() - t0;
  assert.equal(r.status, 0, `hook run failed: ${r.stderr}`);
  return dt;
}

function benchInterleaved(entries, runs = 15, envExtra = {}) {
  const env = { ...process.env, STUDIO_HOOK_DISABLE_LOG: '1', ...envExtra };
  const prepared = entries.map((e) => ({
    key: e.key,
    bare: Boolean(e.bare),
    args: e.args || [],
    input: e.bare ? undefined : JSON.stringify(e.payload),
  }));
  for (const item of prepared) {
    if (item.bare) runSingleBareNode();
    else runSingleHook(item.args, item.input, env);
  }
  const buckets = Object.fromEntries(prepared.map((p) => [p.key, []]));
  for (let i = 0; i < runs; i++) {
    for (let j = 0; j < prepared.length; j++) {
      const item = prepared[(i + j) % prepared.length];
      const dt = item.bare ? runSingleBareNode() : runSingleHook(item.args, item.input, env);
      buckets[item.key].push(dt);
    }
  }
  const stats = {};
  for (const item of prepared) {
    stats[item.key] = summarizeSamples(buckets[item.key]);
  }
  return { runs, stats, rawBuckets: buckets };
}

test('S4-0: 本地与 CI 性能门禁确定性边界测试（59.9/60、14.9/15、89.9/90、119.9/120）', () => {
  for (const isCi of [false, true]) {
    const legPass = evaluateReadPerfGate(59.9, 50, { isCi });
    assert.equal(legPass.passesLegacy60ms, true, `isCi=${isCi}: 59.9 必须命中 passesLegacy60ms`);
    assert.equal(legPass.ok, true);

    const legEq = evaluateReadPerfGate(60, 50, { isCi });
    assert.equal(legEq.passesLegacy60ms, false, `isCi=${isCi}: 60.0 不得命中 passesLegacy60ms（禁止 CI 放宽到 80）`);
    assert.equal(legEq.strictLegacyBudgetMs, 60);
    assert.equal(legEq.ok, true, 'bare=50, read=60 时 net=10<15 且 60<65 应通过双阈值');

    const netPass = evaluateReadPerfGate(64.9, 50, { isCi });
    assert.equal(netPass.ok, true, `isCi=${isCi}: net=14.9 < 15 应通过`);
    assert.equal(netPass.passesLegacy60ms, false, `isCi=${isCi}: 64.9 不得误报 passesLegacy60ms`);

    const netEq = evaluateReadPerfGate(65, 50, { isCi });
    assert.equal(netEq.ok, false, `isCi=${isCi}: net=15.0 必须拒绝`);

    const negNet = evaluateReadPerfGate(48.5, 50, { isCi });
    assert.equal(negNet.netMs, -1.5, `isCi=${isCi}: 负净增量必须保留原值不得抹零`);
    assert.equal(negNet.ok, true);

    const ceilPass = evaluateReadPerfGate(89.9, 80, { isCi });
    assert.equal(ceilPass.effectiveCeiling, 90);
    assert.equal(ceilPass.ok, true, `isCi=${isCi}: read=89.9 < 90 且 net=9.9 < 15 应通过`);

    const ceilEq = evaluateReadPerfGate(90, 80, { isCi });
    assert.equal(ceilEq.effectiveCeiling, 90);
    assert.equal(ceilEq.ok, false, `isCi=${isCi}: read=90.0 达到硬上限必须拒绝`);

    const noCeilRounding = evaluateReadPerfGate(65.4, 50.6, { isCi });
    assert.ok(Math.abs(noCeilRounding.effectiveCeiling - 65.6) < 1e-9, '动态上限不得用 Math.ceil 放大');
    assert.equal(noCeilRounding.ok, true);

    assert.equal(evaluateWriteOrCmdPerfGate(119.9, { isCi }).ok, true, `isCi=${isCi}: 119.9 < 120 应通过`);
    assert.equal(evaluateWriteOrCmdPerfGate(120, { isCi }).ok, false, `isCi=${isCi}: 120.0 达到绝对上限必须拒绝`);
    assert.equal(
      evaluateWriteOrCmdPerfGate(140, { isCi }).ok,
      false,
      `isCi=${isCi}: 写入/命令绝对 140ms 必须拒绝（禁止 CI 仅按净增量 150ms 放行）`,
    );
  }
});

test('S4-1: read_file 非图片 post-tool 交替测量双阈值（netMs < 15ms 且 p50 < min(90, max(60, bare+15))，本地与 CI 统一真实 60ms 观测）', () => {
  const sb = mkdtempSync(join(tmpdir(), 's4-read-'));
  try {
    const runs = 15;
    const { stats, rawBuckets } = benchInterleaved(
      [
        { key: 'bare', bare: true },
        {
          key: 'read_file',
          args: ['--event', 'post-tool'],
          payload: {
            cwd: KIT_ROOT,
            toolCall: { name: 'read_file', args: { Path: join(KIT_ROOT, 'package.json') } },
          },
        },
      ],
      runs,
      { STUDIO_GATE_STATE_DIR: sb },
    );
    const bareRes = stats.bare;
    const readRes = stats.read_file;
    const pairedNets = rawBuckets.read_file.map((v, idx) => v - rawBuckets.bare[idx]);
    const medianPairedNet = calcPercentile(pairedNets, 0.5);
    const verdict = evaluateReadPerfGate(readRes.p50, bareRes.p50, { isCi: IS_CI });
    const hostLoad = { cpuCount: cpus().length, load1m: Number(loadavg()[0].toFixed(2)), nodeVersion: process.version };
    console.log(
      '[S4-1 read_file post-tool]',
      JSON.stringify({
        runs,
        p50: Number(readRes.p50.toFixed(2)),
        p95: Number(readRes.p95.toFixed(2)),
        bareNodeP50: Number(bareRes.p50.toFixed(2)),
        bareNodeP95: Number(bareRes.p95.toFixed(2)),
        netMs: Number(verdict.netMs.toFixed(2)),
        medianPairedNet: Number(medianPairedNet.toFixed(2)),
        strictLegacyBudgetMs: verdict.strictLegacyBudgetMs,
        passesLegacy60ms: verdict.passesLegacy60ms,
        effectiveCeiling: Number(verdict.effectiveCeiling.toFixed(2)),
        rawReadMs: readRes.samples,
        rawBareMs: bareRes.samples,
        hostLoad,
        isCi: IS_CI,
      }),
    );
    assert.ok(
      verdict.netMs < 15,
      `read_file 非图片 post-tool 净增量 net=${verdict.netMs.toFixed(2)}ms (p50=${readRes.p50.toFixed(2)}ms, bare=${bareRes.p50.toFixed(2)}ms)，超过 15ms 净开销上限`,
    );
    assert.ok(
      readRes.p50 < verdict.effectiveCeiling,
      `read_file 非图片 post-tool p50=${readRes.p50.toFixed(2)}ms (bare=${bareRes.p50.toFixed(2)}ms, net=${verdict.netMs.toFixed(2)}ms, load=${hostLoad.load1m})，超过上限 ${verdict.effectiveCeiling.toFixed(2)}ms`,
    );
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S4-2: run_command 正常命令 pre-tool 本地与 CI 全部按绝对 p50 < 120ms 执行', () => {
  const sb = mkdtempSync(join(tmpdir(), 's4-pre-'));
  try {
    const ws = join(sb, 'ws');
    const stateDir = join(sb, 'state');
    mkdirSync(ws, { recursive: true });
    mkdirSync(stateDir, { recursive: true });
    writeFileSync(join(ws, 'package.json'), JSON.stringify({ name: 'perf-demo', scripts: { test: 'node -e "0"' } }));

    const runs = 11;
    const { stats } = benchInterleaved(
      [
        { key: 'bare', bare: true },
        {
          key: 'git_status',
          args: ['--event', 'pre-tool'],
          payload: { cwd: ws, toolCall: { name: 'run_command', args: { CommandLine: 'git status' } } },
        },
        {
          key: 'npm_test',
          args: ['--event', 'pre-tool'],
          payload: { cwd: ws, toolCall: { name: 'run_command', args: { CommandLine: 'npm test' } } },
        },
      ],
      runs,
      { STUDIO_GATE_STATE_DIR: stateDir },
    );
    const bareP50 = stats.bare.p50;
    const gitRes = stats.git_status;
    const npmRes = stats.npm_test;
    const gitGate = evaluateWriteOrCmdPerfGate(gitRes.p50, { isCi: IS_CI });
    const npmGate = evaluateWriteOrCmdPerfGate(npmRes.p50, { isCi: IS_CI });
    console.log(
      '[S4-2 pre-tool git status]',
      JSON.stringify({
        runs,
        p50: Number(gitRes.p50.toFixed(2)),
        p95: Number(gitRes.p95.toFixed(2)),
        bareNodeP50: Number(bareP50.toFixed(2)),
        netMs: Number((gitRes.p50 - bareP50).toFixed(2)),
        rawMs: gitRes.samples,
        isCi: IS_CI,
      }),
    );
    console.log(
      '[S4-2 pre-tool npm test]',
      JSON.stringify({
        runs,
        p50: Number(npmRes.p50.toFixed(2)),
        p95: Number(npmRes.p95.toFixed(2)),
        bareNodeP50: Number(bareP50.toFixed(2)),
        netMs: Number((npmRes.p50 - bareP50).toFixed(2)),
        rawMs: npmRes.samples,
        isCi: IS_CI,
      }),
    );
    assert.ok(
      gitGate.ok,
      `pre-tool (git status) p50=${gitRes.p50.toFixed(2)}ms (bare=${bareP50.toFixed(2)}ms)，超过绝对 120ms 上限`,
    );
    assert.ok(
      npmGate.ok,
      `pre-tool (npm test) p50=${npmRes.p50.toFixed(2)}ms (bare=${bareP50.toFixed(2)}ms)，超过绝对 120ms 上限`,
    );

    const injectRes = spawnSync(process.execPath, [HOOK_CLI, '--event', 'pre-tool'], {
      input: JSON.stringify({
        cwd: ws,
        toolCall: { name: 'run_command', args: { CommandLine: 'git status && rm -rf ~' } },
      }),
      encoding: 'utf8',
      windowsHide: true,
      env: { ...process.env, STUDIO_HOOK_DISABLE_LOG: '1', STUDIO_GATE_STATE_DIR: stateDir },
    });
    assert.equal(injectRes.status, 0);
    assert.equal(JSON.parse(injectRes.stdout).decision, 'deny', '含命令拼接的高危指令绝不得命中快车道');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S4-3: 50MB transcript.jsonl 下 syncSubagentsFromTranscript 首次 < 500ms 且增量续读 < 50ms', () => {
  const sb = mkdtempSync(join(tmpdir(), 's4-50mb-'));
  try {
    const tp = join(sb, 'transcript.jsonl');
    const pad = 'x'.repeat(2000);
    const filler = `${JSON.stringify({ type: 'TOOL_OUTPUT', content: pad })}\n`;
    const targetBytes = 50 * 1024 * 1024;
    const chunks = [];
    let bytes = 0;
    const fillerLen = Buffer.byteLength(filler);
    while (bytes < targetBytes) {
      chunks.push(filler);
      bytes += fillerLen;
    }
    const tNow = new Date().toISOString();
    const cid1 = '11111111-1111-1111-1111-111111111111';
    const cid2 = '22222222-2222-2222-2222-222222222222';
    chunks.push(
      `${JSON.stringify({ type: 'PLANNER_RESPONSE', created_at: tNow, tool_calls: [{ name: 'invoke_subagent', args: { TypeName: 'pstack-builder' } }] })}\n`,
    );
    chunks.push(
      `${JSON.stringify({ type: 'GENERIC', content: `Created the following subagent: {"conversationId":"${cid1}"}` })}\n`,
    );
    chunks.push(
      `${JSON.stringify({ source: 'SYSTEM', type: 'SYSTEM_MESSAGE', created_at: tNow, content: `[Message] timestamp=${tNow} sender=${cid1} build ok` })}\n`,
    );
    writeFileSync(tp, chunks.join(''), 'utf8');

    const state = {
      subagents: {},
      dispatchedRoles: {},
      knownSubagentConversationIds: [],
      subagentRoleByConvId: {},
      mutatedFiles: [],
      lastGreenClearedAt: 0,
    };

    const t0 = performance.now();
    const mutated1 = stopMod.syncSubagentsFromTranscript(state, { transcriptPath: tp }, { codeChangedFiles: [] });
    const coldMs = Number((performance.now() - t0).toFixed(1));
    assert.equal(mutated1, true);
    assert.ok(state.subagents['pstack-builder']?.lastOkAt > 0, '冷扫描必须识别 pstack-builder 完成记录');

    const tNext = new Date(Date.now() + 2000).toISOString();
    appendFileSync(
      tp,
      [
        JSON.stringify({
          type: 'PLANNER_RESPONSE',
          created_at: tNext,
          tool_calls: [{ name: 'invoke_subagent', args: { TypeName: 'pstack-qa-monkey' } }],
        }),
        JSON.stringify({ type: 'GENERIC', content: `Created the following subagent: {"conversationId":"${cid2}"}` }),
        JSON.stringify({
          source: 'SYSTEM',
          type: 'SYSTEM_MESSAGE',
          created_at: tNext,
          content: `[Message] timestamp=${tNext} sender=${cid2} qa pass`,
        }),
      ].join('\n') + '\n',
      'utf8',
    );

    const t1 = performance.now();
    const mutated2 = stopMod.syncSubagentsFromTranscript(state, { transcriptPath: tp }, { codeChangedFiles: [] });
    const incrMs = Number((performance.now() - t1).toFixed(1));
    assert.equal(mutated2, true);
    assert.ok(state.subagents['pstack-qa-monkey']?.lastOkAt > 0, '增量续读必须识别新增的 pstack-qa-monkey 完成记录');

    const t2 = performance.now();
    const mutated3 = stopMod.syncSubagentsFromTranscript(state, { transcriptPath: tp }, { codeChangedFiles: [] });
    const noopMs = Number((performance.now() - t2).toFixed(1));
    assert.equal(mutated3, false);

    console.log(
      '[S4-3 50MB transcript]',
      JSON.stringify({ sizeMB: Number((bytes / 1024 / 1024).toFixed(1)), coldMs, incrMs, noopMs, isCi: IS_CI }),
    );
    assert.ok(coldMs < (IS_CI ? 1500 : 500), `50MB transcript 首次扫描耗时 ${coldMs}ms，超过阈值`);
    assert.ok(incrMs < (IS_CI ? 150 : 50), `50MB transcript 增量续读耗时 ${incrMs}ms，超过阈值`);
    assert.ok(noopMs < (IS_CI ? 30 : 10), `50MB transcript 无新增时重复检查耗时 ${noopMs}ms，超过阈值`);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S4-4: edit_file 与 write_file 短/长会话 post-tool 均按绝对 p50 < 120ms 执行（保留长会话治理与 handoff 落盘）+ shell-parse 缓存有效', () => {
  const sb = mkdtempSync(join(tmpdir(), 's4-write-'));
  try {
    const ws = join(sb, 'ws');
    const stateDir = join(sb, 'state');
    mkdirSync(join(ws, 'src'), { recursive: true });
    mkdirSync(stateDir, { recursive: true });
    writeFileSync(join(ws, 'package.json'), '{"name":"w-demo"}\n');
    const targetFile = join(ws, 'src', 'app.mjs');
    writeFileSync(targetFile, 'export const v = 1;\n');

    const env = { ...process.env, STUDIO_HOOK_DISABLE_LOG: '1', STUDIO_GATE_STATE_DIR: stateDir };
    const editInput = JSON.stringify({
      cwd: ws,
      toolCall: { name: 'edit_file', args: { Path: targetFile, Target: '1', Replacement: '2' } },
    });
    const writeInput = JSON.stringify({
      cwd: ws,
      toolCall: { name: 'write_file', args: { Path: targetFile, CodeContent: 'export const v = 2;\n' } },
    });

    runSingleBareNode();
    runSingleHook(['--event', 'post-tool'], editInput, env);

    const shortEdit = [];
    const shortWrite = [];
    const longEdit = [];
    const longWrite = [];
    const bareSamples = [];
    for (let i = 2; i <= 35; i++) {
      if (i % 3 === 0) bareSamples.push(runSingleBareNode());
      const isEdit = i % 2 === 0;
      const dt = runSingleHook(['--event', 'post-tool'], isEdit ? editInput : writeInput, env);
      if (i <= 19) (isEdit ? shortEdit : shortWrite).push(dt);
      else if (i >= 21) (isEdit ? longEdit : longWrite).push(dt);
    }

    const bareSummary = summarizeSamples(bareSamples);
    const shortEditSummary = summarizeSamples(shortEdit);
    const shortWriteSummary = summarizeSamples(shortWrite);
    const longEditSummary = summarizeSamples(longEdit);
    const longWriteSummary = summarizeSamples(longWrite);

    const handoffPath = join(ws, '.audit', 'handoff-latest.md');
    assert.ok(readFileSync(handoffPath, 'utf8').includes('Studio Session Handoff'), '长会话超过 25 次写入后必须保留 handoff-latest.md 治理落盘');

    for (const [label, summary] of [
      ['[S4-4 edit_file post-tool short(<20)]', shortEditSummary],
      ['[S4-4 write_file post-tool short(<20)]', shortWriteSummary],
      ['[S4-4 edit_file post-tool long(>=21)]', longEditSummary],
      ['[S4-4 write_file post-tool long(>=21)]', longWriteSummary],
    ]) {
      const gate = evaluateWriteOrCmdPerfGate(summary.p50, { isCi: IS_CI });
      console.log(
        label,
        JSON.stringify({
          p50: Number(summary.p50.toFixed(2)),
          p95: Number(summary.p95.toFixed(2)),
          bareNodeP50: Number(bareSummary.p50.toFixed(2)),
          netMs: Number((summary.p50 - bareSummary.p50).toFixed(2)),
          rawMs: summary.samples,
          isCi: IS_CI,
        }),
      );
      assert.ok(gate.ok, `${label} p50=${summary.p50.toFixed(2)}ms 超过绝对 120ms 上限 (isCi=${IS_CI})`);
    }

    const complexCmd = 'bash -c "set -e; npm run build && git status --porcelain && echo done"';
    const first = shellParse.unwrapSubshellCommands(complexCmd);
    const t0 = performance.now();
    for (let i = 0; i < 500; i++) {
      const cur = shellParse.unwrapSubshellCommands(complexCmd);
      assert.deepEqual(cur, first);
    }
    const dt = Number((performance.now() - t0).toFixed(2));
    console.log('[S4-4 shell-parse 500x cached]', JSON.stringify({ ms: dt, isCi: IS_CI }));
    assert.ok(dt < (IS_CI ? 80 : 30), `500 次重复 unwrapSubshellCommands 耗时 ${dt}ms，缓存未生效`);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S4-5: 安装/更新将 PreToolUse 合并为单进程（1 进程拦截全量危险命令），独立插件原件保持自带护栏且防伪造委派', async () => {
  const { countActiveHostPreToolUseHooks, DELIVERY_GATE_HOOK_KEY_NAME, resolveKitPaths } = await import(
    pathToFileURL(join(KIT_ROOT, 'scripts', 'lib', 'kit-utils.mjs')).href
  );
  const installScript = join(KIT_ROOT, 'scripts', 'install.mjs');
  const updateScript = join(KIT_ROOT, 'scripts', 'update.mjs');
  const verifyScript = join(KIT_ROOT, 'scripts', 'verify-install.mjs');
  const dangerCmds = [
    'git push origin main --force',
    'git push -f origin main',
    'git push origin +main',
    'rm -rf ~',
    'git clean -fdx',
    'Remove-Item -Recurse -Force C:/',
  ];
  const sb = mkdtempSync(join(tmpdir(), 's4-pretool-single-'));
  try {
    const fullHome = join(sb, 'full-home');
    mkdirSync(fullHome, { recursive: true });
    const fullInst = spawnSync(
      process.execPath,
      [installScript, '--with-recommended-rules', '--yes', '--skip-tests', '--target-home', fullHome],
      { cwd: KIT_ROOT, encoding: 'utf8', windowsHide: true },
    );
    assert.equal(fullInst.status, 0, `完整安装失败: ${fullInst.stderr}`);
    const fullJson = JSON.parse(fullInst.stdout);
    assert.equal(fullJson.preToolUseConsolidated, true, '完整安装必须启用 PreToolUse 单进程合并');
    assert.equal(fullJson.verification?.checks?.preToolUseConsolidation?.ok, true);

    const fullPaths = resolveKitPaths({ kitRoot: KIT_ROOT, targetHome: fullHome });
    const fullCount = countActiveHostPreToolUseHooks({
      hooksPath: fullPaths.hooksPath,
      targetPluginDir: fullPaths.targetPluginDir,
      studioOnly: true,
    });
    assert.equal(
      fullCount.total,
      1,
      `完整安装宿主侧应仅注册 1 个 PreToolUse 进程，实际=${fullCount.total} (${JSON.stringify(fullCount.commands)})`,
    );
    assert.equal(fullCount.pluginRootCommands.length, 0, '完整安装时插件根 hooks.json 不得重复注册 PreToolUse');
    assert.equal(
      fullCount.pluginNestedCommands.length,
      0,
      '完整安装时插件嵌套 hooks/hooks.json 不得重复注册 PreToolUse',
    );

    const installedGate = join(fullPaths.toolsDir, 'studio-delivery-gate-hook.mjs');
    for (const dangerCmd of dangerCmds) {
      const r = spawnSync(process.execPath, [installedGate, '--event', 'pre-tool'], {
        input: JSON.stringify({ cwd: sb, toolCall: { name: 'run_command', args: { CommandLine: dangerCmd } } }),
        encoding: 'utf8',
        windowsHide: true,
        env: { ...process.env, STUDIO_HOOK_DISABLE_LOG: '1', STUDIO_GATE_STATE_DIR: join(sb, 'st') },
      });
      assert.equal(r.status, 0, r.stderr);
      const out = JSON.parse(r.stdout.trim() || '{}');
      assert.equal(out.decision, 'deny', `单进程 PreToolUse 必须拦截危险命令: ${dangerCmd}`);
    }

    const coreHome = join(sb, 'core-home');
    mkdirSync(coreHome, { recursive: true });
    const coreInst = spawnSync(
      process.execPath,
      [installScript, '--core-only', '--yes', '--skip-tests', '--target-home', coreHome],
      { cwd: KIT_ROOT, encoding: 'utf8', windowsHide: true },
    );
    assert.equal(coreInst.status, 0, `core-only 安装失败: ${coreInst.stderr}`);
    const coreJson = JSON.parse(coreInst.stdout);
    assert.equal(coreJson.preToolUseConsolidated, true, 'core-only 已装全局 PreToolUse 时同样应合并为单进程');
    const corePaths = resolveKitPaths({ kitRoot: KIT_ROOT, targetHome: coreHome });
    const coreCount = countActiveHostPreToolUseHooks({
      hooksPath: corePaths.hooksPath,
      targetPluginDir: corePaths.targetPluginDir,
      studioOnly: true,
    });
    assert.equal(coreCount.total, 1, `core-only 安装宿主侧同样应仅注册 1 个 PreToolUse 进程，实际=${coreCount.total}`);

    const legacyHome = join(sb, 'legacy-home');
    const legacyPaths = resolveKitPaths({ kitRoot: KIT_ROOT, targetHome: legacyHome });
    mkdirSync(dirname(legacyPaths.installStatePath), { recursive: true });
    writeFileSync(
      legacyPaths.installStatePath,
      JSON.stringify(
        { schema: 2, version: '2.1.0', withRecommendedRules: false, installedOptionalRules: [] },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    const upgRun = spawnSync(
      process.execPath,
      [updateScript, '--skip-pull', '--skip-tests', '--target-home', legacyHome],
      { cwd: KIT_ROOT, encoding: 'utf8', windowsHide: true },
    );
    assert.equal(upgRun.status, 0, `老用户无参 update 失败: ${upgRun.stderr}`);
    const upgCount = countActiveHostPreToolUseHooks({
      hooksPath: legacyPaths.hooksPath,
      targetPluginDir: legacyPaths.targetPluginDir,
      studioOnly: true,
    });
    assert.equal(upgCount.total, 1, `老用户升级后活跃 PreToolUse 应自动收敛为 1，实际=${upgCount.total}`);

    const standalonePluginDir = join(KIT_ROOT, '01-核心毕业插件', 'mengren-master-studio');
    const standaloneCount = countActiveHostPreToolUseHooks({
      hooksPath: '',
      targetPluginDir: standalonePluginDir,
      studioOnly: true,
    });
    assert.equal(standaloneCount.pluginRootCommands.length, 1, '源插件原件根 hooks.json 必须保持独立 PreToolUse');
    assert.equal(
      standaloneCount.pluginNestedCommands.length,
      1,
      '源插件原件嵌套 hooks/hooks.json 必须保持独立 PreToolUse',
    );
    const standaloneGuard = join(standalonePluginDir, 'hooks', 'studio-pre-tool-guard.mjs');
    for (const dangerCmd of dangerCmds) {
      const r = spawnSync(process.execPath, [standaloneGuard], {
        input: JSON.stringify({ toolCall: { args: { CommandLine: dangerCmd } } }),
        encoding: 'utf8',
        windowsHide: true,
      });
      assert.equal(r.status, 0, r.stderr);
      const out = JSON.parse(r.stdout.trim() || '{}');
      assert.equal(out.decision, 'deny', `独立插件原件护栏必须拦截危险命令: ${dangerCmd}`);
    }

    const ghDoc = JSON.parse(readFileSync(fullPaths.hooksPath, 'utf8'));
    delete ghDoc[DELIVERY_GATE_HOOK_KEY_NAME];
    writeFileSync(fullPaths.hooksPath, JSON.stringify(ghDoc, null, 2) + '\n', 'utf8');
    const tamperVer = spawnSync(process.execPath, [verifyScript, '--skip-tests', '--target-home', fullHome], {
      cwd: KIT_ROOT,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.notEqual(tamperVer.status, 0, '删掉全局 PreToolUse 后自检必须失败');
    const tamperJson = JSON.parse(tamperVer.stdout || '{}');
    assert.ok(
      (tamperJson.errors || []).some((e) => e.includes('PLUGIN_FILE_HASH_MISMATCH:hooks.json')),
      `全局 PreToolUse 失效时不得把空插件 hooks.json 映射为原件一致: ${JSON.stringify(tamperJson.errors)}`,
    );
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});
