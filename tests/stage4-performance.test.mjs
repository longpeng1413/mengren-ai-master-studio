import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { appendFileSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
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

function benchBareNode(runs = 9) {
  const warm = spawnSync(process.execPath, ['-e', ''], { encoding: 'utf8', windowsHide: true });
  assert.equal(warm.status, 0, `bare node warmup failed: ${warm.stderr}`);
  const times = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    const r = spawnSync(process.execPath, ['-e', ''], { encoding: 'utf8', windowsHide: true });
    const dt = performance.now() - t0;
    assert.equal(r.status, 0, `bare node run ${i} failed: ${r.stderr}`);
    times.push(dt);
  }
  times.sort((a, b) => a - b);
  return {
    p50: Number(times[Math.floor(times.length / 2)].toFixed(1)),
    p95: Number(times[Math.min(times.length - 1, Math.floor(times.length * 0.95))].toFixed(1)),
    min: Number(times[0].toFixed(1)),
    max: Number(times[times.length - 1].toFixed(1)),
  };
}

const BARE_NODE_BENCH = benchBareNode(9);
const BARE_NODE_P50 = BARE_NODE_BENCH.p50;

function benchHook(args, payload, runs = 9, envExtra = {}) {
  const input = JSON.stringify(payload);
  const env = { ...process.env, STUDIO_HOOK_DISABLE_LOG: '1', ...envExtra };
  const warm = spawnSync(process.execPath, [HOOK_CLI, ...args], {
    input,
    encoding: 'utf8',
    windowsHide: true,
    env,
  });
  assert.equal(warm.status, 0, `warmup failed: ${warm.stderr}`);
  const times = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    const r = spawnSync(process.execPath, [HOOK_CLI, ...args], {
      input,
      encoding: 'utf8',
      windowsHide: true,
      env,
    });
    const dt = performance.now() - t0;
    assert.equal(r.status, 0, `run ${i} failed: ${r.stderr}`);
    times.push(dt);
  }
  times.sort((a, b) => a - b);
  return {
    p50: Number(times[Math.floor(times.length / 2)].toFixed(1)),
    p95: Number(times[Math.min(times.length - 1, Math.floor(times.length * 0.95))].toFixed(1)),
    min: Number(times[0].toFixed(1)),
    max: Number(times[times.length - 1].toFixed(1)),
  };
}

test('S4-1: read_file 非图片 post-tool 零重模块短路（本地 p50 < 60ms，全环境净增量 netMs < 15ms 且 p50 < 80ms）', () => {
  const sb = mkdtempSync(join(tmpdir(), 's4-read-'));
  try {
    const res = benchHook(
      ['--event', 'post-tool'],
      {
        cwd: KIT_ROOT,
        toolCall: { name: 'read_file', args: { Path: join(KIT_ROOT, 'package.json') } },
      },
      9,
      { STUDIO_GATE_STATE_DIR: sb },
    );
    const netMs = Number(Math.max(0, res.p50 - BARE_NODE_P50).toFixed(1));
    console.log('[S4-1 read_file post-tool]', JSON.stringify({ ...res, bareNodeP50: BARE_NODE_P50, netMs, isCi: IS_CI }));
    assert.ok(netMs < 15, `read_file 非图片 post-tool 净增量 net=${netMs}ms (p50=${res.p50}ms, bare=${BARE_NODE_P50}ms)，超过 15ms 净开销上限`);
    if (IS_CI) {
      assert.ok(res.p50 < 80, `CI read_file 非图片 post-tool p50=${res.p50}ms (bare=${BARE_NODE_P50}ms, net=${netMs}ms)，超过 80ms 上限`);
    } else {
      assert.ok(res.p50 < 60, `read_file 非图片 post-tool p50=${res.p50}ms (bare=${BARE_NODE_P50}ms, net=${netMs}ms)，超过 60ms 阈值`);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S4-2: run_command 正常命令 pre-tool p50 < 120ms（不放宽 CI 阈值）', () => {
  const sb = mkdtempSync(join(tmpdir(), 's4-pre-'));
  try {
    const ws = join(sb, 'ws');
    const stateDir = join(sb, 'state');
    mkdirSync(ws, { recursive: true });
    mkdirSync(stateDir, { recursive: true });
    writeFileSync(join(ws, 'package.json'), JSON.stringify({ name: 'perf-demo', scripts: { test: 'node -e "0"' } }));

    const gitRes = benchHook(
      ['--event', 'pre-tool'],
      {
        cwd: ws,
        toolCall: { name: 'run_command', args: { CommandLine: 'git status' } },
      },
      9,
      { STUDIO_GATE_STATE_DIR: stateDir },
    );
    const npmRes = benchHook(
      ['--event', 'pre-tool'],
      {
        cwd: ws,
        toolCall: { name: 'run_command', args: { CommandLine: 'npm test' } },
      },
      9,
      { STUDIO_GATE_STATE_DIR: stateDir },
    );
    const gitNetMs = Number(Math.max(0, gitRes.p50 - BARE_NODE_P50).toFixed(1));
    const npmNetMs = Number(Math.max(0, npmRes.p50 - BARE_NODE_P50).toFixed(1));
    console.log('[S4-2 pre-tool git status]', JSON.stringify({ ...gitRes, bareNodeP50: BARE_NODE_P50, netMs: gitNetMs, isCi: IS_CI }));
    console.log('[S4-2 pre-tool npm test]', JSON.stringify({ ...npmRes, bareNodeP50: BARE_NODE_P50, netMs: npmNetMs, isCi: IS_CI }));
    assert.ok(gitRes.p50 < 120, `pre-tool (git status) p50=${gitRes.p50}ms (bare=${BARE_NODE_P50}ms, net=${gitNetMs}ms)，超过 120ms 阈值`);
    assert.ok(npmRes.p50 < 120, `pre-tool (npm test) p50=${npmRes.p50}ms (bare=${BARE_NODE_P50}ms, net=${npmNetMs}ms)，超过 120ms 阈值`);

    // 防绕过回归：含命令注入/元字符的 git status 绝不走快车道，必须落回完整护栏拦截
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
    chunks.push(`${JSON.stringify({ type: 'PLANNER_RESPONSE', created_at: tNow, tool_calls: [{ name: 'invoke_subagent', args: { TypeName: 'pstack-builder' } }] })}\n`);
    chunks.push(`${JSON.stringify({ type: 'GENERIC', content: `Created the following subagent: {"conversationId":"${cid1}"}` })}\n`);
    chunks.push(`${JSON.stringify({ source: 'SYSTEM', type: 'SYSTEM_MESSAGE', created_at: tNow, content: `[Message] timestamp=${tNow} sender=${cid1} build ok` })}\n`);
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
        JSON.stringify({ type: 'PLANNER_RESPONSE', created_at: tNext, tool_calls: [{ name: 'invoke_subagent', args: { TypeName: 'pstack-qa-monkey' } }] }),
        JSON.stringify({ type: 'GENERIC', content: `Created the following subagent: {"conversationId":"${cid2}"}` }),
        JSON.stringify({ source: 'SYSTEM', type: 'SYSTEM_MESSAGE', created_at: tNext, content: `[Message] timestamp=${tNext} sender=${cid2} qa pass` }),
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

    console.log('[S4-3 50MB transcript]', JSON.stringify({ sizeMB: Number((bytes / 1024 / 1024).toFixed(1)), coldMs, incrMs, noopMs, isCi: IS_CI }));
    assert.ok(coldMs < (IS_CI ? 1500 : 500), `50MB transcript 首次扫描耗时 ${coldMs}ms，超过阈值`);
    assert.ok(incrMs < (IS_CI ? 150 : 50), `50MB transcript 增量续读耗时 ${incrMs}ms，超过阈值`);
    assert.ok(noopMs < (IS_CI ? 30 : 10), `50MB transcript 无新增时重复检查耗时 ${noopMs}ms，超过阈值`);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S4-4: 写工具 post-tool 跳过冗余 git 扫描 + shell-parse 重复命令解析缓存有效', () => {
  const sb = mkdtempSync(join(tmpdir(), 's4-write-'));
  try {
    const ws = join(sb, 'ws');
    const stateDir = join(sb, 'state');
    mkdirSync(join(ws, 'src'), { recursive: true });
    mkdirSync(stateDir, { recursive: true });
    writeFileSync(join(ws, 'package.json'), '{"name":"w-demo"}\n');
    const targetFile = join(ws, 'src', 'app.mjs');
    writeFileSync(targetFile, 'export const v = 1;\n');

    const writeRes = benchHook(
      ['--event', 'post-tool'],
      {
        cwd: ws,
        toolCall: { name: 'edit_file', args: { Path: targetFile, Target: '1', Replacement: '2' } },
      },
      7,
      { STUDIO_GATE_STATE_DIR: stateDir },
    );
    const writeNetMs = Number(Math.max(0, writeRes.p50 - BARE_NODE_P50).toFixed(1));
    console.log('[S4-4 write_file post-tool]', JSON.stringify({ ...writeRes, bareNodeP50: BARE_NODE_P50, netMs: writeNetMs, isCi: IS_CI }));
    if (IS_CI) {
      assert.ok(writeNetMs < 150, `CI edit_file post-tool 净增量=${writeNetMs}ms (p50=${writeRes.p50}ms, bare=${BARE_NODE_P50}ms)，超过 150ms 目标`);
    } else {
      assert.ok(writeRes.p50 < 120, `edit_file post-tool p50=${writeRes.p50}ms，超过 120ms 目标`);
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
  const { readFileSync } = await import('node:fs');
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
    assert.equal(fullCount.total, 1, `完整安装宿主侧应仅注册 1 个 PreToolUse 进程，实际=${fullCount.total} (${JSON.stringify(fullCount.commands)})`);
    assert.equal(fullCount.pluginRootCommands.length, 0, '完整安装时插件根 hooks.json 不得重复注册 PreToolUse');
    assert.equal(fullCount.pluginNestedCommands.length, 0, '完整安装时插件嵌套 hooks/hooks.json 不得重复注册 PreToolUse');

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
      JSON.stringify({ schema: 2, version: '2.1.0', withRecommendedRules: false, installedOptionalRules: [] }, null, 2) + '\n',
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
    assert.equal(standaloneCount.pluginNestedCommands.length, 1, '源插件原件嵌套 hooks/hooks.json 必须保持独立 PreToolUse');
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
    const tamperVer = spawnSync(
      process.execPath,
      [verifyScript, '--skip-tests', '--target-home', fullHome],
      { cwd: KIT_ROOT, encoding: 'utf8', windowsHide: true },
    );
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
