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

test('S4-1: read_file 非图片 post-tool p50 < 60ms（零重模块短路）', () => {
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
    console.log('[S4-1 read_file post-tool]', JSON.stringify(res));
    assert.ok(res.p50 < 60, `read_file 非图片 post-tool p50=${res.p50}ms，超过 60ms 目标`);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S4-2: run_command 正常命令 pre-tool p50 < 120ms（按事件动态 import + 懒指纹）', () => {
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
    console.log('[S4-2 pre-tool git status]', JSON.stringify(gitRes));
    console.log('[S4-2 pre-tool npm test]', JSON.stringify(npmRes));
    assert.ok(gitRes.p50 < 120, `pre-tool (git status) p50=${gitRes.p50}ms，超过 120ms 目标`);
    assert.ok(npmRes.p50 < 120, `pre-tool (npm test) p50=${npmRes.p50}ms，超过 120ms 目标`);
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

    console.log('[S4-3 50MB transcript]', JSON.stringify({ sizeMB: Number((bytes / 1024 / 1024).toFixed(1)), coldMs, incrMs, noopMs }));
    assert.ok(coldMs < 500, `50MB transcript 首次扫描耗时 ${coldMs}ms，超过 500ms 目标`);
    assert.ok(incrMs < 50, `50MB transcript 增量续读耗时 ${incrMs}ms，超过 50ms 目标`);
    assert.ok(noopMs < 10, `50MB transcript 无新增时重复检查耗时 ${noopMs}ms，超过 10ms 目标`);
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
    console.log('[S4-4 write_file post-tool]', JSON.stringify(writeRes));
    assert.ok(writeRes.p50 < 120, `edit_file post-tool p50=${writeRes.p50}ms，超过 120ms 目标`);

    const complexCmd = 'bash -c "set -e; npm run build && git status --porcelain && echo done"';
    const first = shellParse.unwrapSubshellCommands(complexCmd);
    const t0 = performance.now();
    for (let i = 0; i < 500; i++) {
      const cur = shellParse.unwrapSubshellCommands(complexCmd);
      assert.deepEqual(cur, first);
    }
    const dt = Number((performance.now() - t0).toFixed(2));
    console.log('[S4-4 shell-parse 500x cached]', JSON.stringify({ ms: dt }));
    assert.ok(dt < 30, `500 次重复 unwrapSubshellCommands 耗时 ${dt}ms，缓存未生效`);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});
