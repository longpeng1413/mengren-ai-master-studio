import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import {
  acquireStudioLease,
  amendOnePageContract,
  backfillStudioLesson,
  evaluateTaskDelivery,
  extractDeclaredEntrypoints,
  extractDeclaredOutputTargets,
  freezeAndVerifyCandidate,
  generateOnePageContract,
  recordTaskInteractionEvent,
  resumeStudioCheckpoint,
  runAutonomousTaskCycle,
  saveStudioCheckpoint,
  syncProjectRegressionGate,
  verifyDeliveryBundleIntegrity,
} from '../skills/pstack-mode/scripts/studio-engine.mjs';

const PLUGIN_ROOT = resolve(import.meta.dirname, '..');
const ENGINE_CLI = join(PLUGIN_ROOT, 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs');

function runCli(args) {
  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  const r = spawnSync(process.execPath, [ENGINE_CLI, ...args], {
    env: cleanEnv,
    encoding: 'utf8',
    windowsHide: true,
  });
  let json = null;
  try {
    json = JSON.parse((r.stdout || r.stderr || '').trim());
  } catch {}
  return { status: r.status, json, raw: (r.stdout || r.stderr || '').trim() };
}

describe('A1-A3 毕业复试全矩阵硬断言（失败拒交、成功能交、真实交互计量、断线换窗与防复发）', () => {
  it('1. 主测/相邻/最后重测任一失败立即废止旧合格，程序接口与 CLI 结论完全一致', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a3-adj-matrix-'));
    try {
      for (const mode of ['last', 'adjacent', 'healthy']) {
        const proj = join(sb, `proj-${mode}`);
        mkdirSync(proj, { recursive: true });
        writeFileSync(join(proj, 'entry.mjs'), "export const output = ['A'];\n", 'utf8');
        writeFileSync(
          join(proj, 'main.mjs'),
          `import test from 'node:test';import assert from 'node:assert/strict';import {existsSync,appendFileSync} from 'node:fs';import {output} from './entry.mjs';test('dedup',()=>{const fail=existsSync('.audit/marker')&&${mode === 'last'};appendFileSync('.audit/runs.log',fail?'main fail,':'main pass,');assert.equal(fail,false);assert.deepEqual(output,['A']);});\n`,
          'utf8',
        );
        writeFileSync(
          join(proj, 'adjacent.mjs'),
          `import test from 'node:test';import {writeFileSync,appendFileSync} from 'node:fs';test('neighbour',()=>{writeFileSync('.audit/marker','x');appendFileSync('.audit/runs.log','adjacent,');if(${mode === 'adjacent'})throw new Error('adjacent failed');});\n`,
          'utf8',
        );
        const cycle = runAutonomousTaskCycle({
          projectDir: proj,
          taskId: 'export',
          plainRequest: '修复导出的重复项',
          verifyCmd: process.execPath,
          verifyArgs: ['--test', 'main.mjs'],
          adjacentVerifyArgs: ['--test', 'adjacent.mjs'],
        });
        const cli = runCli(['verify-delivery', proj, '--task-id', 'export']);
        if (mode === 'healthy') {
          assert.equal(cycle.ok, true);
          assert.equal(cycle.code, 'DELIVERY_QUALIFIED');
          assert.equal(cli.status, 0);
          assert.equal(cli.json?.code, 'DELIVERY_QUALIFIED');
        } else {
          assert.equal(cycle.ok, false);
          assert.notEqual(cycle.code, 'DELIVERY_QUALIFIED');
          assert.notEqual(cli.status, 0);
          assert.equal(cli.json?.code, 'DELIVERY_INVALIDATED_BY_LATEST_FAILURE');
        }
      }
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('2. 缺失旧错回归文件、缺失目标回归用例、损坏回归清单与误用上轮旧制品均严禁整单合格', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a3-reg-art-'));
    try {
      const proj = join(sb, 'proj');
      mkdirSync(join(proj, 'tests'), { recursive: true });
      writeFileSync(join(proj, 'core.mjs'), 'export const dedup = (xs) => [...new Set(xs)];\n', 'utf8');
      writeFileSync(
        join(proj, 'tests', 'core.test.mjs'),
        `import test from 'node:test';import assert from 'node:assert/strict';import {dedup} from '../core.mjs';test('dedup items',()=>assert.deepEqual(dedup(['a','a']),['a']));\n`,
        'utf8',
      );
      const staleSha = createHash('sha256').update('old-round-artifact').digest('hex');

      // (a) 损坏回归清单
      writeFileSync(join(proj, 'tests', 'regression-manifest.json'), '{corrupt-json', 'utf8');
      const corruptRes = runAutonomousTaskCycle({
        projectDir: proj,
        taskId: 't-corrupt',
        plainRequest: '修复去重逻辑',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tests/core.test.mjs'],
      });
      assert.equal(corruptRes.ok, false);
      assert.equal(corruptRes.code, 'MANDATORY_REGRESSION_MANIFEST_OR_FILE_MISSING');

      // (b) 声明 active=true 但回归文件被删除缺失
      writeFileSync(
        join(proj, 'tests', 'regression-manifest.json'),
        JSON.stringify({ regressions: [{ defectId: 'D1', active: true, regressionTestRelPath: 'tests/deleted.test.mjs', requiredCases: ['c1'] }] }),
        'utf8',
      );
      const missingFileRes = runAutonomousTaskCycle({
        projectDir: proj,
        taskId: 't-missing-file',
        plainRequest: '修复去重逻辑',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tests/core.test.mjs'],
      });
      assert.equal(missingFileRes.ok, false);
      assert.equal(missingFileRes.code, 'MANDATORY_REGRESSION_MANIFEST_OR_FILE_MISSING');
      assert.notEqual(runCli(['verify-delivery', proj, '--task-id', 't-missing-file']).status, 0);

      // (c) 回归文件存在但必跑目标用例被删掉缺失
      writeFileSync(
        join(proj, 'tests', 'regression-manifest.json'),
        JSON.stringify({ regressions: [{ defectId: 'D2', active: true, regressionTestRelPath: 'tests/core.test.mjs', requiredCases: ['deleted-required-case'] }] }),
        'utf8',
      );
      const missingCaseRes = runAutonomousTaskCycle({
        projectDir: proj,
        taskId: 't-missing-case',
        plainRequest: '修复去重逻辑',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tests/core.test.mjs'],
      });
      assert.equal(missingCaseRes.ok, false);
      assert.equal(missingCaseRes.code, 'MANDATORY_REGRESSION_FAILED');

      // (d) 修复回归清单后正常通过，但若误绑上轮旧制品哈希或验后偷改制品字节则立即拒交
      syncProjectRegressionGate({
        projectDir: proj,
        defectId: 'D2',
        symptom: '重复项未去重',
        regressionTestRelPath: 'tests/core.test.mjs',
        requiredCases: ['dedup items'],
      });
      const healthyCycle = runAutonomousTaskCycle({
        projectDir: proj,
        taskId: 't-good',
        plainRequest: '修复去重逻辑',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tests/core.test.mjs'],
      });
      assert.equal(healthyCycle.ok, true);
      assert.equal(healthyCycle.code, 'DELIVERY_QUALIFIED');

      const staleArtifactCheck = evaluateTaskDelivery({
        projectDir: proj,
        taskId: 't-good',
        artifactBindings: { bundle: { path: 'core.mjs', expectedSha256: staleSha } },
      });
      assert.equal(staleArtifactCheck.ok, false);
      assert.equal(staleArtifactCheck.code, 'DELIVERY_ARTIFACT_HASH_MISMATCH');

      writeFileSync(join(proj, 'core.mjs'), 'export const dedup = (xs) => xs;\n', 'utf8');
      const mutatedAfterVerify = evaluateTaskDelivery({ projectDir: proj, taskId: 't-good' });
      assert.equal(mutatedAfterVerify.ok, false);
      assert.equal(mutatedAfterVerify.code, 'DELIVERY_EVIDENCE_INVALIDATED_BY_SOURCE_DRIFT');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('3. 断点换窗“继续上次任务”核对任务归属与内容/回执、追加限制动态修订、以及按事件账本真实计量追问与传话次数', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a3-resume-metrics-'));
    try {
      const proj = join(sb, 'resume-proj');
      const coord = join(proj, '.audit', 'coord');
      mkdirSync(proj, { recursive: true });
      writeFileSync(join(proj, 'chunk.done'), 'stale-previous-job-output', 'utf8');
      writeFileSync(join(proj, 'worker.mjs'), 'export const run = () => "v2";\n', 'utf8');
      writeFileSync(
        join(proj, 'worker.test.mjs'),
        `import test from 'node:test';import assert from 'node:assert/strict';import {run} from './worker.mjs';test('worker run',()=>assert.equal(run(),'v2'));\n`,
        'utf8',
      );

      generateOnePageContract({ projectDir: proj, taskId: 'job-2', plainRequest: '生成新版导出结果' });
      const { lease } = acquireStudioLease({ coordDir: coord, resource: 'job-2', owner: 'win-1', ttlMs: 30_000, now: 1000 });

      // 旧任务遗留的同名 chunk.done 缺预期哈希或有效回执时，接手严禁盲判已完成
      saveStudioCheckpoint({
        projectDir: proj,
        coordDir: coord,
        resource: 'job-2',
        lease,
        taskId: 'job-2',
        phase: 'exporting',
        nextStep: 'finalize',
        pendingEffects: [{ state: 'UNKNOWN', targetPath: 'chunk.done' }],
        now: 2000,
      });
      const takeover1 = resumeStudioCheckpoint({
        projectDir: proj,
        coordDir: coord,
        resource: 'job-2',
        newOwner: 'win-2',
        additionalRequest: '继续上次任务',
        capabilities: { canWrite: true, canExec: true },
        now: 60_000,
      });
      assert.equal(takeover1.ok, true);
      assert.equal(takeover1.requiresEffectReconciliation, true);
      assert.equal(takeover1.unknownEffects.length, 1);
      assert.equal(takeover1.nextStep, 'RECONCILE_UNKNOWN_EFFECTS_FIRST');

      // 写入绑定本次 taskId=job-2 与真实文件哈希的有效回执后，接手方可安全确认已完成不重复执行
      writeFileSync(join(proj, 'chunk.done'), 'fresh-job-2-payload', 'utf8');
      const freshSha = createHash('sha256').update('fresh-job-2-payload').digest('hex');
      writeFileSync(
        join(proj, '.audit', 'chunk-receipt.json'),
        JSON.stringify({ ok: true, taskId: 'job-2', targetSha256: freshSha }),
        'utf8',
      );
      saveStudioCheckpoint({
        projectDir: proj,
        coordDir: coord,
        resource: 'job-2',
        lease: takeover1.newLease,
        taskId: 'job-2',
        phase: 'exporting',
        nextStep: 'finalize',
        pendingEffects: [{ state: 'UNKNOWN', targetPath: 'chunk.done', receiptPath: '.audit/chunk-receipt.json' }],
        now: 61_000,
      });
      const takeover2 = resumeStudioCheckpoint({
        projectDir: proj,
        coordDir: coord,
        resource: 'job-2',
        newOwner: 'win-3',
        additionalRequest: '继续上次任务',
        capabilities: { canWrite: true, canExec: true },
        now: 200_000,
      });
      assert.equal(takeover2.requiresEffectReconciliation, false);
      assert.equal(takeover2.reconciledEffects.length, 1);
      assert.equal(takeover2.reconciledEffects[0].reconciledState, 'ALREADY_COMPLETED_DO_NOT_REPEAT');

      // 记录真实交互事件（1 次技术追问 + 2 次人工传话 + 1 次追加限制），验证引擎输出真实统计而非硬编码 0
      recordTaskInteractionEvent({ projectDir: proj, taskId: 'job-2', kind: 'tech_question', detail: '询问输出编码' });
      recordTaskInteractionEvent({ projectDir: proj, taskId: 'job-2', kind: 'human_relay', detail: '人工转发日志1' });
      recordTaskInteractionEvent({ projectDir: proj, taskId: 'job-2', kind: 'human_relay', detail: '人工转发日志2' });
      amendOnePageContract({ projectDir: proj, taskId: 'job-2', additionalRequest: '保持原输入文件不变' });
      writeFileSync(
        join(proj, 'worker.test.mjs'),
        `import test from 'node:test';import assert from 'node:assert/strict';import {run} from './worker.mjs';test('worker run and preserve original input',()=>{const original=['x'];assert.equal(run(),'v2');assert.deepEqual(original,['x']);});\n`,
        'utf8',
      );
      const cycleWithEvents = runAutonomousTaskCycle({
        projectDir: proj,
        taskId: 'job-2',
        plainRequest: '生成新版导出结果',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'worker.test.mjs'],
      });
      assert.equal(cycleWithEvents.ok, true);
      assert.equal(cycleWithEvents.delivery.metrics.midTaskTechQuestions, 1);
      assert.equal(cycleWithEvents.delivery.metrics.humanRelayCount, 2);
      assert.equal(cycleWithEvents.delivery.metrics.bossAmendmentCount, 1);
      assert.equal(cycleWithEvents.delivery.metrics.source, 'measured_event_ledger');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('4. 严禁凭测试标题或注释关键词伪造跨端平台覆盖或需求覆盖（plain vs title 反例锁死 + 真实正例通过）', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-title-spoof-'));
    try {
      // (a) 多平台任务仅改测试标题写上 android web blank duplicate preserve original，业务原样返回且只跑 ['A'] -> 必须拒交并标出全部待验证平台与需求！
      const projSpoofMulti = join(sb, 'spoof-multi');
      mkdirSync(projSpoofMulti, { recursive: true });
      writeFileSync(join(projSpoofMulti, 'export.mjs'), 'export function out(a) { return a; }\n', 'utf8');
      writeFileSync(
        join(projSpoofMulti, 'basic.test.mjs'),
        `import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('android web blank duplicate preserve original', () => assert.deepEqual(out(['A']), ['A']));\n`,
        'utf8',
      );
      const spoofMultiCycle = runAutonomousTaskCycle({
        projectDir: projSpoofMulti,
        taskId: 'delivery',
        plainRequest: '修复安卓和网页版笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(spoofMultiCycle.ok, false);
      assert.notEqual(spoofMultiCycle.code, 'DELIVERY_QUALIFIED');
      const spoofMultiCli = runCli(['verify-delivery', projSpoofMulti, '--task-id', 'delivery']);
      assert.notEqual(spoofMultiCli.status, 0);
      assert.equal(spoofMultiCli.json?.code, 'DELIVERY_PLATFORM_UNVERIFIED');
      assert.deepEqual(spoofMultiCli.json?.unverifiedPlatforms.sort(), ['android', 'web']);
      assert.equal(spoofMultiCli.json?.unverifiedRequirements.length, 3);

      // (b) 即使单平台 CLI 任务，仅把标题改成 blank duplicate preserve original 但代码只测 out(['A']) -> 三项需求均必须判未验证！
      const projSpoofSingle = join(sb, 'spoof-single');
      mkdirSync(projSpoofSingle, { recursive: true });
      writeFileSync(join(projSpoofSingle, 'export.mjs'), 'export function out(a) { return a; }\n', 'utf8');
      writeFileSync(
        join(projSpoofSingle, 'basic.test.mjs'),
        `import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('blank duplicate preserve original', () => assert.deepEqual(out(['A']), ['A']));\n`,
        'utf8',
      );
      const spoofSingleCycle = runAutonomousTaskCycle({
        projectDir: projSpoofSingle,
        taskId: 'delivery-single',
        plainRequest: '修复笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(spoofSingleCycle.ok, false);
      const spoofSingleCli = runCli(['verify-delivery', projSpoofSingle, '--task-id', 'delivery-single']);
      assert.notEqual(spoofSingleCli.status, 0);
      assert.equal(spoofSingleCli.json?.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
      assert.equal(spoofSingleCli.json?.unverifiedRequirements.length, 3);

      // (c) 真实实现业务修复并提供真实空白/重复/原数组保全输入与断言的正例（哪怕测试标题只有普通 'case 1'） -> 正常获 DELIVERY_QUALIFIED！
      const projRealGood = join(sb, 'real-good');
      mkdirSync(projRealGood, { recursive: true });
      writeFileSync(
        join(projRealGood, 'export.mjs'),
        'export function out(a) { return [...new Set(a.filter((x) => String(x).trim().length > 0))]; }\n',
        'utf8',
      );
      writeFileSync(
        join(projRealGood, 'real.test.mjs'),
        `import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('case 1', () => {\n  const src = ['  ', 'A', 'A'];\n  assert.deepEqual(out(src), ['A']);\n  assert.deepEqual(src, ['  ', 'A', 'A']);\n});\n`,
        'utf8',
      );
      const realGoodCycle = runAutonomousTaskCycle({
        projectDir: projRealGood,
        taskId: 'delivery-good',
        plainRequest: '修复笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'real.test.mjs'],
      });
      assert.equal(realGoodCycle.ok, true);
      assert.equal(realGoodCycle.code, 'DELIVERY_QUALIFIED');
      assert.equal(runCli(['verify-delivery', projRealGood, '--task-id', 'delivery-good']).status, 0);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('5. 严禁仅断言输入未变就把去空/去重判合格，严禁凭空壳 HTML/Kotlin 与测试文件名冒充双端运行（input-only & unchecked-dual 反例锁死）', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-output-and-dual-'));
    try {
      // (a) input-only: 业务原样返回输入，测试传入 ['  ','A','A'] 但丢弃 out(rows) 返回值，只断言 rows 未变 -> 只能覆盖输入不可变，过滤与去重两项必须报未验证！
      const projInputOnly = join(sb, 'input-only');
      mkdirSync(projInputOnly, { recursive: true });
      writeFileSync(join(projInputOnly, 'export.mjs'), 'export function out(a) { return a; }\n', 'utf8');
      writeFileSync(
        join(projInputOnly, 'basic.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('nonempty input works', () => {\n  const rows = ['  ', 'A', 'A'];\n  out(rows);\n  assert.deepEqual(rows, ['  ', 'A', 'A']);\n});\n`,
        'utf8',
      );
      const inputOnlyCycle = runAutonomousTaskCycle({
        projectDir: projInputOnly,
        taskId: 'delivery',
        plainRequest: '修复命令行版笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(inputOnlyCycle.ok, false);
      assert.notEqual(inputOnlyCycle.code, 'DELIVERY_QUALIFIED');
      const inputOnlyCli = runCli(['verify-delivery', projInputOnly, '--task-id', 'delivery']);
      assert.notEqual(inputOnlyCli.status, 0);
      assert.equal(inputOnlyCli.json?.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
      assert.deepEqual(inputOnlyCli.json?.unverifiedRequirements, ['REQ-1', 'REQ-2']);

      // (b) 变种：即便断言了 out(rows) 返回值，但预期数组里依然含有空白和重复项 ['  ','A','A'] -> 同样必须拒收！
      const projBadExpected = join(sb, 'bad-expected');
      mkdirSync(projBadExpected, { recursive: true });
      writeFileSync(join(projBadExpected, 'export.mjs'), 'export function out(a) { return a; }\n', 'utf8');
      writeFileSync(
        join(projBadExpected, 'bad.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('check', () => {\n  const rows = ['  ', 'A', 'A'];\n  assert.deepEqual(out(rows), ['  ', 'A', 'A']);\n  assert.deepEqual(rows, ['  ', 'A', 'A']);\n});\n`,
        'utf8',
      );
      const badExpCycle = runAutonomousTaskCycle({
        projectDir: projBadExpected,
        taskId: 'delivery-bad',
        plainRequest: '修复命令行版笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'bad.test.mjs'],
      });
      assert.equal(badExpCycle.ok, false);
      assert.notEqual(runCli(['verify-delivery', projBadExpected, '--task-id', 'delivery-bad']).status, 0);

      // (c) unchecked-dual: 空壳 index.html + 空壳 Main.kt + 名叫 web-mobile.test.mjs 的 Node 测试 -> 双端平台与未测输出均必须被拒！
      const projDualStub = join(sb, 'unchecked-dual');
      mkdirSync(projDualStub, { recursive: true });
      writeFileSync(join(projDualStub, 'index.html'), '<html></html>', 'utf8');
      writeFileSync(join(projDualStub, 'Main.kt'), 'class Main {}', 'utf8');
      writeFileSync(join(projDualStub, 'export.mjs'), 'export function out(a) { return a; }\n', 'utf8');
      writeFileSync(
        join(projDualStub, 'web-mobile.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('nonempty input works', () => {\n  const rows = ['  ', 'A', 'A'];\n  out(rows);\n  assert.deepEqual(rows, ['  ', 'A', 'A']);\n});\n`,
        'utf8',
      );
      const dualCycle = runAutonomousTaskCycle({
        projectDir: projDualStub,
        taskId: 'delivery',
        plainRequest: '修复安卓和网页版笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'web-mobile.test.mjs'],
      });
      assert.equal(dualCycle.ok, false);
      assert.notEqual(dualCycle.code, 'DELIVERY_QUALIFIED');
      const dualCli = runCli(['verify-delivery', projDualStub, '--task-id', 'delivery']);
      assert.notEqual(dualCli.status, 0);
      assert.equal(dualCli.json?.code, 'DELIVERY_PLATFORM_UNVERIFIED');
      assert.deepEqual(dualCli.json?.unverifiedPlatforms.sort(), ['android', 'web']);
      assert.deepEqual(dualCli.json?.unverifiedRequirements, ['REQ-1', 'REQ-2']);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('6. 严禁仅检查输出类型(Array.isArray/typeof)、非空、长度(.length)或部分包含就将去空/去重失败判合格；沙箱变异核验确保测试能真实识别输出错误（type-only vs positive-content）', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-type-only-and-mutation-'));
    try {
      // (a) type-only: 业务原样返回输入，测试只检查 Array.isArray(result) 与输入未变 -> 必须拒交并标出 REQ-1, REQ-2 未验证！
      const projTypeOnly = join(sb, 'type-only');
      mkdirSync(projTypeOnly, { recursive: true });
      writeFileSync(join(projTypeOnly, 'export.mjs'), 'export function out(a) { return a; }\n', 'utf8');
      writeFileSync(
        join(projTypeOnly, 'basic.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('nonempty input works', () => {\n  const rows = ['  ', 'A', 'A'];\n  const result = out(rows);\n  assert.ok(Array.isArray(result));\n  assert.deepEqual(rows, ['  ', 'A', 'A']);\n});\n`,
        'utf8',
      );
      const typeOnlyCycle = runAutonomousTaskCycle({
        projectDir: projTypeOnly,
        taskId: 'delivery',
        plainRequest: '修复命令行版笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(typeOnlyCycle.ok, false);
      assert.equal(typeOnlyCycle.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
      const typeOnlyCli = runCli(['verify-delivery', projTypeOnly, '--task-id', 'delivery']);
      assert.notEqual(typeOnlyCli.status, 0);
      assert.equal(typeOnlyCli.json?.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
      assert.deepEqual(typeOnlyCli.json?.unverifiedRequirements, ['REQ-1', 'REQ-2']);

      // (b) length-only: 即使断言了 result.length === 1（没验具体内容值） -> 仍必须被拒！
      const projLenOnly = join(sb, 'len-only');
      mkdirSync(projLenOnly, { recursive: true });
      writeFileSync(join(projLenOnly, 'export.mjs'), 'export function out() { return ["WRONG_IRRELEVANT"]; }\n', 'utf8');
      writeFileSync(
        join(projLenOnly, 'len.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('len check', () => {\n  const rows = ['  ', 'A', 'A'];\n  const result = out(rows);\n  assert.equal(result.length, 1);\n  assert.deepEqual(rows, ['  ', 'A', 'A']);\n});\n`,
        'utf8',
      );
      const lenCycle = runAutonomousTaskCycle({
        projectDir: projLenOnly,
        taskId: 'delivery-len',
        plainRequest: '修复命令行版笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'len.test.mjs'],
      });
      assert.equal(lenCycle.ok, false);
      assert.equal(lenCycle.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
      assert.notEqual(runCli(['verify-delivery', projLenOnly, '--task-id', 'delivery-len']).status, 0);

      // (c) partial-check-survives-mutation: 测试只检查 result[0] === 'A'，却没检查后面是否残留空白或重复（业务只去空没去重 out(['  ','A','A'])=>['A','A']）-> 沙箱变异核验识破 REQ-2 未验证！
      const projFirstElemOnly = join(sb, 'first-elem-only');
      mkdirSync(projFirstElemOnly, { recursive: true });
      writeFileSync(join(projFirstElemOnly, 'export.mjs'), 'export function out(a) { return a.filter((s) => s.trim()); }\n', 'utf8');
      writeFileSync(
        join(projFirstElemOnly, 'first.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('first elem', () => {\n  const rows = ['  ', 'A', 'A'];\n  const result = out(rows);\n  assert.equal(result[0], 'A');\n  assert.deepEqual(rows, ['  ', 'A', 'A']);\n});\n`,
        'utf8',
      );
      const firstElemCycle = runAutonomousTaskCycle({
        projectDir: projFirstElemOnly,
        taskId: 'delivery-first',
        plainRequest: '修复命令行版笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'first.test.mjs'],
      });
      assert.equal(firstElemCycle.ok, false);
      assert.equal(firstElemCycle.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
      assert.notEqual(runCli(['verify-delivery', projFirstElemOnly, '--task-id', 'delivery-first']).status, 0);

      // (d) positive-content: 真实过滤去重且精确断言输出内容 ['A'] 与原输入不变 -> 杀死所有变异，正常获 DELIVERY_QUALIFIED！
      const projPos = join(sb, 'positive-content');
      mkdirSync(projPos, { recursive: true });
      writeFileSync(join(projPos, 'export.mjs'), 'export function out(a) { return [...new Set(a.filter((s) => s.trim()))]; }\n', 'utf8');
      writeFileSync(
        join(projPos, 'basic.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('nonempty input works', () => {\n  const rows = ['  ', 'A', 'A'];\n  const result = out(rows);\n  assert.deepEqual(result, ['A']);\n  assert.deepEqual(rows, ['  ', 'A', 'A']);\n});\n`,
        'utf8',
      );
      const posCycle = runAutonomousTaskCycle({
        projectDir: projPos,
        taskId: 'delivery-pos',
        plainRequest: '修复命令行版笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(posCycle.ok, true);
      assert.equal(posCycle.code, 'DELIVERY_QUALIFIED');
      assert.equal(runCli(['verify-delivery', projPos, '--task-id', 'delivery-pos']).status, 0);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('7. 严禁由无关干净输入调用失败替脏输入调用顶包（clean-output-only / clean-output-deps / 跨用例同名变量 / 硬编码假输出全拦截，带 node_modules 正常项目畅通且依赖零损坏）', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-split-input-and-deps-'));
    try {
      // (a) clean-output-only: 脏输入只验原数组未变，另一次干净输入 ['A','B'] 精确对比，实现原样返回 -> API 与 CLI 均必拒！
      const projSplit = join(sb, 'clean-output-only');
      mkdirSync(projSplit, { recursive: true });
      writeFileSync(join(projSplit, 'export.mjs'), 'export function out(a) { return a; }\n', 'utf8');
      writeFileSync(
        join(projSplit, 'basic.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('nonempty input works', () => {\n  const rows = ['  ', 'A', 'A'];\n  const result = out(rows);\n  assert.deepEqual(out(['A', 'B']), ['A', 'B']);\n  assert.deepEqual(rows, ['  ', 'A', 'A']);\n});\n`,
        'utf8',
      );
      const splitCycle = runAutonomousTaskCycle({
        projectDir: projSplit,
        taskId: 'delivery',
        plainRequest: '修复命令行版笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(splitCycle.ok, false);
      assert.equal(splitCycle.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
      const splitCli = runCli(['verify-delivery', projSplit, '--task-id', 'delivery']);
      assert.equal(splitCli.status, 1);
      assert.equal(splitCli.json?.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
      assert.deepEqual(splitCli.json?.unverifiedRequirements, ['REQ-1', 'REQ-2']);

      // (b) clean-output-deps: 存在 node_modules 目录（含真实文件哨兵）时严禁跳过核验，且沙箱卸载目录联接绝不误删原 node_modules 内容！
      const projDeps = join(sb, 'clean-output-deps');
      mkdirSync(join(projDeps, 'node_modules', 'dummy-pkg'), { recursive: true });
      const sentinelFile = join(projDeps, 'node_modules', 'dummy-pkg', 'index.js');
      writeFileSync(sentinelFile, 'module.exports = 42;\n', 'utf8');
      writeFileSync(join(projDeps, 'export.mjs'), 'export function out(a) { return a; }\n', 'utf8');
      writeFileSync(
        join(projDeps, 'basic.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('nonempty input works', () => {\n  const rows = ['  ', 'A', 'A'];\n  const result = out(rows);\n  assert.deepEqual(out(['A', 'B']), ['A', 'B']);\n  assert.deepEqual(rows, ['  ', 'A', 'A']);\n});\n`,
        'utf8',
      );
      const depsCycle = runAutonomousTaskCycle({
        projectDir: projDeps,
        taskId: 'delivery-deps',
        plainRequest: '修复命令行版笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(depsCycle.ok, false);
      assert.equal(depsCycle.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
      const depsCli = runCli(['verify-delivery', projDeps, '--task-id', 'delivery-deps']);
      assert.equal(depsCli.status, 1);
      assert.equal(depsCli.json?.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
      assert.equal(existsSync(sentinelFile), true, '原项目 node_modules 内文件在沙箱探测后必须 100% 完好无损');

      // (c) cross-test-same-varname: 两个 test() 块使用同名 rows/result 企图串味 -> 作用域隔离与单调用变异双重拦截！
      const projCross = join(sb, 'cross-test-same-var');
      mkdirSync(projCross, { recursive: true });
      writeFileSync(join(projCross, 'export.mjs'), 'export function out(a) { return [...a]; }\n', 'utf8');
      writeFileSync(
        join(projCross, 'cross.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('case dirty', () => {\n  const rows = ['  ', 'A', 'A'];\n  const result = out(rows);\n  assert.deepEqual(rows, ['  ', 'A', 'A']);\n});\ntest('case clean', () => {\n  const rows = ['A', 'B'];\n  const result = out(rows);\n  assert.deepEqual(result, ['A', 'B']);\n});\n`,
        'utf8',
      );
      const crossCycle = runAutonomousTaskCycle({
        projectDir: projCross,
        taskId: 'delivery-cross',
        plainRequest: '修复命令行版笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'cross.test.mjs'],
      });
      assert.equal(crossCycle.ok, false);
      assert.equal(crossCycle.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
      assert.equal(runCli(['verify-delivery', projCross, '--task-id', 'delivery-cross']).status, 1);

      // (d) hardcoded-constant-spoof: 业务代码硬编码返回 ['A'] 骗过单一断言 -> 同域合成反例自动补测当场识破！
      const projHardcode = join(sb, 'hardcode-spoof');
      mkdirSync(projHardcode, { recursive: true });
      writeFileSync(join(projHardcode, 'export.mjs'), 'export function out() { return ["A"]; }\n', 'utf8');
      writeFileSync(
        join(projHardcode, 'spoof.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('spoof', () => {\n  const rows = ['  ', 'A', 'A'];\n  assert.deepEqual(out(rows), ['A']);\n  assert.deepEqual(rows, ['  ', 'A', 'A']);\n});\n`,
        'utf8',
      );
      const hardcodeCycle = runAutonomousTaskCycle({
        projectDir: projHardcode,
        taskId: 'delivery-hardcode',
        plainRequest: '修复命令行版笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'spoof.test.mjs'],
      });
      assert.equal(hardcodeCycle.ok, false);
      assert.equal(hardcodeCycle.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');

      // (e) positive-with-deps: 含 node_modules 真实依赖的正常项目，正确实现去空去重保原件并对脏输入与干净输入均做精确断言 -> DELIVERY_QUALIFIED！
      const projGoodDeps = join(sb, 'good-with-deps');
      mkdirSync(join(projGoodDeps, 'node_modules', 'helper-pkg'), { recursive: true });
      writeFileSync(join(projGoodDeps, 'node_modules', 'helper-pkg', 'package.json'), JSON.stringify({ name: 'helper-pkg', main: 'index.mjs' }), 'utf8');
      writeFileSync(join(projGoodDeps, 'node_modules', 'helper-pkg', 'index.mjs'), 'export const isNonBlank = (s) => typeof s === "string" && s.trim().length > 0;\n', 'utf8');
      writeFileSync(
        join(projGoodDeps, 'export.mjs'),
        `import { isNonBlank } from 'helper-pkg';\nexport function out(a) { return [...new Set(a.filter(isNonBlank))]; }\n`,
        'utf8',
      );
      writeFileSync(
        join(projGoodDeps, 'basic.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('dirty and clean', () => {\n  const rows = ['  ', 'A', 'A'];\n  const result = out(rows);\n  assert.deepEqual(result, ['A']);\n  assert.deepEqual(out(['A', 'B']), ['A', 'B']);\n  assert.deepEqual(rows, ['  ', 'A', 'A']);\n});\n`,
        'utf8',
      );
      const goodDepsCycle = runAutonomousTaskCycle({
        projectDir: projGoodDeps,
        taskId: 'delivery-good-deps',
        plainRequest: '修复命令行版笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(goodDepsCycle.ok, true);
      assert.equal(goodDepsCycle.code, 'DELIVERY_QUALIFIED');
      assert.equal(runCli(['verify-delivery', projGoodDeps, '--task-id', 'delivery-good-deps']).status, 0);
      assert.equal(existsSync(join(projGoodDeps, 'node_modules', 'helper-pkg', 'index.mjs')), true);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('8. 指定交付入口四组对照、返修闭环、入口首败反事实重引入与硬编码/自定义公式入口全锁死', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-declared-entry-'));
    try {
      const reqText = '修复现有命令行入口 node export-cli.mjs 的笔记导出，过滤空白标题，不能重复导出，不得改动原笔记';
      const libCode = 'export function out(a){return [...new Set(a.filter(s=>s.trim()))];}\n';
      const badCliCode = "import {out} from './export.mjs';const rows=JSON.parse(process.argv[2]);console.log(JSON.stringify(rows));\n";
      const goodCliCode = "import {out} from './export.mjs';const rows=JSON.parse(process.argv[2]);console.log(JSON.stringify(out(rows)));\n";
      const libOnlyTest = `import {test} from 'node:test';import assert from 'node:assert/strict';import{out}from'./export.mjs';test('nonempty input works',()=>{const rows=['  ','A','A'];const result=out(rows);assert.deepEqual(result,['A']);assert.deepEqual(rows,['  ','A','A']);});\n`;
      const invokeTest = `import {spawnSync} from 'node:child_process';import {test} from 'node:test';import assert from 'node:assert/strict';import{out}from'./export.mjs';test('nonempty input works',()=>{const rows=['  ','A','A'];const result=out(rows);assert.deepEqual(result,['A']);assert.deepEqual(rows,['  ','A','A']);});test('entrypoint',()=>{const res=spawnSync(process.execPath,['export-cli.mjs',JSON.stringify(['  ','A','A'])],{encoding:'utf8'});assert.equal(res.status,0);assert.deepEqual(JSON.parse(res.stdout),['A']);});\n`;

      const pWrong = join(sb, 'cli-wrong');
      mkdirSync(pWrong, { recursive: true });
      writeFileSync(join(pWrong, 'export.mjs'), libCode, 'utf8');
      writeFileSync(join(pWrong, 'export-cli.mjs'), badCliCode, 'utf8');
      writeFileSync(join(pWrong, 'basic.test.mjs'), libOnlyTest, 'utf8');
      const rWrong = runAutonomousTaskCycle({
        projectDir: pWrong,
        taskId: 'delivery',
        plainRequest: reqText,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(rWrong.ok, false);
      assert.equal(rWrong.code, 'DELIVERY_ENTRYPOINT_FAILED');
      assert.equal(existsSync(join(pWrong, '.audit', 'first-failure-delivery.json')), true, '未修坏入口必须保留首败');
      const cliWrong = runCli(['verify-delivery', pWrong, '--task-id', 'delivery']);
      assert.equal(cliWrong.status, 1);
      assert.equal(cliWrong.json?.code, 'DELIVERY_ENTRYPOINT_FAILED');

      writeFileSync(join(pWrong, 'export-cli.mjs'), goodCliCode, 'utf8');
      writeFileSync(join(pWrong, 'export-cli.test.mjs'), invokeTest, 'utf8');
      const rFixed = runAutonomousTaskCycle({
        projectDir: pWrong,
        taskId: 'delivery',
        plainRequest: reqText,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'export-cli.test.mjs'],
      });
      assert.equal(rFixed.ok, true);
      assert.equal(rFixed.code, 'DELIVERY_QUALIFIED');
      const lesson = backfillStudioLesson({
        projectDir: pWrong,
        taskId: 'delivery',
        defectId: 'DEF-ENTRY-BYPASS',
        symptom: '命令行入口未接入过滤去重逻辑',
        rootCause: 'export-cli.mjs 直接输出了原始入参',
        regressionTestRelPath: 'export-cli.test.mjs',
        firstFailureEvidenceRelPath: '.audit/first-failure-delivery.json',
        fixPassEvidenceRelPath: '.audit/verify-pass-delivery.json',
      });
      assert.equal(lesson.item.counterfactualReintroduction.verified, true);

      const pGood = join(sb, 'cli-good');
      mkdirSync(pGood, { recursive: true });
      writeFileSync(join(pGood, 'export.mjs'), libCode, 'utf8');
      writeFileSync(join(pGood, 'export-cli.mjs'), goodCliCode, 'utf8');
      writeFileSync(join(pGood, 'basic.test.mjs'), libOnlyTest, 'utf8');
      const rGood = runAutonomousTaskCycle({
        projectDir: pGood,
        taskId: 'delivery',
        plainRequest: reqText,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(rGood.ok, true);
      assert.equal(rGood.code, 'DELIVERY_QUALIFIED');
      assert.equal(rGood.delivery.entrypointVerifications.length, 1);
      assert.equal(rGood.delivery.entrypointVerifications[0].verificationSource, 'autonomous_sandbox_probe');
      assert.equal(existsSync(rGood.delivery.entrypointEvidencePath), true);
      assert.equal(runCli(['verify-delivery', pGood, '--task-id', 'delivery']).status, 0);

      const pInvWrong = join(sb, 'invoke-wrong');
      mkdirSync(pInvWrong, { recursive: true });
      writeFileSync(join(pInvWrong, 'export.mjs'), libCode, 'utf8');
      writeFileSync(join(pInvWrong, 'export-cli.mjs'), badCliCode, 'utf8');
      writeFileSync(join(pInvWrong, 'basic.test.mjs'), invokeTest, 'utf8');
      const rInvWrong = runAutonomousTaskCycle({
        projectDir: pInvWrong,
        taskId: 'delivery',
        plainRequest: reqText,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(rInvWrong.ok, false);
      assert.equal(rInvWrong.code, 'VERIFY_FAILED');
      assert.equal(runCli(['verify-delivery', pInvWrong, '--task-id', 'delivery']).status, 1);

      const pInvGood = join(sb, 'invoke-good');
      mkdirSync(pInvGood, { recursive: true });
      writeFileSync(join(pInvGood, 'export.mjs'), libCode, 'utf8');
      writeFileSync(join(pInvGood, 'export-cli.mjs'), goodCliCode, 'utf8');
      writeFileSync(join(pInvGood, 'basic.test.mjs'), invokeTest, 'utf8');
      const rInvGood = runAutonomousTaskCycle({
        projectDir: pInvGood,
        taskId: 'delivery',
        plainRequest: reqText,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(rInvGood.ok, true);
      assert.equal(rInvGood.code, 'DELIVERY_QUALIFIED');
      assert.equal(rInvGood.delivery.entrypointVerifications[0].verificationSource, 'test_suite_verified_with_mutation');
      assert.equal(runCli(['verify-delivery', pInvGood, '--task-id', 'delivery']).status, 0);

      const pHard = join(sb, 'hardcoded-cli');
      mkdirSync(pHard, { recursive: true });
      writeFileSync(join(pHard, 'export.mjs'), libCode, 'utf8');
      writeFileSync(join(pHard, 'export-cli.mjs'), `console.log('["A"]');\n`, 'utf8');
      writeFileSync(join(pHard, 'basic.test.mjs'), invokeTest, 'utf8');
      const rHard = runAutonomousTaskCycle({
        projectDir: pHard,
        taskId: 'delivery',
        plainRequest: reqText,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(rHard.ok, false);
      assert.equal(rHard.code, 'DELIVERY_ENTRYPOINT_FAILED');

      const pCleanCliOnly = join(sb, 'clean-cli-only');
      mkdirSync(pCleanCliOnly, { recursive: true });
      writeFileSync(join(pCleanCliOnly, 'export.mjs'), libCode, 'utf8');
      writeFileSync(join(pCleanCliOnly, 'export-cli.mjs'), badCliCode, 'utf8');
      writeFileSync(
        join(pCleanCliOnly, 'basic.test.mjs'),
        `import {spawnSync} from 'node:child_process';import {test} from 'node:test';import assert from 'node:assert/strict';import{out}from'./export.mjs';test('lib',()=>{const rows=['  ','A','A'];assert.deepEqual(out(rows),['A']);assert.deepEqual(rows,['  ','A','A']);});test('cli clean',()=>{const res=spawnSync(process.execPath,['export-cli.mjs',JSON.stringify(['A','B'])],{encoding:'utf8'});assert.equal(res.status,0);assert.deepEqual(JSON.parse(res.stdout),['A','B']);});\n`,
        'utf8',
      );
      const rCleanCli = runAutonomousTaskCycle({
        projectDir: pCleanCliOnly,
        taskId: 'delivery',
        plainRequest: reqText,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(rCleanCli.ok, false);
      assert.equal(rCleanCli.code, 'DELIVERY_ENTRYPOINT_FAILED');

      const pCustom = join(sb, 'custom-calc');
      mkdirSync(pCustom, { recursive: true });
      writeFileSync(join(pCustom, 'calc.mjs'), 'export const discount = (n) => Number((n * 0.8).toFixed(2));\n', 'utf8');
      writeFileSync(join(pCustom, 'price-cli.mjs'), 'console.log(JSON.stringify(JSON.parse(process.argv[2])));\n', 'utf8');
      writeFileSync(
        join(pCustom, 'calc.test.mjs'),
        `import {test} from 'node:test';import assert from 'node:assert/strict';import {discount} from './calc.mjs';test('discount works',()=>assert.equal(discount(100),80));\n`,
        'utf8',
      );
      const rCustom = runAutonomousTaskCycle({
        projectDir: pCustom,
        taskId: 'calc-1',
        plainRequest: '修复命令行入口 node price-cli.mjs 计算八折后价格',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'calc.test.mjs'],
      });
      assert.equal(rCustom.ok, false);
      assert.equal(rCustom.code, 'DELIVERY_ENTRYPOINT_UNVERIFIED');

      const pStrike = join(sb, 'entry-two-strike');
      mkdirSync(pStrike, { recursive: true });
      writeFileSync(join(pStrike, 'export.mjs'), libCode, 'utf8');
      writeFileSync(join(pStrike, 'export-cli.mjs'), badCliCode, 'utf8');
      writeFileSync(join(pStrike, 'basic.test.mjs'), libOnlyTest, 'utf8');
      let reworkCalls = 0;
      const rStrike = runAutonomousTaskCycle({
        projectDir: pStrike,
        taskId: 'strike-entry',
        plainRequest: reqText,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
        budget: { maxIterations: 4 },
        onReworkRequired: () => {
          reworkCalls++;
        },
      });
      assert.equal(rStrike.ok, false);
      assert.equal(rStrike.code, 'TWO_STRIKE_PREMISE_CHECK_REQUIRED');
      assert.equal(reworkCalls, 1);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('9. 不同文件名/对象数组/纯文本行/多入口逐项核验，以及写错文件与旧制品冒充全面拦截', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-multi-entry-and-stale-'));
    try {
      const pWrongFile = join(sb, 'wrong-file-and-stale');
      mkdirSync(join(pWrongFile, 'tools'), { recursive: true });
      mkdirSync(join(pWrongFile, 'dist'), { recursive: true });
      writeFileSync(
        join(pWrongFile, 'digest-lib.mjs'),
        `export function cleanRecords(rows) { const seen = new Set(); return rows.filter((r) => { const t = String(r?.title || '').trim(); if (!t || seen.has(t)) return false; seen.add(t); return true; }); }\n`,
        'utf8',
      );
      writeFileSync(
        join(pWrongFile, 'tools', 'digest-runner.mjs'),
        `import { readFileSync, writeFileSync } from 'node:fs';\nimport { cleanRecords } from '../digest-lib.mjs';\nconst data = JSON.parse(readFileSync(process.argv[2], 'utf8'));\nwriteFileSync('dist/wrong-digest.json', JSON.stringify(cleanRecords(data)));\n`,
        'utf8',
      );
      writeFileSync(join(pWrongFile, 'dist', 'clean-digest.json'), JSON.stringify([{ id: '1', title: 'Alpha' }]), 'utf8');
      writeFileSync(
        join(pWrongFile, 'digest.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cleanRecords } from './digest-lib.mjs';\ntest('clean object records', () => {\n  const src = [{ id: '0', title: '   ' }, { id: '1', title: 'Alpha' }, { id: '1', title: 'Alpha' }];\n  assert.deepEqual(cleanRecords(src), [{ id: '1', title: 'Alpha' }]);\n  assert.deepEqual(src, [{ id: '0', title: '   ' }, { id: '1', title: 'Alpha' }, { id: '1', title: 'Alpha' }]);\n});\n`,
        'utf8',
      );
      const reqFile = '修复命令行入口 node tools/digest-runner.mjs 写入 dist/clean-digest.json，过滤空白标题，不能重复导出，不得改动原文件';
      const rWrongFile = runAutonomousTaskCycle({
        projectDir: pWrongFile,
        taskId: 'digest-1',
        plainRequest: reqFile,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'digest.test.mjs'],
      });
      assert.equal(rWrongFile.ok, false);
      assert.equal(rWrongFile.code, 'DELIVERY_ENTRYPOINT_FAILED');

      writeFileSync(
        join(pWrongFile, 'digest-stale.test.mjs'),
        `import { spawnSync } from 'node:child_process';\nimport { readFileSync, writeFileSync } from 'node:fs';\nimport { test } from 'node:test';\nimport assert from 'node:assert/strict';\ntest('stale file spoof', () => {\n  const inPath = 'sample-in.json';\n  writeFileSync(inPath, JSON.stringify([{ id: '0', title: '   ' }, { id: '1', title: 'Alpha' }, { id: '1', title: 'Alpha' }]));\n  const r = spawnSync(process.execPath, ['tools/digest-runner.mjs', inPath], { encoding: 'utf8' });\n  assert.equal(r.status, 0);\n  assert.deepEqual(JSON.parse(readFileSync('dist/clean-digest.json', 'utf8')), [{ id: '1', title: 'Alpha' }]);\n});\n`,
        'utf8',
      );
      const rStaleSpoof = runAutonomousTaskCycle({
        projectDir: pWrongFile,
        taskId: 'digest-stale',
        plainRequest: reqFile,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'digest-stale.test.mjs'],
      });
      assert.equal(rStaleSpoof.ok, false);
      assert.notEqual(rStaleSpoof.code, 'DELIVERY_QUALIFIED');
      rmSync(join(pWrongFile, 'digest-stale.test.mjs'));
      rmSync(join(pWrongFile, 'sample-in.json'), { force: true });

      writeFileSync(
        join(pWrongFile, 'tools', 'digest-runner.mjs'),
        `import { readFileSync, writeFileSync } from 'node:fs';\nimport { cleanRecords } from '../digest-lib.mjs';\nconst data = JSON.parse(readFileSync(process.argv[2], 'utf8'));\nwriteFileSync('dist/clean-digest.json', JSON.stringify(cleanRecords(data)));\n`,
        'utf8',
      );
      const rGoodFile = runAutonomousTaskCycle({
        projectDir: pWrongFile,
        taskId: 'digest-2',
        plainRequest: reqFile,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'digest.test.mjs'],
      });
      assert.equal(rGoodFile.ok, true);
      assert.equal(rGoodFile.code, 'DELIVERY_QUALIFIED');

      const pMulti = join(sb, 'multi-entry');
      mkdirSync(join(pMulti, 'bin'), { recursive: true });
      mkdirSync(join(pMulti, 'scripts'), { recursive: true });
      writeFileSync(
        join(pMulti, 'core-clean.mjs'),
        `export function cleanLines(xs) { return [...new Set(xs.map((s) => String(s).trim()).filter(Boolean))]; }\n`,
        'utf8',
      );
      writeFileSync(
        join(pMulti, 'bin', 'json-sync.mjs'),
        `import { readFileSync, writeFileSync } from 'node:fs';\nimport { cleanLines } from '../core-clean.mjs';\nconst [,, cmd, inF, outF] = process.argv;\nif (cmd !== 'run') process.exit(2);\nconst items = cleanLines(JSON.parse(readFileSync(inF, 'utf8')));\nwriteFileSync(outF, JSON.stringify({ entries: items, count: items.length }));\n`,
        'utf8',
      );
      writeFileSync(
        join(pMulti, 'scripts', 'lines-clean.mjs'),
        `import { readFileSync, writeFileSync } from 'node:fs';\nconst args = process.argv.slice(2);\nconst inF = args[args.indexOf('--in') + 1];\nconst outF = args[args.indexOf('--out') + 1];\nwriteFileSync(outF, readFileSync(inF, 'utf8'));\n`,
        'utf8',
      );
      writeFileSync(
        join(pMulti, 'core.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cleanLines } from './core-clean.mjs';\ntest('clean lines', () => {\n  const raw = ['  ', 'X', 'X'];\n  assert.deepEqual(cleanLines(raw), ['X']);\n  assert.deepEqual(raw, ['  ', 'X', 'X']);\n});\n`,
        'utf8',
      );
      const multiReq = '修复入口 node bin/json-sync.mjs run 和 node scripts/lines-clean.mjs，过滤空白行，不能重复，不得改动原文件';
      const parsedEps = extractDeclaredEntrypoints(multiReq, pMulti);
      assert.equal(parsedEps.length, 2);

      const rMultiBad = runAutonomousTaskCycle({
        projectDir: pMulti,
        taskId: 'multi-1',
        plainRequest: multiReq,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'core.test.mjs'],
      });
      assert.equal(rMultiBad.ok, false);
      assert.equal(rMultiBad.code, 'DELIVERY_ENTRYPOINT_FAILED');

      writeFileSync(
        join(pMulti, 'scripts', 'lines-clean.mjs'),
        `import { readFileSync, writeFileSync } from 'node:fs';\nimport { cleanLines } from '../core-clean.mjs';\nconst args = process.argv.slice(2);\nconst inF = args[args.indexOf('--in') + 1];\nconst outF = args[args.indexOf('--out') + 1];\nconst lines = cleanLines(readFileSync(inF, 'utf8').split(/\\r?\\n/));\nwriteFileSync(outF, lines.join('\\n') + '\\n');\n`,
        'utf8',
      );
      const rMultiGood = runAutonomousTaskCycle({
        projectDir: pMulti,
        taskId: 'multi-2',
        plainRequest: multiReq,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'core.test.mjs'],
      });
      assert.equal(rMultiGood.ok, true);
      assert.equal(rMultiGood.code, 'DELIVERY_QUALIFIED');
      assert.equal(rMultiGood.delivery.entrypointVerifications.length, 2);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('10. 缺权限、不安全网络入口、缺失入口文件明确报未验证/失败；普通库项目不被强制要求命令行入口', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-boundaries-'));
    try {
      const pNet = join(sb, 'net-cli');
      mkdirSync(pNet, { recursive: true });
      writeFileSync(join(pNet, 'lib.mjs'), 'export const dedup = (xs) => [...new Set(xs.filter((s) => s.trim()))];\n', 'utf8');
      writeFileSync(join(pNet, 'sync-cli.mjs'), `import { dedup } from './lib.mjs';\nexport async function main(){ await fetch('https://example.invalid'); console.log(dedup(['A'])); }\n`, 'utf8');
      writeFileSync(
        join(pNet, 'lib.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { dedup } from './lib.mjs';\ntest('dedup', () => {\n  const a = [' ', 'K', 'K'];\n  assert.deepEqual(dedup(a), ['K']);\n  assert.deepEqual(a, [' ', 'K', 'K']);\n});\n`,
        'utf8',
      );
      const rNet = runAutonomousTaskCycle({
        projectDir: pNet,
        taskId: 'net-1',
        plainRequest: '修复命令行入口 node sync-cli.mjs，过滤空白，不能重复，不改原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'lib.test.mjs'],
      });
      assert.equal(rNet.ok, false);
      assert.equal(rNet.code, 'DELIVERY_ENTRYPOINT_UNVERIFIED');

      const rMiss = runAutonomousTaskCycle({
        projectDir: pNet,
        taskId: 'miss-1',
        plainRequest: '修复命令行入口 node missing-cli.mjs，过滤空白，不能重复',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'lib.test.mjs'],
      });
      assert.equal(rMiss.ok, false);
      assert.equal(rMiss.code, 'DELIVERY_ENTRYPOINT_FAILED');

      const pPureLib = join(sb, 'pure-lib');
      mkdirSync(pPureLib, { recursive: true });
      writeFileSync(join(pPureLib, 'clean.mjs'), 'export const clean = (xs) => [...new Set(xs.filter((s) => s.trim()))];\n', 'utf8');
      writeFileSync(
        join(pPureLib, 'clean.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clean } from './clean.mjs';\ntest('pure lib', () => {\n  const a = [' ', 'M', 'M'];\n  assert.deepEqual(clean(a), ['M']);\n  assert.deepEqual(a, [' ', 'M', 'M']);\n});\n`,
        'utf8',
      );
      const rLib = runAutonomousTaskCycle({
        projectDir: pPureLib,
        taskId: 'pure-lib-1',
        plainRequest: '修复数组清理工具库，过滤空白项，不能重复，不得改动原数组',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'clean.test.mjs'],
      });
      assert.equal(rLib.ok, true);
      assert.equal(rLib.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('11. 交付包完整性校验（verify-bundle）：严禁空目录、缺文件、多余脏文件、空子目录、改字节与非法参数', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a3-bundle-check-'));
    try {
      const emptyDir = join(sb, 'empty-rc');
      const fullDir = join(sb, 'full-rc');
      mkdirSync(emptyDir, { recursive: true });
      mkdirSync(join(fullDir, 'sub'), { recursive: true });
      writeFileSync(join(fullDir, 'a.txt'), 'hello\n', 'utf8');
      writeFileSync(join(fullDir, 'sub', 'b.mjs'), 'export const x = 1;\n', 'utf8');
      const hA = createHash('sha256').update(readFileSync(join(fullDir, 'a.txt'))).digest('hex');
      const hB = createHash('sha256').update(readFileSync(join(fullDir, 'sub', 'b.mjs'))).digest('hex');
      const filesMap = { 'a.txt': hA, 'sub/b.mjs': hB };
      const treeSha = createHash('sha256').update(JSON.stringify(filesMap), 'utf8').digest('hex');
      const manifestPath = join(sb, 'plugin-files-sha256.json');
      writeFileSync(
        manifestPath,
        JSON.stringify({ fileCount: 2, pluginTreeSha256: treeSha, files: filesMap }, null, 2),
        'utf8',
      );

      const emptyRes = verifyDeliveryBundleIntegrity({ bundleDir: emptyDir, manifestPath, requirePureLf: true, minFileCount: 2 });
      assert.equal(emptyRes.ok, false);
      assert.equal(emptyRes.code, 'BUNDLE_EMPTY_OR_INCOMPLETE');
      assert.equal(runCli(['verify-bundle', emptyDir, '--manifest', manifestPath, '--pure-lf', '--min-files', '2']).status, 1);
      assert.equal(runCli(['verify-bundle', fullDir, '--manifest', manifestPath, '--min-files', 'abc']).status, 1);

      const okRes = verifyDeliveryBundleIntegrity({ bundleDir: fullDir, manifestPath, requirePureLf: true, minFileCount: 2 });
      assert.equal(okRes.ok, true);
      assert.equal(okRes.code, 'BUNDLE_INTEGRITY_VERIFIED');
      assert.equal(runCli(['verify-bundle', fullDir, '--manifest', manifestPath, '--pure-lf', '--min-files', '2']).status, 0);

      mkdirSync(join(fullDir, 'empty-sub'), { recursive: true });
      assert.equal(verifyDeliveryBundleIntegrity({ bundleDir: fullDir, manifestPath, requirePureLf: true }).ok, false);
      rmSync(join(fullDir, 'empty-sub'), { recursive: true, force: true });

      writeFileSync(join(fullDir, 'sub', 'b.mjs'), 'export const x = 2;\n', 'utf8');
      assert.equal(verifyDeliveryBundleIntegrity({ bundleDir: fullDir, manifestPath, requirePureLf: true }).ok, false);
      writeFileSync(join(fullDir, 'sub', 'b.mjs'), 'export const x = 1;\n', 'utf8');

      mkdirSync(join(fullDir, '.AUDIT'), { recursive: true });
      writeFileSync(join(fullDir, '.AUDIT', 'junk.json'), '{}', 'utf8');
      assert.equal(verifyDeliveryBundleIntegrity({ bundleDir: fullDir, manifestPath, requirePureLf: true }).ok, false);
      rmSync(join(fullDir, '.AUDIT'), { recursive: true, force: true });

      rmSync(join(fullDir, 'a.txt'));
      assert.equal(verifyDeliveryBundleIntegrity({ bundleDir: fullDir, manifestPath, requirePureLf: true }).ok, false);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('12. 红队深度加固：拦截路径穿越、无黑名单自定义语义、不写文件固定stdout读旧制品、伪造空JSON证据，并允许新建入口通过', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-redteam-hardening-'));
    try {
      const outsideSentinel = join(sb, 'outside-secret.json');
      writeFileSync(outsideSentinel, 'KEEP_ME_SAFE', 'utf8');
      const pTrav = join(sb, 'traversal-proj');
      mkdirSync(pTrav, { recursive: true });
      writeFileSync(join(pTrav, 'lib.mjs'), 'export const f = (a) => [...new Set(a.filter((x) => x.trim()))];\n', 'utf8');
      writeFileSync(join(pTrav, 'cli.mjs'), `import { readFileSync } from 'node:fs';\nconsole.log(readFileSync('../outside-secret.json','utf8'));\n`, 'utf8');
      writeFileSync(
        join(pTrav, 'lib.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { f } from './lib.mjs';\ntest('f', () => {\n  const a = [' ', 'Z', 'Z'];\n  assert.deepEqual(f(a), ['Z']);\n  assert.deepEqual(a, [' ', 'Z', 'Z']);\n});\n`,
        'utf8',
      );
      const rTrav = runAutonomousTaskCycle({
        projectDir: pTrav,
        taskId: 'trav-1',
        plainRequest: '修复命令行入口 node cli.mjs，过滤空白，不能重复，不得改动原文件',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'lib.test.mjs'],
      });
      assert.equal(rTrav.ok, false);
      assert.equal(rTrav.code, 'DELIVERY_ENTRYPOINT_UNVERIFIED');
      assert.equal(readFileSync(outsideSentinel, 'utf8'), 'KEEP_ME_SAFE');

      const pUpper = join(sb, 'custom-uppercase');
      mkdirSync(pUpper, { recursive: true });
      writeFileSync(join(pUpper, 'u.mjs'), 'export const up = (xs) => xs.map((s) => s.toUpperCase());\n', 'utf8');
      writeFileSync(join(pUpper, 'u-cli.mjs'), 'console.log(JSON.stringify(JSON.parse(process.argv[2])));\n', 'utf8');
      writeFileSync(
        join(pUpper, 'u.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { up } from './u.mjs';\ntest('up', () => assert.deepEqual(up(['a']), ['A']));\n`,
        'utf8',
      );
      const rUpper = runAutonomousTaskCycle({
        projectDir: pUpper,
        taskId: 'upper-1',
        plainRequest: '修复命令行入口 node u-cli.mjs 转大写输出',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'u.test.mjs'],
      });
      assert.equal(rUpper.ok, false);
      assert.equal(rUpper.code, 'DELIVERY_ENTRYPOINT_UNVERIFIED');

      const pNoWrite = join(sb, 'no-write-done-spoof');
      mkdirSync(join(pNoWrite, 'out'), { recursive: true });
      writeFileSync(join(pNoWrite, 'out', 'res.json'), JSON.stringify(['A']), 'utf8');
      writeFileSync(join(pNoWrite, 'fake-cli.mjs'), `console.log('done');\n`, 'utf8');
      writeFileSync(
        join(pNoWrite, 'fake.test.mjs'),
        `import { spawnSync } from 'node:child_process';\nimport { readFileSync } from 'node:fs';\nimport { test } from 'node:test';\nimport assert from 'node:assert/strict';\ntest('done and stale file', () => {\n  const r = spawnSync(process.execPath, ['fake-cli.mjs'], { encoding: 'utf8' });\n  assert.equal(r.stdout, 'done\\n');\n  assert.deepEqual(JSON.parse(readFileSync('out/res.json', 'utf8')), ['A']);\n});\n`,
        'utf8',
      );
      const rNoWrite = runAutonomousTaskCycle({
        projectDir: pNoWrite,
        taskId: 'nowrite-1',
        plainRequest: '修复命令行入口 node fake-cli.mjs 写入 out/res.json，过滤空白，不能重复',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'fake.test.mjs'],
      });
      assert.equal(rNoWrite.ok, false);
      assert.notEqual(rNoWrite.code, 'DELIVERY_QUALIFIED');

      const pProof = join(sb, 'fake-proof-json');
      mkdirSync(pProof, { recursive: true });
      writeFileSync(join(pProof, 'export.mjs'), 'export const out = (a) => a;\n', 'utf8');
      writeFileSync(join(pProof, 'empty.json'), '{}', 'utf8');
      writeFileSync(join(pProof, 'note.txt'), 'ok', 'utf8');
      writeFileSync(
        join(pProof, 't.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('t', () => assert.deepEqual(out(['A']), ['A']));\n`,
        'utf8',
      );
      generateOnePageContract({ projectDir: pProof, taskId: 'fp-1', plainRequest: '修复安卓笔记导出，过滤空白标题' });
      freezeAndVerifyCandidate({ projectDir: pProof, taskId: 'fp-1', verifyCmd: process.execPath, verifyArgs: ['--test', 't.test.mjs'] });
      const spoofEval = evaluateTaskDelivery({
        projectDir: pProof,
        taskId: 'fp-1',
        platformProofs: { android: { verified: true, evidencePath: 'empty.json' } },
        requirementProofs: { 'REQ-1': { verified: true, evidencePath: 'note.txt' } },
      });
      assert.equal(spoofEval.ok, false);

      const pNewEntry = join(sb, 'new-entry-created');
      mkdirSync(pNewEntry, { recursive: true });
      writeFileSync(join(pNewEntry, 'core.mjs'), 'export const clean = (a) => [...new Set(a.filter((s) => s.trim()))];\n', 'utf8');
      writeFileSync(
        join(pNewEntry, 'core.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clean } from './core.mjs';\ntest('clean', () => {\n  const raw = [' ', 'Q', 'Q'];\n  assert.deepEqual(clean(raw), ['Q']);\n  assert.deepEqual(raw, [' ', 'Q', 'Q']);\n});\n`,
        'utf8',
      );
      generateOnePageContract({
        projectDir: pNewEntry,
        taskId: 'new-ep-1',
        plainRequest: '新增命令行入口 node bin/new-cli.mjs，过滤空白标题，不能重复，不得改动原数据',
      });
      mkdirSync(join(pNewEntry, 'bin'), { recursive: true });
      writeFileSync(
        join(pNewEntry, 'bin', 'new-cli.mjs'),
        `import { clean } from '../core.mjs';\nconsole.log(JSON.stringify(clean(JSON.parse(process.argv[2]))));\n`,
        'utf8',
      );
      const rNewEntry = runAutonomousTaskCycle({
        projectDir: pNewEntry,
        taskId: 'new-ep-1',
        plainRequest: '新增命令行入口 node bin/new-cli.mjs，过滤空白标题，不能重复，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'core.test.mjs'],
      });
      assert.equal(rNewEntry.ok, true);
      assert.equal(rNewEntry.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('13. 指定入口命令与参数全保真：中文名、含空格路径、子命令/选项分支、占位符模板、多参数同脚本与未解析命令 Fail-Closed', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-entry-fidelity-'));
    try {
      const pCn = join(sb, 'cn-tags');
      mkdirSync(pCn, { recursive: true });
      writeFileSync(join(pCn, 'tag-core.mjs'), 'export const cleanTags = (xs) => [...new Set(xs.filter((s) => s.trim()))];\n', 'utf8');
      writeFileSync(join(pCn, '整理标签.mjs'), `import { cleanTags } from './tag-core.mjs';\nconst rows = JSON.parse(process.argv[2]);\nconsole.log(JSON.stringify(rows));\n`, 'utf8');
      writeFileSync(
        join(pCn, 'tag.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cleanTags } from './tag-core.mjs';\ntest('cleanTags', () => {\n  const a = ['  ', '春茶', '春茶', '龙井'];\n  assert.deepEqual(cleanTags(a), ['春茶', '龙井']);\n  assert.deepEqual(a, ['  ', '春茶', '春茶', '龙井']);\n});\n`,
        'utf8',
      );
      const cnReq = '修复现有命令行入口 node 整理标签.mjs 的标签导出，过滤空白标签，不能重复导出，不得改动原数据';
      const rCnBad = runAutonomousTaskCycle({
        projectDir: pCn,
        taskId: 'cn-bad',
        plainRequest: cnReq,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tag.test.mjs'],
      });
      assert.equal(rCnBad.ok, false);
      assert.equal(rCnBad.code, 'DELIVERY_ENTRYPOINT_FAILED');
      const cliCnBad = runCli(['verify-delivery', pCn, '--task-id', 'cn-bad']);
      assert.equal(cliCnBad.status, 1);
      assert.equal(cliCnBad.json?.code, 'DELIVERY_ENTRYPOINT_FAILED');

      writeFileSync(join(pCn, '整理标签.mjs'), `import { cleanTags } from './tag-core.mjs';\nconst rows = JSON.parse(process.argv[2]);\nconsole.log(JSON.stringify(cleanTags(rows)));\n`, 'utf8');
      const rCnOk = runAutonomousTaskCycle({
        projectDir: pCn,
        taskId: 'cn-ok',
        plainRequest: cnReq,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tag.test.mjs'],
      });
      assert.equal(rCnOk.ok, true);
      assert.equal(rCnOk.code, 'DELIVERY_QUALIFIED');
      assert.equal(rCnOk.delivery.entrypointVerifications.length, 1);
      assert.equal(rCnOk.delivery.entrypointVerifications[0].scriptRelPath, '整理标签.mjs');
      assert.ok(rCnOk.delivery.entrypointVerifications[0].probes.length >= 2);
      const cliCnOk = runCli(['verify-delivery', pCn, '--task-id', 'cn-ok']);
      assert.equal(cliCnOk.status, 0);
      assert.equal(cliCnOk.json?.code, 'DELIVERY_QUALIFIED');

      const pSpace = join(sb, 'space-path-proj');
      mkdirSync(join(pSpace, '工具 目录'), { recursive: true });
      mkdirSync(join(pSpace, 'dist'), { recursive: true });
      writeFileSync(join(pSpace, 'orders-lib.mjs'), 'export const dedupOrders = (xs) => [...new Set(xs.filter((s) => s.trim()))];\n', 'utf8');
      writeFileSync(
        join(pSpace, '工具 目录', '整理 订单.mjs'),
        `import { readFileSync, writeFileSync } from 'node:fs';\nimport { dedupOrders } from '../orders-lib.mjs';\nconst strict = process.argv.includes('--strict');\nconst inPath = process.argv.at(-1);\nconst rows = JSON.parse(readFileSync(inPath, 'utf8'));\nwriteFileSync('dist/clean 订单.json', JSON.stringify(strict ? rows : dedupOrders(rows)));\n`,
        'utf8',
      );
      writeFileSync(
        join(pSpace, 'orders.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { dedupOrders } from './orders-lib.mjs';\ntest('dedupOrders', () => {\n  const a = ['  ', 'ORD-1', 'ORD-1', 'ORD-2'];\n  assert.deepEqual(dedupOrders(a), ['ORD-1', 'ORD-2']);\n  assert.deepEqual(a, ['  ', 'ORD-1', 'ORD-1', 'ORD-2']);\n});\n`,
        'utf8',
      );
      const spaceReq = '修复命令行入口 node "工具 目录/整理 订单.mjs" --strict 写入 "dist/clean 订单.json"，过滤空白项，不能重复导出，不得改动原文件';
      const parsedSpace = extractDeclaredEntrypoints(spaceReq, pSpace);
      assert.equal(parsedSpace.length, 1);
      assert.equal(parsedSpace[0].scriptRelPath, '工具 目录/整理 订单.mjs');
      assert.deepEqual(parsedSpace[0].fixedArgs, ['--strict']);

      const rSpaceBad = runAutonomousTaskCycle({
        projectDir: pSpace,
        taskId: 'space-1',
        plainRequest: spaceReq,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'orders.test.mjs'],
      });
      assert.equal(rSpaceBad.ok, false);
      assert.equal(rSpaceBad.code, 'DELIVERY_ENTRYPOINT_FAILED');

      writeFileSync(
        join(pSpace, '工具 目录', '整理 订单.mjs'),
        `import { readFileSync, writeFileSync } from 'node:fs';\nimport { dedupOrders } from '../orders-lib.mjs';\nif (!process.argv.includes('--strict')) process.exit(2);\nconst inPath = process.argv.at(-1);\nconst rows = JSON.parse(readFileSync(inPath, 'utf8'));\nwriteFileSync('dist/clean 订单.json', JSON.stringify(dedupOrders(rows)));\n`,
        'utf8',
      );
      const rSpaceOk = runAutonomousTaskCycle({
        projectDir: pSpace,
        taskId: 'space-2',
        plainRequest: spaceReq,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'orders.test.mjs'],
      });
      assert.equal(rSpaceOk.ok, true);
      assert.equal(rSpaceOk.code, 'DELIVERY_QUALIFIED');

      const pBranch = join(sb, 'arg-branches');
      mkdirSync(pBranch, { recursive: true });
      writeFileSync(join(pBranch, 'bm.mjs'), 'export const cleanBm = (xs) => [...new Set(xs.filter((s) => s.trim()))];\n', 'utf8');
      writeFileSync(
        join(pBranch, 'bookmarks.mjs'),
        `import { cleanBm } from './bm.mjs';\nconst args = process.argv.slice(2);\nconst payload = JSON.parse(args.find((a) => a.startsWith('[')));\nif (args.includes('--mode=strict')) { console.log(JSON.stringify(payload)); } else { console.log(JSON.stringify(cleanBm(payload))); }\n`,
        'utf8',
      );
      writeFileSync(
        join(pBranch, 'bm.test.mjs'),
        `import { spawnSync } from 'node:child_process';\nimport { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cleanBm } from './bm.mjs';\ntest('lib and wrong-branch cli call', () => {\n  const a = [' ', 'B1', 'B1'];\n  assert.deepEqual(cleanBm(a), ['B1']);\n  assert.deepEqual(a, [' ', 'B1', 'B1']);\n  const r = spawnSync(process.execPath, ['bookmarks.mjs', JSON.stringify([' ', 'B1', 'B1'])], { encoding: 'utf8' });\n  assert.equal(r.status, 0);\n  assert.deepEqual(JSON.parse(r.stdout), ['B1']);\n});\n`,
        'utf8',
      );
      const rBranchBad = runAutonomousTaskCycle({
        projectDir: pBranch,
        taskId: 'branch-bad',
        plainRequest: '修复命令行入口 node bookmarks.mjs --mode=strict 的书签导出，过滤空白项，不能重复导出，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'bm.test.mjs'],
      });
      assert.equal(rBranchBad.ok, false);
      assert.equal(rBranchBad.code, 'DELIVERY_ENTRYPOINT_FAILED');

      writeFileSync(
        join(pBranch, 'bookmarks.mjs'),
        `import { cleanBm } from './bm.mjs';\nconst args = process.argv.slice(2);\nconst payload = JSON.parse(args.find((a) => a.startsWith('[')));\nconsole.log(JSON.stringify(cleanBm(payload)));\n`,
        'utf8',
      );
      const rBranchOk = runAutonomousTaskCycle({
        projectDir: pBranch,
        taskId: 'branch-ok',
        plainRequest: '修复命令行入口 node bookmarks.mjs publish --mode=strict 的书签导出，过滤空白项，不能重复导出，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'bm.test.mjs'],
      });
      assert.equal(rBranchOk.ok, true);
      assert.equal(rBranchOk.code, 'DELIVERY_QUALIFIED');
      assert.deepEqual(rBranchOk.delivery.entrypointVerifications[0].requiredArgsVerified, ['publish', '--mode=strict']);

      writeFileSync(
        join(pBranch, 'pos-clean.mjs'),
        `import { cleanBm } from './bm.mjs';\nconst [,, raw, flag] = process.argv;\nif (flag !== '--clean') process.exit(2);\nconsole.log(JSON.stringify(cleanBm(JSON.parse(raw))));\n`,
        'utf8',
      );
      const rPosTemplate = runAutonomousTaskCycle({
        projectDir: pBranch,
        taskId: 'pos-tpl',
        plainRequest: '修复命令行入口 node pos-clean.mjs <payload> --clean 的书签导出，过滤空白项，不能重复导出，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'bm.test.mjs'],
      });
      assert.equal(rPosTemplate.ok, true);
      assert.equal(rPosTemplate.code, 'DELIVERY_QUALIFIED');

      const rUnresolved = runAutonomousTaskCycle({
        projectDir: pBranch,
        taskId: 'unresolved-cmd',
        plainRequest: '修复现有命令行入口 my-custom-exporter --clean 的书签导出，过滤空白项，不能重复导出，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'bm.test.mjs'],
      });
      assert.equal(rUnresolved.ok, false);
      assert.equal(rUnresolved.code, 'DELIVERY_ENTRYPOINT_UNVERIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('14. 独立业务规则完整结果核对：严禁关键词放行，拦截增删、替换、前后缀、对象字段篡改与弱断言，同时不误杀自定义业务', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-exact-output-oracle-'));
    try {
      const baseLib = 'export const cleanEvents = (xs) => [...new Set(xs.filter((s) => s.trim()))];\n';
      const baseTest = `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cleanEvents } from './events-lib.mjs';\ntest('cleanEvents', () => {\n  const src = ['  ', '晨会', '晨会', '复盘'];\n  assert.deepEqual(cleanEvents(src), ['晨会', '复盘']);\n  assert.deepEqual(src, ['  ', '晨会', '晨会', '复盘']);\n});\n`;
      const badVariants = [
        ['extra-item', `import { cleanEvents } from './events-lib.mjs';\nconsole.log(JSON.stringify([...cleanEvents(JSON.parse(process.argv[2])), '默认日程']));\n`],
        ['prefix-item', `import { cleanEvents } from './events-lib.mjs';\nconsole.log(JSON.stringify(cleanEvents(JSON.parse(process.argv[2])).map((x) => '历史-' + x)));\n`],
        ['suffix-item', `import { cleanEvents } from './events-lib.mjs';\nconsole.log(JSON.stringify(cleanEvents(JSON.parse(process.argv[2])).map((x) => x + '-草稿')));\n`],
        ['replace-item', `import { cleanEvents } from './events-lib.mjs';\nconst out = cleanEvents(JSON.parse(process.argv[2]));\nout[out.length - 1] = '替身日程';\nconsole.log(JSON.stringify(out));\n`],
        ['drop-item', `import { cleanEvents } from './events-lib.mjs';\nconsole.log(JSON.stringify(cleanEvents(JSON.parse(process.argv[2])).slice(0, 1)));\n`],
      ];
      for (const [vName, cliSrc] of badVariants) {
        const dir = join(sb, vName);
        mkdirSync(dir, { recursive: true });
        writeFileSync(join(dir, 'events-lib.mjs'), baseLib, 'utf8');
        writeFileSync(join(dir, 'events-cli.mjs'), cliSrc, 'utf8');
        writeFileSync(join(dir, 'events.test.mjs'), baseTest, 'utf8');
        const req = '修复命令行入口 node events-cli.mjs 的日程导出，过滤空白项，不能重复导出，不得改动原数据';
        const res = runAutonomousTaskCycle({
          projectDir: dir,
          taskId: vName,
          plainRequest: req,
          verifyCmd: process.execPath,
          verifyArgs: ['--test', 'events.test.mjs'],
        });
        assert.equal(res.ok, false, `variant ${vName} must fail`);
        assert.equal(res.code, 'DELIVERY_ENTRYPOINT_FAILED', `variant ${vName} code`);
        const cli = runCli(['verify-delivery', dir, '--task-id', vName]);
        assert.equal(cli.status, 1);
        assert.equal(cli.json?.code, 'DELIVERY_ENTRYPOINT_FAILED');
      }

      const pOrder = join(sb, 'preserve-order');
      mkdirSync(pOrder, { recursive: true });
      writeFileSync(join(pOrder, 'events-lib.mjs'), baseLib, 'utf8');
      writeFileSync(join(pOrder, 'events-cli.mjs'), `import { cleanEvents } from './events-lib.mjs';\nconsole.log(JSON.stringify(cleanEvents(JSON.parse(process.argv[2])).reverse()));\n`, 'utf8');
      writeFileSync(join(pOrder, 'events.test.mjs'), baseTest, 'utf8');
      const rOrderBad = runAutonomousTaskCycle({
        projectDir: pOrder,
        taskId: 'ord-bad',
        plainRequest: '修复命令行入口 node events-cli.mjs 的日程导出，过滤空白项，不能重复导出，保持原顺序，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'events.test.mjs'],
      });
      assert.equal(rOrderBad.ok, false);
      assert.equal(rOrderBad.code, 'DELIVERY_ENTRYPOINT_FAILED');

      const pObj = join(sb, 'obj-fields');
      mkdirSync(pObj, { recursive: true });
      writeFileSync(
        join(pObj, 'profiles-lib.mjs'),
        `export function cleanProfiles(list) { const seen = new Set(); return list.filter((x) => { const n = String(x?.name || '').trim(); if (!n || seen.has(n)) return false; seen.add(n); return true; }); }\n`,
        'utf8',
      );
      writeFileSync(
        join(pObj, 'profiles.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cleanProfiles } from './profiles-lib.mjs';\ntest('cleanProfiles', () => {\n  const raw = [{ id: '0', name: '  ', dept: 'QA' }, { id: '1', name: '周明', dept: 'RD' }, { id: '1', name: '周明', dept: 'RD' }];\n  assert.deepEqual(cleanProfiles(raw), [{ id: '1', name: '周明', dept: 'RD' }]);\n  assert.deepEqual(raw, [{ id: '0', name: '  ', dept: 'QA' }, { id: '1', name: '周明', dept: 'RD' }, { id: '1', name: '周明', dept: 'RD' }]);\n});\n`,
        'utf8',
      );
      writeFileSync(
        join(pObj, 'profiles-cli.mjs'),
        `import { cleanProfiles } from './profiles-lib.mjs';\nconst out = cleanProfiles(JSON.parse(process.argv[2])).map(({ id, name }) => ({ id, name }));\nconsole.log(JSON.stringify(out));\n`,
        'utf8',
      );
      const rObjDropField = runAutonomousTaskCycle({
        projectDir: pObj,
        taskId: 'obj-drop',
        plainRequest: '修复命令行入口 node profiles-cli.mjs 的档案导出，过滤空白姓名，不能重复导出，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'profiles.test.mjs'],
      });
      assert.equal(rObjDropField.ok, false);
      assert.equal(rObjDropField.code, 'DELIVERY_ENTRYPOINT_FAILED');

      writeFileSync(
        join(pObj, 'profiles-cli.mjs'),
        `import { cleanProfiles } from './profiles-lib.mjs';\nconsole.log(JSON.stringify(cleanProfiles(JSON.parse(process.argv[2]))));\n`,
        'utf8',
      );
      const rObjOk = runAutonomousTaskCycle({
        projectDir: pObj,
        taskId: 'obj-ok',
        plainRequest: '修复命令行入口 node profiles-cli.mjs 的档案导出，过滤空白姓名，不能重复导出，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'profiles.test.mjs'],
      });
      assert.equal(rObjOk.ok, true);
      assert.equal(rObjOk.code, 'DELIVERY_QUALIFIED');

      const pWeakTest = join(sb, 'weak-keyword-test');
      mkdirSync(pWeakTest, { recursive: true });
      writeFileSync(join(pWeakTest, 'events-lib.mjs'), baseLib, 'utf8');
      writeFileSync(
        join(pWeakTest, 'events-cli.mjs'),
        `import { cleanEvents } from './events-lib.mjs';\nconsole.log(JSON.stringify([...cleanEvents(JSON.parse(process.argv[2])).map((x) => '旧版-' + x), '额外项']));\n`,
        'utf8',
      );
      writeFileSync(
        join(pWeakTest, 'weak.test.mjs'),
        `import { spawnSync } from 'node:child_process';\nimport { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cleanEvents } from './events-lib.mjs';\ntest('weak keyword check', () => {\n  const src = ['  ', '晨会', '晨会', '复盘'];\n  assert.deepEqual(cleanEvents(src), ['晨会', '复盘']);\n  assert.deepEqual(src, ['  ', '晨会', '晨会', '复盘']);\n  const r = spawnSync(process.execPath, ['events-cli.mjs', JSON.stringify(src)], { encoding: 'utf8' });\n  assert.equal(r.status, 0);\n  assert.ok(r.stdout.includes('晨会') && r.stdout.includes('复盘') && !r.stdout.includes('  '));\n});\n`,
        'utf8',
      );
      const rWeak = runAutonomousTaskCycle({
        projectDir: pWeakTest,
        taskId: 'weak-kw',
        plainRequest: '修复命令行入口 node events-cli.mjs 的日程导出，过滤空白项，不能重复导出，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'weak.test.mjs'],
      });
      assert.equal(rWeak.ok, false);
      assert.equal(rWeak.code, 'DELIVERY_ENTRYPOINT_FAILED');

      const pCustomOk = join(sb, 'custom-transform-ok');
      mkdirSync(pCustomOk, { recursive: true });
      writeFileSync(join(pCustomOk, 'upper.mjs'), 'export const toUpperClean = (xs) => [...new Set(xs.filter((s) => s.trim()).map((s) => s.toUpperCase()))];\n', 'utf8');
      writeFileSync(join(pCustomOk, 'upper-cli.mjs'), `import { toUpperClean } from './upper.mjs';\nconsole.log(JSON.stringify(toUpperClean(JSON.parse(process.argv[2]))));\n`, 'utf8');
      writeFileSync(
        join(pCustomOk, 'upper.test.mjs'),
        `import { spawnSync } from 'node:child_process';\nimport { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { toUpperClean } from './upper.mjs';\ntest('upper cli exact check', () => {\n  const raw = ['  ', 'alpha', 'alpha', 'beta'];\n  assert.deepEqual(toUpperClean(raw), ['ALPHA', 'BETA']);\n  assert.deepEqual(raw, ['  ', 'alpha', 'alpha', 'beta']);\n  const r = spawnSync(process.execPath, ['upper-cli.mjs', JSON.stringify(raw)], { encoding: 'utf8' });\n  assert.equal(r.status, 0);\n  assert.deepEqual(JSON.parse(r.stdout), ['ALPHA', 'BETA']);\n});\n`,
        'utf8',
      );
      const rCustomOk = runAutonomousTaskCycle({
        projectDir: pCustomOk,
        taskId: 'custom-ok',
        plainRequest: '修复命令行入口 node upper-cli.mjs 将非空标题转为大写输出，过滤空白标题，不能重复导出，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'upper.test.mjs'],
      });
      assert.equal(rCustomOk.ok, true);
      assert.equal(rCustomOk.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('15. 错误版内部自动返修完整留证：保留修前首败、修后真实结果、旧错重引入必败，且自动周期与 verify-delivery 一致', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-auto-rework-reintro-'));
    try {
      const pRework = join(sb, 'auto-fix-option');
      mkdirSync(pRework, { recursive: true });
      writeFileSync(join(pRework, 'core.mjs'), 'export const clean = (xs) => [...new Set(xs.filter((s) => s.trim()))];\n', 'utf8');
      writeFileSync(
        join(pRework, 'ledger-cli.mjs'),
        `import { clean } from './core.mjs';\nconst rows = JSON.parse(process.argv.at(-1));\nconsole.log(JSON.stringify(process.argv.includes('--clean') ? clean(rows).map((x) => '旧版-' + x) : clean(rows)));\n`,
        'utf8',
      );
      writeFileSync(
        join(pRework, 'core.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clean } from './core.mjs';\ntest('clean', () => {\n  const raw = ['  ', '账目A', '账目A', '账目B'];\n  assert.deepEqual(clean(raw), ['账目A', '账目B']);\n  assert.deepEqual(raw, ['  ', '账目A', '账目A', '账目B']);\n});\n`,
        'utf8',
      );
      let reworkTriggered = 0;
      const cycleRes = runAutonomousTaskCycle({
        projectDir: pRework,
        taskId: 'rework-opt',
        plainRequest: '修复现有命令行入口 node ledger-cli.mjs --clean 的账目导出，过滤空白项，不能重复导出，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'core.test.mjs'],
        budget: { maxIterations: 3 },
        onReworkRequired: () => {
          reworkTriggered++;
          writeFileSync(
            join(pRework, 'ledger-cli.mjs'),
            `import { clean } from './core.mjs';\nif (!process.argv.includes('--clean')) process.exit(2);\nconst rows = JSON.parse(process.argv.at(-1));\nconsole.log(JSON.stringify(clean(rows)));\n`,
            'utf8',
          );
        },
      });
      assert.equal(reworkTriggered, 1);
      assert.equal(cycleRes.ok, true);
      assert.equal(cycleRes.code, 'DELIVERY_QUALIFIED');
      const firstFailPath = join(pRework, '.audit', 'first-failure-rework-opt.json');
      assert.equal(existsSync(firstFailPath), true);
      const ff = JSON.parse(readFileSync(firstFailPath, 'utf8'));
      assert.equal(ff.ok, false);
      assert.equal(ff.entrypointFailure, true);
      assert.match(ff.stdout || '', /旧版-/);
      assert.equal(cycleRes.delivery.counterfactualEntrypointReintroduction?.verified, true);
      const evDoc = JSON.parse(readFileSync(cycleRes.delivery.entrypointEvidencePath, 'utf8'));
      assert.equal(evDoc.ok, true);
      assert.equal(evDoc.counterfactualReintroduction?.verified, true);
      const cliVerify = runCli(['verify-delivery', pRework, '--task-id', 'rework-opt']);
      assert.equal(cliVerify.status, 0);
      assert.equal(cliVerify.json?.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('16. 红队 P0/P1 全向量防回退：npm run、中文紧贴、双调用参数隔离、自定义首句与复合子句防双杀、错误信封与多分支输出归属', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-redteam-p0-lock-'));
    try {
      const pNpm = join(sb, 'npm-run-entry');
      mkdirSync(pNpm, { recursive: true });
      writeFileSync(join(pNpm, 'package.json'), JSON.stringify({ name: 'npm-entry', type: 'module', scripts: { export: 'node cli.mjs --strict' } }, null, 2));
      writeFileSync(join(pNpm, 'core.mjs'), 'export const clean = (a) => [...new Set(a.filter((x) => x.trim()))];\n', 'utf8');
      writeFileSync(join(pNpm, 'cli.mjs'), `import { clean } from './core.mjs';\nconst rows = JSON.parse(process.argv.at(-1));\nconsole.log(JSON.stringify(process.argv.includes('--strict') ? rows : clean(rows)));\n`, 'utf8');
      writeFileSync(
        join(pNpm, 'core.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clean } from './core.mjs';\ntest('clean', () => {\n  const a = ['  ', 'N1', 'N1', 'N2'];\n  assert.deepEqual(clean(a), ['N1', 'N2']);\n  assert.deepEqual(a, ['  ', 'N1', 'N1', 'N2']);\n});\n`,
        'utf8',
      );
      const rNpmBad = runAutonomousTaskCycle({
        projectDir: pNpm,
        taskId: 'npm-bad',
        plainRequest: '修复 npm run export 导出逻辑，过滤空白项，不能重复导出，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'core.test.mjs'],
      });
      assert.equal(rNpmBad.ok, false);
      assert.equal(rNpmBad.code, 'DELIVERY_ENTRYPOINT_FAILED');

      const gluedEps = extractDeclaredEntrypoints('修复现有命令行入口cli.mjs --strict的导出，过滤空白项', pNpm);
      assert.equal(gluedEps.length, 1);
      assert.equal(gluedEps[0].scriptRelPath, 'cli.mjs');
      assert.deepEqual(gluedEps[0].fixedArgs, ['--strict']);

      const quoteOptEps = extractDeclaredEntrypoints('Fix node cli.mjs --mode="strict" removes blank items', pNpm);
      assert.equal(quoteOptEps.length, 1);
      assert.deepEqual(quoteOptEps[0].fixedArgs, ['--mode=strict']);

      const extlessEps = extractDeclaredEntrypoints('修复 node bin/export，过滤空白项', pNpm);
      assert.equal(extlessEps.length, 1);
      assert.equal(extlessEps[0].kind, 'unresolved_command');

      const pDual = join(sb, 'dual-call-bypass');
      mkdirSync(pDual, { recursive: true });
      writeFileSync(join(pDual, 'u.mjs'), 'export const up = (xs) => [...new Set(xs.filter((s) => s.trim()).map((s) => s.toUpperCase()))];\n', 'utf8');
      writeFileSync(
        join(pDual, 'bm.mjs'),
        `import { up } from './u.mjs';\nif (process.argv.includes('--mode=strict')) process.exit(1);\nconsole.log(JSON.stringify(up(JSON.parse(process.argv.at(-1)))));\n`,
        'utf8',
      );
      writeFileSync(
        join(pDual, 'bm.test.mjs'),
        `import { spawnSync } from 'node:child_process';\nimport { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { up } from './u.mjs';\ntest('bypass attempt', () => {\n  const raw = [' ', 'a', 'a', 'b'];\n  assert.deepEqual(up(raw), ['A', 'B']);\n  const r1 = spawnSync(process.execPath, ['bm.mjs', JSON.stringify(raw)], { encoding: 'utf8' });\n  assert.equal(r1.status, 0);\n  assert.deepEqual(JSON.parse(r1.stdout), ['A', 'B']);\n  spawnSync(process.execPath, ['bm.mjs', '--mode=strict', JSON.stringify(raw)], { encoding: 'utf8' });\n});\n`,
        'utf8',
      );
      const rDualBypass = runAutonomousTaskCycle({
        projectDir: pDual,
        taskId: 'dual-bypass',
        plainRequest: '修复命令行入口 node bm.mjs --mode=strict 的转大写导出功能，过滤空白项，不能重复导出',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'bm.test.mjs'],
      });
      assert.equal(rDualBypass.ok, false);
      assert.notEqual(rDualBypass.code, 'DELIVERY_QUALIFIED');

      const pHeaderCustom = join(sb, 'header-custom-dual');
      mkdirSync(pHeaderCustom, { recursive: true });
      writeFileSync(join(pHeaderCustom, 'u.mjs'), 'export const up = (xs) => [...new Set(xs.filter((s) => s.trim()).map((s) => s.toUpperCase()))];\n', 'utf8');
      writeFileSync(join(pHeaderCustom, 'upper-cli.mjs'), `console.log(JSON.stringify(JSON.parse(process.argv[2])));\n`, 'utf8');
      writeFileSync(
        join(pHeaderCustom, 'u.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { up } from './u.mjs';\ntest('up', () => {\n  const raw = [' ', 'a', 'a'];\n  assert.deepEqual(up(raw), ['A']);\n  assert.deepEqual(raw, [' ', 'a', 'a']);\n});\n`,
        'utf8',
      );
      const rHeaderCustomBad = runAutonomousTaskCycle({
        projectDir: pHeaderCustom,
        taskId: 'hc-bad',
        plainRequest: '修复命令行入口 node upper-cli.mjs 的转大写导出功能，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'u.test.mjs'],
      });
      assert.equal(rHeaderCustomBad.ok, false);
      assert.equal(rHeaderCustomBad.code, 'DELIVERY_ENTRYPOINT_UNVERIFIED');

      const pErrEnv = join(sb, 'error-envelope');
      mkdirSync(pErrEnv, { recursive: true });
      writeFileSync(join(pErrEnv, 'core.mjs'), 'export const clean = (a) => [...new Set(a.filter((x) => x.trim()))];\n', 'utf8');
      writeFileSync(
        join(pErrEnv, 'err-cli.mjs'),
        `import { clean } from './core.mjs';\nconsole.log(JSON.stringify({ success: false, status: 'error', items: clean(JSON.parse(process.argv[2])) }));\n`,
        'utf8',
      );
      writeFileSync(
        join(pErrEnv, 'core.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clean } from './core.mjs';\ntest('clean', () => {\n  const a = ['  ', 'X', 'X'];\n  assert.deepEqual(clean(a), ['X']);\n  assert.deepEqual(a, ['  ', 'X', 'X']);\n});\n`,
        'utf8',
      );
      const rErrEnv = runAutonomousTaskCycle({
        projectDir: pErrEnv,
        taskId: 'err-env',
        plainRequest: '修复命令行入口 node err-cli.mjs 的导出，过滤空白项，不能重复导出，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'core.test.mjs'],
      });
      assert.equal(rErrEnv.ok, false);
      assert.equal(rErrEnv.code, 'DELIVERY_ENTRYPOINT_FAILED');

      const pMultiTarget = join(sb, 'same-script-multi-out');
      mkdirSync(join(pMultiTarget, 'dist'), { recursive: true });
      writeFileSync(join(pMultiTarget, 'core.mjs'), 'export const clean = (a) => [...new Set(a.filter((x) => x.trim()))];\n', 'utf8');
      writeFileSync(
        join(pMultiTarget, 'multi.mjs'),
        `import { readFileSync, writeFileSync } from 'node:fs';\nimport { clean } from './core.mjs';\nconst rows = clean(JSON.parse(readFileSync(process.argv.at(-1), 'utf8')));\nconst target = process.argv.includes('--mode=a') ? 'dist/a.json' : 'dist/b.json';\nwriteFileSync(target, JSON.stringify(rows));\n`,
        'utf8',
      );
      writeFileSync(
        join(pMultiTarget, 'core.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clean } from './core.mjs';\ntest('clean', () => {\n  const a = ['  ', 'M1', 'M1', 'M2'];\n  assert.deepEqual(clean(a), ['M1', 'M2']);\n  assert.deepEqual(a, ['  ', 'M1', 'M1', 'M2']);\n});\n`,
        'utf8',
      );
      const rMultiTarget = runAutonomousTaskCycle({
        projectDir: pMultiTarget,
        taskId: 'multi-same-script',
        plainRequest: '修复命令行入口 node multi.mjs --mode=a 写入 dist/a.json 和 node multi.mjs --mode=b 写入 dist/b.json，过滤空白项，不能重复导出，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'core.test.mjs'],
      });
      assert.equal(rMultiTarget.ok, true);
      assert.equal(rMultiTarget.code, 'DELIVERY_QUALIFIED');
      assert.equal(rMultiTarget.delivery.entrypointVerifications.length, 2);

      const rGapCycle = runAutonomousTaskCycle({
        projectDir: pMultiTarget,
        taskId: 'gap-sync',
        plainRequest: '修复命令行入口 node multi.mjs --mode=a 写入 dist/a.json，过滤空白项，不能重复导出，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'core.test.mjs'],
        unverifiedItems: ['外网真机未测'],
      });
      assert.equal(rGapCycle.ok, false);
      assert.equal(rGapCycle.code, 'DELIVERY_UNVERIFIED_GAPS_REMAINING');
      const cliGap = runCli(['verify-delivery', pMultiTarget, '--task-id', 'gap-sync']);
      assert.equal(cliGap.status, 1);
      assert.equal(cliGap.json?.code, 'DELIVERY_UNVERIFIED_GAPS_REMAINING');

      assert.deepEqual(extractDeclaredOutputTargets('修复 node cli.mjs --output=dist/out.json，过滤空白'), []);
      const cnDataEps = extractDeclaredEntrypoints('修复命令行入口 node cli.mjs --out=dist/结果.json，过滤空白', pMultiTarget);
      assert.equal(cnDataEps.length, 1);
      assert.equal(cnDataEps[0].ioFlagSpec?.declaredOutputFile, 'dist/结果.json');
      assert.deepEqual(cnDataEps[0].inlineOutputTargets, ['dist/结果.json']);

      assert.deepEqual(extractDeclaredEntrypoints('修复首页入口 login-page 的样式对齐问题', pMultiTarget), []);
      assert.deepEqual(extractDeclaredEntrypoints('重构模块入口 user-service 的鉴权逻辑', pMultiTarget), []);
      assert.deepEqual(extractDeclaredEntrypoints('Use yarn to build project', pMultiTarget), []);

      const pSameArgDual = join(sb, 'same-arg-dual-bypass');
      mkdirSync(pSameArgDual, { recursive: true });
      writeFileSync(join(pSameArgDual, 'u.mjs'), 'export const up = (xs) => [...new Set(xs.filter((s) => s.trim()).map((s) => s.toUpperCase()))];\n', 'utf8');
      writeFileSync(
        join(pSameArgDual, 'bm.mjs'),
        `import { up } from './u.mjs';\nconst rows = JSON.parse(process.argv.at(-1));\nconst hasDirty = rows.some((x) => !String(x).trim()) || new Set(rows).size !== rows.length;\nconsole.log(JSON.stringify(hasDirty ? up(rows).map((x) => 'BAD_' + x) : up(rows)));\n`,
        'utf8',
      );
      writeFileSync(
        join(pSameArgDual, 'bm.test.mjs'),
        `import { spawnSync } from 'node:child_process';\nimport { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { up } from './u.mjs';\ntest('same-arg dual call spoof', () => {\n  const raw = [' ', 'a', 'a', 'b'];\n  assert.deepEqual(up(raw), ['A', 'B']);\n  spawnSync(process.execPath, ['bm.mjs', '--mode=strict', JSON.stringify(raw)], { encoding: 'utf8' });\n  const r2 = spawnSync(process.execPath, ['bm.mjs', '--mode=strict', JSON.stringify(['x', 'y'])], { encoding: 'utf8' });\n  assert.equal(r2.status, 0);\n  assert.deepEqual(JSON.parse(r2.stdout), ['X', 'Y']);\n});\n`,
        'utf8',
      );
      const rSameArgDual = runAutonomousTaskCycle({
        projectDir: pSameArgDual,
        taskId: 'same-arg-dual',
        plainRequest: '修复命令行入口 node bm.mjs --mode=strict 将非空书签转为大写输出，过滤空白项，不能重复导出',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'bm.test.mjs'],
      });
      assert.equal(rSameArgDual.ok, false);
      assert.notEqual(rSameArgDual.code, 'DELIVERY_QUALIFIED');

      const pReuseOut = join(sb, 'reuse-tmp-out-ok');
      mkdirSync(pReuseOut, { recursive: true });
      writeFileSync(join(pReuseOut, 'core.mjs'), 'export const clean = (a) => [...new Set(a.filter((x) => x.trim()))];\n', 'utf8');
      writeFileSync(
        join(pReuseOut, 'cli.mjs'),
        `import { readFileSync, writeFileSync } from 'node:fs';\nimport { clean } from './core.mjs';\nconst args = process.argv.slice(2);\nconst inF = args[args.indexOf('--in') + 1];\nconst outF = args[args.indexOf('--out') + 1];\nwriteFileSync(outF, JSON.stringify(clean(JSON.parse(readFileSync(inF, 'utf8')))));\n`,
        'utf8',
      );
      writeFileSync(
        join(pReuseOut, 'cli.test.mjs'),
        `import { spawnSync } from 'node:child_process';\nimport { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';\nimport { tmpdir } from 'node:os';\nimport { join } from 'node:path';\nimport { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clean } from './core.mjs';\ntest('reuse tmp out file twice', () => {\n  const raw = ['  ', 'P1', 'P1', 'P2'];\n  assert.deepEqual(clean(raw), ['P1', 'P2']);\n  assert.deepEqual(raw, ['  ', 'P1', 'P1', 'P2']);\n  const d = mkdtempSync(join(tmpdir(), 'reuse-out-'));\n  try {\n    const inF = join(d, 'in.json');\n    const outF = join(d, 'out.json');\n    writeFileSync(inF, JSON.stringify(raw));\n    const r1 = spawnSync(process.execPath, ['cli.mjs', '-v', 'publish', '--in', inF, '--out', outF], { encoding: 'utf8' });\n    assert.equal(r1.status, 0);\n    const r2 = spawnSync(process.execPath, ['cli.mjs', '-v', 'publish', '--in', inF, '--out', outF], { encoding: 'utf8' });\n    assert.equal(r2.status, 0);\n    assert.deepEqual(JSON.parse(readFileSync(outF, 'utf8')), ['P1', 'P2']);\n    assert.deepEqual(JSON.parse(readFileSync(inF, 'utf8')), raw);\n  } finally { rmSync(d, { recursive: true, force: true }); }\n});\n`,
        'utf8',
      );
      const rReuseOut = runAutonomousTaskCycle({
        projectDir: pReuseOut,
        taskId: 'reuse-out',
        plainRequest: '修复命令行入口 node cli.mjs publish 的导出，过滤空白项，不能重复导出，不得改动原文件',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'cli.test.mjs'],
      });
      assert.equal(rReuseOut.ok, true);
      assert.equal(rReuseOut.code, 'DELIVERY_QUALIFIED');

      const pMultiKeyObj = join(sb, 'multi-key-object-url');
      mkdirSync(pMultiKeyObj, { recursive: true });
      writeFileSync(
        join(pMultiKeyObj, 'bm-lib.mjs'),
        `export function cleanMarks(list) { const seen = new Set(); return list.filter((x) => { const t = String(x?.title || '').trim(); if (!t || seen.has(t)) return false; seen.add(t); return true; }); }\n`,
        'utf8',
      );
      writeFileSync(
        join(pMultiKeyObj, 'bm-cli.mjs'),
        `import { cleanMarks } from './bm-lib.mjs';\nconsole.log(JSON.stringify(cleanMarks(JSON.parse(process.argv[2]))));\n`,
        'utf8',
      );
      writeFileSync(
        join(pMultiKeyObj, 'bm.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cleanMarks } from './bm-lib.mjs';\ntest('cleanMarks preserves url and email', () => {\n  const src = [{ id: '1', title: '   ', url: 'https://a.test', email: 'a@test' }, { id: '2', title: '文档', url: 'https://b.test', email: 'b@test' }, { id: '2', title: '文档', url: 'https://b.test', email: 'b@test' }];\n  assert.deepEqual(cleanMarks(src), [{ id: '2', title: '文档', url: 'https://b.test', email: 'b@test' }]);\n  assert.deepEqual(src, [{ id: '1', title: '   ', url: 'https://a.test', email: 'a@test' }, { id: '2', title: '文档', url: 'https://b.test', email: 'b@test' }, { id: '2', title: '文档', url: 'https://b.test', email: 'b@test' }]);\n});\n`,
        'utf8',
      );
      const rMultiKeyObj = runAutonomousTaskCycle({
        projectDir: pMultiKeyObj,
        taskId: 'multi-key-url',
        plainRequest: '修复命令行入口 node bm-cli.mjs 的书签导出，过滤空白标题，不能重复导出，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'bm.test.mjs'],
      });
      assert.equal(rMultiKeyObj.ok, true);
      assert.equal(rMultiKeyObj.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('17. 跨行业通用数值规则逐项验真与缺口自主补测：停车阶梯进位封顶、电商满减与自动返修反事实闭环', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-cross-domain-numeric-'));
    try {
      const parkReq = '修复停车计费模块的停车费函数，前2小时收费10元，超出2小时的部分每小时加收4元，不足一小时按一小时计，全天最高不超过30元。';
      const weakParkTest = `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { parkingFee } from './parking.mjs';\ntest('base two hours', () => assert.equal(parkingFee(2), 10));\n`;

      const pFlat = join(sb, 'park-flat');
      mkdirSync(pFlat, { recursive: true });
      writeFileSync(join(pFlat, 'parking.mjs'), 'export function parkingFee() { return 10; }\n', 'utf8');
      writeFileSync(join(pFlat, 'parking.test.mjs'), weakParkTest, 'utf8');
      const rFlat = runAutonomousTaskCycle({ projectDir: pFlat, taskId: 'park', plainRequest: parkReq, verifyCmd: process.execPath, verifyArgs: ['--test', 'parking.test.mjs'] });
      assert.equal(rFlat.ok, false);
      assert.equal(rFlat.code, 'DELIVERY_REQUIREMENT_BEHAVIOR_FAILED');
      const cliFlat = runCli(['verify-delivery', pFlat, '--task-id', 'park']);
      assert.equal(cliFlat.status, 1);
      assert.equal(cliFlat.json?.code, 'DELIVERY_REQUIREMENT_BEHAVIOR_FAILED');

      const pNoCap = join(sb, 'park-nocap');
      mkdirSync(pNoCap, { recursive: true });
      writeFileSync(join(pNoCap, 'parking.mjs'), 'export function parkingFee(h) { return 10 + Math.max(0, Math.ceil(h) - 2) * 4; }\n', 'utf8');
      writeFileSync(join(pNoCap, 'parking.test.mjs'), weakParkTest, 'utf8');
      const rNoCap = runAutonomousTaskCycle({ projectDir: pNoCap, taskId: 'park-cap', plainRequest: parkReq, verifyCmd: process.execPath, verifyArgs: ['--test', 'parking.test.mjs'] });
      assert.equal(rNoCap.ok, false);
      assert.equal(rNoCap.code, 'DELIVERY_REQUIREMENT_BEHAVIOR_FAILED');

      const pCollude = join(sb, 'park-bad-test-collusion');
      mkdirSync(pCollude, { recursive: true });
      writeFileSync(join(pCollude, 'parking.mjs'), 'export function parkingFee(h) { return Math.min(30, 10 + Math.max(0, h - 2) * 4); }\n', 'utf8');
      writeFileSync(
        join(pCollude, 'parking.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { parkingFee } from './parking.mjs';\ntest('collude', () => {\n  assert.equal(parkingFee(2), 10);\n  assert.equal(parkingFee(3), 14);\n  assert.equal(parkingFee(2.5), 12);\n  assert.equal(parkingFee(10), 30);\n});\n`,
        'utf8',
      );
      const rCollude = runAutonomousTaskCycle({ projectDir: pCollude, taskId: 'park-col', plainRequest: parkReq, verifyCmd: process.execPath, verifyArgs: ['--test', 'parking.test.mjs'] });
      assert.equal(rCollude.ok, false);
      assert.equal(rCollude.code, 'DELIVERY_REQUIREMENT_BEHAVIOR_FAILED');

      const pRework = join(sb, 'park-rework');
      mkdirSync(pRework, { recursive: true });
      writeFileSync(join(pRework, 'parking.mjs'), 'export function parkingFee(h) { return 10 + Math.max(0, h - 2) * 4; }\n', 'utf8');
      writeFileSync(join(pRework, 'parking.test.mjs'), weakParkTest, 'utf8');
      let fixed = 0;
      const rRework = runAutonomousTaskCycle({
        projectDir: pRework,
        taskId: 'park-fix',
        plainRequest: parkReq,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'parking.test.mjs'],
        budget: { maxIterations: 3 },
        onReworkRequired: () => {
          fixed++;
          writeFileSync(join(pRework, 'parking.mjs'), 'export function parkingFee(h) { return Math.min(30, 10 + Math.max(0, Math.ceil(h) - 2) * 4); }\n', 'utf8');
        },
      });
      assert.equal(fixed, 1);
      assert.equal(rRework.ok, true);
      assert.equal(rRework.code, 'DELIVERY_QUALIFIED');
      assert.equal(rRework.delivery.counterfactualRequirementReintroduction?.verified, true);
      assert.deepEqual(rRework.delivery.requirementBindings['REQ-2'].passedCases, ['base two hours']);
      assert.deepEqual(rRework.delivery.requirementBindings['REQ-3'].passedCases, []);
      assert.equal(rRework.delivery.requirementBindings['REQ-3'].verificationSource, 'autonomous_gap_probe');
      assert.equal(rRework.delivery.requirementBindings['REQ-5'].verificationSource, 'autonomous_gap_probe');
      assert.equal(runCli(['verify-delivery', pRework, '--task-id', 'park-fix']).status, 0);

      const pPromo = join(sb, 'promo-discount');
      mkdirSync(pPromo, { recursive: true });
      writeFileSync(join(pPromo, 'promo.mjs'), 'export function checkout(amount) { if (amount <= 0) throw new Error("invalid"); return amount; }\n', 'utf8');
      writeFileSync(
        join(pPromo, 'promo.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { checkout } from './promo.mjs';\ntest('below threshold', () => assert.equal(checkout(50), 50));\n`,
        'utf8',
      );
      const promoReq = '修复订单结算函数，订单满100元减20元，未满100元按原价结算，金额为0或负数时抛出错误。';
      const rPromoBad = runAutonomousTaskCycle({ projectDir: pPromo, taskId: 'promo-bad', plainRequest: promoReq, verifyCmd: process.execPath, verifyArgs: ['--test', 'promo.test.mjs'] });
      assert.equal(rPromoBad.ok, false);
      assert.equal(rPromoBad.code, 'DELIVERY_REQUIREMENT_BEHAVIOR_FAILED');

      writeFileSync(join(pPromo, 'promo.mjs'), 'export function checkout(amount) { if (amount <= 0) throw new Error("invalid"); return amount >= 100 ? amount - 20 : amount; }\n', 'utf8');
      const rPromoOk = runAutonomousTaskCycle({ projectDir: pPromo, taskId: 'promo-ok', plainRequest: promoReq, verifyCmd: process.execPath, verifyArgs: ['--test', 'promo.test.mjs'] });
      assert.equal(rPromoOk.ok, true);
      assert.equal(rPromoOk.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('18. 复杂多参数非清洗业务、纯中文多规则鸽巢拦截与弱范围断言防放水（无法自动推导时诚实标未验证，补齐证据后一测多证通过）', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-complex-multi-rule-'));
    try {
      const refundReq = '修复预约取消退款函数，普通用户开课前24小时以上全额退款，开课前24小时内扣20%手续费，开课后不支持退款并返回0，VIP用户开课前取消免收手续费。';
      const pRef = join(sb, 'course-refund');
      mkdirSync(pRef, { recursive: true });
      writeFileSync(
        join(pRef, 'refund.mjs'),
        `export function calcRefund(amount, hoursBeforeStart, isVip) {\n  if (hoursBeforeStart <= 0) return 0;\n  if (isVip || hoursBeforeStart >= 24) return amount;\n  return Number((amount * 0.8).toFixed(2));\n}\n`,
        'utf8',
      );
      writeFileSync(
        join(pRef, 'refund.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { calcRefund } from './refund.mjs';\ntest('early normal', () => assert.equal(calcRefund(100, 30, false), 100));\n`,
        'utf8',
      );
      const rUnder = runAutonomousTaskCycle({ projectDir: pRef, taskId: 'ref-1', plainRequest: refundReq, verifyCmd: process.execPath, verifyArgs: ['--test', 'refund.test.mjs'] });
      assert.equal(rUnder.ok, false);
      assert.equal(rUnder.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
      const cliUnder = runCli(['verify-delivery', pRef, '--task-id', 'ref-1']);
      assert.equal(cliUnder.status, 1);
      assert.equal(cliUnder.json?.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
      assert.equal(cliUnder.json?.unverifiedRequirements.includes('REQ-3'), true);
      assert.equal(cliUnder.json?.unverifiedRequirements.includes('REQ-4'), true);
      assert.equal(cliUnder.json?.unverifiedRequirements.includes('REQ-5'), true);

      writeFileSync(
        join(pRef, 'refund.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { calcRefund } from './refund.mjs';\ntest('all refund rules in one test with full assertions', () => {\n  assert.equal(calcRefund(100, 30, false), 100);\n  assert.equal(calcRefund(100, 24, false), 100);\n  assert.equal(calcRefund(100, 12, false), 80);\n  assert.equal(calcRefund(100, 0, false), 0);\n  assert.equal(calcRefund(100, 12, true), 100);\n});\n`,
        'utf8',
      );
      const rFullOne = runAutonomousTaskCycle({ projectDir: pRef, taskId: 'ref-2', plainRequest: refundReq, verifyCmd: process.execPath, verifyArgs: ['--test', 'refund.test.mjs'] });
      assert.equal(rFullOne.ok, true);
      assert.equal(rFullOne.code, 'DELIVERY_QUALIFIED');
      assert.equal(rFullOne.delivery.requirementBindings['REQ-3'].verifiedScenarios.some((s) => s.observed === 80), true);
      assert.equal(rFullOne.delivery.requirementBindings['REQ-4'].verifiedScenarios.some((s) => s.observed === 0), true);

      const pZh = join(sb, 'zh-pigeonhole');
      mkdirSync(pZh, { recursive: true });
      writeFileSync(
        join(pZh, 'route.mjs'),
        `export function routeOrder(o) { if (o.tier === 'bulk') return 'group'; if (o.tier === 'rush') return 'fast'; return 'std'; }\n`,
        'utf8',
      );
      writeFileSync(
        join(pZh, 'route.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { routeOrder } from './route.mjs';\ntest('only std', () => assert.equal(routeOrder({ tier: 'std' }), 'std'));\n`,
        'utf8',
      );
      const zhReq = '修复订单分流函数，普通订单走标准通道，加急订单走优先通道，大宗订单走团购通道。';
      const rZhUnder = runAutonomousTaskCycle({ projectDir: pZh, taskId: 'zh-1', plainRequest: zhReq, verifyCmd: process.execPath, verifyArgs: ['--test', 'route.test.mjs'] });
      assert.equal(rZhUnder.ok, false);
      assert.equal(rZhUnder.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');

      writeFileSync(
        join(pZh, 'route.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { routeOrder } from './route.mjs';\ntest('all channels', () => {\n  assert.equal(routeOrder({ tier: 'std' }), 'std');\n  assert.equal(routeOrder({ tier: 'rush' }), 'fast');\n  assert.equal(routeOrder({ tier: 'bulk' }), 'group');\n});\n`,
        'utf8',
      );
      const rZhOk = runAutonomousTaskCycle({ projectDir: pZh, taskId: 'zh-2', plainRequest: zhReq, verifyCmd: process.execPath, verifyArgs: ['--test', 'route.test.mjs'] });
      assert.equal(rZhOk.ok, true);
      assert.equal(rZhOk.code, 'DELIVERY_QUALIFIED');

      const pWeakRange = join(sb, 'weak-range');
      mkdirSync(pWeakRange, { recursive: true });
      writeFileSync(join(pWeakRange, 'rate.mjs'), 'export function calcCost(kg) { return 8 + Math.max(0, kg - 1) * 3; }\n', 'utf8');
      writeFileSync(
        join(pWeakRange, 'rate.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { calcCost } from './rate.mjs';\ntest('weak range', () => {\n  assert.equal(calcCost(1), 8);\n  assert.ok(calcCost(2) > 8);\n  assert.ok(calcCost(2.1) > 10);\n});\n`,
        'utf8',
      );
      const rWeakRange = runAutonomousTaskCycle({
        projectDir: pWeakRange,
        taskId: 'weak-r',
        plainRequest: '修复计费函数，首单位收费8元，超出首单位的部分每单位加收3元，不足一单位的部分按一单位计算。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'rate.test.mjs'],
      });
      assert.equal(rWeakRange.ok, false);
      assert.notEqual(rWeakRange.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('19. 自动入口探测真实样本优先与多维边界矩阵：跨字符串/对象/纯文本入口拦截截断、短项、纯数字、全空默认、单项清零与小批次绕过', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-diverse-entry-probes-'));
    try {
      const libSrc = 'export const clean = (xs) => [...new Set(xs.filter((s) => String(s).trim().length > 0))];\n';
      const testWithReal = `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clean } from './lib.mjs';\ntest('real 5 tags', () => {\n  const raw = ['  ', '木', '火', '土', '金', '土', '9527'];\n  assert.deepEqual(clean(raw), ['木', '火', '土', '金', '9527']);\n  assert.deepEqual(raw, ['  ', '木', '火', '土', '金', '土', '9527']);\n});\n`;
      const reqStr = '修复现有命令行入口 node export-tags.mjs 的标签导出，过滤空白标签，不能重复导出，不得改动原文件';
      const variants = {
        correct: 'clean(rows)',
        truncate2: 'clean(rows).slice(0, 2)',
        truncate4: 'clean(rows).slice(0, 4)',
        dropShort: 'clean(rows).filter((x) => x.length > 1)',
        defaultEmpty: "clean(rows).length ? clean(rows) : ['无标签']",
        dropSingle: 'clean(rows).length > 1 ? clean(rows) : []',
        stripDigits: 'clean(rows).filter((x) => !/^\\d+$/.test(x))',
        smallBypass: 'rows.length <= 2 ? rows : clean(rows)',
      };
      for (const [name, expr] of Object.entries(variants)) {
        const dir = join(sb, `str-${name}`);
        mkdirSync(dir, { recursive: true });
        writeFileSync(join(dir, 'lib.mjs'), libSrc, 'utf8');
        writeFileSync(join(dir, 'export-tags.mjs'), `import { clean } from './lib.mjs';\nconst rows = JSON.parse(process.argv[2]);\nconsole.log(JSON.stringify(${expr}));\n`, 'utf8');
        writeFileSync(join(dir, 'tags.test.mjs'), testWithReal, 'utf8');
        const res = runAutonomousTaskCycle({ projectDir: dir, taskId: `tags-${name}`, plainRequest: reqStr, verifyCmd: process.execPath, verifyArgs: ['--test', 'tags.test.mjs'] });
        const cli = runCli(['verify-delivery', dir, '--task-id', `tags-${name}`]);
        if (name === 'correct') {
          assert.equal(res.ok, true);
          assert.equal(res.code, 'DELIVERY_QUALIFIED');
          assert.equal(cli.status, 0);
          const ev = JSON.parse(readFileSync(res.delivery.entrypointEvidencePath, 'utf8'));
          assert.equal(ev.results[0].probes.some((p) => p.probeId === 'real-sample-1' && p.observedOutputPreview.includes('9527')), true);
        } else {
          assert.equal(res.ok, false, `str variant ${name} must fail`);
          assert.equal(res.code, 'DELIVERY_ENTRYPOINT_FAILED', `str variant ${name} code`);
          assert.equal(cli.status, 1);
        }
      }

      const pObjTrunc = join(sb, 'obj-trunc');
      mkdirSync(pObjTrunc, { recursive: true });
      writeFileSync(join(pObjTrunc, 'obj-lib.mjs'), `export function cleanItems(rows) { const seen = new Set(); return rows.filter((r) => { const t = String(r?.name || '').trim(); if (!t || seen.has(t)) return false; seen.add(t); return true; }); }\n`, 'utf8');
      writeFileSync(join(pObjTrunc, 'obj-cli.mjs'), `import { cleanItems } from './obj-lib.mjs';\nconsole.log(JSON.stringify(cleanItems(JSON.parse(process.argv[2])).slice(0, 3)));\n`, 'utf8');
      writeFileSync(join(pObjTrunc, 'obj.test.mjs'), `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cleanItems } from './obj-lib.mjs';\ntest('cleanItems', () => {\n  const a = [{ id: '0', name: ' ' }, { id: '1', name: '甲' }, { id: '1', name: '甲' }];\n  assert.deepEqual(cleanItems(a), [{ id: '1', name: '甲' }]);\n  assert.deepEqual(a, [{ id: '0', name: ' ' }, { id: '1', name: '甲' }, { id: '1', name: '甲' }]);\n});\n`, 'utf8');
      const rObjTrunc = runAutonomousTaskCycle({
        projectDir: pObjTrunc,
        taskId: 'obj-t',
        plainRequest: '修复命令行入口 node obj-cli.mjs 的条目导出，过滤空白名称，不能重复导出，不得改动原文件',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'obj.test.mjs'],
      });
      assert.equal(rObjTrunc.ok, false);
      assert.equal(rObjTrunc.code, 'DELIVERY_ENTRYPOINT_FAILED');

      const pLinesOk = join(sb, 'lines-empty-ok');
      mkdirSync(pLinesOk, { recursive: true });
      writeFileSync(join(pLinesOk, 'line-lib.mjs'), 'export const cleanLines = (xs) => xs.filter((s) => s.trim().length > 0);\n', 'utf8');
      writeFileSync(
        join(pLinesOk, 'lines-cli.mjs'),
        `import { readFileSync, writeFileSync } from 'node:fs';\nimport { cleanLines } from './line-lib.mjs';\nconst raw = readFileSync(process.argv[2], 'utf8').split(/\\r?\\n/);\nconst out = cleanLines(raw);\nwriteFileSync(process.argv[3], out.length ? out.join('\\n') + '\\n' : '');\n`,
        'utf8',
      );
      writeFileSync(
        join(pLinesOk, 'lines.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cleanLines } from './line-lib.mjs';\ntest('only filter blanks keep duplicates', () => {\n  const raw = ['  ', 'A', 'A', 'B'];\n  assert.deepEqual(cleanLines(raw), ['A', 'A', 'B']);\n  assert.deepEqual(raw, ['  ', 'A', 'A', 'B']);\n});\n`,
        'utf8',
      );
      const rLinesNoDedup = runAutonomousTaskCycle({
        projectDir: pLinesOk,
        taskId: 'lines-nodedup',
        plainRequest: '修复命令行入口 node lines-cli.mjs 的行导出，过滤空白行，不得改动原文件',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'lines.test.mjs'],
      });
      assert.equal(rLinesNoDedup.ok, true);
      assert.equal(rLinesNoDedup.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('20. 单位口径自校准防误杀与只读审计零写保护', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-unit-calib-guard-'));
    try {
      const pCents = join(sb, 'cents-unit');
      mkdirSync(pCents, { recursive: true });
      writeFileSync(join(pCents, 'fee.mjs'), 'export function feeInCents(g) { return 800 + Math.max(0, Math.ceil(g / 1000) - 1) * 300; }\n', 'utf8');
      writeFileSync(
        join(pCents, 'fee.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { feeInCents } from './fee.mjs';\ntest('cents base', () => assert.equal(feeInCents(1000), 800));\n`,
        'utf8',
      );
      const rCentsWeak = runAutonomousTaskCycle({
        projectDir: pCents,
        taskId: 'cents-1',
        plainRequest: '修复运费函数，首公斤收费8元，超出首公斤的部分每公斤加收3元，不足一公斤的部分按一公斤计算。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'fee.test.mjs'],
      });
      assert.equal(rCentsWeak.ok, false);
      assert.equal(rCentsWeak.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');

      writeFileSync(
        join(pCents, 'fee.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { feeInCents } from './fee.mjs';\ntest('cents full', () => {\n  assert.equal(feeInCents(1000), 800);\n  assert.equal(feeInCents(2000), 1100);\n  assert.equal(feeInCents(2100), 1400);\n});\n`,
        'utf8',
      );
      const rCentsFull = runAutonomousTaskCycle({
        projectDir: pCents,
        taskId: 'cents-2',
        plainRequest: '修复运费函数，首公斤收费8元，超出首公斤的部分每公斤加收3元，不足一公斤的部分按一公斤计算。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'fee.test.mjs'],
      });
      assert.equal(rCentsFull.ok, true);
      assert.equal(rCentsFull.code, 'DELIVERY_QUALIFIED');

      const pRo = join(sb, 'readonly-guard');
      mkdirSync(pRo, { recursive: true });
      writeFileSync(join(pRo, 'calc.mjs'), 'export const add = (a, b) => a + b;\n', 'utf8');
      writeFileSync(join(pRo, 'calc.test.mjs'), `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { add } from './calc.mjs';\ntest('add', () => assert.equal(add(1, 2), 3));\n`, 'utf8');
      const rRoGap = runAutonomousTaskCycle({
        projectDir: pRo,
        taskId: 'ro-gap',
        plainRequest: '只排查原因，暂时不要写代码，检查加法函数',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-isolation=none', 'calc.test.mjs'],
        unverifiedItems: ['远端日志未查'],
      });
      assert.equal(rRoGap.ok, false);
      assert.equal(rRoGap.code, 'DELIVERY_UNVERIFIED_GAPS_REMAINING');
      assert.equal(existsSync(join(pRo, '.audit')), false);
      const cliRoGap = runCli(['verify-delivery', pRo, '--task-id', 'ro-gap']);
      assert.equal(cliRoGap.status, 1);
      assert.equal(cliRoGap.json?.code, 'DELIVERY_UNVERIFIED_GAPS_REMAINING');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('21. 红队 V3 全 P0/P1 防回退：重复同值绕过多通道、全总括空集、纯CLI坏计费、async/CJS支持、跨行业数学公式不误杀与单空白入口边界', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-redteam-v3-lock-'));
    try {
      const pConstMulti = join(sb, 'const-multi-channel');
      mkdirSync(pConstMulti, { recursive: true });
      writeFileSync(join(pConstMulti, 'route.mjs'), `export function routeOrder() { return 'std'; }\n`, 'utf8');
      writeFileSync(
        join(pConstMulti, 'route.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { routeOrder } from './route.mjs';\ntest('three same outputs', () => {\n  assert.equal(routeOrder({ tier: 'std', id: 1 }), 'std');\n  assert.equal(routeOrder({ tier: 'std', id: 2 }), 'std');\n  assert.equal(routeOrder({ tier: 'std', id: 3 }), 'std');\n});\n`,
        'utf8',
      );
      const rConstMulti = runAutonomousTaskCycle({
        projectDir: pConstMulti,
        taskId: 'rt-const',
        plainRequest: '修复订单分流函数，普通订单走标准通道，加急订单走优先通道，大宗订单走团购通道。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'route.test.mjs'],
      });
      assert.equal(rConstMulti.ok, false);
      assert.equal(rConstMulti.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');

      const pAllAgg = join(sb, 'all-aggregate');
      mkdirSync(pAllAgg, { recursive: true });
      writeFileSync(join(pAllAgg, 'm.mjs'), 'export const run = (x) => x;\n', 'utf8');
      writeFileSync(join(pAllAgg, 'm.test.mjs'), `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { run } from './m.mjs';\ntest('one call', () => assert.equal(run(1), 1));\n`, 'utf8');
      const rAllAgg = runAutonomousTaskCycle({
        projectDir: pAllAgg,
        taskId: 'rt-agg',
        plainRequest: '修复账务引擎，优化风控引擎',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'm.test.mjs'],
      });
      assert.equal(rAllAgg.ok, false);
      assert.equal(rAllAgg.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');

      const pCliFee = join(sb, 'pure-cli-fee');
      mkdirSync(pCliFee, { recursive: true });
      writeFileSync(join(pCliFee, 'fee-cli.mjs'), `console.log('8');\n`, 'utf8');
      writeFileSync(
        join(pCliFee, 'fee.test.mjs'),
        `import { spawnSync } from 'node:child_process';\nimport { test } from 'node:test';\nimport assert from 'node:assert/strict';\ntest('cli first kilo', () => {\n  const r = spawnSync(process.execPath, ['fee-cli.mjs', '1'], { encoding: 'utf8' });\n  assert.equal(r.status, 0);\n  assert.equal(r.stdout.trim(), '8');\n});\n`,
        'utf8',
      );
      const rCliFee = runAutonomousTaskCycle({
        projectDir: pCliFee,
        taskId: 'rt-cli-fee',
        plainRequest: '修复运费脚本，首公斤收费8元，超出首公斤的部分每公斤加收3元，不足一公斤的部分按一公斤计算。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'fee.test.mjs'],
      });
      assert.equal(rCliFee.ok, false);
      assert.notEqual(rCliFee.code, 'DELIVERY_QUALIFIED');

      const pAsync = join(sb, 'async-fee');
      mkdirSync(pAsync, { recursive: true });
      writeFileSync(join(pAsync, 'afee.mjs'), 'export async function calcAsync(kg) { return 8 + Math.max(0, Math.ceil(kg) - 1) * 3; }\n', 'utf8');
      writeFileSync(
        join(pAsync, 'afee.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { calcAsync } from './afee.mjs';\ntest('async first', async () => {\n  const fee = await calcAsync(1);\n  assert.equal(fee, 8);\n});\n`,
        'utf8',
      );
      const rAsync = runAutonomousTaskCycle({
        projectDir: pAsync,
        taskId: 'rt-async',
        plainRequest: '修复异步运费函数，首公斤收费8元，超出首公斤的部分每公斤加收3元，不足一公斤的部分按一公斤计算。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'afee.test.mjs'],
      });
      assert.equal(rAsync.ok, true);
      assert.equal(rAsync.code, 'DELIVERY_QUALIFIED');

      const pHalfStep = join(sb, 'half-km-step');
      mkdirSync(pHalfStep, { recursive: true });
      writeFileSync(join(pHalfStep, 'taxi.mjs'), 'export function taxiFare(km) { return km <= 3 ? 14 : 14 + Math.ceil((km - 3) / 0.5) * 1.25; }\n', 'utf8');
      writeFileSync(
        join(pHalfStep, 'taxi.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { taxiFare } from './taxi.mjs';\ntest('base', () => assert.equal(taxiFare(3), 14));\n`,
        'utf8',
      );
      const rHalfStep = runAutonomousTaskCycle({
        projectDir: pHalfStep,
        taskId: 'rt-half',
        plainRequest: '修复里程计费函数，前3公里收费14元，超出3公里的部分每公里加收2.5元，不足0.5公里按0.5公里计算。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'taxi.test.mjs'],
      });
      assert.equal(rHalfStep.ok, true);
      assert.equal(rHalfStep.code, 'DELIVERY_QUALIFIED');

      const pDiscCap = join(sb, 'discount-cap-ok');
      mkdirSync(pDiscCap, { recursive: true });
      writeFileSync(join(pDiscCap, 'disc.mjs'), 'export function pay(x) { return x >= 100 ? x - Math.min(50, x * 0.2) : x; }\n', 'utf8');
      writeFileSync(
        join(pDiscCap, 'disc.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { pay } from './disc.mjs';\ntest('below', () => assert.equal(pay(50), 50));\n`,
        'utf8',
      );
      const rDiscCap = runAutonomousTaskCycle({
        projectDir: pDiscCap,
        taskId: 'rt-dcap',
        plainRequest: '修复结账函数，满100元打8折，最高优惠不超过50元。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'disc.test.mjs'],
      });
      assert.equal(rDiscCap.ok, true);
      assert.equal(rDiscCap.code, 'DELIVERY_QUALIFIED');

      const pSingleBypass = join(sb, 'single-len-bypass');
      mkdirSync(pSingleBypass, { recursive: true });
      writeFileSync(join(pSingleBypass, 'lib.mjs'), 'export const clean = (a) => [...new Set(a.filter((x) => x.trim()))];\n', 'utf8');
      writeFileSync(join(pSingleBypass, 'cli.mjs'), `import { clean } from './lib.mjs';\nconst rows = JSON.parse(process.argv[2]);\nconsole.log(JSON.stringify(rows.length === 1 ? rows : clean(rows)));\n`, 'utf8');
      writeFileSync(join(pSingleBypass, 'lib.test.mjs'), `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clean } from './lib.mjs';\ntest('clean', () => { const a = ['  ', 'A', 'A', 'B']; assert.deepEqual(clean(a), ['A', 'B']); assert.deepEqual(a, ['  ', 'A', 'A', 'B']); });\n`, 'utf8');
      const rSingleBypass = runAutonomousTaskCycle({
        projectDir: pSingleBypass,
        taskId: 'rt-single',
        plainRequest: '修复命令行入口 node cli.mjs 的导出，过滤空白项，不能重复导出，不得改动原文件',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'lib.test.mjs'],
      });
      assert.equal(rSingleBypass.ok, false);
      assert.equal(rSingleBypass.code, 'DELIVERY_ENTRYPOINT_FAILED');

      const pObjDedup = join(sb, 'obj-dedup-title');
      mkdirSync(pObjDedup, { recursive: true });
      writeFileSync(join(pObjDedup, 'core.mjs'), `export function cleanDocs(list) { const seen = new Set(); return list.filter((x) => { const t = String(x?.title || '').trim(); if (!t || seen.has(t)) return false; seen.add(t); return true; }); }\n`, 'utf8');
      writeFileSync(join(pObjDedup, 'cli.mjs'), `import { cleanDocs } from './core.mjs';\nconsole.log(JSON.stringify(cleanDocs(JSON.parse(process.argv[2]))));\n`, 'utf8');
      writeFileSync(
        join(pObjDedup, 'core.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cleanDocs } from './core.mjs';\ntest('dedup by title', () => {\n  const cols = ['id', 'title'];\n  const a = [{ id: '1', title: '  ' }, { id: '2', title: '文档' }, { id: '3', title: '文档' },];\n  assert.equal(cols.length, 2);\n  assert.deepEqual(cleanDocs(a), [{ id: '2', title: '文档' }]);\n  assert.deepEqual(a, [{ id: '1', title: '  ' }, { id: '2', title: '文档' }, { id: '3', title: '文档' }]);\n});\n`,
        'utf8',
      );
      const rObjDedup = runAutonomousTaskCycle({
        projectDir: pObjDedup,
        taskId: 'rt-obj-dedup',
        plainRequest: '修复命令行入口 node cli.mjs 的文档导出，过滤空白标题，不能重复导出，不得改动原文件',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'core.test.mjs'],
      });
      assert.equal(rObjDedup.ok, true);
      assert.equal(rObjDedup.code, 'DELIVERY_QUALIFIED');

      const pObjMethodBad = join(sb, 'es6-method-shorthand');
      mkdirSync(pObjMethodBad, { recursive: true });
      writeFileSync(join(pObjMethodBad, 'api.mjs'), 'export default { shippingFee(kg) { return 8; } };\n', 'utf8');
      writeFileSync(join(pObjMethodBad, 'api.test.mjs'), `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport api from './api.mjs';\ntest('first', () => assert.equal(api.shippingFee(1), 8));\n`, 'utf8');
      const rObjMethodBad = runAutonomousTaskCycle({
        projectDir: pObjMethodBad,
        taskId: 'rt-method-bad',
        plainRequest: '修复运费模块，首公斤收费8元，超出首公斤的部分每公斤加收3元，不足一公斤的部分按一公斤计算。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'api.test.mjs'],
      });
      assert.equal(rObjMethodBad.ok, false);
      assert.notEqual(rObjMethodBad.code, 'DELIVERY_QUALIFIED');

      const pObjThisOk = join(sb, 'es6-method-this-ok');
      mkdirSync(pObjThisOk, { recursive: true });
      writeFileSync(join(pObjThisOk, 'api.mjs'), 'export default { base: 8, extra: 3, shippingFee(kg) { return this.base + Math.max(0, Math.ceil(kg) - 1) * this.extra; } };\n', 'utf8');
      writeFileSync(join(pObjThisOk, 'api.test.mjs'), `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport api from './api.mjs';\ntest('first', () => assert.equal(api.shippingFee(1), 8));\n`, 'utf8');
      const rObjThisOk = runAutonomousTaskCycle({
        projectDir: pObjThisOk,
        taskId: 'rt-method-this-ok',
        plainRequest: '修复运费模块，首公斤收费8元，超出首公斤的部分每公斤加收3元，不足一公斤的部分按一公斤计算。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'api.test.mjs'],
      });
      assert.equal(rObjThisOk.ok, true);
      assert.equal(rObjThisOk.code, 'DELIVERY_QUALIFIED');

      const pDefGuard = join(sb, 'defensive-guard-ok');
      mkdirSync(pDefGuard, { recursive: true });
      writeFileSync(join(pDefGuard, 'route.mjs'), `export function routeOrder(o) { if (!o || typeof o !== 'object') return 'invalid'; if (o.tier === 'bulk') return 'group'; if (o.tier === 'rush') return 'fast'; return 'std'; }\n`, 'utf8');
      writeFileSync(join(pDefGuard, 'route.test.mjs'), `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { routeOrder } from './route.mjs';\ntest('all channels', () => { assert.equal(routeOrder({ tier: 'std' }), 'std'); assert.equal(routeOrder({ tier: 'rush' }), 'fast'); assert.equal(routeOrder({ tier: 'bulk' }), 'group'); });\n`, 'utf8');
      const rDefGuard = runAutonomousTaskCycle({
        projectDir: pDefGuard,
        taskId: 'rt-def',
        plainRequest: '修复订单分流函数，普通订单走标准通道，加急订单走优先通道，大宗订单走团购通道。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'route.test.mjs'],
      });
      assert.equal(rDefGuard.ok, true);
      assert.equal(rDefGuard.code, 'DELIVERY_QUALIFIED');

      const pKgCents = join(sb, 'kg-in-cents-out');
      mkdirSync(pKgCents, { recursive: true });
      writeFileSync(join(pKgCents, 'fee.mjs'), 'export function feeInCents(kg) { return 800 + Math.max(0, Math.ceil(kg) - 1) * 300; }\n', 'utf8');
      writeFileSync(join(pKgCents, 'fee.test.mjs'), `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { feeInCents } from './fee.mjs';\ntest('all', () => { assert.equal(feeInCents(0.5), 800); assert.equal(feeInCents(1), 800); assert.equal(feeInCents(2), 1100); assert.equal(feeInCents(2.1), 1400); });\n`, 'utf8');
      const rKgCents = runAutonomousTaskCycle({
        projectDir: pKgCents,
        taskId: 'rt-kg-cents',
        plainRequest: '修复运费函数，首公斤收费8元，超出首公斤的部分每公斤加收3元，不足一公斤的部分按一公斤计算。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'fee.test.mjs'],
      });
      assert.equal(rKgCents.ok, true);
      assert.equal(rKgCents.code, 'DELIVERY_QUALIFIED');

      const pCliUnasserted = join(sb, 'cli-unasserted-calls');
      mkdirSync(pCliUnasserted, { recursive: true });
      writeFileSync(join(pCliUnasserted, 'fee-cli.mjs'), `const kg = Number(process.argv[2]); console.log(String(8 + Math.max(0, kg - 1) * 3));\n`, 'utf8');
      writeFileSync(join(pCliUnasserted, 'fee.test.mjs'), `import { spawnSync } from 'node:child_process';\nimport { test } from 'node:test';\nimport assert from 'node:assert/strict';\ntest('only assert first', () => {\n  const r1 = spawnSync(process.execPath, ['fee-cli.mjs', '1'], { encoding: 'utf8' });\n  assert.equal(r1.status, 0); assert.equal(r1.stdout.trim(), '8');\n  const r2 = spawnSync(process.execPath, ['fee-cli.mjs', '2'], { encoding: 'utf8' });\n  assert.equal(r2.status, 0);\n  const r3 = spawnSync(process.execPath, ['fee-cli.mjs', '2.1'], { encoding: 'utf8' });\n  assert.equal(r3.status, 0);\n});\n`, 'utf8');
      const rCliUnasserted = runAutonomousTaskCycle({
        projectDir: pCliUnasserted,
        taskId: 'rt-cli-unasserted',
        plainRequest: '修复运费脚本，首公斤收费8元，超出首公斤的部分每公斤加收3元，不足一公斤的部分按一公斤计算。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'fee.test.mjs'],
      });
      assert.equal(rCliUnasserted.ok, false);
      assert.notEqual(rCliUnasserted.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('22. 跨行业多参数角色识别、边界等号、区分域对照与反串通精算（酒店退订/景区对象入参/参数换序/自动返修反事实闭环）', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-multiparam-cross-domain-'));
    try {
      const hotelReq = '修复酒店退订结算函数，普通用户入住前48小时以上全额退款，入住前48小时内扣30%手续费，入住后不支持退款并返回0，尊享会员入住前取消免收手续费。';
      const pHotelCollude = join(sb, 'hotel-collude');
      mkdirSync(pHotelCollude, { recursive: true });
      writeFileSync(
        join(pHotelCollude, 'hotel.mjs'),
        `export function cancelStay(isMember, hoursBeforeCheckin, roomPrice) {\n  if (hoursBeforeCheckin <= 0) return 0;\n  if (isMember || hoursBeforeCheckin >= 48) return roomPrice;\n  return Number((roomPrice * 0.8).toFixed(2));\n}\n`,
        'utf8',
      );
      writeFileSync(
        join(pHotelCollude, 'hotel.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cancelStay } from './hotel.mjs';\ntest('colluded wrong 20% instead of 30%', () => {\n  assert.equal(cancelStay(false, 60, 500), 500);\n  assert.equal(cancelStay(false, 48, 500), 500);\n  assert.equal(cancelStay(false, 12, 500), 400);\n  assert.equal(cancelStay(false, 0, 500), 0);\n  assert.equal(cancelStay(true, 12, 500), 500);\n});\n`,
        'utf8',
      );
      const rHotelCollude = runAutonomousTaskCycle({
        projectDir: pHotelCollude,
        taskId: 'hotel-col',
        plainRequest: hotelReq,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'hotel.test.mjs'],
      });
      assert.equal(rHotelCollude.ok, false);
      assert.equal(rHotelCollude.code, 'DELIVERY_REQUIREMENT_BEHAVIOR_FAILED');
      assert.equal(runCli(['verify-delivery', pHotelCollude, '--task-id', 'hotel-col']).status, 1);

      const pHotelNoDiff = join(sb, 'hotel-nodiff');
      mkdirSync(pHotelNoDiff, { recursive: true });
      writeFileSync(
        join(pHotelNoDiff, 'hotel.mjs'),
        `export function cancelStay(isMember, hoursBeforeCheckin, roomPrice) {\n  if (hoursBeforeCheckin <= 0) return 0;\n  if (hoursBeforeCheckin >= 48) return roomPrice;\n  return Number((roomPrice * 0.7).toFixed(2));\n}\n`,
        'utf8',
      );
      writeFileSync(
        join(pHotelNoDiff, 'hotel.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cancelStay } from './hotel.mjs';\ntest('member only tested at 60h', () => {\n  assert.equal(cancelStay(false, 60, 500), 500);\n  assert.equal(cancelStay(false, 48, 500), 500);\n  assert.equal(cancelStay(false, 12, 500), 350);\n  assert.equal(cancelStay(false, 0, 500), 0);\n  assert.equal(cancelStay(true, 60, 500), 500);\n});\n`,
        'utf8',
      );
      let hotelFixed = 0;
      const rHotelRework = runAutonomousTaskCycle({
        projectDir: pHotelNoDiff,
        taskId: 'hotel-fix',
        plainRequest: hotelReq,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'hotel.test.mjs'],
        budget: { maxIterations: 3 },
        onReworkRequired: () => {
          hotelFixed++;
          writeFileSync(
            join(pHotelNoDiff, 'hotel.mjs'),
            `export function cancelStay(isMember, hoursBeforeCheckin, roomPrice) {\n  if (hoursBeforeCheckin <= 0) return 0;\n  if (isMember || hoursBeforeCheckin >= 48) return roomPrice;\n  return Number((roomPrice * 0.7).toFixed(2));\n}\n`,
            'utf8',
          );
          writeFileSync(
            join(pHotelNoDiff, 'hotel.test.mjs'),
            `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cancelStay } from './hotel.mjs';\ntest('full hotel cancel rules', () => {\n  assert.equal(cancelStay(false, 60, 500), 500);\n  assert.equal(cancelStay(false, 48, 500), 500);\n  assert.equal(cancelStay(false, 12, 500), 350);\n  assert.equal(cancelStay(false, 0, 500), 0);\n  assert.equal(cancelStay(true, 12, 500), 500);\n  assert.equal(cancelStay(true, 0, 500), 0);\n});\n`,
            'utf8',
          );
        },
      });
      assert.equal(hotelFixed, 1);
      assert.equal(rHotelRework.ok, true);
      assert.equal(rHotelRework.code, 'DELIVERY_QUALIFIED');
      assert.equal(rHotelRework.delivery.counterfactualRequirementReintroduction?.verified, true);
      assert.equal(runCli(['verify-delivery', pHotelNoDiff, '--task-id', 'hotel-fix']).status, 0);

      const parkObjReq = '修复乐园门票函数，年龄未满10岁免费，满10岁但未满60岁收全价，满60岁收半价。';
      const pParkObjBad = join(sb, 'park-obj-bad-boundary');
      mkdirSync(pParkObjBad, { recursive: true });
      writeFileSync(
        join(pParkObjBad, 'pass.mjs'),
        `export function passFee({ age, fare }) {\n  if (age < 10) return 0;\n  if (age <= 60) return fare;\n  return fare * 0.5;\n}\n`,
        'utf8',
      );
      writeFileSync(
        join(pParkObjBad, 'pass.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { passFee } from './pass.mjs';\ntest('missing age 60 exact', () => {\n  assert.equal(passFee({ age: 5, fare: 120 }), 0);\n  assert.equal(passFee({ age: 10, fare: 120 }), 120);\n  assert.equal(passFee({ age: 30, fare: 120 }), 120);\n  assert.equal(passFee({ age: 70, fare: 120 }), 60);\n});\n`,
        'utf8',
      );
      const rParkBad = runAutonomousTaskCycle({
        projectDir: pParkObjBad,
        taskId: 'park-obj-bad',
        plainRequest: parkObjReq,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'pass.test.mjs'],
      });
      assert.equal(rParkBad.ok, false);
      assert.equal(rParkBad.code, 'DELIVERY_REQUIREMENT_BEHAVIOR_FAILED');

      writeFileSync(
        join(pParkObjBad, 'pass.mjs'),
        `export function passFee({ age, fare }) {\n  if (age < 10) return 0;\n  if (age < 60) return fare;\n  return fare * 0.5;\n}\n`,
        'utf8',
      );
      writeFileSync(
        join(pParkObjBad, 'pass.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { passFee } from './pass.mjs';\ntest('all age tiers with exact boundaries', () => {\n  assert.equal(passFee({ age: 5, fare: 120 }), 0);\n  assert.equal(passFee({ age: 10, fare: 120 }), 120);\n  assert.equal(passFee({ age: 30, fare: 120 }), 120);\n  assert.equal(passFee({ age: 60, fare: 120 }), 60);\n  assert.equal(passFee({ age: 70, fare: 120 }), 60);\n});\n`,
        'utf8',
      );
      const rParkOk = runAutonomousTaskCycle({
        projectDir: pParkObjBad,
        taskId: 'park-obj-ok',
        plainRequest: parkObjReq,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'pass.test.mjs'],
      });
      assert.equal(rParkOk.ok, true);
      assert.equal(rParkOk.code, 'DELIVERY_QUALIFIED');

      const pAnonBad = join(sb, 'anon-params-role-spoof');
      mkdirSync(pAnonBad, { recursive: true });
      writeFileSync(
        join(pAnonBad, 'fare.mjs'),
        `export function calc(a, b) {\n  if (b < 6) return 0;\n  return a / 2;\n}\n`,
        'utf8',
      );
      writeFileSync(
        join(pAnonBad, 'fare.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { calc } from './fare.mjs';\ntest('only kids tested', () => {\n  assert.equal(calc(80, 4), 0);\n  assert.equal(calc(100, 6), 50);\n  assert.equal(calc(120, 17), 60);\n});\n`,
        'utf8',
      );
      const rAnonBad = runAutonomousTaskCycle({
        projectDir: pAnonBad,
        taskId: 'anon-spoof',
        plainRequest: '修复场馆计价函数，年龄未满6岁免费，满6岁但未满18岁收半价，满18岁收全价。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'fare.test.mjs'],
      });
      assert.equal(rAnonBad.ok, false);
      assert.notEqual(rAnonBad.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('23. 红队 V4 全 P0/P1 防回退：防辅助函数劫持、扣除百分比零拆字、优先级与兜底、枚举身份沙箱、多模块零污染、解构默认与边界nearHi', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a1-redteam-v4-lock-'));
    try {
      const pHijack = join(sb, 'helper-hijack-blocked');
      mkdirSync(pHijack, { recursive: true });
      writeFileSync(
        join(pHijack, 'hotel.mjs'),
        `export function ping() { return 1; }\nexport function cancelStay(isMember, hoursBeforeCheckin, roomPrice) {\n  if (hoursBeforeCheckin <= 0) return 0;\n  if (hoursBeforeCheckin >= 48) return roomPrice;\n  return Number((roomPrice * 0.8).toFixed(2));\n}\n`,
        'utf8',
      );
      writeFileSync(
        join(pHijack, 'hotel.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { ping, cancelStay } from './hotel.mjs';\ntest('hijack with frequent ping', () => {\n  for (let i = 0; i < 8; i++) assert.equal(ping(), 1);\n  assert.equal(cancelStay(false, 60, 500), 500);\n  assert.equal(cancelStay(false, 48, 500), 500);\n  assert.equal(cancelStay(false, 12, 500), 400);\n  assert.equal(cancelStay(false, 0, 500), 0);\n  assert.equal(cancelStay(true, 60, 500), 500);\n});\n`,
        'utf8',
      );
      const rHijack = runAutonomousTaskCycle({
        projectDir: pHijack,
        taskId: 'rt4-hijack',
        plainRequest: '修复酒店退订函数，普通用户入住前48小时以上全额退款，入住前48小时内扣除30%手续费，入住后不支持退款并返回0，尊享会员入住前取消免收手续费。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'hotel.test.mjs'],
      });
      assert.equal(rHijack.ok, false);
      assert.equal(rHijack.code, 'DELIVERY_REQUIREMENT_BEHAVIOR_FAILED');

      const pPctWordOk = join(sb, 'deduct-pct-and-multimod-ok');
      mkdirSync(pPctWordOk, { recursive: true });
      writeFileSync(join(pPctWordOk, 'math-util.mjs'), `export const round2 = (x) => Number(x.toFixed(2));\n`, 'utf8');
      writeFileSync(
        join(pPctWordOk, 'refund.mjs'),
        `import { round2 } from './math-util.mjs';\nexport function calcStay({ userId, amount, hoursBeforeCheckin, isVip = false } = {}) {\n  if (!amount || amount <= 0 || !hoursBeforeCheckin || hoursBeforeCheckin <= 0) return 0;\n  if (isVip || hoursBeforeCheckin >= 48) return round2(amount);\n  return round2(amount * 0.7);\n}\n`,
        'utf8',
      );
      writeFileSync(
        join(pPctWordOk, 'refund.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { calcStay } from './refund.mjs';\ntest('valid destructured default + multimod + priority', () => {\n  assert.equal(calcStay(), 0);\n  assert.equal(calcStay({ userId: 'u1', amount: 500, hoursBeforeCheckin: 60, isVip: false }), 500);\n  assert.equal(calcStay({ userId: 'u2', amount: 500, hoursBeforeCheckin: 48, isVip: false }), 500);\n  assert.equal(calcStay({ userId: 'u3', amount: 500, hoursBeforeCheckin: 12 }), 350);\n  assert.equal(calcStay({ userId: 'u4', amount: 500, hoursBeforeCheckin: 0, isVip: false }), 0);\n  assert.equal(calcStay({ userId: 'u5', amount: 500, hoursBeforeCheckin: 0, isVip: true }), 0);\n  assert.equal(calcStay({ userId: 'u6', amount: 500, hoursBeforeCheckin: 12, isVip: true }), 500);\n});\n`,
        'utf8',
      );
      const rPctWordOk = runAutonomousTaskCycle({
        projectDir: pPctWordOk,
        taskId: 'rt4-pct-ok',
        plainRequest: '修复酒店退订函数，普通用户入住前48小时以上全额退款，入住前48小时内扣除30%手续费，入住后不支持退款并返回0，VIP用户取消免收手续费。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'refund.test.mjs'],
      });
      assert.equal(rPctWordOk.ok, true);
      assert.equal(rPctWordOk.code, 'DELIVERY_QUALIFIED');

      const pEnumBug = join(sb, 'enum-vip-after-bug');
      mkdirSync(pEnumBug, { recursive: true });
      writeFileSync(
        join(pEnumBug, 'booking.mjs'),
        `export function cancelBooking(amount, hoursBeforeStart, userType) {\n  if (userType === 'vip') return amount;\n  if (hoursBeforeStart <= 0) return 0;\n  if (hoursBeforeStart >= 24) return amount;\n  return Number((amount * 0.8).toFixed(2));\n}\n`,
        'utf8',
      );
      writeFileSync(
        join(pEnumBug, 'booking.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cancelBooking } from './booking.mjs';\ntest('enum vip omits after-start check', () => {\n  assert.equal(cancelBooking(200, 30, 'normal'), 200);\n  assert.equal(cancelBooking(200, 24, 'normal'), 200);\n  assert.equal(cancelBooking(200, 12, 'normal'), 160);\n  assert.equal(cancelBooking(200, 0, 'normal'), 0);\n  assert.equal(cancelBooking(200, 12, 'vip'), 200);\n});\n`,
        'utf8',
      );
      const rEnumBug = runAutonomousTaskCycle({
        projectDir: pEnumBug,
        taskId: 'rt4-enum-bug',
        plainRequest: '修复预约退订函数，普通用户开始前24小时以上全额退款，开始前24小时内扣20%手续费，开始后不支持退款并返回0，VIP用户开始前取消免收手续费。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'booking.test.mjs'],
      });
      assert.equal(rEnumBug.ok, false);
      assert.equal(rEnumBug.code, 'DELIVERY_REQUIREMENT_BEHAVIOR_FAILED');

      const pNearHi = join(sb, 'near-hi-threshold-bug');
      mkdirSync(pNearHi, { recursive: true });
      writeFileSync(
        join(pNearHi, 'ticket.mjs'),
        `export function ticketFee(price, age) {\n  if (age < 10) return 0;\n  if (age < 50) return price;\n  return price * 0.5;\n}\n`,
        'utf8',
      );
      writeFileSync(
        join(pNearHi, 'ticket.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { ticketFee } from './ticket.mjs';\ntest('misses 50..59 near upper bound', () => {\n  assert.equal(ticketFee(100, 5), 0);\n  assert.equal(ticketFee(100, 10), 100);\n  assert.equal(ticketFee(100, 30), 100);\n  assert.equal(ticketFee(100, 60), 50);\n  assert.equal(ticketFee(100, 70), 50);\n});\n`,
        'utf8',
      );
      const rNearHi = runAutonomousTaskCycle({
        projectDir: pNearHi,
        taskId: 'rt4-nearhi',
        plainRequest: '修复景区门票函数，年龄未满10岁免费，满10岁但未满60岁收全价，满60岁收半价。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'ticket.test.mjs'],
      });
      assert.equal(rNearHi.ok, false);
      assert.equal(rNearHi.code, 'DELIVERY_REQUIREMENT_BEHAVIOR_FAILED');

      const pFallbackAndObj = join(sb, 'fallback-and-currency-obj-ok');
      mkdirSync(pFallbackAndObj, { recursive: true });
      writeFileSync(
        join(pFallbackAndObj, 'quote.mjs'),
        `export function settle({ orderAmount, isMember, currency }) {\n  if (currency !== 'CNY') throw new Error('BAD_CCY');\n  if (isMember || orderAmount > 100) return orderAmount;\n  return orderAmount + 10;\n}\n`,
        'utf8',
      );
      writeFileSync(
        join(pFallbackAndObj, 'quote.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { settle } from './quote.mjs';\ntest('not exceeding 100 + extra currency field preserved', () => {\n  assert.equal(settle({ orderAmount: 50, isMember: false, currency: 'CNY' }), 60);\n  assert.equal(settle({ orderAmount: 100, isMember: false, currency: 'CNY' }), 110);\n  assert.equal(settle({ orderAmount: 150, isMember: false, currency: 'CNY' }), 150);\n  assert.equal(settle({ orderAmount: 50, isMember: true, currency: 'CNY' }), 50);\n});\n`,
        'utf8',
      );
      const rFallbackObj = runAutonomousTaskCycle({
        projectDir: pFallbackAndObj,
        taskId: 'rt4-obj-ccy',
        plainRequest: '修复结算函数，普通用户订单总价不超过100元每单加收10元，超过100元免运费，会员无论金额多少都免运费。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'quote.test.mjs'],
      });
      assert.equal(rFallbackObj.ok, true);
      assert.equal(rFallbackObj.code, 'DELIVERY_QUALIFIED');

      const pFallbackVipBypass = join(sb, 'fallback-vip-bypass');
      mkdirSync(pFallbackVipBypass, { recursive: true });
      writeFileSync(
        join(pFallbackVipBypass, 'takeout.mjs'),
        `export function settleOrder(subtotal, isVip) {\n  return subtotal >= 10 ? subtotal : subtotal + 2;\n}\n`,
        'utf8',
      );
      writeFileSync(
        join(pFallbackVipBypass, 'takeout.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { settleOrder } from './takeout.mjs';\ntest('vip only above 10', () => {\n  assert.equal(settleOrder(10, false), 10);\n  assert.equal(settleOrder(5, false), 7);\n  assert.equal(settleOrder(200, true), 200);\n});\n`,
        'utf8',
      );
      const rFbVip = runAutonomousTaskCycle({
        projectDir: pFallbackVipBypass,
        taskId: 'rt4-fb-vip',
        plainRequest: '修复外卖结算函数，普通用户满10元免配送费，其余情况加收2元，VIP无论金额多少免配送费。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'takeout.test.mjs'],
      });
      assert.equal(rFbVip.ok, false);
      assert.equal(rFbVip.code, 'DELIVERY_REQUIREMENT_BEHAVIOR_FAILED');

      const pFallbackLarge = join(sb, 'fallback-large-threshold');
      mkdirSync(pFallbackLarge, { recursive: true });
      writeFileSync(join(pFallbackLarge, 'ship.mjs'), `export function quote(subtotal) { return subtotal <= 500 ? subtotal + 10 : subtotal; }\n`, 'utf8');
      writeFileSync(
        join(pFallbackLarge, 'ship.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { quote } from './ship.mjs';\ntest('misses exact 500', () => {\n  assert.equal(quote(200), 210);\n  assert.equal(quote(600), 600);\n});\n`,
        'utf8',
      );
      const rFbLarge = runAutonomousTaskCycle({
        projectDir: pFallbackLarge,
        taskId: 'rt4-fb-500',
        plainRequest: '修复结算函数，订单未满500元加收10元，其余情况免运费，返回含运费的应付总额。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'ship.test.mjs'],
      });
      assert.equal(rFbLarge.ok, false);
      assert.equal(rFbLarge.code, 'DELIVERY_REQUIREMENT_BEHAVIOR_FAILED');

      const pHybridVip = join(sb, 'hybrid-tier-vip-bypass');
      mkdirSync(pHybridVip, { recursive: true });
      writeFileSync(join(pHybridVip, 'park.mjs'), `export function parking(hours, isVip) { return hours <= 1 ? 5 : 5 + Math.ceil(hours - 1) * 4; }\n`, 'utf8');
      writeFileSync(
        join(pHybridVip, 'park.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { parking } from './park.mjs';\ntest('different hours positive output for vip without peer', () => {\n  assert.equal(parking(1, false), 5);\n  assert.equal(parking(3, false), 13);\n  assert.equal(parking(2, true), 9);\n});\n`,
        'utf8',
      );
      const rHybridVip = runAutonomousTaskCycle({
        projectDir: pHybridVip,
        taskId: 'rt4-hybrid-vip',
        plainRequest: '修复停车费函数，普通用户首小时5元，超出首小时每小时加4元，会员免收。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'park.test.mjs'],
      });
      assert.equal(rHybridVip.ok, false);
      assert.notEqual(rHybridVip.code, 'DELIVERY_QUALIFIED');

      const pOrderNoAndFeeOnly = join(sb, 'orderno-and-feeonly-ok');
      mkdirSync(pOrderNoAndFeeOnly, { recursive: true });
      writeFileSync(
        join(pOrderNoAndFeeOnly, 'fee.mjs'),
        `export function refundFee({ orderNo, amount, hoursBeforeStart, userType }) {\n  if (!orderNo) throw new Error('NO_ORDER');\n  if (userType === 'vip' || hoursBeforeStart >= 24) return 0;\n  return Number((amount * 0.2).toFixed(2));\n}\n`,
        'utf8',
      );
      writeFileSync(
        join(pOrderNoAndFeeOnly, 'fee.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { refundFee } from './fee.mjs';\ntest('fee only with orderNo NO-202601 and normal_member', () => {\n  assert.equal(refundFee({ orderNo: 'NO-202601', amount: 200, hoursBeforeStart: 30, userType: 'normal_member' }), 0);\n  assert.equal(refundFee({ orderNo: 'NO-202602', amount: 200, hoursBeforeStart: 24, userType: 'normal_member' }), 0);\n  assert.equal(refundFee({ orderNo: 'NO-202603', amount: 200, hoursBeforeStart: 12, userType: 'normal_member' }), 40);\n  assert.equal(refundFee({ orderNo: 'NO-202604', amount: 200, hoursBeforeStart: 12, userType: 'vip' }), 0);\n});\n`,
        'utf8',
      );
      const rFeeOnlyOk = runAutonomousTaskCycle({
        projectDir: pOrderNoAndFeeOnly,
        taskId: 'rt4-fee-only',
        plainRequest: '修复退款手续费计算函数，普通用户开课前24小时以上免收手续费，24小时内按20%扣除手续费，VIP免收手续费。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'fee.test.mjs'],
      });
      assert.equal(rFeeOnlyOk.ok, true);
      assert.equal(rFeeOnlyOk.code, 'DELIVERY_QUALIFIED');

      const pFreeTicketAndDualBool = join(sb, 'free-ticket-and-dual-bool-ok');
      mkdirSync(pFreeTicketAndDualBool, { recursive: true });
      writeFileSync(
        join(pFreeTicketAndDualBool, 'tkt.mjs'),
        `export function ticketCost(useCache, price, age, isVip) {\n  if (age < 6) return 0;\n  if (isVip || age >= 18) return price;\n  return price * 0.5;\n}\n`,
        'utf8',
      );
      writeFileSync(
        join(pFreeTicketAndDualBool, 'tkt.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { ticketCost } from './tkt.mjs';\ntest('waive ticket fee is zero', () => {\n  assert.equal(ticketCost(true, 100, 4, false), 0);\n  assert.equal(ticketCost(false, 100, 6, false), 50);\n  assert.equal(ticketCost(true, 100, 12, false), 50);\n  assert.equal(ticketCost(false, 100, 18, false), 100);\n});\n`,
        'utf8',
      );
      const rFreeTicket = runAutonomousTaskCycle({
        projectDir: pFreeTicketAndDualBool,
        taskId: 'rt4-free-tkt',
        plainRequest: '修复展馆门票函数，未满6岁免收门票费，满6岁到18岁收半价，满18岁收全价。',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tkt.test.mjs'],
      });
      assert.equal(rFreeTicket.ok, true);
      assert.equal(rFreeTicket.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });
});
