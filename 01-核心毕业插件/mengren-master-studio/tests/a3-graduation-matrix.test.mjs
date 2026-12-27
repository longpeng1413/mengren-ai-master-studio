import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import {
  acquireStudioLease,
  amendOnePageContract,
  backfillStudioLesson,
  deferContractRequirements,
  evaluateTaskDelivery,
  freezeAndVerifyCandidate,
  generateOnePageContract,
  readRecentLessons,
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

describe('A1-A3 毕业复试核心治理矩阵（失败废旧、回归门禁、断点核对、入口验真、打包校验与双写经验）', () => {
  it('1. 主测/相邻/最后重测任一失败立即废止旧合格，程序接口与 CLI 结论完全一致', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a3-adj-matrix-'));
    try {
      for (const mode of ['last', 'adjacent', 'healthy']) {
        const proj = join(sb, `proj-${mode}`);
        mkdirSync(proj, { recursive: true });
        writeFileSync(join(proj, 'entry.mjs'), "export const output = ['A'];\n", 'utf8');
        writeFileSync(
          join(proj, 'main.mjs'),
          `import test from 'node:test';import assert from 'node:assert/strict';import {existsSync,appendFileSync} from 'node:fs';import {output} from './entry.mjs';test('dedup',()=>{const fail=existsSync('.audit/marker')&&${mode === 'last'};appendFileSync('.audit/runs.log',fail?'main fail,':'main pass,');assert.equal(fail,false);assert.deepEqual(output,['A']);assert.deepEqual(output,['A']);});\n`,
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

  it('3. 断点换窗核对任务归属与外部结果回执、追加限制动态修订、以及按事件账本真实计量追问与传话次数', () => {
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
      assert.ok(cycleWithEvents.delivery.metrics.totalEvents >= 4);
      assert.ok(existsSync(cycleWithEvents.delivery.metrics.ledgerPath));
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('4. 严禁凭测试标题关键词伪造跨端平台覆盖或需求覆盖（真实多端/单端反例拦截 + 真实正例通过）', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a3-title-spoof-'));
    try {
      const projSpoofMulti = join(sb, 'spoof-multi');
      mkdirSync(join(projSpoofMulti, 'android'), { recursive: true });
      writeFileSync(join(projSpoofMulti, 'android', 'AndroidManifest.xml'), '<manifest/>\n', 'utf8');
      writeFileSync(join(projSpoofMulti, 'index.html'), '<html></html>\n', 'utf8');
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
      const spoofMultiCli = runCli(['verify-delivery', projSpoofMulti, '--task-id', 'delivery']);
      assert.notEqual(spoofMultiCli.status, 0);
      assert.equal(spoofMultiCli.json?.code, 'DELIVERY_PLATFORM_UNVERIFIED');
      assert.deepEqual(spoofMultiCli.json?.unverifiedPlatforms.sort(), ['android', 'web']);
      assert.equal(spoofMultiCli.json?.unverifiedRequirements.length, 3);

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

      const projRealGood = join(sb, 'real-good');
      mkdirSync(projRealGood, { recursive: true });
      writeFileSync(
        join(projRealGood, 'export.mjs'),
        'export function out(a) { return [...new Set(a.filter((x) => String(x).trim().length > 0))]; }\n',
        'utf8',
      );
      writeFileSync(
        join(projRealGood, 'real.test.mjs'),
        `import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('case 1', () => {\n  const original = ['  ', 'A', 'A'];\n  assert.deepEqual(out(original), ['A']);\n  assert.deepEqual(original, ['  ', 'A', 'A']);\n});\n`,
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

  it('5. 指定交付入口核验（缺失/路径穿越/未解析拦截、沙箱探针与测试套实测通过、普通库豁免）', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a3-entrypoint-'));
    try {
      const proj = join(sb, 'cli-proj');
      mkdirSync(proj, { recursive: true });
      writeFileSync(join(proj, 'lib.mjs'), 'export const clean = (xs) => [...new Set(xs.filter((s) => s.trim()))];\n', 'utf8');
      writeFileSync(
        join(proj, 'good-cli.mjs'),
        `import { clean } from './lib.mjs';\nconst rows = process.argv[2] ? JSON.parse(process.argv[2]) : [' ', 'A', 'A'];\nconsole.log(JSON.stringify(clean(rows)));\n`,
        'utf8',
      );
      writeFileSync(
        join(proj, 'lib.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clean } from './lib.mjs';\ntest('clean', () => {\n  const original = [' ', 'K', 'K'];\n  assert.deepEqual(clean(original), ['K']);\n  assert.deepEqual(original, [' ', 'K', 'K']);\n});\n`,
        'utf8',
      );

      const missingEp = runAutonomousTaskCycle({
        projectDir: proj,
        taskId: 'ep-missing',
        plainRequest: '修复命令行入口 node missing-cli.mjs，过滤空白，不能重复',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'lib.test.mjs'],
      });
      assert.equal(missingEp.ok, false);
      assert.equal(missingEp.code, 'ENTRYPOINT_MISSING');

      const traversalEp = runAutonomousTaskCycle({
        projectDir: proj,
        taskId: 'ep-oob',
        plainRequest: '修复命令行入口 node ../escape.mjs，过滤空白，不能重复',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'lib.test.mjs'],
      });
      assert.equal(traversalEp.ok, false);
      assert.equal(traversalEp.code, 'ENTRYPOINT_PATH_OUT_OF_BOUNDS');

      const unresolvedEp = runAutonomousTaskCycle({
        projectDir: proj,
        taskId: 'ep-unresolved',
        plainRequest: '修复命令行入口 custom-unknown-tool --run，过滤空白',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'lib.test.mjs'],
      });
      assert.equal(unresolvedEp.ok, false);
      assert.equal(unresolvedEp.code, 'DELIVERY_ENTRYPOINT_UNVERIFIED');

      const sandboxProbed = runAutonomousTaskCycle({
        projectDir: proj,
        taskId: 'ep-good-sandbox',
        plainRequest: '修复命令行入口 node good-cli.mjs，过滤空白，不能重复，不得改动原数据',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'lib.test.mjs'],
      });
      assert.equal(sandboxProbed.ok, true);
      assert.equal(sandboxProbed.code, 'DELIVERY_QUALIFIED');
      assert.equal(sandboxProbed.delivery.entrypointVerifications[0].verificationSource, 'sandbox_entrypoint_probe');
      assert.equal(existsSync(sandboxProbed.delivery.entrypointEvidencePath), true);

      const pureLib = runAutonomousTaskCycle({
        projectDir: proj,
        taskId: 'pure-lib',
        plainRequest: '修复数组清理工具库，过滤空白项，不能重复，不得改动原数组',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'lib.test.mjs'],
      });
      assert.equal(pureLib.ok, true);
      assert.equal(pureLib.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('6. 缺权事前拦截 + 反事实重引入必败 backfill-lesson 双写 lessons.jsonl 与回归索引', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a3-perm-and-backfill-'));
    try {
      const proj = join(sb, 'bugfix-proj');
      mkdirSync(proj, { recursive: true });
      writeFileSync(join(proj, 'clean.mjs'), 'export const clean = (xs) => xs;\n', 'utf8');
      writeFileSync(
        join(proj, 'clean.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clean } from './clean.mjs';\ntest('clean blank and dup', () => {\n  const original = ['  ', 'A', 'A'];\n  assert.deepEqual(clean(original), ['A']);\n  assert.deepEqual(original, ['  ', 'A', 'A']);\n});\n`,
        'utf8',
      );

      const permDenied = runAutonomousTaskCycle({
        projectDir: proj,
        taskId: 'perm-gap',
        plainRequest: '执行受限发布动作',
        verifyCmd: process.execPath,
        verifyArgs: ['-e', "require('node:fs').writeFileSync('should-not-exist.txt','bad')"],
        requiredPermissions: ['production-deploy'],
        grantedPermissions: [],
      });
      assert.equal(permDenied.ok, false);
      assert.equal(permDenied.code, 'PERMISSION_GAP_UNVERIFIED');
      assert.equal(permDenied.blockedBeforeExecution, true);
      assert.equal(existsSync(join(proj, 'should-not-exist.txt')), false);

      generateOnePageContract({ projectDir: proj, taskId: 'fix-1', plainRequest: '修复数组清理，过滤空白，不能重复，不得改动原数组' });
      const firstFail = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 'fix-1',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'clean.test.mjs'],
      });
      assert.equal(firstFail.ok, false);
      assert.equal(existsSync(join(proj, '.audit', 'first-failure-fix-1.json')), true);

      writeFileSync(join(proj, 'clean.mjs'), 'export const clean = (xs) => [...new Set(xs.filter((s) => String(s).trim()))];\n', 'utf8');
      const fixPass = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 'fix-1',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'clean.test.mjs'],
      });
      assert.equal(fixPass.ok, true);

      const lesson = backfillStudioLesson({
        projectDir: proj,
        taskId: 'fix-1',
        defectId: 'DEF-CLEAN-01',
        symptom: '空白项与重复项未过滤',
        rootCause: 'clean() 直接原样返回输入数组',
        regressionTestRelPath: 'clean.test.mjs',
        firstFailureEvidenceRelPath: '.audit/first-failure-fix-1.json',
        fixPassEvidenceRelPath: '.audit/verify-pass-fix-1.json',
      });
      assert.equal(lesson.ok, true);
      assert.equal(lesson.item.counterfactualReintroduction.verified, true);
      assert.equal(lesson.autoLessonCard.ok, true);
      assert.equal(existsSync(join(proj, '.audit', 'lessons.jsonl')), true);
      assert.equal(existsSync(join(proj, '.audit', 'lessons-regression-index.json')), true);

      const recent = readRecentLessons(proj, 10);
      assert.ok(recent.totalCount >= 1);
      assert.ok(recent.lessons.some((c) => c.id === 'defect-DEF-CLEAN-01' && c.source === 'backfill-lesson'));
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('7. 交付包完整性校验（verify-bundle）：严禁空目录、缺文件、多余脏文件、空子目录、改字节与非法参数', () => {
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

  it('8. 工程绑定清单（requirement-bindings）禁止空口 note 放行 + defer 分期延后披露与全延后拒交', () => {
    const sb = mkdtempSync(join(tmpdir(), 'a3-bindings-defer-'));
    try {
      const proj = join(sb, 'bind-proj');
      mkdirSync(proj, { recursive: true });
      writeFileSync(join(proj, 'service.mjs'), 'export const sum = (a, b) => a + b;\n', 'utf8');
      writeFileSync(
        join(proj, 'service.test.mjs'),
        `import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { sum } from './service.mjs';\ntest('sum works', () => assert.equal(sum(2, 3), 5));\n`,
        'utf8',
      );

      generateOnePageContract({
        projectDir: proj,
        taskId: 'bind-01',
        plainRequest: '实现加法计算，并支持导出统计报表',
      });
      freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 'bind-01',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'service.test.mjs'],
      });

      const manifestPath = join(proj, '.audit', 'requirement-bindings-bind-01.json');
      writeFileSync(
        manifestPath,
        JSON.stringify({
          schema: 1,
          taskId: 'bind-01',
          contractRevision: 1,
          bindings: [{ reqId: 'REQ-1', businessFiles: ['service.mjs'], note: '口头说测过了' }],
        }),
        'utf8',
      );
      const noteOnly = evaluateTaskDelivery({ projectDir: proj, taskId: 'bind-01' });
      assert.equal(noteOnly.ok, false);
      assert.equal(noteOnly.code, 'DELIVERY_BINDING_MANIFEST_INVALID');

      deferContractRequirements({
        projectDir: proj,
        taskId: 'bind-01',
        reqIds: ['REQ-2'],
        reason: '报表二期开发',
        phase: 'phase-2',
      });
      freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 'bind-01',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'service.test.mjs'],
      });
      writeFileSync(
        manifestPath,
        JSON.stringify({
          schema: 1,
          taskId: 'bind-01',
          contractRevision: 2,
          bindings: [
            {
              reqId: 'REQ-1',
              businessFiles: ['service.mjs'],
              testFiles: ['service.test.mjs'],
              testCases: ['sum works'],
            },
          ],
        }),
        'utf8',
      );
      const partialDefer = evaluateTaskDelivery({ projectDir: proj, taskId: 'bind-01' });
      assert.equal(partialDefer.ok, true);
      assert.equal(partialDefer.code, 'DELIVERY_QUALIFIED');
      assert.equal(partialDefer.deferredRequirements.length, 1);
      assert.ok(partialDefer.bossBriefLines.join('\n').includes('分期延后'));

      deferContractRequirements({
        projectDir: proj,
        taskId: 'bind-01',
        reqIds: ['REQ-1'],
        reason: '全部延后',
        phase: 'phase-2',
      });
      freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 'bind-01',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'service.test.mjs'],
      });
      rmSync(manifestPath, { force: true });
      const allDeferred = evaluateTaskDelivery({ projectDir: proj, taskId: 'bind-01' });
      assert.equal(allDeferred.ok, false);
      assert.equal(allDeferred.code, 'DELIVERY_ALL_REQUIREMENTS_DEFERRED_REJECTED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });
});
