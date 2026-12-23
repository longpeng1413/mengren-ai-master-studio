import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  auditOrBootstrapVerifySkill,
  auditQaReport,
  discoverProjectQaReports,
  evaluateTaskDelivery,
  freezeAndVerifyCandidate,
  generateOnePageContract,
  scanVerifyScriptsForFakeGreen,
  stripJsCommentsPreserveLines,
} from '../skills/pstack-mode/scripts/studio-engine.mjs';

const PLUGIN_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const ENGINE_SCRIPT = join(PLUGIN_ROOT, 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs');

function runEngineCli(args) {
  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  const res = spawnSync(process.execPath, [ENGINE_SCRIPT, ...args], {
    env: cleanEnv,
    encoding: 'utf8',
    windowsHide: true,
  });
  let json = null;
  const raw = (res.stdout || '').trim() || (res.stderr || '').trim();
  try {
    json = JSON.parse(raw);
  } catch {}
  return { status: res.status, stdout: res.stdout, stderr: res.stderr, json };
}

function makeHealthyDragTrace(steps = 14) {
  return Array.from({ length: steps }, (_, idx) => ({
    pan: idx + 1,
    earliest: 100000 - (idx + 1) * 1200,
    bars: 200 + (idx + 1) * 120,
    deltaBars: 120,
    advanced: true,
    reachedStart: false,
  }));
}

function makeHealthyFullReport() {
  return {
    ok: true,
    status: 'PASS',
    telemetry: {
      totalBackendReqs: 42,
      resolvedCount: 42,
      unresolvedCount: 0,
      restPollCount: 0,
      forbiddenRequests: 0,
    },
    steps: [
      {
        name: 'continuous-drag-series-a',
        status: 'PASS',
        plannedPans: 14,
        startEarliest: 100000,
        endEarliest: 83200,
        perPan: makeHealthyDragTrace(14),
      },
      {
        name: 'target-button-interaction',
        ok: true,
        hadTargetBtn: true,
        foundCount: 2,
        errorCount: 0,
        failCount: 0,
        skippedCount: 0,
        hasError: false,
        hadCrash: false,
        hasLeak: false,
      },
      {
        name: 'loading-mask-stability',
        ok: true,
        sampleWindowMs: 600,
        maskDelayMs: 180,
        sampleCount: 12,
        minSamples: 6,
        earlyBreak: false,
      },
    ],
  };
}

function createPassingProject(baseDir, name) {
  const proj = join(baseDir, name);
  mkdirSync(join(proj, 'src'), { recursive: true });
  mkdirSync(join(proj, 'tests'), { recursive: true });
  writeFileSync(
    join(proj, 'src', 'clean.mjs'),
    'export function cleanItems(xs) {\n  return [...new Set(xs.map((s) => s.trim()).filter(Boolean))];\n}\n',
    'utf8',
  );
  writeFileSync(
    join(proj, 'tests', 'clean.test.mjs'),
    [
      "import assert from 'node:assert/strict';",
      "import test from 'node:test';",
      "import { cleanItems } from '../src/clean.mjs';",
      "test('cleanItems trims blanks and removes duplicates', () => {",
      "  const input = [' alpha ', '   ', 'beta', 'alpha', ''];",
      "  const actual = cleanItems(input);",
      "  assert.deepEqual(actual, ['alpha', 'beta']);",
      '});',
      '',
    ].join('\n'),
    'utf8',
  );
  return proj;
}

describe('Anti-Fake-Green Deterministic Gates (4 Real-Incident Counterfactual Matrix)', () => {
  it('Incident 1: blocks blackbox aggregate-only, 13-step tail-dead stall, and early underfill boundary; passes steady progress', () => {
    const blackboxOnly = {
      ok: true,
      steps: [
        {
          name: 'continuous-pan-series-a',
          status: 'PASS',
          plannedPans: 14,
          barsRange: '468~8900',
          startEarliest: 100000,
          endEarliest: 88000,
        },
      ],
    };
    const rBlackbox = auditQaReport({ reports: [blackboxOnly] });
    assert.equal(rBlackbox.ok, false);
    assert.ok(rBlackbox.violations.some((v) => v.code === 'BLACKBOX_AGGREGATE_ONLY' && v.subcode === 'MISSING_TRACE_ARRAY'));

    const emptyTrace = {
      ok: true,
      steps: [{ name: 'drag-history', plannedPans: 10, perPan: [] }],
    };
    const rEmpty = auditQaReport({ reports: [emptyTrace] });
    assert.equal(rEmpty.ok, false);
    assert.ok(rEmpty.violations.some((v) => v.code === 'BLACKBOX_AGGREGATE_ONLY' && v.subcode === 'EMPTY_TRACE_ARRAY'));

    const shortTrace = {
      ok: true,
      steps: [
        {
          name: 'drag-history',
          plannedPans: 14,
          perPan: makeHealthyDragTrace(4),
        },
      ],
    };
    const rShort = auditQaReport({ reports: [shortTrace] });
    assert.equal(rShort.ok, false);
    assert.ok(rShort.violations.some((v) => v.code === 'BLACKBOX_AGGREGATE_ONLY' && v.subcode === 'TRACE_LENGTH_MISMATCH'));

    const tailDead = {
      ok: true,
      steps: [
        {
          name: 'continuous-pan-series-a',
          status: 'PASS',
          plannedPans: 14,
          startEarliest: 100000,
          endEarliest: 98000,
          perPan: Array.from({ length: 14 }, (_, idx) => ({
            pan: idx + 1,
            earliest: 98000,
            bars: 320,
            reachedStart: false,
          })),
        },
      ],
    };
    const rTail = auditQaReport({ reports: [tailDead] });
    assert.equal(rTail.ok, false);
    assert.ok(rTail.violations.some((v) => v.code === 'STALLED_OR_TAIL_DEAD' && v.subcode === 'CONSECUTIVE_STALL'));
    assert.ok(rTail.violations.some((v) => v.code === 'STALLED_OR_TAIL_DEAD' && v.subcode === 'TAIL_DEAD'));
    assert.ok(rTail.violations.some((v) => v.code === 'STALLED_OR_TAIL_DEAD' && v.subcode === 'LOW_PROGRESS_RATIO'));

    const earlyUnderfill = {
      ok: true,
      steps: [
        {
          name: 'continuous-pan-series-a',
          status: 'PASS',
          plannedPans: 14,
          perPan: [
            { pan: 1, earliest: 99000, bars: 32, reachedStart: true },
            { pan: 2, earliest: 99000, bars: 32, reachedStart: true },
          ],
        },
      ],
    };
    const rUnderfill = auditQaReport({ reports: [earlyUnderfill] });
    assert.equal(rUnderfill.ok, false);
    assert.ok(rUnderfill.violations.some((v) => v.code === 'STALLED_OR_TAIL_DEAD' && v.subcode === 'EARLY_UNDERFILL_BOUNDARY'));

    const explicitUnderfill = {
      ok: true,
      steps: [
        {
          name: 'continuous-pan-series-a',
          perPan: [
            { pan: 1, earliest: 99000, bars: 200, underfilled: true },
            { pan: 2, earliest: 97000, bars: 400 },
          ],
        },
      ],
    };
    const rExpUnder = auditQaReport({ reports: [explicitUnderfill] });
    assert.equal(rExpUnder.ok, false);
    assert.ok(rExpUnder.violations.some((v) => v.code === 'STALLED_OR_TAIL_DEAD' && v.subcode === 'EARLY_UNDERFILL_BOUNDARY'));

    const singleStepUnderfill = {
      ok: true,
      steps: [
        {
          name: 'single-pan-underfill',
          perPan: [{ underfilled: true, bars: 20 }],
        },
      ],
    };
    const rSingleUnder = auditQaReport({ reports: [singleStepUnderfill] });
    assert.equal(rSingleUnder.ok, false);
    assert.ok(rSingleUnder.violations.some((v) => v.code === 'STALLED_OR_TAIL_DEAD' && v.subcode === 'EARLY_UNDERFILL_BOUNDARY'));

    const step3UnderfillBoundary = {
      ok: true,
      steps: [
        {
          name: 'continuous-pan-step3-underfill',
          plannedPans: 10,
          perPan: [
            { pan: 1, earliest: 90000, bars: 5, deltaBars: 5 },
            { pan: 2, earliest: 85000, bars: 10, deltaBars: 5 },
            { pan: 3, earliest: 80000, bars: 15, deltaBars: 5, reachedStart: true },
          ],
        },
      ],
    };
    const rStep3Under = auditQaReport({ reports: [step3UnderfillBoundary] });
    assert.equal(rStep3Under.ok, false);
    assert.ok(rStep3Under.violations.some((v) => v.code === 'STALLED_OR_TAIL_DEAD' && v.subcode === 'EARLY_UNDERFILL_BOUNDARY'));
    assert.ok(rStep3Under.violations.some((v) => v.code === 'BLACKBOX_AGGREGATE_ONLY' && v.subcode === 'TRACE_LENGTH_MISMATCH'));

    const healthy = {
      ok: true,
      steps: [
        {
          name: 'continuous-pan-series-a',
          status: 'PASS',
          plannedPans: 14,
          startEarliest: 100000,
          endEarliest: 83200,
          perPan: makeHealthyDragTrace(14),
        },
        {
          name: 'scroll-reaches-legal-boundary-step-4',
          status: 'PASS',
          plannedPans: 10,
          perPan: [
            { pan: 1, earliest: 90000, bars: 200, deltaBars: 100 },
            { pan: 2, earliest: 80000, bars: 300, deltaBars: 100 },
            { pan: 3, earliest: 70000, bars: 400, deltaBars: 100 },
            { pan: 4, earliest: 60000, bars: 500, deltaBars: 100, reachedStart: true },
          ],
        },
        {
          name: 'latency-only-trace',
          status: 'PASS',
          samples: [
            { ts: 1, latencyMs: 12 },
            { ts: 2, latencyMs: 14 },
            { ts: 3, latencyMs: 13 },
          ],
        },
      ],
    };
    const rHealthy = auditQaReport({ reports: [healthy] });
    assert.equal(rHealthy.ok, true, JSON.stringify(rHealthy.violations));
  });

  it('Incident 2: blocks blind negative network assertions and high unresolved telemetry ratio; passes with positive baseline', () => {
    const blindZero = {
      ok: true,
      telemetry: {
        totalBackendReqs: 0,
        restPollCount: 0,
        forbiddenEndpointReqs: 0,
        forbiddenRequests: 0,
      },
    };
    const rZero = auditQaReport({ reports: [blindZero] });
    assert.equal(rZero.ok, false);
    assert.ok(rZero.violations.some((v) => v.code === 'TELEMETRY_BLIND' && v.subcode === 'NO_POSITIVE_BASELINE'));

    const blindSemantic = {
      ok: true,
      checks: [
        {
          name: 'no forbidden backend rest polling <= 0',
          expected: 0,
          actual: 0,
          ok: true,
        },
      ],
    };
    const rSem = auditQaReport({ reports: [blindSemantic] });
    assert.equal(rSem.ok, false);
    assert.ok(rSem.violations.some((v) => v.code === 'TELEMETRY_BLIND' && v.subcode === 'NO_POSITIVE_BASELINE'));

    const highUnresolvedRatio = {
      ok: true,
      telemetry: {
        totalBackendReqs: 40,
        unresolvedRatio: 0.25,
        restPollCount: 0,
      },
    };
    const rRatio = auditQaReport({ reports: [highUnresolvedRatio] });
    assert.equal(rRatio.ok, false);
    assert.ok(rRatio.violations.some((v) => v.code === 'TELEMETRY_BLIND' && v.subcode === 'HIGH_UNRESOLVED_RATIO'));

    const highUnresolvedCount = {
      ok: true,
      telemetry: {
        totalBackendReqs: 20,
        unresolvedCount: 5,
        resolvedCount: 15,
        forbiddenRequests: 0,
      },
    };
    const rCnt = auditQaReport({ reports: [highUnresolvedCount] });
    assert.equal(rCnt.ok, false);
    assert.ok(rCnt.violations.some((v) => v.code === 'TELEMETRY_BLIND' && v.subcode === 'HIGH_UNRESOLVED_RATIO'));

    const undilutedChildUnresolved = {
      ok: true,
      totalObserved: 1000,
      steps: [
        {
          name: 'sub-probe-loss',
          ok: true,
          unresolvedCount: 10,
          resolvedCount: 0,
        },
      ],
    };
    const rChildLoss = auditQaReport({ reports: [undilutedChildUnresolved] });
    assert.equal(rChildLoss.ok, false);
    assert.ok(rChildLoss.violations.some((v) => v.code === 'TELEMETRY_BLIND' && v.subcode === 'HIGH_UNRESOLVED_RATIO'));

    const dedupUnresolvedSameNode = {
      ok: true,
      telemetry: {
        totalBackendReqs: 20,
        unresolvedRatio: 0.25,
        unresolvedCount: 5,
        resolvedCount: 15,
      },
    };
    const rDedup = auditQaReport({ reports: [dedupUnresolvedSameNode] });
    assert.equal(rDedup.ok, false);
    assert.equal(
      rDedup.violations.filter((v) => v.code === 'TELEMETRY_BLIND' && v.subcode === 'HIGH_UNRESOLVED_RATIO').length,
      1,
    );

    const healthyTelemetry = {
      ok: true,
      telemetry: {
        totalBackendReqs: 42,
        resolvedCount: 42,
        unresolvedCount: 0,
        restPollCount: 0,
        forbiddenRequests: 0,
      },
    };
    const rOk = auditQaReport({ reports: [healthyTelemetry] });
    assert.equal(rOk.ok, true, JSON.stringify(rOk.violations));
  });

  it('Incident 3: blocks silent precondition skip fake-green while avoiding false positives on healthy zero-error counters', () => {
    const missingBtn = {
      ok: true,
      steps: [{ name: 'click-target-button', hadTargetBtn: false, status: 'PASS' }],
    };
    const rBtn = auditQaReport({ reports: [missingBtn] });
    assert.equal(rBtn.ok, false);
    assert.ok(rBtn.violations.some((v) => v.code === 'PRECONDITION_SKIP_FAKE_GREEN'));

    const skippedOk = {
      ok: true,
      steps: [{ name: 'modal-check', skipped: true, ok: true }],
    };
    const rSkip = auditQaReport({ reports: [skippedOk] });
    assert.equal(rSkip.ok, false);
    assert.ok(rSkip.violations.some((v) => v.code === 'PRECONDITION_SKIP_FAKE_GREEN'));

    const zeroFound = {
      ok: true,
      steps: [{ name: 'locate-toolbar', targetFoundCount: 0, ok: true }],
    };
    const rZeroFound = auditQaReport({ reports: [zeroFound] });
    assert.equal(rZeroFound.ok, false);
    assert.ok(rZeroFound.violations.some((v) => v.code === 'PRECONDITION_SKIP_FAKE_GREEN'));

    const zeroGenericTarget = {
      ok: true,
      steps: [{ name: 'find-filter-chip', selector: '[data-testid="chip"]', count: 0, ok: true }],
    };
    const rZeroGeneric = auditQaReport({ reports: [zeroGenericTarget] });
    assert.equal(rZeroGeneric.ok, false);
    assert.ok(rZeroGeneric.violations.some((v) => v.code === 'PRECONDITION_SKIP_FAKE_GREEN'));

    const honestFail = {
      ok: false,
      steps: [{ name: 'click-target-button', hadTargetBtn: false, status: 'FAIL' }],
    };
    const rHonestFail = auditQaReport({ reports: [honestFail] });
    assert.equal(rHonestFail.ok, true, JSON.stringify(rHonestFail.violations));

    const healthyZeroErrors = {
      ok: true,
      telemetry: { totalObserved: 18 },
      steps: [
        {
          name: 'stability-check',
          ok: true,
          errorCount: 0,
          failCount: 0,
          skippedCount: 0,
          leakedRequests: 0,
          hasError: false,
          hadCrash: false,
          hasLeak: false,
          hasTimeout: false,
          foundCount: 2,
          hadTargetBtn: true,
        },
      ],
    };
    const rHealthy = auditQaReport({ reports: [healthyZeroErrors] });
    assert.equal(rHealthy.ok, true, JSON.stringify(rHealthy.violations));
  });

  it('Incident 4: blocks sampling window shorter than UI delay, early break flag, and insufficient samples; passes adequate window', () => {
    const shortWindow = {
      ok: true,
      steps: [{ name: 'mask-check', ok: true, sampleWindowMs: 125, maskDelayMs: 180 }],
    };
    const rWin = auditQaReport({ reports: [shortWindow] });
    assert.equal(rWin.ok, false);
    assert.ok(rWin.violations.some((v) => v.code === 'SAMPLING_WINDOW_TOO_SHORT' && v.subcode === 'WINDOW_SHORTER_THAN_DELAY'));

    const derivedShortWindow = {
      ok: true,
      steps: [{ name: 'mask-check-derived', ok: true, sampleIntervalMs: 25, sampleCount: 5, loadingDelayMs: 180 }],
    };
    const rDerived = auditQaReport({ reports: [derivedShortWindow] });
    assert.equal(rDerived.ok, false);
    assert.ok(rDerived.violations.some((v) => v.code === 'SAMPLING_WINDOW_TOO_SHORT' && v.subcode === 'WINDOW_SHORTER_THAN_DELAY'));

    const earlyBreak = {
      ok: true,
      steps: [{ name: 'mask-check-break', ok: true, earlyBreak: true, sampleWindowMs: 400, maskDelayMs: 180 }],
    };
    const rBreak = auditQaReport({ reports: [earlyBreak] });
    assert.equal(rBreak.ok, false);
    assert.ok(rBreak.violations.some((v) => v.code === 'SAMPLING_WINDOW_TOO_SHORT' && v.subcode === 'EARLY_BREAK_FLAG'));

    const lowSamples = {
      ok: true,
      steps: [{ name: 'frame-stability', ok: true, sampleCount: 4, minSamples: 10, sampleWindowMs: 500, maskDelayMs: 180 }],
    };
    const rLow = auditQaReport({ reports: [lowSamples] });
    assert.equal(rLow.ok, false);
    assert.ok(rLow.violations.some((v) => v.code === 'SAMPLING_WINDOW_TOO_SHORT' && v.subcode === 'INSUFFICIENT_SAMPLES'));

    const honestShortWindowFail = {
      ok: false,
      status: 'FAIL',
      sampleWindowMs: 100,
      maskDelayMs: 180,
      sampleCount: 2,
      minSamples: 10,
    };
    const rHonestWinFail = auditQaReport({ reports: [honestShortWindowFail] });
    assert.equal(rHonestWinFail.ok, true, JSON.stringify(rHonestWinFail.violations));

    const healthyWindow = {
      ok: true,
      steps: [{ name: 'mask-check-ok', ok: true, sampleWindowMs: 600, maskDelayMs: 180, sampleCount: 12, minSamples: 6, earlyBreak: false }],
    };
    const rHealthy = auditQaReport({ reports: [healthyWindow] });
    assert.equal(rHealthy.ok, true, JSON.stringify(rHealthy.violations));
  });

  it('Static Script Scanner & auditOrBootstrapVerifySkill: catches all 3 fake-green script patterns and avoids false positives', () => {
    const commentedCode = [
      '// if (hadTargetBtn && !panelOk) fail();',
      '/* for (let i = 0; i < 4; i++) { await sleep(30); if (i >= 3) break; } */',
      'const sampleText = "if (hadTargetBtn && !panelOk) assert.equal(restPollCount, 0);";',
      'const ok = 1;',
    ].join('\n');
    const stripped = stripJsCommentsPreserveLines(commentedCode, true);
    assert.equal(stripped.split('\n').length, commentedCode.split('\n').length);
    const commentOnlyScan = scanVerifyScriptsForFakeGreen({
      inlineSources: [{ source: 'comments-only.mjs', code: commentedCode }],
    });
    assert.equal(commentOnlyScan.ok, true, JSON.stringify(commentOnlyScan.violations));

    const badSkipScript = [
      'import assert from "node:assert/strict";',
      'const hadTargetBtn = await page.hasBtn();',
      'const panelVisible = await page.isVisible();',
      'if (hadTargetBtn && !panelVisible) {',
      '  throw new Error("panel did not open");',
      '}',
      'const targetBtn = await page.queryBtn();',
      'if (targetBtn) {',
      '  assert.ok(panelVisible);',
      '}',
    ].join('\n');
    const rBadSkip = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'bad-skip.mjs', code: badSkipScript }] });
    assert.equal(rBadSkip.ok, false);
    assert.ok(rBadSkip.violations.some((v) => v.code === 'CONDITIONAL_SKIP_FAKE_GREEN' && v.location === 'line:4'));
    assert.ok(rBadSkip.violations.some((v) => v.code === 'CONDITIONAL_SKIP_FAKE_GREEN' && v.location === 'line:8'));

    const badBreakScript = [
      'async function observeMask() {',
      '  for (let i = 0; i < 20; i++) {',
      '    await sleep(30);',
      '    if (i >= 3) break;',
      '  }',
      '  for (let k = 0; k < 4; k++) {',
      '    await waitForTimeout(40);',
      '  }',
      '  for (let j = 0; j < 20; j++) {',
      '    await sleep(30);',
      "    if (j >= 3) { log('stop'); break; }",
      '  }',
      '}',
    ].join('\n');
    const rBadBreak = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'bad-break.mjs', code: badBreakScript }] });
    assert.equal(rBadBreak.ok, false);
    assert.ok(rBadBreak.violations.some((v) => v.code === 'EARLY_BREAK_SAMPLING' && v.subcode === 'TINY_ITERATION_HARD_BREAK' && v.location === 'line:4'));
    assert.ok(rBadBreak.violations.some((v) => v.code === 'EARLY_BREAK_SAMPLING' && v.subcode === 'SHORT_FIXED_POLL_LOOP' && v.location === 'line:6'));
    assert.ok(rBadBreak.violations.some((v) => v.code === 'EARLY_BREAK_SAMPLING' && v.subcode === 'TINY_ITERATION_HARD_BREAK' && v.location === 'line:11'));

    const badNetScript = [
      'import assert from "node:assert/strict";',
      'const restPollCount = telemetry.restPolls;',
      'assert.equal(restPollCount, 0);',
    ].join('\n');
    const rBadNet = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'bad-net.mjs', code: badNetScript }] });
    assert.equal(rBadNet.ok, false);
    assert.ok(rBadNet.violations.some((v) => v.code === 'BLIND_NEGATIVE_NETWORK_ASSERTION' && v.location === 'line:3'));

    const healthyScript = [
      'import assert from "node:assert/strict";',
      'const hadTargetBtn = await page.hasBtn();',
      'assert.ok(hadTargetBtn, "precondition target button missing");',
      'if (hadTargetBtn) {',
      '  assert.ok(await page.isVisible());',
      '}',
      'if (hasError && !recovered) {',
      '  throw new Error("unrecovered error");',
      '}',
      'const deadline = Date.now() + 600;',
      'while (Date.now() < deadline) {',
      '  await sleep(50);',
      '}',
      'assert.ok(totalBackendReqs > 0);',
      'assert.equal(restPollCount, 0);',
    ].join('\n');
    const rHealthyScript = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'healthy-verify.mjs', code: healthyScript }] });
    assert.equal(rHealthyScript.ok, true, JSON.stringify(rHealthyScript.violations));

    const sb = mkdtempSync(join(tmpdir(), 'studio-afg-skill-'));
    try {
      const proj = join(sb, 'demo-app');
      mkdirSync(join(proj, 'src'), { recursive: true });
      writeFileSync(join(proj, 'src', 'cli.mjs'), 'console.log("doctor verify");\n', 'utf8');

      const boot = auditOrBootstrapVerifySkill({
        projectDir: proj,
        appName: 'demo-app',
        entryRelPath: 'src/cli.mjs',
        expectedSubcommand: 'doctor',
        bootstrapIfMissing: true,
      });
      assert.equal(boot.ok, true);

      const cleanAudit = auditOrBootstrapVerifySkill({ projectDir: proj, appName: 'demo-app', entryRelPath: 'src/cli.mjs' });
      assert.equal(cleanAudit.ok, true, JSON.stringify(cleanAudit));
      assert.equal(cleanAudit.scriptAudit.ok, true);

      writeFileSync(join(proj, 'scripts', 'verify-demo-app.mjs'), badNetScript + '\n', 'utf8');
      const riskyAudit = auditOrBootstrapVerifySkill({ projectDir: proj, appName: 'demo-app', entryRelPath: 'src/cli.mjs' });
      assert.equal(riskyAudit.ok, false);
      assert.equal(riskyAudit.code, 'VERIFY_SCRIPT_FAKE_GREEN_RISK');
      assert.ok(riskyAudit.scriptAudit.violations.some((v) => v.code === 'BLIND_NEGATIVE_NETWORK_ASSERTION'));

      const driftNoUpdate = auditOrBootstrapVerifySkill({
        projectDir: proj,
        appName: 'demo-app',
        entryRelPath: 'src/cli.mjs',
        expectedSubcommand: 'verify',
        updateOnDrift: false,
      });
      assert.equal(driftNoUpdate.ok, false);
      assert.equal(driftNoUpdate.code, 'FEATURE_MAP_DRIFT_DETECTED');
      assert.equal(driftNoUpdate.scriptAudit.ok, false);

      const driftUpdatedStillRisky = auditOrBootstrapVerifySkill({
        projectDir: proj,
        appName: 'demo-app',
        entryRelPath: 'src/cli.mjs',
        expectedSubcommand: 'verify',
        updateOnDrift: true,
      });
      assert.equal(driftUpdatedStillRisky.ok, false);
      assert.equal(driftUpdatedStillRisky.code, 'VERIFY_SCRIPT_FAKE_GREEN_RISK');
      assert.equal(driftUpdatedStillRisky.updated, true);

      const cliAuditFail = runEngineCli(['audit-verify-skill', '--project', proj, '--app-name', 'demo-app', '--entry', 'src/cli.mjs']);
      assert.equal(cliAuditFail.status, 1);
      assert.equal(cliAuditFail.json.code, 'VERIFY_SCRIPT_FAKE_GREEN_RISK');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('End-to-End CLI & Delivery Gate: blocks all 4 fake-green reports in audit-qa-report & verify-delivery, passes healthy report', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-afg-e2e-'));
    try {
      const helpRes = runEngineCli(['--help']);
      assert.equal(helpRes.status, 0);
      assert.match(helpRes.stdout, /audit-qa-report/);
      const cmdHelp = runEngineCli(['audit-qa-report', '--help']);
      assert.equal(cmdHelp.status, 0);
      assert.match(cmdHelp.stdout, /--max-unresolved-ratio/);

      const proj = createPassingProject(sb, 'clean-svc');
      const taskId = 'afg-delivery-01';
      generateOnePageContract({
        projectDir: proj,
        taskId,
        plainRequest: '修复 cleanItems 过滤空白项并去重',
      });
      const verify = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tests/clean.test.mjs'],
      });
      assert.equal(verify.ok, true, JSON.stringify(verify));

      const auditDir = join(proj, '.audit');
      mkdirSync(join(auditDir, 'checkpoints'), { recursive: true });
      writeFileSync(join(auditDir, 'checkpoints', 'qa-report.json'), JSON.stringify({ ok: true }), 'utf8');
      assert.deepEqual(discoverProjectQaReports(proj), []);

      const emptyAudit = auditQaReport({ projectDir: proj });
      assert.equal(emptyAudit.ok, false);
      assert.equal(emptyAudit.code, 'QA_REPORT_NOT_FOUND');

      const badJsonPath = join(sb, 'broken-qa-report.json');
      writeFileSync(badJsonPath, '{ invalid json', 'utf8');
      const badJsonRes = runEngineCli(['audit-qa-report', badJsonPath]);
      assert.equal(badJsonRes.status, 1);
      assert.ok(badJsonRes.json.violations.some((v) => v.code === 'QA_REPORT_UNREADABLE_OR_INVALID_JSON'));

      const fakeGreenFixtures = [
        {
          name: 'incident-1-blackbox-and-stall',
          expectedCode: 'BLACKBOX_AGGREGATE_ONLY',
          payload: {
            ok: true,
            steps: [{ name: 'continuous-pan-series-a', plannedPans: 14, barsRange: '468~8900', startEarliest: 1000, endEarliest: 900 }],
          },
        },
        {
          name: 'incident-2-telemetry-blind',
          expectedCode: 'TELEMETRY_BLIND',
          payload: {
            ok: true,
            telemetry: { totalBackendReqs: 0, restPollCount: 0, forbiddenRequests: 0 },
          },
        },
        {
          name: 'incident-3-precondition-skip',
          expectedCode: 'PRECONDITION_SKIP_FAKE_GREEN',
          payload: {
            ok: true,
            steps: [{ name: 'click-target', hadTargetBtn: false, status: 'PASS' }],
          },
        },
        {
          name: 'incident-4-short-sampling-window',
          expectedCode: 'SAMPLING_WINDOW_TOO_SHORT',
          payload: {
            ok: true,
            steps: [{ name: 'mask-observe', ok: true, sampleWindowMs: 125, maskDelayMs: 180 }],
          },
        },
      ];

      const reportFile = join(auditDir, 'qa-acceptance-report.json');
      const qualifiedFile = join(auditDir, `delivery-qualified-${taskId}.json`);

      for (const fx of fakeGreenFixtures) {
        writeFileSync(reportFile, JSON.stringify(fx.payload, null, 2), 'utf8');
        const discovered = discoverProjectQaReports(proj);
        assert.deepEqual(discovered, [reportFile]);

        const cliAudit = runEngineCli(['audit-qa-report', '--project', proj]);
        assert.equal(cliAudit.status, 1, `${fx.name} must fail audit-qa-report CLI`);
        assert.ok(
          cliAudit.json.violations.some((v) => v.code === fx.expectedCode),
          `${fx.name} expected ${fx.expectedCode}, got ${JSON.stringify(cliAudit.json.violations)}`,
        );

        const cliDelivery = runEngineCli(['verify-delivery', '--project', proj, '--task-id', taskId]);
        assert.equal(cliDelivery.status, 1, `${fx.name} must fail verify-delivery CLI`);
        assert.equal(cliDelivery.json.code, 'DELIVERY_QA_REPORT_FAKE_GREEN_DETECTED');
        assert.equal(existsSync(qualifiedFile), false, `${fx.name} must not write delivery-qualified`);
      }

      writeFileSync(reportFile, JSON.stringify(makeHealthyFullReport(), null, 2), 'utf8');
      const cliAuditOk = runEngineCli(['audit-qa-report', '--report', reportFile]);
      assert.equal(cliAuditOk.status, 0, cliAuditOk.stdout);
      assert.equal(cliAuditOk.json.ok, true);

      const cliDeliveryOk = runEngineCli(['verify-delivery', '--project', proj, '--task-id', taskId]);
      assert.equal(cliDeliveryOk.status, 0, cliDeliveryOk.stdout);
      assert.equal(cliDeliveryOk.json.code, 'DELIVERY_QUALIFIED');
      assert.equal(cliDeliveryOk.json.qaAudit.ok, true);
      assert.equal(cliDeliveryOk.json.qaAudit.reportCount, 1);
      assert.equal(existsSync(qualifiedFile), true);
      const writtenDelivery = JSON.parse(readFileSync(qualifiedFile, 'utf8'));
      assert.equal(writtenDelivery.qaAudit.ok, true);

      const roProj = createPassingProject(sb, 'ro-svc');
      const roTaskId = 'afg-ro-01';
      generateOnePageContract({
        projectDir: roProj,
        taskId: roTaskId,
        plainRequest: '只读排查 cleanItems 行为，禁止修改任何文件',
      });
      const roVerify = freezeAndVerifyCandidate({
        projectDir: roProj,
        taskId: roTaskId,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-isolation=none', 'tests/clean.test.mjs'],
        readOnly: true,
      });
      assert.equal(roVerify.ok, true, JSON.stringify(roVerify));
      const roDeliveryBlocked = evaluateTaskDelivery({
        projectDir: roProj,
        taskId: roTaskId,
        qaReports: [fakeGreenFixtures[1].payload],
      });
      assert.equal(roDeliveryBlocked.ok, false);
      assert.equal(roDeliveryBlocked.code, 'DELIVERY_QA_REPORT_FAKE_GREEN_DETECTED');
      const roDeliveryPass = evaluateTaskDelivery({
        projectDir: roProj,
        taskId: roTaskId,
        qaReports: [makeHealthyFullReport()],
      });
      assert.equal(roDeliveryPass.ok, true, JSON.stringify(roDeliveryPass));
      assert.equal(roDeliveryPass.qaAudit.ok, true);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('Anti-Fake-Green 2.0 (QA Report): blocks viewport underfill & exemption backdoors; passes filled viewport and legal short history', () => {
    const leftBlankViolation = {
      ok: true,
      steps: [{ name: 'chart_viewport_load', ok: true, leftBlankRatio: 0.34, filledRatio: 0.95 }],
    };
    const rLeftBlank = auditQaReport({ reports: [leftBlankViolation] });
    assert.equal(rLeftBlank.ok, false);
    assert.ok(rLeftBlank.violations.some((v) => v.code === 'VIEWPORT_OR_COVERAGE_UNDERFILLED' && v.subcode === 'LEFT_BLANK_RATIO_EXCEEDED'));

    const lowFillViolation = {
      ok: true,
      steps: [{ name: 'chart_viewport_load', ok: true, filledRatio: 0.62, leftBlankRatio: 0.05 }],
    };
    const rLowFill = auditQaReport({ reports: [lowFillViolation] });
    assert.equal(rLowFill.ok, false);
    assert.ok(rLowFill.violations.some((v) => v.code === 'VIEWPORT_OR_COVERAGE_UNDERFILLED' && v.subcode === 'FILLED_RATIO_BELOW_MIN'));

    const prematureAtStart = {
      ok: true,
      steps: [{ name: 'series_a_initial', ok: true, atStart: true, prematureAtStart: true, filledRatio: 0.50 }],
    };
    const rPremature = auditQaReport({ reports: [prematureAtStart] });
    assert.equal(rPremature.ok, false);
    assert.ok(rPremature.violations.some((v) => v.code === 'VIEWPORT_OR_COVERAGE_UNDERFILLED' && v.subcode === 'PREMATURE_AT_START'));

    const legalShortHistory = {
      ok: true,
      steps: [{ name: 'series_a_short_listing', ok: true, atStart: true, expectedShortHistory: true, filledRatio: 0.45, leftBlankRatio: 0.55 }],
    };
    const rLegalShort = auditQaReport({ reports: [legalShortHistory] });
    assert.equal(rLegalShort.ok, true, JSON.stringify(rLegalShort.violations));

    const healthyViewport = {
      ok: true,
      steps: [{ name: 'chart_viewport_filled', ok: true, filledRatio: 0.96, leftBlankRatio: 0.04, maskDelta: 0, maskVisible: false, allowColdMask: false }],
    };
    const rHealthyVp = auditQaReport({ reports: [healthyViewport] });
    assert.equal(rHealthyVp.ok, true, JSON.stringify(rHealthyVp.violations));

    const exemptionFlag = {
      ok: true,
      steps: [{ name: 'cold_switch_check', ok: true, allowColdMask: true }],
    };
    const rExFlag = auditQaReport({ reports: [exemptionFlag] });
    assert.equal(rExFlag.ok, false);
    assert.ok(rExFlag.violations.some((v) => v.code === 'EXEMPTION_BACKDOOR_USED' && v.subcode === 'EXEMPTION_FLAG_ENABLED'));

    const unexpectedMask = {
      ok: true,
      steps: [{ name: 'cold_switch_mask', ok: true, maskDelta: 2, coldMaskVisible: true }],
    };
    const rUnexpMask = auditQaReport({ reports: [unexpectedMask] });
    assert.equal(rUnexpMask.ok, false);
    assert.ok(rUnexpMask.violations.some((v) => v.code === 'EXEMPTION_BACKDOOR_USED' && v.subcode === 'UNEXPECTED_MASK_VISIBLE'));

    const expectedMask = {
      ok: true,
      steps: [{ name: 'intentional_spinner_check', ok: true, maskVisible: true, expectedMaskVisible: true }],
    };
    const rExpMask = auditQaReport({ reports: [expectedMask] });
    assert.equal(rExpMask.ok, true, JSON.stringify(rExpMask.violations));

    const sb = mkdtempSync(join(tmpdir(), 'studio-afg2-cli-'));
    try {
      const rp = join(sb, 'qa-vp.json');
      writeFileSync(rp, JSON.stringify({ ok: true, steps: [{ name: 'vp', ok: true, leftBlankRatio: 0.12, filledRatio: 0.88 }] }), 'utf8');
      const strictCli = runEngineCli(['audit-qa-report', '--report', rp, '--max-left-blank-ratio', '0.10', '--min-filled-ratio', '0.92']);
      assert.equal(strictCli.status, 1);
      assert.ok(strictCli.json.violations.some((v) => v.code === 'VIEWPORT_OR_COVERAGE_UNDERFILLED'));
      const relaxedCli = runEngineCli(['audit-qa-report', '--report', rp, '--max-left-blank-ratio', '0.20', '--min-filled-ratio', '0.80']);
      assert.equal(relaxedCli.status, 0);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('Anti-Fake-Green 2.0 (Static Script Scanner): catches exemption backdoors, tautologies/dead assertions, and shallow presence checks with 0 false positives', () => {
    const exemptionScript = [
      'import assert from "node:assert/strict";',
      'const allowColdMask = true;',
      'function checkMask(maskDelta, allowFailure) {',
      '  if (!allowFailure && maskDelta > 0) throw new Error("mask flashed");',
      '}',
    ].join('\n');
    const rExScript = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'exemption.mjs', code: exemptionScript }] });
    assert.equal(rExScript.ok, false);
    assert.ok(rExScript.violations.some((v) => v.code === 'FAKE_GREEN_EXEMPTION_BACKDOOR' && v.subcode === 'EXEMPTION_DEFAULT_TRUE'));
    assert.ok(rExScript.violations.some((v) => v.code === 'FAKE_GREEN_EXEMPTION_BACKDOOR' && v.subcode === 'EXEMPTION_BRANCH_BYPASS'));

    const tautologyScript = [
      'import assert from "node:assert/strict";',
      'assert.ok(true);',
      'expect(true).toBe(true);',
      'if (false) { assert.equal(actual, expected); }',
      'assert.ok(barCount <= barCount);',
      'assert.ok(vr.to - vr.from <= barCount);',
    ].join('\n');
    const rTaut = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'tautology.mjs', code: tautologyScript }] });
    assert.equal(rTaut.ok, false);
    assert.ok(rTaut.violations.some((v) => v.code === 'TAUTOLOGICAL_OR_DEAD_ASSERTION' && v.subcode === 'CONSTANT_TRUTH_ASSERTION'));
    assert.ok(rTaut.violations.some((v) => v.code === 'TAUTOLOGICAL_OR_DEAD_ASSERTION' && v.subcode === 'DEAD_BRANCH_ASSERTION'));
    assert.ok(rTaut.violations.some((v) => v.code === 'TAUTOLOGICAL_OR_DEAD_ASSERTION' && v.subcode === 'SELF_COMPARISON_ASSERTION'));
    assert.ok(rTaut.violations.some((v) => v.code === 'TAUTOLOGICAL_OR_DEAD_ASSERTION' && v.subcode === 'VIEWPORT_RANGE_TAUTOLOGY'));

    const shallowViewportScript = [
      'import assert from "node:assert/strict";',
      'async function verifyChartViewport(page) {',
      '  const barCount = await page.getRenderedBarCount();',
      '  assert.ok(barCount > 0, "chart has bars");',
      '}',
    ].join('\n');
    const rShallow = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'shallow-chart.mjs', code: shallowViewportScript }] });
    assert.equal(rShallow.ok, false);
    assert.ok(rShallow.violations.some((v) => v.code === 'SHALLOW_PRESENCE_ONLY_CHECK'));

    const filledViewportScript = [
      'import assert from "node:assert/strict";',
      'async function verifyChartViewport(page) {',
      '  const { barCount, filledRatio, leftBlankRatio } = await page.getChartMetrics();',
      '  assert.ok(barCount > 0);',
      '  assert.ok(filledRatio >= 0.90);',
      '  assert.ok(leftBlankRatio <= 0.15);',
      '}',
    ].join('\n');
    const rFilled = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'filled-chart.mjs', code: filledViewportScript }] });
    assert.equal(rFilled.ok, true, JSON.stringify(rFilled.violations));

    const nonViewportScript = [
      'import assert from "node:assert/strict";',
      'const items = ["a", "b"];',
      'assert.ok(items.length > 0);',
      'assert.equal(items.length, 2);',
    ].join('\n');
    const rNonVp = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'non-vp.mjs', code: nonViewportScript }] });
    assert.equal(rNonVp.ok, true, JSON.stringify(rNonVp.violations));
  });
});
