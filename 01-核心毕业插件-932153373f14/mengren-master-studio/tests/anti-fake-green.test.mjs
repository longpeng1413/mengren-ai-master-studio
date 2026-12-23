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
  classifyAcceptanceCommand,
  CLI_SKIP_FILTER_RE,
  discoverProjectQaReports,
  evaluateTaskDelivery,
  freezeAndVerifyCandidate,
  generateOnePageContract,
  inspectProjectFullAcceptRobot,
  scanVerifyScriptsForFakeGreen,
  spawnCommandCrossPlatform,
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

  it('v1.7.0 Red-Team 1: blocks 15-step unit/static-only fake IME QA report with --skip while not false-positiving on cargo --ignored', () => {
    assert.equal(CLI_SKIP_FILTER_RE.test('cargo test -- --ignored'), false);
    assert.equal(CLI_SKIP_FILTER_RE.test('cargo test -- --skip heavy_case'), true);
    assert.equal(CLI_SKIP_FILTER_RE.test('cargo test -- --skip=heavy_case'), true);
    assert.equal(CLI_SKIP_FILTER_RE.test('node --test --test-skip-pattern=slow tests/a.test.mjs'), true);
    assert.equal(CLI_SKIP_FILTER_RE.test('./gradlew assembleDebug -x testDebugUnitTest'), true);
    assert.equal(CLI_SKIP_FILTER_RE.test('pytest -k "not slow"'), true);
    assert.equal(CLI_SKIP_FILTER_RE.test('pytest --ignore tests/e2e'), true);
    assert.equal(classifyAcceptanceCommand('flutter test integration_test/app_test.dart'), 'RUNTIME_PROBE');
    assert.equal(classifyAcceptanceCommand('flutter test test/widget_test.dart'), 'STATIC_OR_UNIT');
    assert.equal(classifyAcceptanceCommand('node -e "console.log(\'robot ok\')"'), 'STATIC_OR_UNIT');

    const fakeIme15StepReport = {
      ok: true,
      status: 'PASS',
      platform: 'full-accept',
      scope: 'full-accept',
      steps: [
        { name: '01-cargo-fmt', status: 'PASS', command: 'cargo fmt --all -- --check' },
        { name: '02-cargo-clippy-core', status: 'PASS', command: 'cargo clippy -p ime-core --all-targets -- -D warnings' },
        { name: '03-cargo-clippy-engine', status: 'PASS', command: 'cargo clippy -p ime-engine --all-targets -- -D warnings' },
        { name: '04-cargo-check-workspace', status: 'PASS', command: 'cargo check --workspace' },
        { name: '05-cargo-test-core', status: 'PASS', command: 'cargo test -p ime-core' },
        { name: '06-cargo-test-engine', status: 'PASS', command: 'cargo test -p ime-engine -- --skip slow_model_load' },
        { name: '07-cargo-test-dict', status: 'PASS', command: 'cargo test -p ime-dict' },
        { name: '08-cargo-test-tsf', status: 'PASS', command: 'cargo test -p ime-desktop-bridge' },
        { name: '09-cargo-test-voice', status: 'PASS', command: 'cargo test -p voice-offline -- --skip=hardware_mic' },
        { name: '10-gradle-lint', status: 'PASS', command: './gradlew :app:lintDebug' },
        { name: '11-gradle-unit-app', status: 'PASS', command: './gradlew :app:testDebugUnitTest' },
        { name: '12-gradle-unit-core', status: 'PASS', command: './gradlew :core:testDebugUnitTest' },
        { name: '13-eslint-check', status: 'PASS', command: 'npm run lint' },
        { name: '14-tsc-check', status: 'PASS', command: 'tsc --noEmit' },
        { name: '15-node-unit', status: 'PASS', command: 'node --test tests/unit.test.mjs' },
      ],
    };

    const apiAudit = auditQaReport({ reports: [fakeIme15StepReport] });
    assert.equal(apiAudit.ok, false);
    assert.ok(
      apiAudit.violations.some((v) => v.code === 'UNIT_ONLY_FAKE_QA_REPORT' && v.severity === 'FAIL'),
      JSON.stringify(apiAudit.violations),
    );
    assert.ok(
      apiAudit.violations.some((v) => v.code === 'CLI_SKIP_FILTER_IN_ACCEPTANCE' && v.severity === 'FAIL'),
      JSON.stringify(apiAudit.violations),
    );

    const fakePlaceholderEvidence = {
      ok: true,
      platform: 'desktop',
      runtimeEvidence: { adbDevice: 'none', cliInvocations: 0, sandboxVerified: false },
      steps: [{ name: 'unit test', status: 'PASS' }],
    };
    const rPlaceholder = auditQaReport({ reports: [fakePlaceholderEvidence] });
    assert.equal(rPlaceholder.ok, false);
    assert.ok(rPlaceholder.violations.some((v) => v.code === 'UNIT_ONLY_FAKE_QA_REPORT'));

    const sb = mkdtempSync(join(tmpdir(), 'studio-afg3-fake-ime-'));
    try {
      const reportPath = join(sb, 'qa-fake-ime-report.json');
      writeFileSync(reportPath, JSON.stringify(fakeIme15StepReport, null, 2), 'utf8');
      const cliRes = runEngineCli(['audit-qa-report', '--report', reportPath]);
      assert.notEqual(cliRes.status, 0);
      assert.equal(cliRes.json.ok, false);
      assert.ok(cliRes.json.violations.some((v) => v.code === 'UNIT_ONLY_FAKE_QA_REPORT'));
      assert.ok(cliRes.json.violations.some((v) => v.code === 'CLI_SKIP_FILTER_IN_ACCEPTANCE'));
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('v1.7.0 Red-Team 2: passes legitimate full-accept robot QA reports with runtimeEvidence, real cases, and telemetry', () => {
    const healthyDesktopRobotReport = {
      ok: true,
      status: 'PASS',
      platform: 'desktop',
      scope: 'full-accept',
      command: 'node scripts/full-accept-robot.mjs --platform desktop',
      runtimeEvidence: {
        pid: 48210,
        windowTitle: 'Demo Desktop App',
        cliInvocations: 4,
        realSubprocessesExecuted: 3,
        sandboxVerified: true,
        httpChecks: 6,
      },
      telemetry: {
        totalBackendReqs: 24,
        resolvedCount: 24,
        unresolvedCount: 0,
        ipcCalls: 12,
        uiEvents: 19,
      },
      cases: [
        { name: 'launch-desktop-window', status: 'PASS', durationMs: 410 },
        { name: 'commit-candidate-text', status: 'PASS', durationMs: 185, filledRatio: 0.96, leftBlankRatio: 0.04 },
      ],
    };

    const healthyAndroidRobotReport = {
      ok: true,
      status: 'PASS',
      platform: 'android',
      scope: 'full-accept',
      command: 'adb -s emulator-5554 shell am instrument -w com.demo.app.test/androidx.test.runner.AndroidJUnitRunner',
      adbSerial: 'emulator-5554',
      gfxinfo: { totalFrames: 240, jankyFrames: 2 },
      cases: [
        { name: 'cold-start-ime-service', status: 'PASS', durationMs: 620 },
        { name: 'switch-input-mode-and-commit', status: 'PASS', durationMs: 280 },
      ],
    };

    const rDesktop = auditQaReport({ reports: [healthyDesktopRobotReport] });
    assert.equal(rDesktop.ok, true, JSON.stringify(rDesktop.violations));
    assert.equal(rDesktop.violationCount, 0);

    const rAndroid = auditQaReport({ reports: [healthyAndroidRobotReport] });
    assert.equal(rAndroid.ok, true, JSON.stringify(rAndroid.violations));
    assert.equal(rAndroid.violationCount, 0);

    const sb = mkdtempSync(join(tmpdir(), 'studio-afg3-good-robot-'));
    try {
      const rp = join(sb, 'qa-robot-ok.json');
      writeFileSync(rp, JSON.stringify(healthyDesktopRobotReport, null, 2), 'utf8');
      const cliOk = runEngineCli(['audit-qa-report', '--report', rp]);
      assert.equal(cliOk.status, 0, cliOk.stdout + cliOk.stderr);
      assert.equal(cliOk.json.ok, true);
      assert.equal(cliOk.json.violationCount, 0);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('v1.7.0 Red-Team 3: freezeAndVerifyCandidate rejects CLI --skip and filter flags while allowing normal test invocations', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-afg3-cli-skip-'));
    try {
      const proj = createPassingProject(sb, 'skip-guard-app');
      const taskId = 'afg3-skip-01';
      generateOnePageContract({
        projectDir: proj,
        taskId,
        plainRequest: '修复 cleanItems 过滤空白项并去重',
      });

      const blockedArgsMatrix = [
        ['--test', '--skip', 'cleanItems', 'tests/clean.test.mjs'],
        ['--test', '--skip=cleanItems', 'tests/clean.test.mjs'],
        ['--test', '--test-skip-pattern=cleanItems', 'tests/clean.test.mjs'],
        ['--test', '--ignore', 'tests/clean.test.mjs'],
        ['-k', 'cleanItems and not slow', 'tests/clean.test.mjs'],
      ];
      for (const badArgs of blockedArgsMatrix) {
        const res = freezeAndVerifyCandidate({
          projectDir: proj,
          taskId,
          verifyCmd: process.execPath,
          verifyArgs: badArgs,
        });
        assert.equal(res.ok, false, `expected blocked for ${JSON.stringify(badArgs)}`);
        assert.equal(res.code, 'VERIFY_CLI_SKIP_FILTER_REJECTED', JSON.stringify(res));
      }

      const cliBlocked = runEngineCli([
        'freeze-and-verify',
        '--project',
        proj,
        '--task-id',
        taskId,
        '--cmd',
        process.execPath,
        '--arg',
        '--test',
        '--arg',
        '--test-skip-pattern=clean',
        '--arg',
        'tests/clean.test.mjs',
      ]);
      assert.notEqual(cliBlocked.status, 0);
      assert.equal(cliBlocked.json.code, 'VERIFY_CLI_SKIP_FILTER_REJECTED');

      const normalPass = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tests/clean.test.mjs'],
      });
      assert.equal(normalPass.ok, true, JSON.stringify(normalPass));
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('v1.7.0 Red-Team 4: blocks app projects missing valid full-accept robot in audit-verify-skill and verify-delivery', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-afg3-missing-robot-'));
    try {
      const proj = createPassingProject(sb, 'desktop-no-robot');
      mkdirSync(join(proj, '.agents'), { recursive: true });
      mkdirSync(join(proj, 'scripts'), { recursive: true });

      const boot = auditOrBootstrapVerifySkill({
        projectDir: proj,
        appName: 'desktop-no-robot',
        entryRelPath: 'src/clean.mjs',
        bootstrapIfMissing: true,
      });
      assert.equal(boot.ok, true, JSON.stringify(boot));

      writeFileSync(
        join(proj, '.agents', 'studio-project.json'),
        JSON.stringify(
          {
            projectName: 'desktop-no-robot',
            platforms: ['desktop'],
            techStack: ['Node', 'Electron'],
            verifySkill: { name: 'verify-desktop-no-robot', skillMdRel: '.agents/skills/verify-desktop-no-robot/SKILL.md' },
            commands: {
              release: ['npm run build:desktop'],
            },
          },
          null,
          2,
        ),
        'utf8',
      );

      const skillNoRobot = auditOrBootstrapVerifySkill({
        projectDir: proj,
        appName: 'desktop-no-robot',
        entryRelPath: 'src/clean.mjs',
      });
      assert.equal(skillNoRobot.ok, false);
      assert.equal(skillNoRobot.code, 'MISSING_FULL_ACCEPT_ROBOT');
      assert.equal(skillNoRobot.robotReadiness.validEntries.length, 0);

      const taskId = 'afg3-no-robot-01';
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

      const delivNoRobot = evaluateTaskDelivery({ projectDir: proj, taskId });
      assert.equal(delivNoRobot.ok, false);
      assert.equal(delivNoRobot.code, 'DELIVERY_MISSING_FULL_ACCEPT_ROBOT');

      writeFileSync(
        join(proj, '.agents', 'studio-project.json'),
        JSON.stringify(
          {
            projectName: 'desktop-no-robot',
            platforms: ['desktop'],
            commands: {
              robot: {
                desktop: 'node scripts/non-existent-robot.mjs',
                all: ['cargo test --workspace'],
              },
            },
          },
          null,
          2,
        ),
        'utf8',
      );

      const readinessInvalid = inspectProjectFullAcceptRobot(proj);
      assert.equal(readinessInvalid.configured, true);
      assert.equal(readinessInvalid.validEntries.length, 0);
      assert.equal(readinessInvalid.invalidEntries.length, 2);

      const cliSkillInvalid = runEngineCli([
        'audit-verify-skill',
        '--project',
        proj,
        '--app-name',
        'desktop-no-robot',
        '--entry',
        'src/clean.mjs',
      ]);
      assert.notEqual(cliSkillInvalid.status, 0);
      assert.equal(cliSkillInvalid.json.code, 'MISSING_FULL_ACCEPT_ROBOT');

      const reverifyAfterProfileEdit = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tests/clean.test.mjs'],
      });
      assert.equal(reverifyAfterProfileEdit.ok, true, JSON.stringify(reverifyAfterProfileEdit));

      const cliDelivInvalid = runEngineCli(['verify-delivery', '--project', proj, '--task-id', taskId]);
      assert.notEqual(cliDelivInvalid.status, 0);
      assert.equal(cliDelivInvalid.json.code, 'DELIVERY_MISSING_FULL_ACCEPT_ROBOT');

      writeFileSync(join(proj, 'scripts', 'stub-robot.mjs'), 'console.log("ok");\nprocess.exit(0);\n', 'utf8');
      writeFileSync(
        join(proj, '.agents', 'studio-project.json'),
        JSON.stringify(
          {
            projectName: 'desktop-no-robot',
            platforms: ['desktop'],
            commands: {
              fullAccept: ['node scripts/stub-robot.mjs'],
            },
          },
          null,
          2,
        ),
        'utf8',
      );
      const stubReadiness = inspectProjectFullAcceptRobot(proj);
      assert.equal(stubReadiness.validEntries.length, 0);
      assert.ok(stubReadiness.invalidEntries.some((x) => x.reason.startsWith('EMPTY_OR_STUB_ROBOT_SCRIPT')));
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('v1.7.0 Red-Team 5: blocks cargo-test fake receipts in full-accept and requirement-bindings, passes with real robot QA report & schema 4 receipt', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-afg3-receipt-gate-'));
    try {
      const proj = createPassingProject(sb, 'desktop-real-robot');
      mkdirSync(join(proj, '.agents'), { recursive: true });
      mkdirSync(join(proj, 'scripts'), { recursive: true });
      mkdirSync(join(proj, '.audit'), { recursive: true });

      writeFileSync(
        join(proj, 'scripts', 'full-accept-robot.mjs'),
        [
          'import assert from "node:assert/strict";',
          'import { spawnSync } from "node:child_process";',
          'import { writeFileSync } from "node:fs";',
          'const run = spawnSync(process.execPath, ["-v"], { encoding: "utf8" });',
          'assert.equal(run.status, 0);',
          'writeFileSync(".audit/qa-desktop-robot-report.json", JSON.stringify({ ok: true }));',
          '',
        ].join('\n'),
        'utf8',
      );
      writeFileSync(
        join(proj, '.agents', 'studio-project.json'),
        JSON.stringify(
          {
            projectName: 'desktop-real-robot',
            platforms: ['desktop'],
            techStack: ['Node', 'Electron'],
            commands: {
              robot: {
                desktop: ['node scripts/full-accept-robot.mjs --platform desktop'],
              },
            },
          },
          null,
          2,
        ),
        'utf8',
      );

      const boot = auditOrBootstrapVerifySkill({
        projectDir: proj,
        appName: 'desktop-real-robot',
        entryRelPath: 'src/clean.mjs',
        bootstrapIfMissing: true,
      });
      assert.equal(boot.ok, true, JSON.stringify(boot));
      assert.equal(boot.robotReadiness.validEntries.length, 1);

      const taskId = 'afg3-receipt-01';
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

      const missingReceiptDeliv = evaluateTaskDelivery({ projectDir: proj, taskId });
      assert.equal(missingReceiptDeliv.ok, false);
      assert.equal(missingReceiptDeliv.code, 'DELIVERY_MISSING_OR_INVALID_FULL_ACCEPT_RECEIPT');

      const receiptPath = join(proj, '.audit', 'runtime-verify-full-accept-desktop.json');
      writeFileSync(
        receiptPath,
        JSON.stringify(
          {
            schema: 4,
            ok: true,
            scope: 'full-accept',
            platform: 'full-accept-desktop',
            coveredPlatforms: ['desktop'],
            command: 'cargo test --workspace',
            exitCode: 0,
            manifestSha256: verify.manifestSha256,
            treeDigest: 'sha256-fake-unit-receipt-001',
            qaAudit: { ok: true, violationCount: 0 },
          },
          null,
          2,
        ),
        'utf8',
      );
      const fakeReceiptDeliv = evaluateTaskDelivery({ projectDir: proj, taskId });
      assert.equal(fakeReceiptDeliv.ok, false);
      assert.equal(fakeReceiptDeliv.code, 'DELIVERY_MISSING_OR_INVALID_FULL_ACCEPT_RECEIPT');

      const fakeBindingReceiptPath = join(proj, '.audit', 'runtime-receipt-fake-cargo.json');
      writeFileSync(
        fakeBindingReceiptPath,
        JSON.stringify(
          {
            schema: 4,
            ok: true,
            command: 'cargo test -p ime-core',
            exitCode: 0,
            manifestSha256: verify.manifestSha256,
            treeDigest: 'sha256-fake-binding-001',
          },
          null,
          2,
        ),
        'utf8',
      );
      const bindingsPath = join(proj, '.audit', `requirement-bindings-${taskId}.json`);
      writeFileSync(
        bindingsPath,
        JSON.stringify(
          {
            schema: 1,
            taskId,
            contractRevision: 1,
            bindings: [
              {
                reqId: 'REQ-1',
                runtimeReceipts: ['.audit/runtime-receipt-fake-cargo.json'],
                platforms: ['desktop-or-cli'],
              },
            ],
          },
          null,
          2,
        ),
        'utf8',
      );
      const fakeBindingDeliv = evaluateTaskDelivery({ projectDir: proj, taskId, bindingManifestPath: bindingsPath });
      assert.equal(fakeBindingDeliv.ok, false);
      assert.equal(fakeBindingDeliv.code, 'DELIVERY_BINDING_MANIFEST_INVALID');

      rmSync(bindingsPath, { force: true });
      rmSync(fakeBindingReceiptPath, { force: true });

      const realQaReportPath = join(proj, '.audit', 'qa-desktop-robot-report.json');
      writeFileSync(
        realQaReportPath,
        JSON.stringify(
          {
            ok: true,
            status: 'PASS',
            platform: 'desktop',
            scope: 'full-accept',
            command: 'node scripts/full-accept-robot.mjs --platform desktop',
            runtimeEvidence: {
              pid: 51200,
              windowTitle: 'Desktop Clean App',
              cliInvocations: 2,
              realSubprocessesExecuted: 2,
              sandboxVerified: true,
            },
            telemetry: {
              totalBackendReqs: 16,
              resolvedCount: 16,
              unresolvedCount: 0,
              ipcCalls: 8,
            },
            cases: [
              { name: 'desktop-window-launch', status: 'PASS', durationMs: 320 },
              { name: 'clean-items-end-to-end', status: 'PASS', durationMs: 140, filledRatio: 0.97, leftBlankRatio: 0.03 },
            ],
          },
          null,
          2,
        ),
        'utf8',
      );
      writeFileSync(
        receiptPath,
        JSON.stringify(
          {
            schema: 4,
            ok: true,
            scope: 'full-accept',
            platform: 'full-accept-desktop',
            coveredPlatforms: ['desktop'],
            command: 'node scripts/full-accept-robot.mjs --platform desktop',
            exitCode: 0,
            verifiedAtMs: Date.now(),
            manifestSha256: verify.manifestSha256,
            treeDigest: 'sha256-real-robot-receipt-001',
            qaReportPaths: ['.audit/qa-desktop-robot-report.json'],
            qaAudit: { ok: true, violationCount: 0 },
          },
          null,
          2,
        ),
        'utf8',
      );

      const cliRealPass = runEngineCli(['verify-delivery', '--project', proj, '--task-id', taskId]);
      assert.equal(cliRealPass.status, 0, cliRealPass.stdout + cliRealPass.stderr);
      assert.equal(cliRealPass.json.code, 'DELIVERY_QUALIFIED');
      assert.equal(cliRealPass.json.fullAcceptRobotVerification.ok, true);
      assert.equal(cliRealPass.json.qaAudit.ok, true);

      const androidTaskId = 'afg3-android-01';
      generateOnePageContract({
        projectDir: proj,
        taskId: androidTaskId,
        plainRequest: '修复安卓端 cleanItems 过滤空白项并去重',
        platforms: ['android'],
      });
      const androidVerify = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: androidTaskId,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tests/clean.test.mjs'],
      });
      assert.equal(androidVerify.ok, true, JSON.stringify(androidVerify));

      writeFileSync(
        join(proj, '.audit', 'runtime-verify-full-accept-android.json'),
        JSON.stringify(
          {
            schema: 4,
            ok: true,
            scope: 'full-accept',
            platform: 'full-accept-android',
            coveredPlatforms: ['android'],
            command: 'node scripts/full-accept-robot.mjs --platform android',
            exitCode: 0,
            verifiedAtMs: Date.now(),
            manifestSha256: androidVerify.manifestSha256,
            treeDigest: 'sha256-android-missing-device-001',
            qaReportPaths: ['.audit/qa-desktop-robot-report.json'],
            qaAudit: { ok: true, violationCount: 0 },
            androidRuntimeEvidenceOk: false,
          },
          null,
          2,
        ),
        'utf8',
      );
      const androidMissingEv = evaluateTaskDelivery({ projectDir: proj, taskId: androidTaskId });
      assert.equal(androidMissingEv.ok, false);
      assert.equal(androidMissingEv.code, 'DELIVERY_MISSING_OR_INVALID_FULL_ACCEPT_RECEIPT');

      writeFileSync(
        join(proj, '.audit', 'runtime-verify-full-accept-android.json'),
        JSON.stringify(
          {
            schema: 4,
            ok: true,
            scope: 'full-accept',
            platform: 'full-accept-android',
            coveredPlatforms: ['android'],
            command: 'node scripts/full-accept-robot.mjs --platform android',
            exitCode: 0,
            verifiedAtMs: Date.now(),
            manifestSha256: androidVerify.manifestSha256,
            treeDigest: 'sha256-android-spoof-bool-002',
            qaReportPaths: ['.audit/qa-desktop-robot-report.json'],
            qaAudit: { ok: true, violationCount: 0 },
            androidRuntimeEvidenceOk: true,
          },
          null,
          2,
        ),
        'utf8',
      );
      const androidSpoofBoolBlocked = evaluateTaskDelivery({ projectDir: proj, taskId: androidTaskId });
      assert.equal(androidSpoofBoolBlocked.ok, false);
      assert.equal(androidSpoofBoolBlocked.code, 'DELIVERY_MISSING_OR_INVALID_FULL_ACCEPT_RECEIPT');

      const realAndroidQaPath = join(proj, '.audit', 'qa-android-robot-report.json');
      writeFileSync(
        realAndroidQaPath,
        JSON.stringify(
          {
            ok: true,
            status: 'PASS',
            platform: 'android',
            scope: 'full-accept',
            command: 'adb -s emulator-5554 shell am instrument -w com.demo.app.test/androidx.test.runner.AndroidJUnitRunner',
            runtimeEvidence: {
              adbDevice: 'emulator-5554',
              realDeviceVerified: true,
              actionsExecuted: 6,
            },
            adbSerial: 'emulator-5554',
            gfxinfo: { totalFrames: 240, jankyFrames: 2 },
            cases: [
              { name: 'android-launch-activity', status: 'PASS', durationMs: 520 },
              { name: 'android-clean-items-flow', status: 'PASS', durationMs: 210 },
            ],
          },
          null,
          2,
        ),
        'utf8',
      );
      writeFileSync(
        join(proj, '.audit', 'runtime-verify-full-accept-android.json'),
        JSON.stringify(
          {
            schema: 4,
            ok: true,
            scope: 'full-accept',
            platform: 'full-accept-android',
            coveredPlatforms: ['android'],
            command: 'node scripts/full-accept-robot.mjs --platform android',
            exitCode: 0,
            verifiedAtMs: Date.now(),
            manifestSha256: androidVerify.manifestSha256,
            treeDigest: 'sha256-android-real-device-003',
            qaReportPaths: ['.audit/qa-android-robot-report.json'],
            qaAudit: { ok: true, violationCount: 0 },
            androidRuntimeEvidenceOk: true,
          },
          null,
          2,
        ),
        'utf8',
      );
      const androidRealPass = evaluateTaskDelivery({ projectDir: proj, taskId: androidTaskId });
      assert.equal(androidRealPass.ok, true, JSON.stringify(androidRealPass));
      assert.equal(androidRealPass.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('v1.7.0 Red-Team 6: closes all 5 audit bypass vectors (precedence, self-claimed shells, zero-metric/skipped evidence, extra skip flags, pnpm/npm exec, multi-platform symmetry)', () => {
    assert.equal(classifyAcceptanceCommand('cargo test -p robot-core'), 'STATIC_OR_UNIT');
    assert.equal(classifyAcceptanceCommand('cargo clippy -p e2e-types'), 'STATIC_OR_UNIT');
    assert.equal(classifyAcceptanceCommand('eslint scripts/full-accept-robot.mjs'), 'STATIC_OR_UNIT');
    assert.equal(classifyAcceptanceCommand('npx eslint scripts/full-accept-robot.mjs'), 'STATIC_OR_UNIT');
    assert.equal(classifyAcceptanceCommand('node --test tests/robot.test.mjs'), 'STATIC_OR_UNIT');
    assert.equal(classifyAcceptanceCommand('./gradlew :e2e:testDebugUnitTest'), 'STATIC_OR_UNIT');
    assert.equal(classifyAcceptanceCommand('pnpm exec playwright test'), 'RUNTIME_PROBE');
    assert.equal(classifyAcceptanceCommand('cargo test && node scripts/full-accept-robot.mjs'), 'RUNTIME_PROBE');

    assert.equal(CLI_SKIP_FILTER_RE.test('./gradlew assembleDebug -x :app:testDebugUnitTest'), true);
    assert.equal(CLI_SKIP_FILTER_RE.test('./gradlew build -x :core:check'), true);
    assert.equal(CLI_SKIP_FILTER_RE.test('go test -skip TestSlow ./...'), true);
    assert.equal(CLI_SKIP_FILTER_RE.test('go test -skip=TestSlow ./...'), true);
    assert.equal(CLI_SKIP_FILTER_RE.test('pytest --deselect tests/test_a.py::test_slow'), true);
    assert.equal(CLI_SKIP_FILTER_RE.test('pytest --deselect=tests/test_a.py::test_slow'), true);
    assert.equal(CLI_SKIP_FILTER_RE.test('cargo test -- --ignored'), false);

    const fakeShellMissingLink = {
      schema: 3,
      ok: true,
      platform: 'full-accept',
      command: 'echo fake',
      qaAudit: { ok: true, violationCount: 0 },
      qaReportPaths: ['missing.json'],
    };
    const rFakeShell = auditQaReport({ reports: [fakeShellMissingLink] });
    assert.equal(rFakeShell.ok, false);
    assert.ok(rFakeShell.violations.some((v) => v.code === 'UNIT_ONLY_FAKE_QA_REPORT'));

    const fakeZeroJank = {
      ok: true,
      platform: 'android',
      steps: [{ name: 'cargo-unit', status: 'PASS', command: 'cargo test -p robot-core', jankFrames: 0 }],
    };
    const rZeroJank = auditQaReport({ reports: [fakeZeroJank] });
    assert.equal(rZeroJank.ok, false);
    assert.ok(rZeroJank.violations.some((v) => v.code === 'UNIT_ONLY_FAKE_QA_REPORT'));

    const fakeDurationRecord = {
      ok: true,
      platform: 'desktop',
      records: [{ name: 'test_add', durationMs: 5 }],
    };
    const rDurRec = auditQaReport({ reports: [fakeDurationRecord] });
    assert.equal(rDurRec.ok, false);
    assert.ok(rDurRec.violations.some((v) => v.code === 'UNIT_ONLY_FAKE_QA_REPORT'));

    const fakeSkippedAdb = {
      ok: true,
      platform: 'android',
      steps: [
        { name: 'unit-step', status: 'PASS', command: 'cargo test -p core' },
        { name: 'adb-device-step', status: 'SKIPPED', command: 'adb shell am instrument -w com.demo.test/Runner', adbSerial: 'emulator-5554' },
      ],
    };
    const rSkipAdb = auditQaReport({ reports: [fakeSkippedAdb] });
    assert.equal(rSkipAdb.ok, false);
    assert.ok(rSkipAdb.violations.some((v) => v.code === 'UNIT_ONLY_FAKE_QA_REPORT'));

    const sb = mkdtempSync(join(tmpdir(), 'studio-afg3-redteam6-'));
    try {
      const proj = createPassingProject(sb, 'multi-end-guard');
      mkdirSync(join(proj, '.agents'), { recursive: true });
      mkdirSync(join(proj, 'scripts'), { recursive: true });
      mkdirSync(join(proj, '.audit'), { recursive: true });

      writeFileSync(
        join(proj, 'scripts', 'full-accept-robot.mjs'),
        [
          'import assert from "node:assert/strict";',
          'import { spawnSync } from "node:child_process";',
          'const run = spawnSync(process.execPath, ["-v"], { encoding: "utf8" });',
          'assert.equal(run.status, 0);',
          '',
        ].join('\n'),
        'utf8',
      );
      writeFileSync(
        join(proj, '.agents', 'studio-project.json'),
        JSON.stringify(
          {
            projectName: 'multi-end-guard',
            platforms: ['desktop', 'web'],
            commands: {
              robot: {
                desktop: ['node scripts/full-accept-robot.mjs --platform desktop'],
                web: ['pnpm exec playwright test', 'npm exec playwright test', 'yarn dlx playwright test', 'pnpm exec vitest run'],
              },
            },
          },
          null,
          2,
        ),
        'utf8',
      );

      const readiness = inspectProjectFullAcceptRobot(proj);
      assert.equal(readiness.validEntries.length, 4, JSON.stringify(readiness));
      assert.equal(readiness.invalidEntries.length, 1, JSON.stringify(readiness));
      assert.equal(readiness.invalidEntries[0].reason, 'STATIC_OR_UNIT_COMMAND_NOT_ROBOT');

      const taskId = 'afg3-rt6-01';
      generateOnePageContract({
        projectDir: proj,
        taskId,
        plainRequest: '修复桌面端与网页端 cleanItems 过滤空白项并去重',
        platforms: ['windows-desktop', 'web'],
      });
      const verify = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tests/clean.test.mjs'],
      });
      assert.equal(verify.ok, true, JSON.stringify(verify));

      const desktopReceiptPath = join(proj, '.audit', 'runtime-verify-full-accept-desktop.json');
      writeFileSync(
        desktopReceiptPath,
        JSON.stringify(
          {
            schema: 4,
            ok: true,
            scope: 'full-accept',
            platform: 'custom',
            coveredPlatforms: ['desktop', 'web'],
            command: 'node scripts/noop.mjs',
            exitCode: 0,
            verifiedAtMs: Date.now() + 60000,
            manifestSha256: verify.manifestSha256,
            qaAudit: { ok: true, violationCount: 0 },
          },
          null,
          2,
        ),
        'utf8',
      );
      const bypassFutureNoop = evaluateTaskDelivery({ projectDir: proj, taskId });
      assert.equal(bypassFutureNoop.ok, false);
      assert.equal(bypassFutureNoop.code, 'DELIVERY_MISSING_OR_INVALID_FULL_ACCEPT_RECEIPT');

      writeFileSync(
        desktopReceiptPath,
        JSON.stringify(
          {
            schema: 4,
            ok: true,
            scope: 'full-accept',
            platform: 'full-accept-desktop',
            coveredPlatforms: ['desktop', 'web'],
            command: 'node scripts/full-accept-robot.mjs --platform desktop',
            exitCode: 0,
            verifiedAtMs: Date.now(),
            manifestSha256: verify.manifestSha256,
            qaAudit: { ok: true, violationCount: 0 },
          },
          null,
          2,
        ),
        'utf8',
      );
      const bypassSelfClaimedOnly = evaluateTaskDelivery({ projectDir: proj, taskId });
      assert.equal(bypassSelfClaimedOnly.ok, false);
      assert.equal(bypassSelfClaimedOnly.code, 'DELIVERY_MISSING_OR_INVALID_FULL_ACCEPT_RECEIPT');

      const linkedFailedQaPath = join(proj, '.audit', 'qa-linked-failed.json');
      const linkedEmptyQaPath = join(proj, '.audit', 'qa-linked-empty.json');
      writeFileSync(
        linkedFailedQaPath,
        JSON.stringify({ ok: false, status: 'FAIL', platform: 'desktop', steps: [{ name: 'launch', status: 'FAIL' }] }, null, 2),
        'utf8',
      );
      writeFileSync(linkedEmptyQaPath, '{}', 'utf8');

      for (const [label, relQa] of [
        ['failed-linked-qa', '.audit/qa-linked-failed.json'],
        ['empty-linked-qa', '.audit/qa-linked-empty.json'],
      ]) {
        const spoofShellDoc = {
          schema: 4,
          ok: true,
          scope: 'full-accept',
          platform: 'full-accept-desktop',
          coveredPlatforms: ['desktop', 'web'],
          command: 'node scripts/full-accept-robot.mjs --platform desktop',
          exitCode: 0,
          verifiedAtMs: Date.now(),
          manifestSha256: verify.manifestSha256,
          qaReportPaths: [relQa],
          qaAudit: { ok: true, violationCount: 0 },
        };
        writeFileSync(desktopReceiptPath, JSON.stringify(spoofShellDoc, null, 2), 'utf8');

        const shellAudit = auditQaReport({ reportPaths: [desktopReceiptPath], projectDir: proj });
        assert.equal(shellAudit.ok, false, `${label}: auditQaReport must reject receipt shell`);

        const shellDelivery = evaluateTaskDelivery({ projectDir: proj, taskId });
        assert.equal(shellDelivery.ok, false, `${label}: verify-delivery must reject receipt shell`);
        assert.equal(shellDelivery.code, 'DELIVERY_MISSING_OR_INVALID_FULL_ACCEPT_RECEIPT', JSON.stringify(shellDelivery));
      }
      rmSync(linkedFailedQaPath, { force: true });
      rmSync(linkedEmptyQaPath, { force: true });

      const fakeUnitQaPath = join(proj, '.audit', 'qa-fake-unit.json');
      writeFileSync(
        fakeUnitQaPath,
        JSON.stringify({ ok: true, platform: 'desktop', steps: [{ name: 'unit', command: 'cargo test -p robot-core', status: 'PASS' }] }),
        'utf8',
      );
      const bindingBadReceiptPath = join(proj, '.audit', 'runtime-receipt-bad-binding.json');
      const bindingsPath = join(proj, '.audit', `requirement-bindings-${taskId}.json`);
      const badBindingReceipts = [
        { ok: true, exitCode: 0, command: '', manifestSha256: verify.manifestSha256, treeDigest: 'sha256-binding-001' },
        { ok: true, exitCode: 0, invalidated: true, manifestSha256: verify.manifestSha256, treeDigest: 'sha256-binding-002' },
        { ok: true, exitCode: 0, verifiedAtMs: Date.now() + 60000, manifestSha256: verify.manifestSha256, treeDigest: 'sha256-binding-003' },
        { ok: true, exitCode: 0, qaReportPath: '.audit/qa-fake-unit.json', manifestSha256: verify.manifestSha256, treeDigest: 'sha256-binding-004' },
      ];
      for (const badDoc of badBindingReceipts) {
        writeFileSync(bindingBadReceiptPath, JSON.stringify(badDoc, null, 2), 'utf8');
        writeFileSync(
          bindingsPath,
          JSON.stringify(
            {
              schema: 1,
              taskId,
              contractRevision: 1,
              bindings: [{ reqId: 'REQ-1', runtimeReceipts: ['.audit/runtime-receipt-bad-binding.json'], platforms: ['windows-desktop'] }],
            },
            null,
            2,
          ),
          'utf8',
        );
        const badBindRes = evaluateTaskDelivery({ projectDir: proj, taskId, bindingManifestPath: bindingsPath });
        assert.equal(badBindRes.ok, false, JSON.stringify(badDoc));
        assert.equal(badBindRes.code, 'DELIVERY_BINDING_MANIFEST_INVALID', JSON.stringify(badBindRes));
      }
      rmSync(bindingsPath, { force: true });
      rmSync(bindingBadReceiptPath, { force: true });
      rmSync(fakeUnitQaPath, { force: true });

      const realDesktopQa = join(proj, '.audit', 'qa-desktop-real.json');
      writeFileSync(
        realDesktopQa,
        JSON.stringify(
          {
            ok: true,
            status: 'PASS',
            platform: 'desktop',
            scope: 'full-accept',
            command: 'node scripts/full-accept-robot.mjs --platform desktop',
            runtimeEvidence: { pid: 12345, windowTitle: 'MultiEnd App', realSubprocessesExecuted: 2 },
            telemetry: { totalBackendReqs: 10, resolvedCount: 10, unresolvedCount: 0 },
            cases: [{ name: 'desktop-open', status: 'PASS', filledRatio: 0.95, leftBlankRatio: 0.05 }],
          },
          null,
          2,
        ),
        'utf8',
      );
      writeFileSync(
        desktopReceiptPath,
        JSON.stringify(
          {
            schema: 4,
            ok: true,
            scope: 'full-accept',
            platform: 'full-accept-desktop',
            coveredPlatforms: ['desktop'],
            command: 'node scripts/full-accept-robot.mjs --platform desktop',
            exitCode: 0,
            verifiedAtMs: Date.now(),
            manifestSha256: verify.manifestSha256,
            qaReportPaths: ['.audit/qa-desktop-real.json'],
            qaAudit: { ok: true, violationCount: 0 },
          },
          null,
          2,
        ),
        'utf8',
      );
      const missingWebSymmetry = evaluateTaskDelivery({ projectDir: proj, taskId });
      assert.equal(missingWebSymmetry.ok, false);
      assert.equal(missingWebSymmetry.code, 'DELIVERY_MISSING_OR_INVALID_FULL_ACCEPT_RECEIPT');

      const realWebQa = join(proj, '.audit', 'qa-web-real.json');
      writeFileSync(
        realWebQa,
        JSON.stringify(
          {
            ok: true,
            status: 'PASS',
            platform: 'web',
            scope: 'full-accept',
            command: 'pnpm exec playwright test',
            runtimeEvidence: { baseUrl: 'http://127.0.0.1:4173', httpChecks: 5, sandboxVerified: true },
            telemetry: { totalBackendReqs: 12, resolvedCount: 12, unresolvedCount: 0 },
            cases: [{ name: 'web-render', status: 'PASS', filledRatio: 0.96, leftBlankRatio: 0.04 }],
          },
          null,
          2,
        ),
        'utf8',
      );
      writeFileSync(
        join(proj, '.audit', 'runtime-verify-full-accept-web.json'),
        JSON.stringify(
          {
            schema: 4,
            ok: true,
            scope: 'full-accept',
            platform: 'full-accept-web',
            coveredPlatforms: ['web'],
            command: 'pnpm exec playwright test',
            exitCode: 0,
            verifiedAtMs: Date.now(),
            manifestSha256: verify.manifestSha256,
            qaReportPaths: ['.audit/qa-web-real.json'],
            qaAudit: { ok: true, violationCount: 0 },
          },
          null,
          2,
        ),
        'utf8',
      );
      const multiEndPass = evaluateTaskDelivery({ projectDir: proj, taskId });
      assert.equal(multiEndPass.ok, true, JSON.stringify(multiEndPass));
      assert.equal(multiEndPass.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('v1.7.0 Red-Team 7: cross-platform Windows npm shim execution succeeds without ENOENT/EINVAL and surfaces SPAWN_ERROR_ENOENT loudly', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-afg3-win-npm-'));
    try {
      const proj = createPassingProject(sb, 'npm-win-app');
      writeFileSync(
        join(proj, 'package.json'),
        JSON.stringify(
          {
            name: 'npm-win-app',
            type: 'module',
            scripts: {
              test: 'node --test tests/clean.test.mjs',
              echoArgs: 'node -e "console.log(JSON.stringify(process.argv.slice(1)))"',
            },
          },
          null,
          2,
        ) + '\n',
        'utf8',
      );

      const npmVer = spawnCommandCrossPlatform('npm', ['--version'], { cwd: proj });
      assert.equal(npmVer.status, 0, npmVer.stderr);
      assert.match((npmVer.stdout || '').trim(), /^\d+\.\d+\.\d+/);

      const metaRun = spawnCommandCrossPlatform('npm', ['run', '--silent', 'echoArgs', '--', 'hello world', 'a&echo INJECTED', '%OS%'], {
        cwd: proj,
      });
      assert.equal(metaRun.status, 0, metaRun.stderr);
      assert.equal(metaRun.stdout.includes('INJECTED\n'), false, metaRun.stdout);
      const parsedArgv = JSON.parse((metaRun.stdout || '').trim());
      assert.deepEqual(parsedArgv, ['hello world', 'a&echo INJECTED', '%OS%']);

      const taskId = 'afg3-npm-test-01';
      generateOnePageContract({
        projectDir: proj,
        taskId,
        plainRequest: '修复 cleanItems 过滤空白项并去重',
      });

      const verifyRes = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId,
        verifyCmd: 'npm',
        verifyArgs: ['test'],
      });
      assert.equal(verifyRes.ok, true, JSON.stringify(verifyRes));
      assert.equal(existsSync(verifyRes.verifyResultPath), true);

      const cliNpmVerify = runEngineCli([
        'freeze-and-verify',
        '--project',
        proj,
        '--task-id',
        taskId,
        '--cmd',
        'npm',
        '--arg',
        'test',
      ]);
      assert.equal(cliNpmVerify.status, 0, cliNpmVerify.stdout + cliNpmVerify.stderr);
      assert.equal(cliNpmVerify.json.ok, true);

      const badTaskId = 'afg3-enoent-01';
      generateOnePageContract({
        projectDir: proj,
        taskId: badTaskId,
        plainRequest: '修复 cleanItems 过滤空白项并去重',
      });
      const badRes = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: badTaskId,
        verifyCmd: 'definitely-nonexistent-cmd-xyz',
        verifyArgs: ['--version'],
      });
      assert.equal(badRes.ok, false);
      assert.equal(badRes.spawnErrorCode, 'SPAWN_ERROR_ENOENT', JSON.stringify(badRes));
      assert.match(badRes.stderr || '', /SPAWN_ERROR:ENOENT/);
      assert.match(badRes.reason || '', /SPAWN_ERROR_ENOENT/);
      assert.ok(badRes.firstFailurePreservedAt && existsSync(badRes.firstFailurePreservedAt));
      const ff = JSON.parse(readFileSync(badRes.firstFailurePreservedAt, 'utf8'));
      assert.match(ff.stderr || '', /SPAWN_ERROR:ENOENT/);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });
});
