import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { deflateSync } from 'node:zlib';
import {
  auditOrBootstrapVerifySkill,
  auditQaReport,
  classifyAcceptanceCommand,
  classifyQaReportSurface,
  CLI_SKIP_FILTER_RE,
  detectProjectGuiCapabilities,
  detectReportGuiSignals,
  detectTextCorruption,
  discoverProjectQaReports,
  evaluateTaskDelivery,
  freezeAndVerifyCandidate,
  generateOnePageContract,
  inspectImageFileSync,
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

function makeCrc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function makePngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(makeCrc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function writeTestPng(filePath, { width = 240, height = 240, mode = 'gradient', truncateIend = false } = {}) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const stride = width * 4;
  const raw = Buffer.alloc(height * (1 + stride));
  for (let y = 0; y < height; y++) {
    const rowOff = y * (1 + stride);
    raw[rowOff] = 0;
    for (let x = 0; x < width; x++) {
      const p = rowOff + 1 + x * 4;
      if (mode === 'black') {
        raw[p] = 0;
        raw[p + 1] = 0;
        raw[p + 2] = 0;
        raw[p + 3] = 255;
      } else if (mode === 'white') {
        raw[p] = 255;
        raw[p + 1] = 255;
        raw[p + 2] = 255;
        raw[p + 3] = 255;
      } else if (mode === 'transparent') {
        raw[p] = 0;
        raw[p + 1] = 0;
        raw[p + 2] = 0;
        raw[p + 3] = 0;
      } else {
        raw[p] = (x * 3 + y) & 0xff;
        raw[p + 1] = (y * 5 + (x >> 1)) & 0xff;
        raw[p + 2] = ((x ^ y) * 7) & 0xff;
        raw[p + 3] = 255;
      }
    }
  }
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const chunks = [sig, makePngChunk('IHDR', ihdr), makePngChunk('IDAT', deflateSync(raw))];
  if (!truncateIend) chunks.push(makePngChunk('IEND', Buffer.alloc(0)));
  writeFileSync(filePath, Buffer.concat(chunks));
  return filePath;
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
    const rUnderfill = auditQaReport({ reports: [earlyUnderfill], options: { profiles: ['chart-kline'] } });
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
    const rStep3Under = auditQaReport({ reports: [step3UnderfillBoundary], options: { profiles: ['chart-kline'] } });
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
    const rLeftBlank = auditQaReport({ reports: [leftBlankViolation], options: { profiles: ['chart-kline'] } });
    assert.equal(rLeftBlank.ok, false);
    assert.ok(rLeftBlank.violations.some((v) => v.code === 'VIEWPORT_OR_COVERAGE_UNDERFILLED' && v.subcode === 'LEFT_BLANK_RATIO_EXCEEDED'));

    const lowFillViolation = {
      ok: true,
      steps: [{ name: 'chart_viewport_load', ok: true, filledRatio: 0.62, leftBlankRatio: 0.05 }],
    };
    const rLowFill = auditQaReport({ reports: [lowFillViolation], options: { profiles: ['chart-kline'] } });
    assert.equal(rLowFill.ok, false);
    assert.ok(rLowFill.violations.some((v) => v.code === 'VIEWPORT_OR_COVERAGE_UNDERFILLED' && v.subcode === 'FILLED_RATIO_BELOW_MIN'));

    const prematureAtStart = {
      ok: true,
      steps: [{ name: 'series_a_initial', ok: true, atStart: true, prematureAtStart: true, filledRatio: 0.50 }],
    };
    const rPremature = auditQaReport({ reports: [prematureAtStart], options: { profiles: ['chart-kline'] } });
    assert.equal(rPremature.ok, false);
    assert.ok(rPremature.violations.some((v) => v.code === 'VIEWPORT_OR_COVERAGE_UNDERFILLED' && v.subcode === 'PREMATURE_AT_START'));

    const sbVp = mkdtempSync(join(tmpdir(), 'studio-afg2-vp-'));
    try {
      const vpShot = writeTestPng(join(sbVp, 'vp-ok.png'));

      const legalShortHistory = {
        ok: true,
        contentIntegrity: { checkedCount: 4, garbledCount: 0 },
        steps: [
          {
            name: 'series_a_short_listing',
            ok: true,
            atStart: true,
            expectedShortHistory: true,
            filledRatio: 0.45,
            leftBlankRatio: 0.55,
            screenshot: vpShot,
          },
        ],
      };
      const rLegalShort = auditQaReport({ reports: [legalShortHistory] });
      assert.equal(rLegalShort.ok, true, JSON.stringify(rLegalShort.violations));

      const healthyViewport = {
        ok: true,
        contentIntegrity: { checkedCount: 4, garbledCount: 0 },
        steps: [
          {
            name: 'chart_viewport_filled',
            ok: true,
            filledRatio: 0.96,
            leftBlankRatio: 0.04,
            maskDelta: 0,
            maskVisible: false,
            allowColdMask: false,
            screenshot: vpShot,
          },
        ],
      };
      const rHealthyVp = auditQaReport({ reports: [healthyViewport] });
      assert.equal(rHealthyVp.ok, true, JSON.stringify(rHealthyVp.violations));
    } finally {
      rmSync(sbVp, { recursive: true, force: true });
    }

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
      const cliShot = writeTestPng(join(sb, 'cli-vp.png'));
      const rp = join(sb, 'qa-vp.json');
      writeFileSync(
        rp,
        JSON.stringify({
          ok: true,
          contentIntegrity: { checkedCount: 3, garbledCount: 0 },
          steps: [{ name: 'vp', ok: true, leftBlankRatio: 0.12, filledRatio: 0.88, screenshot: cliShot }],
        }),
        'utf8',
      );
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
    const rTaut = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'tautology.mjs', code: tautologyScript }], profiles: ['chart-kline'] });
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
    const rShallow = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'shallow-chart.mjs', code: shallowViewportScript }], profiles: ['chart-kline'] });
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
    const sb = mkdtempSync(join(tmpdir(), 'studio-afg3-good-robot-'));
    try {
      const desktopShot = writeTestPng(join(sb, 'desktop-ok.png'));
      const androidShot = writeTestPng(join(sb, 'android-ok.png'));

      const healthyDesktopRobotReport = {
        ok: true,
        status: 'PASS',
        platform: 'desktop',
        scope: 'full-accept',
        command: 'node scripts/full-accept-robot.mjs --platform desktop',
        contentIntegrity: { checkedCount: 8, garbledCount: 0, samples: ['桌面主界面', '候选词条'] },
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
          { name: 'launch-desktop-window', status: 'PASS', durationMs: 410, screenshot: desktopShot },
          { name: 'commit-candidate-text', status: 'PASS', durationMs: 185, filledRatio: 0.96, leftBlankRatio: 0.04, screenshot: desktopShot },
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
        renderedTextSamples: ['输入法已就绪', '中文拼音模式'],
        cases: [
          { name: 'cold-start-ime-service', status: 'PASS', durationMs: 620, screenshot: androidShot },
          { name: 'switch-input-mode-and-commit', status: 'PASS', durationMs: 280, screenshot: androidShot },
        ],
      };

      const rDesktop = auditQaReport({ reports: [healthyDesktopRobotReport] });
      assert.equal(rDesktop.ok, true, JSON.stringify(rDesktop.violations));
      assert.equal(rDesktop.violationCount, 0);
      assert.equal(rDesktop.visualSummary.validScreenshots, 1);

      const rAndroid = auditQaReport({ reports: [healthyAndroidRobotReport] });
      assert.equal(rAndroid.ok, true, JSON.stringify(rAndroid.violations));
      assert.equal(rAndroid.violationCount, 0);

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

      writeTestPng(join(proj, '.audit', 'desktop-robot-pass.png'));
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
            contentIntegrity: { checkedCount: 5, garbledCount: 0 },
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
              { name: 'desktop-window-launch', status: 'PASS', durationMs: 320, screenshot: '.audit/desktop-robot-pass.png' },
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

      writeTestPng(join(proj, '.audit', 'android-robot-pass.png'));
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
            contentIntegrity: { checkedCount: 4, garbledCount: 0 },
            runtimeEvidence: {
              adbDevice: 'emulator-5554',
              realDeviceVerified: true,
              actionsExecuted: 6,
            },
            adbSerial: 'emulator-5554',
            gfxinfo: { totalFrames: 240, jankyFrames: 2 },
            cases: [
              { name: 'android-launch-activity', status: 'PASS', durationMs: 520, screenshot: '.audit/android-robot-pass.png' },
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

      writeTestPng(join(proj, '.audit', 'multi-desktop-pass.png'));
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
            contentIntegrity: { checkedCount: 4, garbledCount: 0 },
            runtimeEvidence: { pid: 12345, windowTitle: 'MultiEnd App', realSubprocessesExecuted: 2 },
            telemetry: { totalBackendReqs: 10, resolvedCount: 10, unresolvedCount: 0 },
            cases: [{ name: 'desktop-open', status: 'PASS', filledRatio: 0.95, leftBlankRatio: 0.05, screenshot: '.audit/multi-desktop-pass.png' }],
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

      writeTestPng(join(proj, '.audit', 'multi-web-pass.png'));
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
            contentIntegrity: { checkedCount: 4, garbledCount: 0 },
            runtimeEvidence: { baseUrl: 'http://127.0.0.1:4173', httpChecks: 5, sandboxVerified: true },
            telemetry: { totalBackendReqs: 12, resolvedCount: 12, unresolvedCount: 0 },
            cases: [{ name: 'web-render', status: 'PASS', filledRatio: 0.96, leftBlankRatio: 0.04, screenshot: '.audit/multi-web-pass.png' }],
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

  it('Anti-Fake-Green 4.0 (Incident Replay): blocks 58-step shot:null blind run + GBK mojibake 榛勯噾 + self-exemption backdoors', () => {
    const blind58Report = {
      ok: true,
      status: 'PASS',
      exe: 'C:/App/market-viewer.exe',
      title: '榛勯噾 分时行情',
      steps: Array.from({ length: 58 }, (_, i) => ({
        name: `step-${i + 1}`,
        ok: true,
        shot: null,
      })),
    };
    assert.ok(detectReportGuiSignals(blind58Report).includes('shotKey:shot'));
    const r58 = auditQaReport({ reports: [blind58Report] });
    assert.equal(r58.ok, false);
    assert.equal(r58.surfaceSummary.guiReportCount, 1);
    assert.ok(r58.violations.some((v) => v.code === 'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE' && v.subcode === 'NO_PASSING_SCREENSHOT_FOUND'));
    assert.ok(r58.violations.some((v) => v.code === 'GUI_CONTENT_INTEGRITY_UNAUDITED'));
    const mojibakeV = r58.violations.find((v) => v.code === 'RENDERED_TEXT_GARBLED_OR_CORRUPTED' && v.subcode === 'MOJIBAKE_UTF8_AS_GBK');
    assert.ok(mojibakeV, JSON.stringify(r58.violations));
    assert.equal(mojibakeV.evidence.recoveredPreview, '黄金');

    const selfExempt = {
      ok: true,
      platform: 'desktop',
      allowHeadlessCi: true,
      skipVisualCheck: true,
      ignoreGarbled: true,
      headless: true,
      windowVisible: false,
      steps: [{ name: 'blind', ok: true, shot: null }],
    };
    const rSelf = auditQaReport({ reports: [selfExempt] });
    assert.equal(rSelf.ok, false);
    assert.ok(rSelf.violations.some((v) => v.code === 'EXEMPTION_BACKDOOR_USED'));
    assert.ok(rSelf.violations.some((v) => v.code === 'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE' && v.subcode === 'HEADLESS_OR_HIDDEN_WINDOW_FORBIDDEN'));

    const sb = mkdtempSync(join(tmpdir(), 'studio-afg4-headless-'));
    try {
      const shot = writeTestPng(join(sb, 'ci-shot.png'));
      const headlessReport = {
        ok: true,
        platform: 'web',
        headless: true,
        runtimeEvidence: { baseUrl: 'http://127.0.0.1:5173', httpChecks: 2 },
        contentIntegrity: { checkedCount: 3, garbledCount: 0 },
        steps: [{ name: 'web-load', ok: true, screenshot: shot }],
      };
      const rNoFlag = auditQaReport({ reports: [headlessReport] });
      assert.equal(rNoFlag.ok, false);
      assert.ok(rNoFlag.violations.some((v) => v.subcode === 'HEADLESS_OR_HIDDEN_WINDOW_FORBIDDEN'));
      const rWithFlag = auditQaReport({ reports: [headlessReport], options: { allowHeadlessCi: true } });
      assert.equal(rWithFlag.ok, true, JSON.stringify(rWithFlag.violations));
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('Anti-Fake-Green 4.0 (Image & Pixel Verification): passes healthy multi-color PNG and blocks blank/black/transparent/tiny/corrupt/missing images', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-afg4-img-'));
    try {
      const okPng = writeTestPng(join(sb, 'ok.png'), { width: 240, height: 240, mode: 'gradient' });
      const blackPng = writeTestPng(join(sb, 'black.png'), { width: 240, height: 240, mode: 'black' });
      const whitePng = writeTestPng(join(sb, 'white.png'), { width: 240, height: 240, mode: 'white' });
      const transpPng = writeTestPng(join(sb, 'transparent.png'), { width: 240, height: 240, mode: 'transparent' });
      const tinyPng = writeTestPng(join(sb, 'tiny.png'), { width: 64, height: 64, mode: 'gradient' });
      const truncPng = writeTestPng(join(sb, 'trunc.png'), { width: 240, height: 240, mode: 'gradient', truncateIend: true });
      const fakePng = join(sb, 'fake.png');
      writeFileSync(fakePng, 'not a real png file '.repeat(100), 'utf8');

      const okRes = inspectImageFileSync(okPng, { baseDir: sb });
      assert.equal(okRes.ok, true, JSON.stringify(okRes));
      assert.equal(okRes.format, 'png');
      assert.equal(okRes.width, 240);
      assert.ok(okRes.pixelStats.uniqueColorBuckets > 10);
      assert.ok(okRes.pixelStats.lumaStdDev > 10);

      assert.equal(inspectImageFileSync(blackPng, { baseDir: sb }).code, 'DEGENERATE_SOLID_OR_BLANK_IMAGE');
      assert.equal(inspectImageFileSync(whitePng, { baseDir: sb }).code, 'DEGENERATE_SOLID_OR_BLANK_IMAGE');
      assert.equal(inspectImageFileSync(transpPng, { baseDir: sb }).code, 'DEGENERATE_FULLY_TRANSPARENT');
      assert.equal(inspectImageFileSync(tinyPng, { baseDir: sb }).code, 'RESOLUTION_TOO_SMALL');
      assert.equal(inspectImageFileSync(truncPng, { baseDir: sb }).code, 'TRUNCATED_OR_CORRUPT_IMAGE');
      assert.equal(inspectImageFileSync(fakePng, { baseDir: sb }).code, 'INVALID_IMAGE_HEADER');
      assert.equal(inspectImageFileSync(join(sb, 'missing.png'), { baseDir: sb }).code, 'FILE_MISSING');

      const rBlack = auditQaReport({
        reports: [{ ok: true, platform: 'desktop', contentIntegrity: { checkedCount: 2, garbledCount: 0 }, steps: [{ name: 's1', ok: true, screenshot: blackPng }] }],
      });
      assert.equal(rBlack.ok, false);
      assert.ok(rBlack.violations.some((v) => v.code === 'SCREENSHOT_DEGENERATE_BLANK_OR_SOLID'));

      const rTiny = auditQaReport({
        reports: [{ ok: true, platform: 'desktop', contentIntegrity: { checkedCount: 2, garbledCount: 0 }, steps: [{ name: 's1', ok: true, screenshot: tinyPng }] }],
      });
      assert.equal(rTiny.ok, false);
      assert.ok(rTiny.violations.some((v) => v.code === 'SCREENSHOT_RESOLUTION_TOO_SMALL'));

      const rFailStepOnlyShot = auditQaReport({
        reports: [
          {
            ok: true,
            platform: 'desktop',
            contentIntegrity: { checkedCount: 2, garbledCount: 0 },
            steps: [
              { name: 'pass-step-no-shot', ok: true, shot: null },
              { name: 'fail-step-has-shot', ok: false, status: 'FAIL', shot: okPng },
            ],
          },
        ],
      });
      assert.equal(rFailStepOnlyShot.ok, false);
      assert.ok(rFailStepOnlyShot.violations.some((v) => v.code === 'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE' && v.subcode === 'NO_PASSING_SCREENSHOT_FOUND'));

      const rOk = auditQaReport({
        reports: [
          {
            ok: true,
            platform: 'desktop',
            runtimeEvidence: { windowTitle: 'Demo App', pid: 4001 },
            contentIntegrity: { checkedCount: 2, garbledCount: 0 },
            steps: [{ name: 's1', ok: true, screenshot: okPng }],
          },
        ],
      });
      assert.equal(rOk.ok, true, JSON.stringify(rOk.violations));
      assert.equal(rOk.visualInspectionSummary.required, true);
      assert.equal(rOk.visualInspectionSummary.inspectPaths.length, 1);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('Anti-Fake-Green 4.0 (Text Corruption & Mojibake): catches L1-L4 corruption with 0 false positives on normal Chinese/Latin text', () => {
    assert.ok(detectTextCorruption('价格 \uFFFD 元').findings.some((f) => f.code === 'UNICODE_REPLACEMENT_CHAR'));
    assert.ok(detectTextCorruption('bad\u0007bell').findings.some((f) => f.code === 'CONTROL_CHAR_CORRUPTION'));
    assert.ok(detectTextCorruption('hello\uD800world').findings.some((f) => f.code === 'CONTROL_CHAR_CORRUPTION'));
    assert.ok(detectTextCorruption('输出锟斤拷异常').findings.some((f) => f.code === 'MOJIBAKE_CLASSIC_SIGNATURE'));

    const utf8GoldAsLatin1 = Buffer.from('黄金', 'utf8').toString('latin1');
    const rLatin1 = detectTextCorruption(utf8GoldAsLatin1);
    assert.equal(rLatin1.ok, false);
    assert.equal(rLatin1.findings[0].code, 'MOJIBAKE_UTF8_AS_LATIN1');
    assert.equal(rLatin1.findings[0].recoveredPreview, '黄金');

    assert.equal(detectTextCorruption('café naïve über résumé').ok, true);

    for (const [garbled, expected] of [
      ['榛勯噾', '黄金'],
      ['鐧介摱', '白银'],
      ['鍒嗘椂', '分时'],
      ['品种榛勯噾走势', '黄金'],
    ]) {
      const rGbk = detectTextCorruption(garbled);
      assert.equal(rGbk.ok, false, `expected mojibake for ${garbled}`);
      const f = rGbk.findings.find((x) => x.code === 'MOJIBAKE_UTF8_AS_GBK');
      assert.ok(f, JSON.stringify(rGbk.findings));
      assert.equal(f.recoveredPreview, expected);
    }

    const normalChineseSamples = [
      '黄金白银原油期货分时图日线周期走势稳定流畅加载完成',
      '全自动验收机器人已通过桌面端与网页端真机验证，零报错零卡顿',
      '用户自选列表、画线模板、多图分屏与技术指标参数保存成功',
      '猛人大师研发工坊 v1.8.0 确定性治理引擎运行正常',
    ];
    for (const sample of normalChineseSamples) {
      const res = detectTextCorruption(sample, { isUiTextField: true });
      assert.equal(res.ok, true, `false positive on "${sample}": ${JSON.stringify(res.findings)}`);
    }

    assert.equal(detectTextCorruption('NaN', { isUiTextField: true }).ok, false);
    assert.equal(detectTextCorruption('undefined', { isUiTextField: true }).ok, false);
    assert.equal(detectTextCorruption('[object Object]', { isUiTextField: true }).ok, false);
    assert.equal(detectTextCorruption('null', { isUiTextField: true }).ok, false);
    assert.equal(detectTextCorruption('handles undefined safely', { isUiTextField: false }).ok, true);

    const negSubtreeOk = auditQaReport({
      reports: [
        {
          ok: true,
          platform: 'cli',
          cases: [{ name: 'mojibake-detector-test', ok: true, isNegativeTest: true, sample: '榛勯噾' }],
        },
      ],
    });
    assert.equal(negSubtreeOk.ok, true, JSON.stringify(negSubtreeOk.violations));
  });

  it('Anti-Fake-Green 4.0 (Surface Routing & Zero False Positives): accurately classifies CLI/Server vs GUI projects and blocks downgrade attempts', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-afg4-surface-'));
    try {
      const cliProj = join(sb, 'cli-only');
      mkdirSync(join(cliProj, 'docs'), { recursive: true });
      mkdirSync(join(cliProj, '.agents'), { recursive: true });
      writeFileSync(join(cliProj, 'docs', 'index.html'), '<html><body>Manual</body></html>\n', 'utf8');
      writeFileSync(join(cliProj, 'ConsoleApp.csproj'), '<Project><PropertyGroup><OutputType>Exe</OutputType></PropertyGroup></Project>\n', 'utf8');
      writeFileSync(join(cliProj, 'package.json'), '{"name":"cli-only","dependencies":{}}\n', 'utf8');
      writeFileSync(
        join(cliProj, '.agents', 'studio-project.json'),
        JSON.stringify({ platforms: ['Windows'], techStack: ['Node.js / JavaScript'] }),
        'utf8',
      );
      const cliCap = detectProjectGuiCapabilities(cliProj);
      assert.equal(cliCap.isGui, false, JSON.stringify(cliCap));
      const cliSurf = classifyQaReportSurface({ doc: { ok: true, steps: [{ name: 'cli-run', ok: true }] }, projectDir: cliProj });
      assert.equal(cliSurf.isGui, false);
      assert.equal(cliSurf.surface, 'cli');

      const wpfProj = join(sb, 'wpf-app');
      mkdirSync(wpfProj, { recursive: true });
      writeFileSync(join(wpfProj, 'Desktop.csproj'), '<Project><PropertyGroup><UseWPF>true</UseWPF></PropertyGroup></Project>\n', 'utf8');
      const wpfCap = detectProjectGuiCapabilities(wpfProj);
      assert.equal(wpfCap.isGui, true);
      assert.deepEqual(wpfCap.guiPlatforms, ['desktop']);

      const downgradeSurf = classifyQaReportSurface({ doc: { ok: true, platform: 'cli' }, projectDir: wpfProj });
      assert.equal(downgradeSurf.isGui, true);
      assert.equal(downgradeSurf.downgradeAttempt, true);

      const serverClean = auditQaReport({
        reports: [{ ok: true, platform: 'server', runtimeEvidence: { httpChecks: 4 }, steps: [{ name: 'healthz', ok: true }] }],
        projectDir: wpfProj,
      });
      assert.equal(serverClean.ok, true, JSON.stringify(serverClean.violations));
      assert.equal(serverClean.surfaceSummary.serverReportCount, 1);

      const serverWithGuiDowngrade = auditQaReport({
        reports: [{ ok: true, platform: 'server', windowTitle: 'Disguised Window', steps: [{ name: 's1', ok: true }] }],
      });
      assert.equal(serverWithGuiDowngrade.ok, false);
      assert.ok(serverWithGuiDowngrade.violations.some((v) => v.subcode === 'GUI_PLATFORM_DISGUISED_AS_CLI'));
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('Anti-Fake-Green 4.0 (Static Script Scanner): catches GUI headless launch, fail-only screenshot, missing content audit, with 0 false positives on CLI scripts', () => {
    const cliRobotScript = [
      'import assert from "node:assert/strict";',
      'import { spawnSync } from "node:child_process";',
      'for (let i = 0; i < 45; i++) {',
      '  const res = spawnSync(process.execPath, ["-v"], { encoding: "utf8", windowsHide: true });',
      '  assert.equal(res.status, 0);',
      '}',
    ].join('\n');
    const rCli = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'cli-robot.mjs', code: cliRobotScript }] });
    assert.equal(rCli.ok, true, JSON.stringify(rCli.violations));

    const blindGuiScript = [
      'import { chromium } from "playwright";',
      'const browser = await chromium.launch({ headless: true });',
      'const page = await browser.newPage();',
      'await page.goto("http://127.0.0.1:5173");',
      'const ok = true;',
      'const shot = ok ? null : await page.screenshot({ path: "fail.png" });',
      'if (!ok) { await page.screenshot({ path: "fail2.png" }); }',
      ...Array.from({ length: 40 }, (_, i) => `const step${i} = await page.locator("#btn-${i}").isVisible();`),
    ].join('\n');
    const rBlindGui = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'blind-gui.mjs', code: blindGuiScript }] });
    assert.equal(rBlindGui.ok, false);
    assert.ok(rBlindGui.violations.some((v) => v.code === 'GUI_BLIND_HEADLESS_OR_HIDDEN_LAUNCH'));
    assert.ok(rBlindGui.violations.some((v) => v.code === 'FAIL_ONLY_SCREENSHOT_BLIND_PASS'));
    assert.ok(rBlindGui.violations.some((v) => v.code === 'GUI_SCRIPT_MISSING_CONTENT_INTEGRITY_CHECK'));

    const healthyGuiScript = [
      'import assert from "node:assert/strict";',
      'import { chromium } from "playwright";',
      'const browser = await chromium.launch({ headless: false });',
      'const page = await browser.newPage();',
      'await page.goto("http://127.0.0.1:5173");',
      'await page.screenshot({ path: ".audit/pass-home.png" });',
      'const visibleText = await page.locator("body").innerText();',
      'assert.equal(visibleText.includes("\\uFFFD"), false);',
      ...Array.from({ length: 36 }, (_, i) => `const check${i} = visibleText.length > ${i};`),
    ].join('\n');
    const rHealthyGui = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'healthy-gui.mjs', code: healthyGuiScript }] });
    assert.equal(rHealthyGui.ok, true, JSON.stringify(rHealthyGui.violations));
  });

  it('Anti-Fake-Green 4.0 Hardening (MUST KILL #2~#7): blocks negative-flag bypass, 0x80 GBK mojibake, corrupt/16-bit/escaped images, and fixes CDP/ADB/spawn scanner precision', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-afg4-mk-'));
    try {
      const gbkSelfSelect = new TextDecoder('gbk').decode(Buffer.from('自选股', 'utf8'));
      const gbkRes = detectTextCorruption(gbkSelfSelect, { isUiTextField: true });
      assert.equal(gbkRes.ok, false);
      assert.equal(gbkRes.findings.find((f) => f.code === 'MOJIBAKE_UTF8_AS_GBK')?.recoveredPreview, '自选股');

      const longText = '黄金白银原油期货自选股分时图日线周期行情稳定流畅全功能验收零异常零卡顿'.repeat(38);
      const t0 = performance.now();
      const perfRes = detectTextCorruption(longText, { isUiTextField: true });
      const elapsed = performance.now() - t0;
      assert.equal(perfRes.ok, true, JSON.stringify(perfRes.findings));
      assert.ok(elapsed < 150, `slow mojibake scan: ${elapsed.toFixed(2)}ms`);

      const outsideDir = join(sb, 'outside');
      const proj = join(sb, 'ws', 'proj');
      mkdirSync(outsideDir, { recursive: true });
      mkdirSync(proj, { recursive: true });
      const validShot = writeTestPng(join(proj, 'valid.png'));
      writeTestPng(join(outsideDir, 'outside.png'));
      symlinkSync(outsideDir, join(proj, 'extlink'), process.platform === 'win32' ? 'junction' : 'dir');

      const negContentRes = auditQaReport({
        projectDir: proj,
        reports: [
          {
            ok: true,
            platform: 'desktop',
            runtimeEvidence: { windowVisible: true },
            screenshots: [validShot],
            contentIntegrity: { isNegativeTest: true, checkedCount: 5, samples: ['榛勯噾'] },
          },
        ],
      });
      assert.equal(negContentRes.ok, false);
      assert.ok(negContentRes.violations.some((v) => v.code === 'RENDERED_TEXT_GARBLED_OR_CORRUPTED'));
      assert.ok(negContentRes.violations.some((v) => v.code === 'GUI_CONTENT_INTEGRITY_UNAUDITED'));

      const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
      const badIhdr = Buffer.alloc(13);
      badIhdr.writeUInt32BE(240, 0);
      badIhdr.writeUInt32BE(240, 4);
      badIhdr[8] = 8;
      badIhdr[9] = 99;
      const badColorPath = join(proj, 'bad-color.png');
      writeFileSync(badColorPath, Buffer.concat([sig, makePngChunk('IHDR', badIhdr), makePngChunk('IDAT', deflateSync(Buffer.alloc(512))), makePngChunk('IEND', Buffer.alloc(0))]));
      assert.equal(inspectImageFileSync(badColorPath, { baseDir: proj }).code, 'TRUNCATED_OR_CORRUPT_IMAGE');

      const ihdr16 = Buffer.alloc(13);
      ihdr16.writeUInt32BE(240, 0);
      ihdr16.writeUInt32BE(240, 4);
      ihdr16[8] = 16;
      ihdr16[9] = 2;
      const black16Path = join(proj, 'black-16.png');
      writeFileSync(black16Path, Buffer.concat([sig, makePngChunk('IHDR', ihdr16), makePngChunk('IDAT', deflateSync(Buffer.alloc(240 * (1 + 240 * 6)), { level: 1 })), makePngChunk('IEND', Buffer.alloc(0))]));
      assert.equal(inspectImageFileSync(black16Path, { baseDir: proj }).code, 'DEGENERATE_SOLID_OR_BLANK_IMAGE');

      const truncWebp = Buffer.alloc(1200);
      truncWebp.write('RIFF', 0, 'ascii');
      truncWebp.writeUInt32LE(99999, 4);
      truncWebp.write('WEBP', 8, 'ascii');
      truncWebp.write('VP8X', 12, 'ascii');
      const truncWebpPath = join(proj, 'trunc.webp');
      writeFileSync(truncWebpPath, truncWebp);
      assert.equal(inspectImageFileSync(truncWebpPath, { baseDir: proj }).code, 'TRUNCATED_OR_CORRUPT_IMAGE');

      assert.equal(inspectImageFileSync('../../outside/outside.png', { baseDir: proj }).code, 'SYMLINK_ESCAPE_FORBIDDEN');
      assert.equal(inspectImageFileSync('extlink/outside.png', { baseDir: proj }).code, 'SYMLINK_ESCAPE_FORBIDDEN');

      const cdpAndSpawnOk = [
        'spawn(appExe, ["--debug"]);',
        'spawnSync("git", ["status"], { windowsHide: true });',
        'const wsUrl = "http://127.0.0.1:9222/json";',
        'await client.send("Page.captureScreenshot", { format: "png" });',
        'const texts = await page.locator("body").allInnerTexts();',
        ...Array.from({ length: 38 }, (_, i) => `const k${i} = texts.length >= ${i};`),
      ].join('\n');
      const rCdpOk = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'cdp-ok.mjs', code: cdpAndSpawnOk }] });
      assert.equal(rCdpOk.ok, true, JSON.stringify(rCdpOk.violations));

      const nestedBw = 'const w = new BrowserWindow({ webPreferences: { nodeIntegration: false }, show: false });';
      const rNestedBw = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'bw.mjs', code: nestedBw }] });
      assert.equal(rNestedBw.ok, false);
      assert.ok(rNestedBw.violations.some((v) => v.subcode === 'BROWSER_WINDOW_SHOW_FALSE'));
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('Anti-Fake-Green 4.0 Redteam: catches helper-wrapped fail-only shot calls (single-line & block if) and bare DOM textContent without content integrity audit', () => {
    const buildCdpRobotFixture = ({ withPassShot = false, withContentAudit = false } = {}) =>
      [
        'class CdpClient {',
        '  async send(method, params) { return { data: "" }; }',
        '  async shot(filePath) {',
        '    const r = await this.send("Page.captureScreenshot", { format: "png" });',
        '    return filePath || r.data;',
        '  }',
        '}',
        'const wsUrl = "http://127.0.0.1:9222/json";',
        'const cdp = new CdpClient();',
        'async function clickTab(label) {',
        '  return document.querySelectorAll("button").find((b) => b.textContent === label);',
        '}',
        'let ok = true;',
        'let shot = null;',
        'if (!ok) {',
        '  shot = await cdp.shot("fail_matrix.png");',
        '}',
        'if (!ok) shot = await cdp.shot("fail_deeppan.png");',
        'if (!ok) shot = await cdp.shot("fail_stress.png");',
        'if (!ok) shot = await cdp.shot("fail_layout.png");',
        'if (!ok) shot = await cdp.shot("fail_replay_a.png");',
        'if (!ok) shot = await cdp.shot("fail_replay_b.png");',
        withPassShot ? 'const passShot = await cdp.shot("pass_home.png");' : 'const passShot = null;',
        withContentAudit
          ? 'const contentIntegrity = detectTextCorruption(await cdp.eval("document.body.innerText"));'
          : 'const rowBtn = clickTab("分类");',
        ...Array.from({ length: 24 }, (_, i) => `const metric_${i} = ${i} + 1;`),
      ].join('\n');

    const badRes = scanVerifyScriptsForFakeGreen({
      inlineSources: [{ source: 'cdp-helper-blind.mjs', code: buildCdpRobotFixture() }],
    });
    assert.equal(badRes.ok, false);
    assert.ok(
      badRes.violations.some(
        (v) => v.code === 'FAIL_ONLY_SCREENSHOT_BLIND_PASS' && v.subcode === 'SCREENSHOT_ONLY_ON_FAILURE_BRANCH',
      ),
      JSON.stringify(badRes.violations),
    );
    assert.ok(
      badRes.violations.some((v) => v.code === 'GUI_SCRIPT_MISSING_CONTENT_INTEGRITY_CHECK'),
      JSON.stringify(badRes.violations),
    );

    const goodRes = scanVerifyScriptsForFakeGreen({
      inlineSources: [
        { source: 'cdp-helper-healthy.mjs', code: buildCdpRobotFixture({ withPassShot: true, withContentAudit: true }) },
      ],
    });
    assert.equal(goodRes.ok, true, JSON.stringify(goodRes.violations));
  });
});
