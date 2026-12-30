import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createHmac } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { deflateSync } from 'node:zlib';

import {
  detectProjectGuiPlatformsLite,
  detectProjectRealPlatforms,
  evaluatePostToolGate,
  evaluateStopGate,
  inspectValidRuntimeProofOnDisk,
  loadGateState,
  resolveStudioEngineScriptPath,
  resolveWorkspaceStatePath,
  runVerifiedRuntimeCommand,
} from '../02-全局自动化配套层/tools/studio-delivery-gate-hook.mjs';
import {
  canonicalizePayload as _canonicalizeForTest,
  ensureSealKeyFile as _ensureSealKeyFile,
  resolveSealKeyPath as _resolveSealKeyPath,
  writeSignedVerifyPassFile as _writeSignedVerifyPassFile,
} from '../01-核心毕业插件/mengren-master-studio/skills/pstack-mode/core/receipt.mjs';
import { recordTrustedProtectedSnapshot as _recordTrustedProtectedSnapshot } from '../01-核心毕业插件/mengren-master-studio/skills/pstack-mode/core/audit-snapshot.mjs';

function signReceiptPayload(obj, rootDir = '') {
  let key = process.env.STUDIO_GATE_SEAL_KEY ? String(process.env.STUDIO_GATE_SEAL_KEY) : '';
  if (!key) {
    _ensureSealKeyFile();
    key = readFileSync(_resolveSealKeyPath(), 'utf8').trim();
    if (rootDir && process.env.STUDIO_SEAL_PER_PROJECT === '1') {
      key = createHash('sha256').update(`${key}|${resolve(rootDir)}`, 'utf8').digest('hex');
    }
  }
  const clone = { ...(obj && typeof obj === 'object' ? obj : {}) };
  delete clone.integritySig;
  return createHmac('sha256', key)
    .update(JSON.stringify(_canonicalizeForTest(clone)), 'utf8')
    .digest('hex');
}

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = resolve(THIS_DIR, '..');
const ENGINE_PATH = resolveStudioEngineScriptPath(KIT_ROOT);
assert.ok(ENGINE_PATH && existsSync(ENGINE_PATH), 'studio-engine.mjs must be resolvable dynamically');

const engine = await import(pathToFileURL(ENGINE_PATH).href);
const {
  auditQaReport,
  classifyQaReportSurface,
  detectProjectGuiCapabilities,
  detectReportGuiSignals,
  detectTextCorruption,
  inspectImageFileSync,
  scanVerifyScriptsForFakeGreen,
} = engine;

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let j = 0; j < 8; j++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const t = Buffer.from(type, 'ascii');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const body = Buffer.concat([t, data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body), 0);
  return Buffer.concat([len, body, crc]);
}

function buildPngBuffer(width, height, pixelFn) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  const raw = Buffer.alloc((width * 3 + 1) * height);
  for (let y = 0; y < height; y++) {
    const row = y * (width * 3 + 1);
    raw[row] = 0;
    for (let x = 0; x < width; x++) {
      const [r, g, b] = pixelFn(x, y, width, height);
      const p = row + 1 + x * 3;
      raw[p] = r & 255;
      raw[p + 1] = g & 255;
      raw[p + 2] = b & 255;
    }
  }
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    sig,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', deflateSync(raw, { level: 1 })),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

const PNG_1X1 = buildPngBuffer(1, 1, () => [120, 80, 40]);
const PNG_BLACK_640X480 = buildPngBuffer(640, 480, () => [0, 0, 0]);
const PNG_WHITE_640X480 = buildPngBuffer(640, 480, () => [255, 255, 255]);
const PNG_RICH_640X480 = buildPngBuffer(640, 480, (x, y) => {
  if (x % 40 < 2 || y % 30 < 2) return [245, 200, 40];
  const bx = Math.floor(x / 80);
  const by = Math.floor(y / 60);
  return [((bx * 47 + x * 3) ^ (y >> 1)) & 255, ((by * 59 + y * 5) ^ (x >> 2)) & 255, (((bx + by) * 31 + x + y) ^ 0x3c) & 255];
});
const PNG_RICH_SHA256 = createHash('sha256').update(PNG_RICH_640X480).digest('hex');

function sha256Buf(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function withStateDir(stateDir, fn) {
  const prevState = process.env.STUDIO_GATE_STATE_DIR;
  const prevLog = process.env.STUDIO_HOOK_DISABLE_LOG;
  process.env.STUDIO_GATE_STATE_DIR = stateDir;
  process.env.STUDIO_HOOK_DISABLE_LOG = '1';
  try {
    return fn();
  } finally {
    if (prevState === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
    else process.env.STUDIO_GATE_STATE_DIR = prevState;
    if (prevLog === undefined) delete process.env.STUDIO_HOOK_DISABLE_LOG;
    else process.env.STUDIO_HOOK_DISABLE_LOG = prevLog;
  }
}

function initGitRepo(dir) {
  execFileSync('git', ['init', '-q'], { cwd: dir, windowsHide: true });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, windowsHide: true });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir, windowsHide: true });
  execFileSync('git', ['add', '-A'], { cwd: dir, windowsHide: true });
  execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir, windowsHide: true });
}

function writeEngineGreenDocs(proj, taskId = 'task-v4-green') {
  const auditDir = join(proj, '.audit');
  mkdirSync(auditDir, { recursive: true });
  writeFileSync(
    join(auditDir, `contract-${taskId}.json`),
    JSON.stringify({ taskId, revision: 1, status: 'OPEN', requirements: ['r1'] }, null, 2),
    'utf8',
  );
  _writeSignedVerifyPassFile(
    join(auditDir, `verify-pass-${taskId}.json`),
    { ok: true, taskId, manifestSha256: 'abc123' },
    proj,
  );
  writeFileSync(
    join(auditDir, `verify-latest-${taskId}.json`),
    JSON.stringify({ ok: true, taskId, manifestSha256: 'abc123' }, null, 2),
    'utf8',
  );
  writeFileSync(
    join(auditDir, `delivery-qualified-${taskId}.json`),
    JSON.stringify({ ok: true, taskId, contractRevision: 1, manifestSha256: 'abc123' }, null, 2),
    'utf8',
  );
  _recordTrustedProtectedSnapshot(proj);
}

function setupTauriSandbox(proj) {
  mkdirSync(join(proj, 'src-tauri', 'src'), { recursive: true });
  mkdirSync(join(proj, 'scripts'), { recursive: true });
  mkdirSync(join(proj, '.agents', 'skills', 'verify-app'), { recursive: true });
  mkdirSync(join(proj, '.audit', 'evidence'), { recursive: true });
  writeFileSync(join(proj, 'src-tauri', 'tauri.conf.json'), '{"productName":"quote-desk"}\n', 'utf8');
  writeFileSync(join(proj, 'src-tauri', 'src', 'main.rs'), 'fn main() {}\n', 'utf8');
  writeFileSync(
    join(proj, 'package.json'),
    JSON.stringify({ name: 'quote-desk', scripts: { 'verify:accept': 'node scripts/e2e-robot.mjs' } }, null, 2) + '\n',
    'utf8',
  );
  writeFileSync(
    join(proj, '.agents', 'studio-project.json'),
    JSON.stringify(
      {
        schema: 1,
        projectName: 'quote-desk',
        techStack: ['Tauri 2 (Rust + WebView2)'],
        platforms: ['Desktop'],
        commands: {
          robot: { desktop: ['node scripts/e2e-robot.mjs'] },
          fullAccept: ['node scripts/e2e-robot.mjs'],
        },
        verifySkill: { name: 'verify-app', skillMdRel: '.agents/skills/verify-app/SKILL.md' },
      },
      null,
      2,
    ) + '\n',
    'utf8',
  );
}

test('1. 真实事故完整还原：Tauri 58 步 shot:null + 品种名 榛勯噾 同时命中视觉盲测、乱码还原黄金与未审计文本', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-case1-'));
  try {
    const proj = join(sb, 'tauri-quote-app');
    setupTauriSandbox(proj);
    const steps = Array.from({ length: 58 }, (_, i) => ({
      step: i + 1,
      name: `switch-symbol-${i + 1}`,
      symbol: i === 0 ? '榛勯噾' : '伦敦金',
      status: 'PASS',
      ok: true,
      durationMs: 42,
      shot: null,
    }));
    const reportPath = join(proj, '.audit', 'evidence', 'desktop-58-steps.json');
    writeFileSync(
      reportPath,
      JSON.stringify(
        {
          schema: 1,
          ok: true,
          verdict: 'PASS',
          platform: 'desktop',
          runtimeEvidence: { processLaunched: true, windowVisible: true },
          telemetry: { totalBackendReqs: 58, resolvedCount: 58, unresolvedCount: 0 },
          steps,
        },
        null,
        2,
      ),
      'utf8',
    );

    const res = auditQaReport({ projectDir: proj, reportPaths: [reportPath] });
    assert.equal(res.ok, false);
    const codes = new Set(res.violations.map((v) => v.code));
    assert.ok(codes.has('GUI_BLIND_RUN_NO_VISUAL_EVIDENCE'), `codes=${[...codes]}`);
    assert.ok(codes.has('RENDERED_TEXT_GARBLED_OR_CORRUPTED'), `codes=${[...codes]}`);
    assert.ok(codes.has('GUI_CONTENT_INTEGRITY_UNAUDITED'), `codes=${[...codes]}`);
    const garbledFinding = res.contentIntegritySummary.findings.find((f) => f.recoveredPreview === '黄金');
    assert.ok(garbledFinding, `expected recoveredPreview === '黄金', got ${JSON.stringify(res.contentIntegritySummary.findings)}`);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('2. 伪装降级攻击：Tauri 项目写 platform: cli / server 且带 GUI 信号命中 GUI_PLATFORM_DISGUISED_AS_CLI', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-case2-'));
  try {
    const proj = join(sb, 'tauri-disguise');
    setupTauriSandbox(proj);

    for (const fakePlatform of ['cli', 'server']) {
      const rp = join(proj, '.audit', 'evidence', `disguise-${fakePlatform}.json`);
      writeFileSync(
        rp,
        JSON.stringify(
          {
            schema: 1,
            ok: true,
            verdict: 'PASS',
            platform: fakePlatform,
            windowTitle: '行情主窗口',
            viewportWidth: 1280,
            viewportHeight: 720,
            runtimeEvidence: { processLaunched: true, windowVisible: true },
            cases: [{ name: 'boot', status: 'PASS', ok: true, durationMs: 50 }],
          },
          null,
          2,
        ),
        'utf8',
      );
      const cls = classifyQaReportSurface({ doc: JSON.parse(readFileSync(rp, 'utf8')), projectDir: proj });
      assert.equal(cls.isGui, true);
      assert.equal(cls.downgradeAttempt, true);

      const res = auditQaReport({ projectDir: proj, reportPaths: [rp] });
      assert.equal(res.ok, false);
      const hit = res.violations.find(
        (v) => v.code === 'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE' && v.subcode === 'GUI_PLATFORM_DISGUISED_AS_CLI',
      );
      assert.ok(hit, `platform=${fakePlatform} violations=${JSON.stringify(res.violations)}`);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('3. 无头/隐藏窗口拦截：headless 标志 + 报告内 allowHeadlessCi:true 自我豁免同时拦双违规', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-case3-'));
  try {
    const proj = join(sb, 'tauri-headless');
    setupTauriSandbox(proj);
    const shotPath = join(proj, '.audit', 'evidence', 'ok.png');
    writeFileSync(shotPath, PNG_RICH_640X480);
    const rp = join(proj, '.audit', 'evidence', 'headless-report.json');
    writeFileSync(
      rp,
      JSON.stringify(
        {
          schema: 1,
          ok: true,
          verdict: 'PASS',
          platform: 'desktop',
          allowHeadlessCi: true,
          headless: true,
          command: 'playwright test --headless',
          runtimeEvidence: { processLaunched: true, windowVisible: false, headless: true },
          screenshots: ['.audit/evidence/ok.png'],
          contentIntegrity: { checkedCount: 1, garbledCount: 0, samples: ['正常页面'] },
          cases: [{ name: 'headless-step', status: 'PASS', ok: true, durationMs: 80 }],
        },
        null,
        2,
      ),
      'utf8',
    );
    const res = auditQaReport({ projectDir: proj, reportPaths: [rp] });
    assert.equal(res.ok, false);
    assert.ok(
      res.violations.some((v) => v.subcode === 'HEADLESS_OR_HIDDEN_WINDOW_FORBIDDEN'),
      `missing HEADLESS_OR_HIDDEN_WINDOW_FORBIDDEN: ${JSON.stringify(res.violations)}`,
    );
    assert.ok(
      res.violations.some((v) => v.code === 'EXEMPTION_BACKDOOR_USED'),
      `missing EXEMPTION_BACKDOOR_USED: ${JSON.stringify(res.violations)}`,
    );
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('4. 仅失败步带图盲测：通过步无图、失败步有真图仍拦 NO_PASSING_SCREENSHOT_FOUND', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-case4-'));
  try {
    const proj = join(sb, 'tauri-fail-shot-only');
    setupTauriSandbox(proj);
    writeFileSync(join(proj, '.audit', 'evidence', 'fail-step.png'), PNG_RICH_640X480);
    const rp = join(proj, '.audit', 'evidence', 'fail-only-shot.json');
    writeFileSync(
      rp,
      JSON.stringify(
        {
          schema: 1,
          ok: true,
          verdict: 'PASS',
          platform: 'desktop',
          runtimeEvidence: { processLaunched: true, windowVisible: true },
          contentIntegrity: { checkedCount: 1, garbledCount: 0, samples: ['行情正常'] },
          cases: [
            { name: 'pass-step', status: 'PASS', ok: true, durationMs: 60, shot: null },
            { name: 'failed-branch', status: 'FAIL', ok: false, durationMs: 40, screenshot: '.audit/evidence/fail-step.png' },
          ],
        },
        null,
        2,
      ),
      'utf8',
    );
    const res = auditQaReport({ projectDir: proj, reportPaths: [rp] });
    assert.equal(res.ok, false);
    assert.ok(
      res.violations.some((v) => v.code === 'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE' && v.subcode === 'NO_PASSING_SCREENSHOT_FOUND'),
      `violations=${JSON.stringify(res.violations)}`,
    );
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('5. 假图/损坏图/1x1 小图拦截：分别命中 SCREENSHOT_FILE_MISSING_OR_INVALID 与 SCREENSHOT_RESOLUTION_TOO_SMALL', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-case5-'));
  try {
    const proj = join(sb, 'tauri-bad-shots');
    setupTauriSandbox(proj);
    const corruptPath = join(proj, '.audit', 'evidence', 'corrupt.png');
    const tinyPath = join(proj, '.audit', 'evidence', 'tiny-1x1.png');
    writeFileSync(corruptPath, 'NOT_A_REAL_PNG_FILE_CONTENT', 'utf8');
    writeFileSync(tinyPath, PNG_1X1);

    assert.equal(inspectImageFileSync(corruptPath).ok, false);
    const tinyInspect = inspectImageFileSync(tinyPath);
    assert.equal(tinyInspect.ok, false);
    assert.equal(tinyInspect.code, 'RESOLUTION_TOO_SMALL');

    const rp = join(proj, '.audit', 'evidence', 'bad-shots-report.json');
    writeFileSync(
      rp,
      JSON.stringify(
        {
          schema: 1,
          ok: true,
          verdict: 'PASS',
          platform: 'desktop',
          runtimeEvidence: { processLaunched: true, windowVisible: true },
          screenshots: ['.audit/evidence/missing.png', '.audit/evidence/corrupt.png', '.audit/evidence/tiny-1x1.png'],
          contentIntegrity: { checkedCount: 1, garbledCount: 0, samples: ['正常中文'] },
          cases: [{ name: 's1', status: 'PASS', ok: true, durationMs: 50 }],
        },
        null,
        2,
      ),
      'utf8',
    );
    const res = auditQaReport({ projectDir: proj, reportPaths: [rp] });
    assert.equal(res.ok, false);
    const codes = new Set(res.violations.map((v) => v.code));
    assert.ok(codes.has('SCREENSHOT_FILE_MISSING_OR_INVALID'), `codes=${[...codes]}`);
    assert.ok(codes.has('SCREENSHOT_RESOLUTION_TOO_SMALL'), `codes=${[...codes]}`);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('6. 全黑屏与全白屏 640x480 PNG 拦截：命中 SCREENSHOT_DEGENERATE_BLANK_OR_SOLID', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-case6-'));
  try {
    const proj = join(sb, 'tauri-blank-screen');
    setupTauriSandbox(proj);
    const blackPath = join(proj, '.audit', 'evidence', 'black-640x480.png');
    const whitePath = join(proj, '.audit', 'evidence', 'white-640x480.png');
    writeFileSync(blackPath, PNG_BLACK_640X480);
    writeFileSync(whitePath, PNG_WHITE_640X480);

    for (const [label, shotRel] of [
      ['black', '.audit/evidence/black-640x480.png'],
      ['white', '.audit/evidence/white-640x480.png'],
    ]) {
      const rp = join(proj, '.audit', 'evidence', `${label}-report.json`);
      writeFileSync(
        rp,
        JSON.stringify(
          {
            schema: 1,
            ok: true,
            verdict: 'PASS',
            platform: 'desktop',
            runtimeEvidence: { processLaunched: true, windowVisible: true },
            screenshots: [shotRel],
            contentIntegrity: { checkedCount: 1, garbledCount: 0, samples: ['黄金'] },
            cases: [{ name: `${label}-shot`, status: 'PASS', ok: true, durationMs: 50 }],
          },
          null,
          2,
        ),
        'utf8',
      );
      const res = auditQaReport({ projectDir: proj, reportPaths: [rp] });
      assert.equal(res.ok, false, `${label} screen must fail`);
      assert.ok(
        res.violations.some((v) => v.code === 'SCREENSHOT_DEGENERATE_BLANK_OR_SOLID'),
        `${label} violations=${JSON.stringify(res.violations)}`,
      );
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('7. 正常 640x480 多色 PNG + 合法中文 contentIntegrity（黄金/伦敦金）0 违规 PASS 并返回精准宽高与 sha256', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-case7-'));
  try {
    const proj = join(sb, 'tauri-valid-gui');
    setupTauriSandbox(proj);
    const shotRel = '.audit/evidence/valid-640x480.png';
    writeFileSync(join(proj, shotRel), PNG_RICH_640X480);
    const rp = join(proj, '.audit', 'evidence', 'valid-gui.json');
    writeFileSync(
      rp,
      JSON.stringify(
        {
          schema: 1,
          ok: true,
          verdict: 'PASS',
          platform: 'desktop',
          telemetry: { totalBackendReqs: 6, resolvedCount: 6, unresolvedCount: 0 },
          runtimeEvidence: { processLaunched: true, windowVisible: true },
          screenshots: [shotRel],
          contentIntegrity: { checkedCount: 3, garbledCount: 0, samples: ['黄金', '伦敦金', '日线主图正常'] },
          cases: [{ name: 'render-gold', status: 'PASS', ok: true, durationMs: 65, screenshot: shotRel, renderedText: '黄金 / 伦敦金' }],
        },
        null,
        2,
      ),
      'utf8',
    );
    const res = auditQaReport({ projectDir: proj, reportPaths: [rp] });
    assert.equal(res.ok, true, JSON.stringify(res.violations));
    assert.equal(res.violationCount, 0);
    assert.equal(res.surfaceSummary.guiReportCount, 1);
    assert.equal(res.visualSummary.validScreenshots, 1);
    const img = res.visualSummary.verifiedImages[0];
    assert.equal(img.width, 640);
    assert.equal(img.height, 480);
    assert.equal(img.sha256, PNG_RICH_SHA256);
    assert.equal(res.contentIntegritySummary.auditedGuiReports, 1);
    assert.equal(res.contentIntegritySummary.garbledFindingCount, 0);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('8. 四类乱码与 UI 占位符全检：\\uFFFD / 锟斤拷 / é»„é‡‘ / 榛勯噾·鐧介摱 / NaN·[object Object]', () => {
  const rReplacement = detectTextCorruption('品种名称：\uFFFD黄金');
  assert.equal(rReplacement.ok, false);

  const rClassic = detectTextCorruption('标题显示锟斤拷异常');
  assert.equal(rClassic.ok, false);

  const rLatin1 = detectTextCorruption('é»„é‡‘');
  assert.equal(rLatin1.ok, false);

  const rGbkGold = detectTextCorruption('榛勯噾');
  assert.equal(rGbkGold.ok, false);
  assert.ok(rGbkGold.findings.some((f) => f.recoveredPreview === '黄金'), JSON.stringify(rGbkGold));

  const rGbkSilver = detectTextCorruption('鐧介摱');
  assert.equal(rGbkSilver.ok, false);
  assert.ok(rGbkSilver.findings.some((f) => f.recoveredPreview === '白银'), JSON.stringify(rGbkSilver));

  const rNanUi = detectTextCorruption('最新价: NaN', { isUiTextField: true });
  assert.equal(rNanUi.ok, false);

  const rObjUi = detectTextCorruption('持仓汇总: [object Object]', { isUiTextField: true });
  assert.equal(rObjUi.ok, false);
});

test('9. 正常中文/哈希/负向测试夹具零误报', () => {
  for (const okText of [
    '黄金 伦敦金 白银 原油 恒生指数 纳斯达克 沪深300',
    '多周期均线共振 · 趋势追踪与风险控制视图',
    '2026-12-25T05:00:00Z sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'Price 2688.50 (+1.25%) | Latency 18ms | FPS 60.0',
  ]) {
    const r = detectTextCorruption(okText, { isUiTextField: true });
    assert.equal(r.ok, true, `false positive on "${okText}": ${JSON.stringify(r)}`);
  }

  const sb = mkdtempSync(join(tmpdir(), 'afg4-case9-'));
  try {
    const proj = join(sb, 'tauri-clean-with-neg-fixture');
    setupTauriSandbox(proj);
    const shotRel = '.audit/evidence/clean.png';
    writeFileSync(join(proj, shotRel), PNG_RICH_640X480);
    const rp = join(proj, '.audit', 'evidence', 'clean-with-neg.json');
    writeFileSync(
      rp,
      JSON.stringify(
        {
          schema: 1,
          ok: true,
          verdict: 'PASS',
          platform: 'desktop',
          integritySig: 'a'.repeat(64),
          sha256: PNG_RICH_SHA256,
          telemetry: { totalBackendReqs: 4, resolvedCount: 4, unresolvedCount: 0 },
          runtimeEvidence: { processLaunched: true, windowVisible: true },
          screenshots: [shotRel],
          contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['黄金行情正常', '伦敦金现价正常'] },
          cases: [
            { name: 'normal-cn', status: 'PASS', ok: true, durationMs: 50, screenshot: shotRel, renderedText: '黄金 伦敦金 白银' },
            { name: 'redteam-mojibake-fixture', status: 'PASS', ok: true, isNegativeTest: true, sampleInput: '榛勯噾 锟斤拷 \uFFFD' },
          ],
        },
        null,
        2,
      ),
      'utf8',
    );
    const res = auditQaReport({ projectDir: proj, reportPaths: [rp] });
    assert.equal(res.ok, true, JSON.stringify(res.violations));
    assert.equal(res.violationCount, 0);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('10. 静态扫描 3 新规拦截无头/隐窗、仅失败截屏与 0 文本校验，且扫本仓 full-accept-robot.mjs 0 误杀', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-case10-'));
  try {
    const badScriptPath = join(sb, 'bad-gui-robot.mjs');
    const padLines = Array.from({ length: 42 }, (_, i) => `const step_${i} = ${i} + 1;`).join('\n');
    writeFileSync(
      badScriptPath,
      `import { chromium } from 'playwright';
import { spawn } from 'node:child_process';
async function run() {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  const appExe = 'C:/app/demo-desktop.exe';
  spawn(appExe, ['-WindowStyle', 'Hidden'], { windowsHide: true });
  await page.goto('http://127.0.0.1:1420');
  await page.click('#refresh');
${padLines}
  try {
    if (step_0 < 0) throw new Error('boom');
  } catch (err) {
    await page.screenshot({ path: 'fail.png' });
  }
}
run();
`,
      'utf8',
    );

    const badScan = scanVerifyScriptsForFakeGreen({ projectDir: sb, scriptPaths: [badScriptPath] });
    assert.equal(badScan.ok, false);
    const badCodes = new Set(badScan.violations.map((v) => v.code));
    assert.ok(badCodes.has('GUI_BLIND_HEADLESS_OR_HIDDEN_LAUNCH'), `codes=${[...badCodes]}`);
    assert.ok(badCodes.has('FAIL_ONLY_SCREENSHOT_BLIND_PASS'), `codes=${[...badCodes]}`);
    assert.ok(badCodes.has('GUI_SCRIPT_MISSING_CONTENT_INTEGRITY_CHECK'), `codes=${[...badCodes]}`);

    const repoRobotScan = scanVerifyScriptsForFakeGreen({
      projectDir: KIT_ROOT,
      scriptPaths: [join(KIT_ROOT, 'scripts', 'full-accept-robot.mjs')],
    });
    assert.equal(repoRobotScan.ok, true, `unexpected false positives on full-accept-robot.mjs: ${JSON.stringify(repoRobotScan.violations)}`);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('11. 多端仓库纯 server 端报告零误杀 + .csproj 仅含 UI 标志才判 desktop GUI', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-case11-'));
  const stateDir = join(sb, 'states');
  try {
    const multiProj = join(sb, 'multi-app');
    setupTauriSandbox(multiProj);
    mkdirSync(join(multiProj, 'server'), { recursive: true });
    writeFileSync(join(multiProj, 'server', 'index.js'), 'export const api = 1;\n', 'utf8');
    writeFileSync(
      join(multiProj, 'scripts', 'robot-server.mjs'),
      `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const out = resolve(process.cwd(), '.audit/evidence/qa-robot-server.json');
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify({
  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'server', exitCode: 0, passed: 1, failed: 0,
  telemetry: { totalBackendReqs: 6, resolvedCount: 6, unresolvedCount: 0 },
  runtimeEvidence: { processLaunched: true, serviceHealthy: true },
  cases: [{ name: 'api-health', status: 'PASS', ok: true, durationMs: 30 }],
  metrics: { worstTop3Ms: [30] }, anomalies: []
}, null, 2), 'utf8');
console.log('STUDIO_QA_REPORT=.audit/evidence/qa-robot-server.json');
`,
      'utf8',
    );
    writeFileSync(
      join(multiProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'multi-app',
          techStack: ['Tauri', 'Node.js'],
          platforms: ['Desktop', 'Server'],
          commands: { robot: { desktop: ['node scripts/e2e-robot.mjs'], server: ['node scripts/robot-server.mjs'] } },
          verifySkill: { name: 'verify-app', skillMdRel: '.agents/skills/verify-app/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    initGitRepo(multiProj);

    const serverRun = withStateDir(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: multiProj,
        platform: 'server',
        platformExplicit: true,
        scope: 'full-accept',
        commandArgs: ['node', 'scripts/robot-server.mjs'],
      }),
    );
    assert.equal(serverRun.ok, true, JSON.stringify(serverRun));
    assert.equal(serverRun.receipt.schema, 5);
    assert.equal(serverRun.receipt.surfaceKind, 'server');
    assert.equal(serverRun.receipt.visualEvidence.required, false);
    assert.equal(serverRun.receipt.contentIntegrity.required, false);

    const proof = inspectValidRuntimeProofOnDisk(multiProj, 'full-accept-server', 0, serverRun.receipt.treeDigest, 0);
    assert.equal(proof.ok, true, JSON.stringify(proof));

    const csBackend = join(sb, 'csharp-backend');
    mkdirSync(csBackend, { recursive: true });
    writeFileSync(join(csBackend, 'Api.csproj'), '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n', 'utf8');
    assert.equal(detectProjectGuiPlatformsLite(csBackend).includes('desktop'), false);
    assert.equal(detectProjectRealPlatforms(csBackend).includes('desktop'), false);

    const csWpf = join(sb, 'csharp-wpf');
    mkdirSync(csWpf, { recursive: true });
    writeFileSync(join(csWpf, 'Desk.csproj'), '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><UseWPF>true</UseWPF></PropertyGroup></Project>\n', 'utf8');
    assert.equal(detectProjectGuiPlatformsLite(csWpf).includes('desktop'), true);
    assert.equal(detectProjectRealPlatforms(csWpf).includes('desktop'), true);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('12. 本仓纯 CLI 零误杀：schema: 5 + surfaceKind: cli + visualEvidence.required: false', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-case12-'));
  const stateDir = join(sb, 'states');
  try {
    assert.equal(detectProjectGuiCapabilities(KIT_ROOT).isGui, false);
    assert.equal(detectProjectGuiPlatformsLite(KIT_ROOT).length, 0);

    const cliProj = join(sb, 'pure-cli-kit');
    mkdirSync(join(cliProj, 'scripts'), { recursive: true });
    mkdirSync(join(cliProj, '.agents', 'skills', 'verify-cli'), { recursive: true });
    writeFileSync(
      join(cliProj, 'package.json'),
      JSON.stringify({ name: 'pure-cli-kit', scripts: { 'verify:accept': 'node scripts/full-accept-robot.mjs' } }, null, 2) + '\n',
      'utf8',
    );
    writeFileSync(
      join(cliProj, 'scripts', 'full-accept-robot.mjs'),
      `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const out = resolve(process.cwd(), '.audit/full-accept-report.json');
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify({
  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'cli', exitCode: 0, passed: 1, failed: 0,
  runtimeEvidence: { entryScript: 'scripts/full-accept-robot.mjs', cliInvocations: 2, realSubprocessesExecuted: 2 },
  cases: [{ id: 'C1', command: 'node scripts/verify-cli.mjs', status: 'PASS', ok: true, durationMs: 20 }],
  metrics: { totalDurationMs: 20 }, anomalies: []
}, null, 2), 'utf8');
console.log('STUDIO_QA_REPORT=.audit/full-accept-report.json');
`,
      'utf8',
    );
    writeFileSync(
      join(cliProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'pure-cli-kit',
          techStack: ['Node.js / JavaScript'],
          platforms: ['CLI'],
          commands: { fullAccept: ['node scripts/full-accept-robot.mjs'] },
          verifySkill: { name: 'verify-cli', skillMdRel: '.agents/skills/verify-cli/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    initGitRepo(cliProj);

    const cliRun = withStateDir(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: cliProj,
        scope: 'full-accept',
        commandArgs: ['node', 'scripts/full-accept-robot.mjs'],
      }),
    );
    assert.equal(cliRun.ok, true, JSON.stringify(cliRun));
    assert.equal(cliRun.receipt.schema, 5);
    assert.equal(cliRun.receipt.surfaceKind, 'cli');
    assert.equal(cliRun.receipt.visualEvidence.required, false);
    assert.equal(cliRun.receipt.contentIntegrity.required, false);
    const cliProof = inspectValidRuntimeProofOnDisk(cliProj, 'full-accept', 0, cliRun.receipt.treeDigest, 0);
    assert.equal(cliProof.ok, true, JSON.stringify(cliProof));
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('13. GUI schema:5 防篡改与旧 schema:4 封杀：旧 schema:4 拒收 + 改截图 1 字节/删截图均拦 GUI_SCREENSHOT_MISSING_OR_TAMPERED', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-case13-'));
  const stateDir = join(sb, 'states');
  try {
    const proj = join(sb, 'tauri-tamper-check');
    setupTauriSandbox(proj);
    const pngB64 = PNG_RICH_640X480.toString('base64');
    writeFileSync(
      join(proj, 'scripts', 'e2e-robot.mjs'),
      `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const shotRel = '.audit/evidence/pass-frame.png';
const outRel = '.audit/evidence/qa-desktop.json';
mkdirSync(dirname(resolve(process.cwd(), outRel)), { recursive: true });
writeFileSync(resolve(process.cwd(), shotRel), Buffer.from(${JSON.stringify(pngB64)}, 'base64'));
writeFileSync(resolve(process.cwd(), outRel), JSON.stringify({
  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'desktop', exitCode: 0, passed: 1, failed: 0,
  telemetry: { totalBackendReqs: 4, resolvedCount: 4, unresolvedCount: 0 },
  runtimeEvidence: { processLaunched: true, windowVisible: true },
  screenshots: [shotRel],
  contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['黄金行情', '伦敦金'] },
  cases: [{ name: 'main-window', status: 'PASS', ok: true, durationMs: 60, screenshot: shotRel, renderedText: '黄金行情' }],
  metrics: { worstTop3Ms: [60] }, anomalies: []
}, null, 2), 'utf8');
console.log('STUDIO_QA_REPORT=' + outRel);
`,
      'utf8',
    );
    initGitRepo(proj);

    const runOk = withStateDir(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'desktop',
        platformExplicit: true,
        scope: 'full-accept',
        commandArgs: ['node', 'scripts/e2e-robot.mjs'],
      }),
    );
    assert.equal(runOk.ok, true, JSON.stringify(runOk));
    assert.equal(runOk.receipt.schema, 5);
    assert.equal(runOk.receipt.surfaceKind, 'gui');
    assert.equal(runOk.receipt.visualEvidence.required, true);
    assert.equal(runOk.receipt.visualEvidence.ok, true);
    assert.equal(runOk.receipt.visualEvidence.images.length, 1);
    assert.equal(runOk.receipt.visualEvidence.images[0].sha256, PNG_RICH_SHA256);

    const validProof = inspectValidRuntimeProofOnDisk(proj, 'full-accept-desktop', 0, runOk.receipt.treeDigest, 0);
    assert.equal(validProof.ok, true, JSON.stringify(validProof));

    const receiptPath = runOk.receiptPath;
    const origReceiptRaw = readFileSync(receiptPath, 'utf8');
    const legacyV4 = JSON.parse(origReceiptRaw);
    legacyV4.schema = 4;
    delete legacyV4.surfaceKind;
    delete legacyV4.visualEvidence;
    delete legacyV4.contentIntegrity;
    delete legacyV4.visualInspection;
    delete legacyV4.integritySig;
    legacyV4.integritySig = signReceiptPayload(legacyV4);
    writeFileSync(receiptPath, JSON.stringify(legacyV4, null, 2), 'utf8');

    const rejectLegacy = inspectValidRuntimeProofOnDisk(proj, 'full-accept-desktop', 0, runOk.receipt.treeDigest, 0);
    assert.equal(rejectLegacy.ok, false);
    assert.match(rejectLegacy.reason, /GUI_RECEIPT_LEGACY_SCHEMA_FORBIDDEN/);

    writeFileSync(receiptPath, origReceiptRaw, 'utf8');
    const shotAbs = join(proj, '.audit', 'evidence', 'pass-frame.png');
    const mutatedPng = Buffer.concat([PNG_RICH_640X480, Buffer.from([0x00])]);
    writeFileSync(shotAbs, mutatedPng);
    const rejectTampered = inspectValidRuntimeProofOnDisk(proj, 'full-accept-desktop', 0, runOk.receipt.treeDigest, 0);
    assert.equal(rejectTampered.ok, false);
    assert.match(rejectTampered.reason, /GUI_SCREENSHOT_MISSING_OR_TAMPERED/);

    rmSync(shotAbs, { force: true });
    const rejectMissing = inspectValidRuntimeProofOnDisk(proj, 'full-accept-desktop', 0, runOk.receipt.treeDigest, 0);
    assert.equal(rejectMissing.ok, false);
    assert.match(rejectMissing.reason, /GUI_SCREENSHOT_MISSING_OR_TAMPERED/);

    rmSync(receiptPath, { force: true });
    const rejectRawFallback = inspectValidRuntimeProofOnDisk(proj, 'desktop', 0, runOk.receipt.treeDigest, 0);
    assert.equal(rejectRawFallback.ok, false);
    assert.match(rejectRawFallback.reason, /GUI_SIGNED_RECEIPT_REQUIRED/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('14. 门禁 9 视觉目检闭环：L2 GUI 签发 schema:5 未读图必拦 GUI_VISUAL_INSPECTION_MISSING，read_file 目检后放行', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-case14-'));
  const stateDir = join(sb, 'states');
  try {
    const proj = join(sb, 'tauri-gate9');
    setupTauriSandbox(proj);
    const pngB64 = PNG_RICH_640X480.toString('base64');
    writeFileSync(
      join(proj, 'scripts', 'e2e-robot.mjs'),
      `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const shotRel = '.audit/evidence/gate9-pass.png';
const outRel = '.audit/evidence/qa-gate9.json';
mkdirSync(dirname(resolve(process.cwd(), outRel)), { recursive: true });
writeFileSync(resolve(process.cwd(), shotRel), Buffer.from(${JSON.stringify(pngB64)}, 'base64'));
writeFileSync(resolve(process.cwd(), outRel), JSON.stringify({
  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'desktop', exitCode: 0, passed: 1, failed: 0,
  telemetry: { totalBackendReqs: 4, resolvedCount: 4, unresolvedCount: 0 },
  runtimeEvidence: { processLaunched: true, windowVisible: true },
  screenshots: [shotRel],
  contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['黄金主图', '周期切换'] },
  cases: [{ name: 'gate9-ui', status: 'PASS', ok: true, durationMs: 55, screenshot: shotRel, renderedText: '黄金主图' }],
  metrics: { worstTop3Ms: [55] }, anomalies: []
}, null, 2), 'utf8');
console.log('STUDIO_QA_REPORT=' + outRel);
`,
      'utf8',
    );
    initGitRepo(proj);

    const parentConv = 'parent-gate9-conv';
    const rsPath = join(proj, 'src-tauri', 'src', 'main.rs');
    const bigLines = Array.from({ length: 24 }, (_, i) => `fn helper_${i}() -> i32 { ${i} }`).join('\n');
    writeFileSync(rsPath, `fn main() {}\n${bigLines}\n`, 'utf8');

    withStateDir(stateDir, () => {
      evaluatePostToolGate({
        workspacePaths: [proj],
        conversationId: parentConv,
        toolCall: { name: 'edit_file', args: { Path: rsPath } },
      });
      writeEngineGreenDocs(proj, 'task-gate9');

      const runOk = runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'desktop',
        platformExplicit: true,
        scope: 'full-accept',
        commandArgs: ['node', 'scripts/e2e-robot.mjs'],
      });
      assert.equal(runOk.ok, true, JSON.stringify(runOk));
      assert.equal(runOk.receipt.schema, 5);
      assert.equal(runOk.receipt.visualInspection.ok, false);

      evaluatePostToolGate({
        workspacePaths: [proj],
        conversationId: parentConv,
        toolCall: { name: 'invoke_subagent', args: { TypeName: 'pstack-qa-monkey' } },
        toolResponse: { conversationId: 'child-qa-gate9', ok: true },
      });

      evaluatePostToolGate({
        workspacePaths: [proj],
        conversationId: parentConv,
        toolCall: { name: 'read_file', args: { Path: join(proj, 'scripts', 'e2e-robot.mjs') } },
      });
      const stAfterTextRead = loadGateState(resolveWorkspaceStatePath(proj), proj);
      assert.equal(Object.keys(stAfterTextRead.visualInspections || {}).length, 0);

      const stopBeforeInspect = evaluateStopGate(
        { workspacePaths: [proj], conversationId: parentConv, terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
        { host: 'antigravity' },
      );
      assert.equal(stopBeforeInspect.decision, 'continue', JSON.stringify(stopBeforeInspect));
      assert.match(stopBeforeInspect.reason, /GUI_VISUAL_INSPECTION_MISSING/);

      const shotAbs = join(proj, '.audit', 'evidence', 'gate9-pass.png');
      evaluatePostToolGate({
        workspacePaths: [proj],
        conversationId: parentConv,
        toolCall: { name: 'read_file', args: { Path: shotAbs } },
      });
      const stAfterImgRead = loadGateState(resolveWorkspaceStatePath(proj), proj);
      assert.ok(stAfterImgRead.visualInspections[PNG_RICH_SHA256], 'image sha256 must be recorded in state.visualInspections');
      assert.equal(stAfterImgRead.visualInspections[PNG_RICH_SHA256].sha256, PNG_RICH_SHA256);

      const stopAfterInspect = evaluateStopGate(
        { workspacePaths: [proj], conversationId: parentConv, terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
        { host: 'antigravity' },
      );
      assert.deepEqual(stopAfterInspect, {}, JSON.stringify(stopAfterInspect));
    });
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('15. MUST KILL #1 反绕过：门禁 9 封杀报告自填 visualInspection 轨道 B 与 pstack-builder 自看，仅认总管/QA 读图', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-mk1-'));
  const stateDir = join(sb, 'states');
  try {
    const proj = join(sb, 'tauri-mk1');
    setupTauriSandbox(proj);
    const pngB64 = PNG_RICH_640X480.toString('base64');
    writeFileSync(
      join(proj, 'scripts', 'e2e-robot.mjs'),
      `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const shotRel = '.audit/evidence/mk1-pass.png';
const outRel = '.audit/evidence/qa-mk1.json';
mkdirSync(dirname(resolve(process.cwd(), outRel)), { recursive: true });
writeFileSync(resolve(process.cwd(), shotRel), Buffer.from(${JSON.stringify(pngB64)}, 'base64'));
writeFileSync(resolve(process.cwd(), outRel), JSON.stringify({
  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'desktop', exitCode: 0, passed: 1, failed: 0,
  telemetry: { totalBackendReqs: 4, resolvedCount: 4, unresolvedCount: 0 },
  runtimeEvidence: { processLaunched: true, windowVisible: true },
  screenshots: [shotRel],
  visualInspection: { ok: true, inspectedSha256s: [${JSON.stringify(PNG_RICH_SHA256)}] },
  contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['自选股行情', '主图正常'] },
  cases: [{ name: 'mk1-ui', status: 'PASS', ok: true, durationMs: 50, screenshot: shotRel, renderedText: '自选股行情' }],
  metrics: { worstTop3Ms: [50] }, anomalies: []
}, null, 2), 'utf8');
console.log('STUDIO_QA_REPORT=' + outRel);
`,
      'utf8',
    );
    initGitRepo(proj);

    const parentConv = 'parent-mk1-conv';
    const rsPath = join(proj, 'src-tauri', 'src', 'main.rs');
    const bigLines = Array.from({ length: 24 }, (_, i) => `fn mk1_helper_${i}() -> i32 { ${i} }`).join('\n');
    writeFileSync(rsPath, `fn main() {}\n${bigLines}\n`, 'utf8');

    withStateDir(stateDir, () => {
      evaluatePostToolGate({
        workspacePaths: [proj],
        conversationId: parentConv,
        toolCall: { name: 'edit_file', args: { Path: rsPath } },
      });
      writeEngineGreenDocs(proj, 'task-mk1');

      const runOk = runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'desktop',
        platformExplicit: true,
        scope: 'full-accept',
        commandArgs: ['node', 'scripts/e2e-robot.mjs'],
      });
      assert.equal(runOk.ok, true, JSON.stringify(runOk));
      assert.equal(runOk.receipt.visualInspection.ok, true);

      evaluatePostToolGate({
        workspacePaths: [proj],
        conversationId: parentConv,
        toolCall: { name: 'invoke_subagent', args: { TypeName: 'pstack-qa-monkey' } },
        toolResponse: { conversationId: 'child-qa-mk1', ok: true },
      });

      const stopSelfClaimBlocked = evaluateStopGate(
        { workspacePaths: [proj], conversationId: parentConv, terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
        { host: 'antigravity' },
      );
      assert.equal(stopSelfClaimBlocked.decision, 'continue', JSON.stringify(stopSelfClaimBlocked));
      assert.match(stopSelfClaimBlocked.reason, /GUI_VISUAL_INSPECTION_MISSING/);

      const shotAbs = join(proj, '.audit', 'evidence', 'mk1-pass.png');
      evaluatePostToolGate({
        workspacePaths: [proj],
        conversationId: 'child-builder-mk1',
        parentConversationId: parentConv,
        subagentName: 'pstack-builder',
        toolCall: { name: 'read_file', args: { Path: shotAbs } },
      });
      const stopBuilderReadBlocked = evaluateStopGate(
        { workspacePaths: [proj], conversationId: parentConv, terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
        { host: 'antigravity' },
      );
      assert.equal(stopBuilderReadBlocked.decision, 'continue', JSON.stringify(stopBuilderReadBlocked));
      assert.match(stopBuilderReadBlocked.reason, /GUI_VISUAL_INSPECTION_MISSING/);

      evaluatePostToolGate({
        workspacePaths: [proj],
        conversationId: 'child-qa-mk1',
        parentConversationId: parentConv,
        subagentName: 'pstack-qa-monkey',
        toolCall: { name: 'read_file', args: { Path: shotAbs } },
      });
      evaluatePostToolGate({
        workspacePaths: [proj],
        conversationId: 'child-builder-mk1',
        parentConversationId: parentConv,
        subagentName: 'pstack-builder',
        toolCall: { name: 'read_file', args: { Path: shotAbs } },
      });

      const stopAfterQaRead = evaluateStopGate(
        { workspacePaths: [proj], conversationId: parentConv, terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
        { host: 'antigravity' },
      );
      assert.deepEqual(stopAfterQaRead, {}, JSON.stringify(stopAfterQaRead));
    });
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('16. MUST KILL #2 反穿透：contentIntegrity 塞入 isNegativeTest 仍报乱码且不计有效文本证据，负向子树不计截图证据', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-mk2-'));
  try {
    const shotPath = join(sb, 'ok.png');
    writeFileSync(shotPath, PNG_RICH_640X480);

    const resContentBypass = auditQaReport({
      projectDir: sb,
      reports: [
        {
          ok: true,
          status: 'PASS',
          platform: 'desktop',
          runtimeEvidence: { processLaunched: true, windowVisible: true },
          screenshots: ['ok.png'],
          contentIntegrity: { isNegativeTest: true, checkedCount: 5, samples: ['榛勯噾'] },
          cases: [{ name: 'home', status: 'PASS', ok: true, screenshot: 'ok.png' }],
        },
      ],
    });
    assert.equal(resContentBypass.ok, false);
    assert.ok(
      resContentBypass.violations.some(
        (v) => v.code === 'RENDERED_TEXT_GARBLED_OR_CORRUPTED' && v.evidence?.recoveredPreview === '黄金',
      ),
      JSON.stringify(resContentBypass.violations),
    );
    assert.ok(
      resContentBypass.violations.some((v) => v.code === 'GUI_CONTENT_INTEGRITY_UNAUDITED'),
      JSON.stringify(resContentBypass.violations),
    );

    const resNegShot = auditQaReport({
      projectDir: sb,
      reports: [
        {
          ok: true,
          status: 'PASS',
          platform: 'desktop',
          runtimeEvidence: { processLaunched: true, windowVisible: true },
          contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['正常页面'] },
          cases: [{ name: 'neg-case', status: 'PASS', ok: true, isNegativeTest: true, screenshot: 'ok.png', screenshots: ['ok.png'] }],
        },
      ],
    });
    assert.equal(resNegShot.ok, false);
    assert.ok(
      resNegShot.violations.some((v) => v.code === 'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE'),
      JSON.stringify(resNegShot.violations),
    );
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('17. MUST KILL #3 乱码与性能：含 0x80(€) 的 自选股 乱码 100% 命中还原 + 1200 字正常中文耗时 < 150ms', () => {
  const gbkSelfSelect = new TextDecoder('gbk').decode(Buffer.from('自选股', 'utf8'));
  assert.equal(gbkSelfSelect, '鑷€夎偂');
  const hit = detectTextCorruption(`板块列表：${gbkSelfSelect} 涨幅榜`, { isUiTextField: true });
  assert.equal(hit.ok, false, JSON.stringify(hit));
  const f = hit.findings.find((x) => x.code === 'MOJIBAKE_UTF8_AS_GBK');
  assert.ok(f, JSON.stringify(hit.findings));
  assert.equal(f.recoveredPreview, '自选股');

  const unitSentence = '黄金白银原油期货自选股分时图日线周期行情稳定流畅全功能验收零异常零卡顿界面清晰完整';
  const longChinese = unitSentence.repeat(32);
  assert.ok(longChinese.length >= 1200);
  const t0 = performance.now();
  const perfRes = detectTextCorruption(longChinese, { isUiTextField: true });
  const elapsedMs = performance.now() - t0;
  assert.equal(perfRes.ok, true, JSON.stringify(perfRes.findings));
  assert.ok(elapsedMs < 150, `expected detectTextCorruption on ${longChinese.length} chars < 150ms, got ${elapsedMs.toFixed(2)}ms`);
});

test('18. MUST KILL #4 & #5 静态扫描零误杀：合法 CDP/ADB 截屏与跨语句 windowsHide 放行，嵌套 BrowserWindow show:false 必拦', () => {
  const cdpScript = [
    'import assert from "node:assert/strict";',
    'import { spawn, spawnSync } from "node:child_process";',
    'const appExe = "target/release/demo.exe";',
    'spawn(appExe, ["--remote-debugging-port=9222"]);',
    'spawnSync("git", ["status"], { windowsHide: true });',
    'const wsUrl = "http://127.0.0.1:9222/json";',
    'const shot = await client.send("Page.captureScreenshot", { format: "png" });',
    'const texts = await page.locator("body").allInnerTexts();',
    'assert.ok(texts.length > 0);',
    ...Array.from({ length: 36 }, (_, i) => `const cdpCheck${i} = shot.data.length > ${i};`),
  ].join('\n');
  const rCdp = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'cdp-robot.mjs', code: cdpScript }] });
  assert.equal(rCdp.ok, true, JSON.stringify(rCdp.violations));

  const adbScript = [
    'import assert from "node:assert/strict";',
    'import { execFileSync } from "node:child_process";',
    'const png = execFileSync("adb", ["exec-out", "screencap", "-p"]);',
    'const xml = execFileSync("adb", ["shell", "uiautomator", "dumpWindowHierarchy"]);',
    'assert.ok(png.length > 1024 && xml.length > 0);',
    ...Array.from({ length: 38 }, (_, i) => `const adbStep${i} = png.length > ${i};`),
  ].join('\n');
  const rAdb = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'adb-robot.mjs', code: adbScript }] });
  assert.equal(rAdb.ok, true, JSON.stringify(rAdb.violations));

  const nestedBwScript = [
    'const win = new BrowserWindow({ width: 1280, webPreferences: { nodeIntegration: false, contextIsolation: true }, show: false });',
    'await win.loadURL("http://127.0.0.1:5173");',
    'await win.capturePage();',
  ].join('\n');
  const rBw = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'bw-hidden.mjs', code: nestedBwScript }] });
  assert.equal(rBw.ok, false);
  assert.ok(
    rBw.violations.some((v) => v.subcode === 'BROWSER_WINDOW_SHOW_FALSE'),
    JSON.stringify(rBw.violations),
  );

  const guiSpawnHideScript = [
    'import { spawn } from "node:child_process";',
    'const appExe = "target/release/demo.exe";',
    'spawn(appExe, ["--debug"], { windowsHide: true });',
    'await page.screenshot({ path: "ok.png" });',
  ].join('\n');
  const rSpawnHide = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'gui-hide.mjs', code: guiSpawnHideScript }] });
  assert.equal(rSpawnHide.ok, false);
  assert.ok(
    rSpawnHide.violations.some((v) => v.subcode === 'GUI_SPAWN_WINDOWS_HIDE_TRUE'),
    JSON.stringify(rSpawnHide.violations),
  );

  const cdpFailOnlyScript = [
    'const wsUrl = "http://127.0.0.1:9222/json";',
    'const ok = true;',
    'if (!ok) { await client.send("Page.captureScreenshot", { format: "png" }); }',
    'const texts = await page.locator("body").allTextContents();',
    ...Array.from({ length: 38 }, (_, i) => `const failCheck${i} = texts.length >= ${i};`),
  ].join('\n');
  const rCdpFailOnly = scanVerifyScriptsForFakeGreen({ inlineSources: [{ source: 'cdp-fail-only.mjs', code: cdpFailOnlyScript }] });
  assert.equal(rCdpFailOnly.ok, false);
  assert.ok(
    rCdpFailOnly.violations.some((v) => v.subcode === 'SCREENSHOT_ONLY_ON_FAILURE_BRANCH'),
    JSON.stringify(rCdpFailOnly.violations),
  );
});

test('19. MUST KILL #6 图像安全：非法 colorType=99 PNG、截断 WebP 与 16-bit 全黑 PNG 全部硬拦截', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-mk6-'));
  try {
    const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

    const badIhdr = Buffer.alloc(13);
    badIhdr.writeUInt32BE(640, 0);
    badIhdr.writeUInt32BE(480, 4);
    badIhdr[8] = 8;
    badIhdr[9] = 99;
    const badColorPng = Buffer.concat([
      sig,
      pngChunk('IHDR', badIhdr),
      pngChunk('IDAT', deflateSync(Buffer.alloc(1024))),
      pngChunk('IEND', Buffer.alloc(0)),
    ]);
    const badColorPath = join(sb, 'bad-colortype.png');
    writeFileSync(badColorPath, badColorPng);
    const badColorRes = inspectImageFileSync(badColorPath, { baseDir: sb });
    assert.equal(badColorRes.ok, false);
    assert.equal(badColorRes.code, 'TRUNCATED_OR_CORRUPT_IMAGE');

    const truncWebp = Buffer.alloc(1200);
    truncWebp.write('RIFF', 0, 'ascii');
    truncWebp.writeUInt32LE(50000, 4);
    truncWebp.write('WEBP', 8, 'ascii');
    truncWebp.write('VP8X', 12, 'ascii');
    truncWebp[24] = 0x7f;
    truncWebp[25] = 0x02;
    truncWebp[27] = 0xdf;
    truncWebp[28] = 0x01;
    const truncWebpPath = join(sb, 'truncated.webp');
    writeFileSync(truncWebpPath, truncWebp);
    const truncWebpRes = inspectImageFileSync(truncWebpPath, { baseDir: sb });
    assert.equal(truncWebpRes.ok, false);
    assert.equal(truncWebpRes.code, 'TRUNCATED_OR_CORRUPT_IMAGE');

    const ihdr16 = Buffer.alloc(13);
    ihdr16.writeUInt32BE(640, 0);
    ihdr16.writeUInt32BE(480, 4);
    ihdr16[8] = 16;
    ihdr16[9] = 2;
    const raw16Black = Buffer.alloc(480 * (1 + 640 * 6));
    const png16Black = Buffer.concat([
      sig,
      pngChunk('IHDR', ihdr16),
      pngChunk('IDAT', deflateSync(raw16Black, { level: 1 })),
      pngChunk('IEND', Buffer.alloc(0)),
    ]);
    const png16BlackPath = join(sb, 'black-16bit.png');
    writeFileSync(png16BlackPath, png16Black);
    const black16Res = inspectImageFileSync(png16BlackPath, { baseDir: sb });
    assert.equal(black16Res.ok, false, JSON.stringify(black16Res));
    assert.equal(black16Res.code, 'DEGENERATE_SOLID_OR_BLANK_IMAGE');

    const auditBad = auditQaReport({
      projectDir: sb,
      reports: [
        {
          ok: true,
          status: 'PASS',
          platform: 'desktop',
          runtimeEvidence: { processLaunched: true, windowVisible: true },
          screenshots: ['bad-colortype.png', 'truncated.webp', 'black-16bit.png'],
          contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['正常页面'] },
        },
      ],
    });
    assert.equal(auditBad.ok, false);
    assert.ok(
      auditBad.violations.some((v) => v.code === 'SCREENSHOT_FILE_MISSING_OR_INVALID' && v.evidence?.path === 'bad-colortype.png'),
      JSON.stringify(auditBad.violations),
    );
    assert.ok(
      auditBad.violations.some((v) => v.code === 'SCREENSHOT_FILE_MISSING_OR_INVALID' && v.evidence?.path === 'truncated.webp'),
      JSON.stringify(auditBad.violations),
    );
    assert.ok(
      auditBad.violations.some((v) => v.code === 'SCREENSHOT_DEGENERATE_BLANK_OR_SOLID' && v.evidence?.path === 'black-16bit.png'),
      JSON.stringify(auditBad.violations),
    );
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('20. MUST KILL #7 路径逃逸：../../outside.png 穿越与父目录软链越界全部拦截 SYMLINK_ESCAPE_FORBIDDEN，同报告目录合法图不误杀', () => {
  const sb = mkdtempSync(join(tmpdir(), 'afg4-mk7-'));
  try {
    const outsideDir = join(sb, 'outside');
    const proj = join(sb, 'workspace', 'proj');
    const reportDir = join(sb, 'tmp-reports');
    mkdirSync(outsideDir, { recursive: true });
    mkdirSync(proj, { recursive: true });
    mkdirSync(reportDir, { recursive: true });

    writeFileSync(join(outsideDir, 'outside.png'), PNG_RICH_640X480);
    writeFileSync(join(reportDir, 'beside-report.png'), PNG_RICH_640X480);

    const linkDir = join(proj, 'linkdir');
    symlinkSync(outsideDir, linkDir, process.platform === 'win32' ? 'junction' : 'dir');

    const traversalAudit = auditQaReport({
      projectDir: proj,
      reports: [
        {
          ok: true,
          status: 'PASS',
          platform: 'desktop',
          runtimeEvidence: { processLaunched: true, windowVisible: true },
          screenshots: ['../../outside/outside.png'],
          contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['正常页面'] },
        },
      ],
    });
    assert.equal(traversalAudit.ok, false);
    assert.ok(
      traversalAudit.violations.some(
        (v) => v.code === 'SCREENSHOT_FILE_MISSING_OR_INVALID' && v.subcode === 'SYMLINK_ESCAPE_FORBIDDEN',
      ),
      JSON.stringify(traversalAudit.violations),
    );

    const parentLinkAudit = auditQaReport({
      projectDir: proj,
      reports: [
        {
          ok: true,
          status: 'PASS',
          platform: 'desktop',
          runtimeEvidence: { processLaunched: true, windowVisible: true },
          screenshots: ['linkdir/outside.png'],
          contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['正常页面'] },
        },
      ],
    });
    assert.equal(parentLinkAudit.ok, false);
    assert.ok(
      parentLinkAudit.violations.some(
        (v) => v.code === 'SCREENSHOT_FILE_MISSING_OR_INVALID' && v.subcode === 'SYMLINK_ESCAPE_FORBIDDEN',
      ),
      JSON.stringify(parentLinkAudit.violations),
    );

    const reportPath = join(reportDir, 'qa-report.json');
    writeFileSync(
      reportPath,
      JSON.stringify({
        ok: true,
        status: 'PASS',
        platform: 'desktop',
        telemetry: { totalBackendReqs: 4, resolvedCount: 4, unresolvedCount: 0 },
        runtimeEvidence: { pid: 12345, processLaunched: true, windowVisible: true },
        screenshots: ['beside-report.png'],
        contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['正常页面'] },
        cases: [{ name: 'home', status: 'PASS', ok: true, durationMs: 50, screenshot: 'beside-report.png' }],
      }),
      'utf8',
    );
    const besideOk = auditQaReport({ projectDir: proj, reportPaths: [reportPath] });
    assert.equal(besideOk.ok, true, JSON.stringify(besideOk.violations));
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('21. 红队反事实：helper 封装截屏 + 单行无花括号 if(!ok) 仅失败截屏 + 裸 DOM textContent 找按钮 100% 双红拦截，正例 0 误杀', () => {
  const buildFixture = ({ withPassShot = false, withContentAudit = false } = {}) =>
    [
      'class CdpBridge {',
      '  async send(method, params) { return { data: "" }; }',
      '  async shot(filePath) {',
      '    const r = await this.send("Page.captureScreenshot", { format: "png" });',
      '    return filePath || r.data;',
      '  }',
      '}',
      'const wsUrl = "http://127.0.0.1:9222/json";',
      'const cdp = new CdpBridge();',
      'const findTab = (name) => [...document.querySelectorAll("button")].find((b) => b.textContent === name);',
      'let ok = true;',
      'let shot = null;',
      'if (!ok) {',
      '  shot = await cdp.shot("fail_step_1.png");',
      '}',
      'if (!ok) shot = await cdp.shot("fail_step_2.png");',
      'if (!ok) shot = await cdp.shot("fail_step_3.png");',
      'if (!ok) shot = await cdp.shot("fail_step_4.png");',
      'if (!ok) shot = await cdp.shot("fail_step_5.png");',
      'if (!ok) shot = await cdp.shot("fail_step_6.png");',
      withPassShot ? 'const passEvidence = await cdp.shot("pass_home.png");' : 'const passEvidence = null;',
      withContentAudit
        ? 'const contentIntegrity = detectTextCorruption(visibleText);'
        : 'const btn = findTab("分类");',
      ...Array.from({ length: 24 }, (_, i) => `const check_${i} = ${i} + 1;`),
    ].join('\n');

  const badScan = scanVerifyScriptsForFakeGreen({
    inlineSources: [{ source: 'cdp-real-blind-robot.mjs', code: buildFixture() }],
  });
  assert.equal(badScan.ok, false);
  const badCodes = new Set(badScan.violations.map((v) => v.code));
  assert.ok(badCodes.has('FAIL_ONLY_SCREENSHOT_BLIND_PASS'), JSON.stringify(badScan.violations));
  assert.ok(badCodes.has('GUI_SCRIPT_MISSING_CONTENT_INTEGRITY_CHECK'), JSON.stringify(badScan.violations));
  assert.ok(
    badScan.violations.some((v) => v.subcode === 'SCREENSHOT_ONLY_ON_FAILURE_BRANCH'),
    JSON.stringify(badScan.violations),
  );

  const goodScan = scanVerifyScriptsForFakeGreen({
    inlineSources: [{ source: 'cdp-real-healthy-robot.mjs', code: buildFixture({ withPassShot: true, withContentAudit: true }) }],
  });
  assert.equal(goodScan.ok, true, JSON.stringify(goodScan.violations));
});
