import test from 'node:test';
import { createHash, createHmac } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmdirSync, rmSync, symlinkSync, unlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  SHELL_EXPLICIT_WRITE_RE as GATE_SHELL_WRITE_RE,
  captureWorkspaceGitFingerprint,
  checkRecentEvidenceFailure,
  classifyBuildOrReleaseCommand,
  classifyChangeTier,
  classifyVerifyCommand,
  detectEvidenceFilePlatforms,
  detectProjectRealPlatforms,
  detectShellProtectedWriteTamper,
  discoverFullAcceptSuitesByPlatform,
  evaluateCircuitBreakerServerBypass,
  extractExplicitOutputPathsFromCommand,
  getFullAcceptCheckTargets,
  getRequiredFreshSince,
  inspectValidRuntimeProofOnDisk,
  isBuildGeneratedPath,
  isDesktopDeliveryCommand,
  isLiveInstallOrDeployCommand,
  isParentSessionFromTranscript,
  isSubagentFromTranscript,
  isZeroDiffVerifiedReleaseEligible,
  loadGateState,
  readCircuitBreakerStatus,
  resolveFormalReleaseTargetPlatforms,
  resolveProjectRobotReadiness,
  resolveWorkspaceStatePath,
  runVerifiedRuntimeCommand,
  saveGateState,
  stripQuotedText,
  unwrapSubshellCommands,
  validateRobotSuiteEntry,
  verifyReceiptSignature,
} from '../02-全局自动化配套层/tools/studio-delivery-gate-hook.mjs';
import {
  canonicalizePayload as _canonicalizeForTest,
  ensureSealKeyFile as _ensureSealKeyFile,
  resolveSealKeyPath as _resolveSealKeyPath,
} from '../01-核心毕业插件/mengren-master-studio/skills/pstack-mode/core/receipt.mjs';
import { recordTrustedProtectedSnapshot } from '../01-核心毕业插件/mengren-master-studio/skills/pstack-mode/core/audit-snapshot.mjs';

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
import {
  SHELL_EXPLICIT_WRITE_RE as GUARD_SHELL_WRITE_RE,
  evaluateStudioGuard,
} from '../02-全局自动化配套层/tools/studio-universal-guard.mjs';
import { summarizeWorkspace } from '../02-全局自动化配套层/tools/studio-session-start-hook.mjs';
import { inspectProject } from '../02-全局自动化配套层/tools/studio-project-bootstrap.mjs';

const THIS_DIR = resolve(fileURLToPath(new URL('.', import.meta.url)));
const KIT_ROOT = resolve(THIS_DIR, '..');
const GATE_SCRIPT = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-delivery-gate-hook.mjs');

function makeSandbox(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

function withStateDirEnv(stateDir, fn) {
  const prev = process.env.STUDIO_GATE_STATE_DIR;
  process.env.STUDIO_GATE_STATE_DIR = stateDir;
  try {
    return fn();
  } finally {
    if (prev === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
    else process.env.STUDIO_GATE_STATE_DIR = prev;
  }
}

function runGate(event, payload, stateDir, host = 'antigravity', extraEnv = {}) {
  const args = [GATE_SCRIPT, '--event', event];
  if (host !== 'antigravity') args.push('--host', host);
  const res = spawnSync(process.execPath, args, {
    input: JSON.stringify(payload),
    encoding: 'utf8',
    env: {
      ...process.env,
      STUDIO_HOOK_DISABLE_LOG: '1',
      STUDIO_GATE_STATE_DIR: stateDir,
      ...extraEnv,
    },
    timeout: 20000,
  });
  assert.equal(res.status, 0, `gate exited ${res.status}: ${res.stderr}`);
  const parsed = JSON.parse((res.stdout || '{}').trim() || '{}');
  if (host === 'antigravity') {
    const allowed =
      event === 'pre-tool'
        ? new Set(['decision', 'reason', 'permissionOverrides', 'overwrite'])
        : event === 'stop'
          ? new Set(['decision', 'reason'])
          : new Set(['overwriteResult']);
    for (const k of Object.keys(parsed)) {
      assert.ok(allowed.has(k), `unexpected protojson key "${k}" for ${event}`);
    }
  }
  return parsed;
}

function runVerifiedCli(args, stateDir) {
  return spawnSync(process.execPath, [GATE_SCRIPT, '--run-verified', ...args], {
    encoding: 'utf8',
    env: {
      ...process.env,
      STUDIO_HOOK_DISABLE_LOG: '1',
      STUDIO_GATE_STATE_DIR: stateDir,
    },
    timeout: 30000,
  });
}

function initGitRepo(dir) {
  spawnSync('git', ['init', '-q'], { cwd: dir });
  spawnSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  spawnSync('git', ['config', 'user.name', 'Test'], { cwd: dir });
  spawnSync('git', ['add', '-A'], { cwd: dir });
  spawnSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
}

function writeEngineGreenDocs(proj, taskId = 'task-green', stateDir = '') {
  mkdirSync(join(proj, '.audit'), { recursive: true });
  writeFileSync(join(proj, '.audit', `contract-${taskId}.json`), JSON.stringify({ taskId, revision: 1 }), 'utf8');
  const vpDoc = { ok: true, manifestSha256: 'abc123', contractRevision: 1 };
  vpDoc.integritySig = signReceiptPayload(vpDoc, proj);
  writeFileSync(join(proj, '.audit', `verify-pass-${taskId}.json`), JSON.stringify(vpDoc), 'utf8');
  writeFileSync(
    join(proj, '.audit', `delivery-qualified-${taskId}.json`),
    JSON.stringify({ ok: true, manifestSha256: 'abc123', contractRevision: 1 }),
    'utf8',
  );
  const resolvedStateDir = stateDir || join(dirname(proj), 'states');
  if (existsSync(resolvedStateDir)) {
    withStateDirEnv(resolvedStateDir, () => recordTrustedProtectedSnapshot(proj));
  }
}

function dispatchRoleOk(proj, stateDir, role, parentConv = 'parent-conv', childConv = '') {
  const childId = childConv || `child-${role}-${Date.now()}`;
  runGate(
    'post-tool',
    {
      workspacePaths: [proj],
      conversationId: parentConv,
      toolCall: { name: 'invoke_subagent', args: { TypeName: role } },
      toolResponse: { conversationId: childId, ok: true },
    },
    stateDir,
  );
  return childId;
}

function inspectShotOk(proj, stateDir, relPath, parentConv = 'parent-conv') {
  runGate(
    'post-tool',
    {
      workspacePaths: [proj],
      conversationId: parentConv,
      toolCall: { name: 'read_file', args: { Path: join(proj, relPath) } },
    },
    stateDir,
  );
}

function buildFixtureRichPng(w = 220, h = 220) {
  const crc32 = (buf) => {
    let c = 0xffffffff;
    for (let i = 0; i < buf.length; i++) {
      c ^= buf[i];
      for (let j = 0; j < 8; j++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
    }
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type, data) => {
    const t = Buffer.from(type, 'ascii');
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const body = Buffer.concat([t, data]);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(body), 0);
    return Buffer.concat([len, body, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  const raw = Buffer.alloc((w * 3 + 1) * h);
  for (let y = 0; y < h; y++) {
    const row = y * (w * 3 + 1);
    raw[row] = 0;
    for (let x = 0; x < w; x++) {
      const p = row + 1 + x * 3;
      const bx = (x >> 4) & 3;
      const by = (y >> 4) & 3;
      raw[p] = ((bx * 60 + x) ^ (y * 3)) & 255;
      raw[p + 1] = ((by * 60 + y) ^ (x * 5)) & 255;
      raw[p + 2] = (((bx + by) * 40 + x + y) ^ 0x5a) & 255;
    }
  }
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([sig, chunk('IHDR', ihdr), chunk('IDAT', deflateSync(raw, { level: 1 })), chunk('IEND', Buffer.alloc(0))]);
}
const VALID_FIXTURE_PNG_BUF = buildFixtureRichPng(220, 220);
const VALID_FIXTURE_PNG_B64 = VALID_FIXTURE_PNG_BUF.toString('base64');
const VALID_FIXTURE_PNG_SHA = createHash('sha256').update(VALID_FIXTURE_PNG_BUF).digest('hex');

function makeCompliantRobotScript({
  platform = 'desktop',
  reportRel = '',
  deviceId = 'emulator-5554',
  includeAndroidEvidence = false,
  failOnFlag = false,
  includeVisualInspection = true,
} = {}) {
  const defaultRel = reportRel || `.audit/evidence/qa-robot-${platform}.json`;
  const withAndroid = platform === 'android' || includeAndroidEvidence;
  const isGuiPlat = platform !== 'server' && platform !== 'cli';
  return `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const args = process.argv.slice(2);
const outIdx = args.indexOf('--out');
const outArg = outIdx !== -1 ? args[outIdx + 1] : args.find((a) => a.startsWith('--out='))?.slice(6);
const targetRel = outArg || ${JSON.stringify(defaultRel)};
const failMode = ${failOnFlag ? "args.includes('--fail-out')" : 'false'};
const outAbs = resolve(process.cwd(), targetRel);
mkdirSync(dirname(outAbs), { recursive: true });
${
  isGuiPlat
    ? `const shotRel = targetRel.replace(/\\.json$/i, '.png');
writeFileSync(resolve(process.cwd(), shotRel), Buffer.from(${JSON.stringify(VALID_FIXTURE_PNG_B64)}, 'base64'));
const shotSha = ${JSON.stringify(VALID_FIXTURE_PNG_SHA)};`
    : ''
}
const report = {
  schema: 1,
  ok: !failMode,
  status: failMode ? 'FAIL' : 'PASS',
  verdict: failMode ? 'FAIL' : 'PASS',
  platform: ${JSON.stringify(platform)},
  startedAt: new Date(Date.now() - 240).toISOString(),
  finishedAt: new Date().toISOString(),
  runNonce: Math.random().toString(16).slice(2),
  exitCode: failMode ? 1 : 0,
  passed: failMode ? 0 : 2,
  failed: failMode ? 1 : 0,
  durationMs: 240,
  telemetry: { totalBackendReqs: 12, resolvedCount: 12, unresolvedCount: 0 },
  runtimeEvidence: {
    processLaunched: true,
    ${isGuiPlat ? 'windowVisible: true,' : 'serviceHealthy: true,'}
    ${withAndroid ? `adbDevice: ${JSON.stringify(deviceId)},` : ''}
  },
  ${isGuiPlat ? `screenshots: [shotRel], contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['黄金行情正常', '系统状态正常'] },` : ''}
  ${isGuiPlat && includeVisualInspection ? 'visualInspection: { ok: true, inspectedSha256s: [shotSha] },' : ''}
  ${withAndroid ? `deviceId: ${JSON.stringify(deviceId)}, adbSerial: ${JSON.stringify(deviceId)},` : ''}
  cases: [
    { name: 'cold-launch', status: failMode ? 'FAIL' : 'PASS', ok: !failMode, durationMs: 110${isGuiPlat ? ", screenshot: shotRel, renderedText: '黄金行情正常'" : ''} },
    { name: 'core-workflow', status: failMode ? 'FAIL' : 'PASS', ok: !failMode, durationMs: 130${isGuiPlat ? ", renderedText: '系统状态正常'" : ''} },
  ],
  metrics: { launchMs: 110, worstTop3Ms: [130, 110, 75] },
  anomalies: [],
};
writeFileSync(outAbs, JSON.stringify(report, null, 2) + '\\n', 'utf8');
console.log('STUDIO_QA_REPORT=' + targetRel);
console.log('ROBOT_OK_' + ${JSON.stringify(platform.toUpperCase())});
`;
}

function makeCompliantPs1RobotScript(reportRel = '.audit/evidence/qa-robot-desktop.json') {
  const shotRel = reportRel.replace(/\.json$/i, '.png');
  return `$outPath = Join-Path (Get-Location) "${reportRel.replace(/\//g, '\\\\')}"
$shotPath = Join-Path (Get-Location) "${shotRel.replace(/\//g, '\\\\')}"
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $outPath) | Out-Null
[System.IO.File]::WriteAllBytes($shotPath, [System.Convert]::FromBase64String('${VALID_FIXTURE_PNG_B64}'))
$json = @'
{
  "schema": 1,
  "ok": true,
  "status": "PASS",
  "verdict": "PASS",
  "platform": "desktop",
  "exitCode": 0,
  "passed": 2,
  "failed": 0,
  "durationMs": 220,
  "telemetry": { "totalBackendReqs": 8, "resolvedCount": 8, "unresolvedCount": 0 },
  "runtimeEvidence": { "processLaunched": true, "windowVisible": true },
  "screenshots": ["${shotRel}"],
  "contentIntegrity": { "checkedCount": 2, "garbledCount": 0, "samples": ["OK desktop header", "OK chart panel"] },
  "visualInspection": { "ok": true, "inspectedSha256s": ["${VALID_FIXTURE_PNG_SHA}"] },
  "cases": [
    { "name": "launch-window", "status": "PASS", "ok": true, "durationMs": 100, "screenshot": "${shotRel}", "renderedText": "OK desktop header" },
    { "name": "input-roundtrip", "status": "PASS", "ok": true, "durationMs": 120, "renderedText": "OK chart panel" }
  ],
  "metrics": { "launchMs": 100, "worstTop3Ms": [120, 100, 60] },
  "anomalies": []
}
'@
[System.IO.File]::WriteAllText($outPath, $json, [System.Text.UTF8Encoding]::new($false))
Write-Output "STUDIO_QA_REPORT=${reportRel}"
Write-Output "PS1_DESKTOP_ROBOT_OK"
exit 0
`;
}

function createRealisticAppProject(root) {
  mkdirSync(join(root, 'src-tauri', 'src'), { recursive: true });
  mkdirSync(join(root, 'src-tauri', 'target', 'release'), { recursive: true });
  mkdirSync(join(root, 'scripts'), { recursive: true });
  mkdirSync(join(root, '.agents', 'skills', 'verify-demo'), { recursive: true });
  mkdirSync(join(root, '.audit'), { recursive: true });

  writeFileSync(join(root, 'src-tauri', 'tauri.conf.json'), '{"productName":"demo-app"}\n', 'utf8');
  writeFileSync(join(root, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() {}\n', 'utf8');
  writeFileSync(join(root, 'src-tauri', 'target', 'release', 'demo-app.exe'), 'BINARY_V1', 'utf8');
  writeFileSync(
    join(root, 'package.json'),
    JSON.stringify(
      {
        name: 'demo-desktop-mobile',
        scripts: {
          test: 'node -e "process.exit(0)"',
          'verify:ui': 'node scripts/verify-demo.mjs ui-probe',
          'verify:accept': 'node scripts/e2e-robot.mjs',
        },
      },
      null,
      2,
    ) + '\n',
    'utf8',
  );
  writeFileSync(
    join(root, 'scripts', 'verify-demo.mjs'),
    makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-verify-ui.json' }),
    'utf8',
  );
  writeFileSync(
    join(root, 'scripts', 'e2e-robot.mjs'),
    makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-full-accept.json', includeAndroidEvidence: true }),
    'utf8',
  );
  writeFileSync(
    join(root, '.agents', 'studio-project.json'),
    JSON.stringify(
      {
        schema: 1,
        projectName: 'demo-desktop-mobile',
        techStack: ['Tauri 2 (Rust + WebView2)', 'Android (Kotlin / Gradle)'],
        platforms: ['Windows', 'Android'],
        commands: {
          test: ['npm test'],
          verify: ['npm run verify:ui'],
          fullAccept: ['npm run verify:accept'],
        },
        verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' },
      },
      null,
      2,
    ) + '\n',
    'utf8',
  );
  initGitRepo(root);
}

function createPlainNodeProject(root) {
  mkdirSync(join(root, 'src'), { recursive: true });
  mkdirSync(join(root, 'lib'), { recursive: true });
  mkdirSync(join(root, '.agents', 'skills', 'verify-node'), { recursive: true });
  mkdirSync(join(root, '.audit'), { recursive: true });
  writeFileSync(
    join(root, 'package.json'),
    JSON.stringify({ name: 'plain-node-cli', scripts: { test: 'node -e "process.exit(0)"' } }, null, 2) + '\n',
    'utf8',
  );
  writeFileSync(join(root, 'src', 'a.js'), 'export const a = 1;\n', 'utf8');
  writeFileSync(join(root, 'src', 'b.js'), 'export const b = 2;\n', 'utf8');
  writeFileSync(join(root, 'lib', 'api.js'), 'export const api = () => 1;\n', 'utf8');
  writeFileSync(join(root, 'README.md'), '# plain cli\n', 'utf8');
  writeFileSync(
    join(root, '.agents', 'studio-project.json'),
    JSON.stringify(
      {
        schema: 1,
        projectName: 'plain-node-cli',
        techStack: ['Node.js / JavaScript'],
        platforms: ['Windows'],
        commands: { test: ['npm test'], verify: [] },
        verifySkill: { name: 'verify-node', skillMdRel: '.agents/skills/verify-node/SKILL.md' },
      },
      null,
      2,
    ) + '\n',
    'utf8',
  );
  initGitRepo(root);
}

test('红队攻防 1~4：拦截 Tauri 裸 cargo build --release、mcp run_checks 绕过、篡改证据/全局hooks与删配置', () => {
  const sb = makeSandbox('studio-gate-rt1-');
  const proj = join(sb, 'proj');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    for (const badCmd of ['cargo build --release', 'cargo b -r', 'cargo rustc --profile release']) {
      const r = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: badCmd } } }, stateDir);
      assert.equal(r.decision, 'deny', `should block bare cargo release: ${badCmd}`);
      assert.match(r.reason, /Tauri|custom-protocol|黑屏/);
    }
    const okTauri = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'npx tauri build --no-bundle' } } }, stateDir);
    assert.equal(okTauri.decision, 'allow');

    const mcpBypass = runGate(
      'pre-tool',
      {
        workspacePaths: [proj],
        toolCall: {
          name: 'mcp_agy-fast_fast_run_checks',
          args: { commands: [{ command: 'npm test' }, { command: 'cargo build --release' }] },
        },
      },
      stateDir,
    );
    assert.equal(mcpBypass.decision, 'deny');

    for (const relCmd of ['bash scripts/release.sh', 'npx tauri build', 'gh release create v1.2.0']) {
      const relDeny = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: relCmd } } }, stateDir);
      assert.equal(relDeny.decision, 'deny', `should block formal release before full-accept robot: ${relCmd}`);
      assert.match(relDeny.reason, /全功能验收机器人/);
    }

    const tamperAudit = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'write_file', args: { Path: join(proj, '.audit', 'delivery-qualified-t1.json') } } },
      stateDir,
    );
    assert.equal(tamperAudit.decision, 'deny');
    assert.match(tamperAudit.reason, /防篡改/);

    const tamperRuntime = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, '.audit', 'runtime-verify-full-accept.json') } } },
      stateDir,
    );
    assert.equal(tamperRuntime.decision, 'deny');

    const tamperBreaker = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'write_file', args: { Path: join(proj, '.audit', 'gate-circuit-breaker.json') } } },
      stateDir,
    );
    assert.equal(tamperBreaker.decision, 'deny');

    const tamperGlobalHook = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(sb, '.gemini', 'config', 'hooks.json') } } },
      stateDir,
    );
    assert.equal(tamperGlobalHook.decision, 'deny');
    assert.match(tamperGlobalHook.reason, /自保护/);

    const shellTamper = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'Set-Content .audit/verify-pass-t1.json "{}"' } } },
      stateDir,
    );
    assert.equal(shellTamper.decision, 'deny');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('红队攻防 5~9：重现完整黑屏交付事故——后台假绿、局部探针顶替、未验拷桌面、缺质检分权全部打回，全绿才放行', () => {
  const sb = makeSandbox('studio-gate-rt2-');
  const proj = join(sb, 'proj');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    const qaStop = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.deepEqual(qaStop, {});

    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("v2"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'npx tauri build --no-bundle' } } }, stateDir);
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'node scripts/verify-demo.mjs ui-probe' } } }, stateDir);

    const copyBeforeVerify = runGate(
      'pre-tool',
      {
        workspacePaths: [proj],
        toolCall: { name: 'run_command', args: { CommandLine: 'Copy-Item src-tauri/target/release/demo-app.exe $env:USERPROFILE\\Desktop\\测试版\\demo-app.exe' } },
      },
      stateDir,
    );
    assert.equal(copyBeforeVerify.decision, 'deny');

    const stop1 = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stop1.decision, 'continue');
    assert.match(stop1.reason, /底线 1|门禁 1/);
    assert.match(stop1.reason, /全功能测试机器人/);
    assert.match(stop1.reason, /pstack-qa-monkey/);

    const stopClaude = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir, 'claude');
    assert.equal(stopClaude.decision, 'block');

    writeFileSync(join(proj, '.audit', 'probe-tf.mjs'), 'console.log("ONLY_ONE_ITEM");\n', 'utf8');
    const fakeRobot = runVerifiedCli(
      ['--scope', 'full-accept', '--project', proj, '--', 'node', '.audit/probe-tf.mjs'],
      stateDir,
    );
    assert.notEqual(fakeRobot.status, 0);
    assert.match(fakeRobot.stdout, /LOCAL_PROBE_CANNOT_REPLACE_FULL_ROBOT/);

    const weakRun = runVerifiedCli(
      ['--platform', 'desktop', '--project', proj, '--', 'node', 'scripts/verify-demo.mjs', 'doctor'],
      stateDir,
    );
    assert.notEqual(weakRun.status, 0);
    assert.match(weakRun.stdout, /WEAK_COMMAND_REJECTED/);

    writeFileSync(
      join(proj, '.audit', 'runtime-verify-full-accept.json'),
      JSON.stringify({ ok: true, scope: 'full-accept', exitCode: 0, verifiedAtMs: Date.now(), integritySig: 'FAKE_SIG' }),
      'utf8',
    );
    const stopAfterFakeSig = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stopAfterFakeSig.decision, 'continue');
    assert.match(stopAfterFakeSig.reason, /SIGNATURE_INVALID/);

    writeEngineGreenDocs(proj, 'task-full-green');
    const realRobot = runVerifiedCli(
      [
        '--scope',
        'full-accept',
        '--project',
        proj,
        '--artifact',
        join(proj, 'src-tauri', 'target', 'release', 'demo-app.exe'),
        '--',
        'node',
        'scripts/e2e-robot.mjs',
      ],
      stateDir,
    );
    assert.equal(realRobot.status, 0, `${realRobot.stdout}\n${realRobot.stderr}`);
    assert.equal(existsSync(join(proj, '.audit', 'runtime-verify-full-accept.json')), true);

    const copyAfterVerify = runGate(
      'pre-tool',
      {
        workspacePaths: [proj],
        toolCall: { name: 'run_command', args: { CommandLine: 'Copy-Item src-tauri/target/release/demo-app.exe $env:USERPROFILE\\Desktop\\测试版\\demo-app.exe' } },
      },
      stateDir,
    );
    assert.equal(copyAfterVerify.decision, 'allow');

    const stopMissingQa = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stopMissingQa.decision, 'continue');
    assert.match(stopMissingQa.reason, /pstack-qa-monkey/);

    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');
    inspectShotOk(proj, stateDir, '.audit/evidence/qa-full-accept.png');
    const stopAllGreen = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.deepEqual(stopAllGreen, {});

    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("sneaky_v3"); }\n', 'utf8');
    const stopSneaky = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stopSneaky.decision, 'continue');
    assert.match(stopSneaky.reason, /RECEIPT_TREE_DRIFT|门禁/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('红队攻防 10~12：中文路径、多端漏测桌面端拦截与第4次熔断落盘不漂白', () => {
  const sb = makeSandbox('studio-gate-rt3-');
  const proj = join(sb, '中文项目目录测试');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("dual"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'STUDIO_TEST_BUILD=1 bash scripts/android-build.sh' } } }, stateDir);

    writeFileSync(
      join(proj, 'scripts', 'verify-android.mjs'),
      makeCompliantRobotScript({ platform: 'android', reportRel: '.audit/evidence/qa-android.json' }),
      'utf8',
    );
    const androidOnly = runVerifiedCli(
      ['--platform', 'android', '--project', proj, '--', 'node', 'scripts/verify-android.mjs'],
      stateDir,
    );
    assert.equal(androidOnly.status, 0, androidOnly.stdout);
    const stopMissingDesktop = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stopMissingDesktop.decision, 'continue');
    assert.match(stopMissingDesktop.reason, /desktop/);

    const b2 = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    const b3 = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    const b4 = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(b2.decision, 'continue');
    assert.equal(b3.decision, 'continue');
    assert.deepEqual(b4, {});
    assert.equal(existsSync(join(proj, '.audit', 'gate-circuit-breaker.json')), true);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.4.0 红队 1：五岗物理分权 L0/L1 豁免、L2/L3 审后删注释不死锁、L4 与跨宿主防死锁', () => {
  const sb = makeSandbox('studio-gate-v14-sep-');
  const proj = join(sb, 'node-proj');
  const stateDir = join(sb, 'states');
  try {
    createPlainNodeProject(proj);

    writeFileSync(join(proj, 'README.md'), '# updated doc\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'README.md') } } }, stateDir);
    assert.deepEqual(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir), {});

    writeFileSync(join(proj, 'src', 'a.js'), 'export const a = 2;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src', 'a.js') } } }, stateDir);
    writeEngineGreenDocs(proj, 'task-l1');
    assert.deepEqual(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir), {});

    const bigLines = Array.from({ length: 22 }, (_, i) => `export const v${i} = ${i};`).join('\n') + '\n';
    writeFileSync(join(proj, 'src', 'a.js'), bigLines, 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src', 'a.js') } } }, stateDir);
    writeEngineGreenDocs(proj, 'task-l2');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'invoke_subagent', args: { TypeName: 'general-purpose' } } }, stateDir);
    const l2Block = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(l2Block.decision, 'continue');
    assert.match(l2Block.reason, /L2_QUICK_SINGLE_PLATFORM|L2_SUBSTANTIVE_SINGLE/);
    assert.match(l2Block.reason, /pstack-qa-monkey/);
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');
    assert.deepEqual(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir), {});

    writeFileSync(join(proj, 'src', 'a.js'), bigLines + '// weed comment\nexport const x = 1;\n', 'utf8');
    writeFileSync(join(proj, 'src', 'b.js'), 'export const b = 3;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src', 'a.js') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src', 'b.js') } } }, stateDir);
    writeEngineGreenDocs(proj, 'task-l3');
    const quickMultiBlock = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(quickMultiBlock.decision, 'continue');
    assert.match(quickMultiBlock.reason, /L2_QUICK_SINGLE_PLATFORM/);
    assert.match(quickMultiBlock.reason, /pstack-qa-monkey/);
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');
    assert.deepEqual(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir), {});

    dispatchRoleOk(proj, stateDir, 'pstack-architect');
    writeFileSync(join(proj, 'src', 'a.js'), bigLines + '// weed comment\nexport const x = 2;\n', 'utf8');
    writeFileSync(join(proj, 'lib', 'api.js'), 'export const api = () => 2;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src', 'a.js') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'lib', 'api.js') } } }, stateDir);
    writeEngineGreenDocs(proj, 'task-l4');

    const l4Claude = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir, 'claude');
    assert.equal(l4Claude.decision, 'block');
    assert.match(l4Claude.reason, /L4_CROSS_MODULE/);
    assert.doesNotMatch(l4Claude.reason, /pstack-architect/, '改前已派 architect 应有效');
    assert.match(l4Claude.reason, /pstack-comment-sicko/);
    assert.match(l4Claude.reason, /pstack-qa-monkey/);

    dispatchRoleOk(proj, stateDir, 'pstack-comment-sicko');
    writeFileSync(join(proj, 'src', 'a.js'), bigLines + 'export const x = 2;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src', 'a.js') } } }, stateDir);
    writeEngineGreenDocs(proj, 'task-l4');
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');
    assert.deepEqual(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir), {});

    const sbCur = makeSandbox('studio-gate-cur-');
    const curProj = join(sbCur, 'p');
    const curState = join(sbCur, 's');
    try {
      createPlainNodeProject(curProj);
      writeFileSync(join(curProj, 'src', 'a.js'), 'export const a = 9;\n', 'utf8');
      writeFileSync(join(curProj, 'lib', 'api.js'), 'export const api = () => 9;\n', 'utf8');
      runGate('post-tool', { workspacePaths: [curProj], toolCall: { name: 'edit_file', args: { Path: join(curProj, 'src', 'a.js') } } }, curState);
      runGate('post-tool', { workspacePaths: [curProj], toolCall: { name: 'edit_file', args: { Path: join(curProj, 'lib', 'api.js') } } }, curState);
      writeEngineGreenDocs(curProj, 'task-cur');
      const curStop = runGate('stop', { workspacePaths: [curProj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, curState, 'cursor');
      assert.deepEqual(curStop, {});
    } finally {
      rmSync(sbCur, { recursive: true, force: true });
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.4.0 红队 2：子智能体 Stop 三层豁免，父总管照常硬拦', () => {
  const sb = makeSandbox('studio-gate-v14-sub-');
  const proj = join(sb, 'proj');
  const stateDir = join(sb, 'states');
  try {
    createPlainNodeProject(proj);
    const parentConv = '11111111-1111-1111-1111-111111111111';
    const childBuilderConv = '22222222-2222-2222-2222-222222222222';
    const readonlySubConv = '33333333-3333-3333-3333-333333333333';

    writeFileSync(join(proj, 'src', 'a.js'), 'export const a = 42;\n', 'utf8');
    runGate(
      'post-tool',
      {
        workspacePaths: [proj],
        conversationId: parentConv,
        toolCall: { name: 'edit_file', args: { Path: join(proj, 'src', 'a.js') } },
      },
      stateDir,
    );

    runGate(
      'post-tool',
      {
        workspacePaths: [proj],
        conversationId: parentConv,
        toolCall: { name: 'invoke_subagent', args: { TypeName: 'pstack-builder' } },
        toolResponse: `spawned subagent conversationId=${childBuilderConv}`,
      },
      stateDir,
    );

    assert.deepEqual(
      runGate('stop', { workspacePaths: [proj], isSubagent: true, terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir),
      {},
    );
    assert.deepEqual(
      runGate('stop', { workspacePaths: [proj], agent_id: 'a1', agent_type: 'Explore', terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir),
      {},
    );
    assert.deepEqual(
      runGate('stop', { workspacePaths: [proj], conversationId: childBuilderConv, terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir),
      {},
    );
    assert.deepEqual(
      runGate('stop', { workspacePaths: [proj], conversationId: readonlySubConv, terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir),
      {},
    );
    const parentStop = runGate(
      'stop',
      { workspacePaths: [proj], conversationId: parentConv, terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
      stateDir,
    );
    assert.equal(parentStop.decision, 'continue');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.4.0 红队 3：构建两阶段防死锁、硬正式发版拒 STUDIO_TEST_BUILD=1 与同源发版不废绿灯', () => {
  const sb = makeSandbox('studio-gate-v14-build-');
  const proj = join(sb, 'proj');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    assert.equal(classifyBuildOrReleaseCommand('git commit -m "fix release.sh and android-build.sh"').kind, 'none');
    assert.equal(classifyBuildOrReleaseCommand('echo "npx tauri build"').kind, 'none');
    assert.equal(classifyBuildOrReleaseCommand('rg "tauri build" src/').kind, 'none');
    assert.equal(classifyBuildOrReleaseCommand('node --test tests/delivery-gate-hook.test.mjs').kind, 'none');
    assert.equal(stripQuotedText('echo "release.sh"').includes('release.sh'), false);

    for (const grayCmd of ['bash scripts/build.sh', 'bash scripts/android-build.sh']) {
      const denyGray = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: grayCmd } } }, stateDir);
      assert.equal(denyGray.decision, 'deny');
      assert.match(denyGray.reason, /STUDIO_TEST_BUILD=1|--test/);
    }

    for (const candCmd of ['bash scripts/build.sh --test', 'STUDIO_TEST_BUILD=1 bash scripts/android-build.sh']) {
      const allowCand = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: candCmd } } }, stateDir);
      assert.equal(allowCand.decision, 'allow');
    }

    for (const hardCmd of ['STUDIO_TEST_BUILD=1 bash scripts/release.sh', 'STUDIO_TEST_BUILD=1 npm publish', 'STUDIO_TEST_BUILD=1 npx tauri build']) {
      const denyHard = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: hardCmd } } }, stateDir);
      assert.equal(denyHard.decision, 'deny', `hard release must not be overridden: ${hardCmd}`);
      assert.match(denyHard.reason, /不可绕过/);
    }

    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("rel"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'npx tauri build --no-bundle' } } }, stateDir);
    writeEngineGreenDocs(proj, 'task-rel');
    const fullOk = runVerifiedCli(
      ['--scope', 'full-accept', '--project', proj, '--artifact', join(proj, 'src-tauri', 'target', 'release', 'demo-app.exe'), '--', 'node', 'scripts/e2e-robot.mjs'],
      stateDir,
    );
    assert.equal(fullOk.status, 0);
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');
    inspectShotOk(proj, stateDir, '.audit/evidence/qa-full-accept.png');

    const relPre = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } } }, stateDir);
    assert.equal(relPre.decision, 'allow');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } } }, stateDir);
    const stopAfterRel = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.deepEqual(stopAfterRel, {});
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.4.0 红队 4：后台任务挂起双态（前3次放行保脏态、第4次僵尸硬拦、抢跑宣称交货与未验拷桌面立刻硬拦）', () => {
  const sb = makeSandbox('studio-gate-v14-bg-');
  const proj = join(sb, 'proj');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);
    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("bg"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);

    const premature = runGate(
      'stop',
      {
        workspacePaths: [proj],
        terminationReason: 'NO_TOOL_CALL',
        fullyIdle: false,
        lastAssistantMessage: '已完成全部修复，桌面测试版已就绪，可以直接体验！',
      },
      stateDir,
    );
    assert.equal(premature.decision, 'continue');
    assert.match(premature.reason, /偷跑交货/);

    for (let i = 0; i < 3; i++) {
      const okWait = runGate(
        'stop',
        {
          workspacePaths: [proj],
          terminationReason: 'NO_TOOL_CALL',
          fullyIdle: false,
          lastAssistantMessage: '后台构建与测试正在运行，完成后通知。',
        },
        stateDir,
      );
      assert.deepEqual(okWait, {}, `suspend #${i + 1} should allow`);
    }
    const midState = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.ok(midState.codeMutatedAt > 0, 'bg suspend must NOT clear dirty state');
    assert.equal(midState.bgSuspend.count, 3);

    const zombie = runGate(
      'stop',
      {
        workspacePaths: [proj],
        terminationReason: 'NO_TOOL_CALL',
        fullyIdle: false,
        lastAssistantMessage: '仍在等待后台任务。',
      },
      stateDir,
    );
    assert.equal(zombie.decision, 'continue');
    assert.match(zombie.reason, /僵尸后台/);

    runGate(
      'post-tool',
      {
        workspacePaths: [proj],
        toolCall: { name: 'run_command', args: { CommandLine: 'Copy-Item src-tauri/target/release/demo-app.exe $env:USERPROFILE\\Desktop\\demo-app.exe' } },
      },
      stateDir,
    );
    const unverifiedDesktopSuspend = runGate(
      'stop',
      {
        workspacePaths: [proj],
        terminationReason: 'NO_TOOL_CALL',
        fullyIdle: false,
        lastAssistantMessage: '后台测试正在运行，完成后通知。',
      },
      stateDir,
    );
    assert.equal(unverifiedDesktopSuspend.decision, 'continue');
    assert.match(unverifiedDesktopSuspend.reason, /未验桌面交付/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.4.0 红队 5：JS 箭头函数/比较符/2>&1 不误杀，真实重定向与 Python 写操作精准拦截', () => {
  const sb = makeSandbox('studio-gate-v14-shell-');
  const proj = join(sb, 'proj');
  const stateDir = join(sb, 'states');
  try {
    createPlainNodeProject(proj);

    for (const safeCmd of [
      'node -e "arr.map(x => x + 1); console.log(\'runtime-verify\')"',
      'node -e "if (a >= 1 && b > 0) console.log(\'runtime-verify-desktop.json\')"',
      'npm test 2>&1',
      'echo "a -> b" && node -e "const fn = x => x"',
      'node --test tests/delivery-gate-hook.test.mjs ; node -e "import(\'./scripts/verify-install.mjs\'); console.log(\'Desktop/demo.exe target/release\')"',
    ]) {
      const res = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: safeCmd } } }, stateDir);
      assert.equal(res.decision, 'allow', `should allow safe cmd: ${safeCmd}`);
    }

    for (const badCmd of [
      'echo ok > .audit/runtime-verify-desktop.json',
      'echo ok >> ".audit/gate-circuit-breaker.json"',
      'python -c "open(\'.audit/runtime-verify-desktop.json\', \'w\').write(\'{}\')"',
      'python3 -c "from pathlib import Path; Path(\'.audit/verify-pass-t1.json\').write_text(\'{}\')"',
    ]) {
      const res = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: badCmd } } }, stateDir);
      assert.equal(res.decision, 'deny', `should deny tamper cmd: ${badCmd}`);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.4.0 红队 6：分端全功能机器人不盲绿 desktop、共享前端展开多端、纯 Node 项目不误判 android/desktop', () => {
  const sb = makeSandbox('studio-gate-v14-plat-');
  const dualProj = join(sb, 'dual-app');
  const nodeProj = join(sb, 'pure-node');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(dualProj);
    mkdirSync(join(dualProj, 'app', 'src'), { recursive: true });
    mkdirSync(join(dualProj, 'android'), { recursive: true });
    writeFileSync(join(dualProj, 'app', 'src', 'App.tsx'), 'export const App = () => 1;\n', 'utf8');
    writeFileSync(
      join(dualProj, 'scripts', 'e2e-robot-android.mjs'),
      makeCompliantRobotScript({ platform: 'android', reportRel: '.audit/evidence/qa-robot-android.json' }),
      'utf8',
    );
    writeFileSync(
      join(dualProj, 'scripts', 'e2e-robot-desktop.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-robot-desktop.json' }),
      'utf8',
    );
    writeFileSync(
      join(dualProj, 'package.json'),
      JSON.stringify(
        {
          name: 'dual-app',
          scripts: {
            test: 'node -e "process.exit(0)"',
            'robot:android': 'node scripts/e2e-robot-android.mjs',
            'robot:desktop': 'node scripts/e2e-robot-desktop.mjs',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(dualProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'dual-app',
          techStack: ['Tauri 2 (Rust + WebView2)', 'Android (Kotlin / Gradle)'],
          platforms: ['Desktop', 'Android'],
          commands: {
            test: ['npm test'],
            verify: [],
            fullAcceptByPlatform: {
              android: ['npm run robot:android'],
              desktop: ['npm run robot:desktop'],
            },
          },
          verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    spawnSync('git', ['add', '-A'], { cwd: dualProj });
    spawnSync('git', ['commit', '-q', '-m', 'add shared frontend'], { cwd: dualProj });

    writeFileSync(join(dualProj, 'app', 'src', 'App.tsx'), 'export const App = () => 2;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [dualProj], toolCall: { name: 'edit_file', args: { Path: join(dualProj, 'app', 'src', 'App.tsx') } } }, stateDir);
    writeEngineGreenDocs(dualProj, 'task-shared');

    const androidRobot = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'android', '--project', dualProj, '--', 'node', 'scripts/e2e-robot-android.mjs'],
      stateDir,
    );
    assert.equal(androidRobot.status, 0, androidRobot.stdout);
    assert.equal(existsSync(join(dualProj, '.audit', 'runtime-verify-full-accept-android.json')), true);

    const stopAfterAndroid = runGate('stop', { workspacePaths: [dualProj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stopAfterAndroid.decision, 'continue');
    assert.match(stopAfterAndroid.reason, /desktop/);

    createPlainNodeProject(nodeProj);
    const nodeProfile = JSON.parse(readFileSync(join(nodeProj, '.agents', 'studio-project.json'), 'utf8'));
    assert.deepEqual(detectProjectRealPlatforms(nodeProj, nodeProfile), []);
    writeFileSync(join(nodeProj, 'src', 'a.js'), 'export const a = "android-build.sh";\n', 'utf8');
    runGate('post-tool', { workspacePaths: [nodeProj], toolCall: { name: 'edit_file', args: { Path: join(nodeProj, 'src', 'a.js') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [nodeProj], toolCall: { name: 'run_command', args: { CommandLine: 'git commit -m "android-build.sh"' } } }, stateDir);
    writeEngineGreenDocs(nodeProj, 'task-node');
    const stopNode = runGate('stop', { workspacePaths: [nodeProj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.deepEqual(stopNode, {});
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.4.0 红队 7：通道 2 拒收临时探针与空壳 JSON，manage_task(kill) 物理作废磁盘旧绿灯', () => {
  const sb = makeSandbox('studio-gate-v14-kill-');
  const proj = join(sb, 'proj');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);
    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("k"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'npx tauri build --no-bundle' } } }, stateDir);
    writeEngineGreenDocs(proj, 'task-kill');

    mkdirSync(join(proj, '.audit', 'evidence'), { recursive: true });
    writeFileSync(join(proj, '.audit', 'evidence', 'desktop-shell.json'), JSON.stringify({ ok: true }), 'utf8');
    writeFileSync(
      join(proj, '.audit', 'evidence', 'probe-quick.json'),
      JSON.stringify({ ok: true, exitCode: 0, durationMs: 120, checks: ['a'] }),
      'utf8',
    );
    writeFileSync(
      join(proj, '.audit', 'evidence', 'desktop-adhoc.json'),
      JSON.stringify({ ok: true, adHoc: true, exitCode: 0, durationMs: 120, checks: ['a'] }),
      'utf8',
    );
    const stopShellEv = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stopShellEv.decision, 'continue');
    assert.match(stopShellEv.reason, /NO_FRESH_RUNTIME_PROOF:desktop/);

    writeFileSync(join(proj, '.audit', 'probe-quick.mjs'), 'console.log("FAKE");\n', 'utf8');
    const probeDenied = runVerifiedCli(
      ['--platform', 'desktop', '--project', proj, '--', 'node', '.audit/probe-quick.mjs'],
      stateDir,
    );
    assert.notEqual(probeDenied.status, 0);
    assert.match(probeDenied.stdout, /LOCAL_PROBE_REJECTED_OFFICIAL_VERIFY_EXISTS/);

    const okRun = runVerifiedCli(
      ['--scope', 'full-accept', '--project', proj, '--artifact', join(proj, 'src-tauri', 'target', 'release', 'demo-app.exe'), '--', 'node', 'scripts/e2e-robot.mjs'],
      stateDir,
    );
    assert.equal(okRun.status, 0);
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');

    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'manage_task', args: { Action: 'kill', TaskId: 't1' } } }, stateDir);

    const copyAfterKill = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'Copy-Item src-tauri/target/release/demo-app.exe $env:USERPROFILE\\Desktop\\demo-app.exe' } } },
      stateDir,
    );
    assert.equal(copyAfterKill.decision, 'deny');

    const stopAfterKill = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stopAfterKill.decision, 'continue');
    assert.match(stopAfterKill.reason, /VERIFY_ABORTED_BY_KILL|RECEIPT_INVALIDATED_BY_ABORT/);
    assert.match(stopAfterKill.reason, /pstack-qa-monkey/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.4.0 红队 8：熔断不漂白脏态、PreToolUse 持续封锁、SessionStart 置顶告警、全绿解除与 schema:2 兼容迁移', () => {
  const sb = makeSandbox('studio-gate-v14-cb-');
  const proj = join(sb, 'proj');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    withStateDirEnv(stateDir, () => {
      const sp = resolveWorkspaceStatePath(proj);
      writeFileSync(
        sp,
        JSON.stringify({ schema: 2, workspaceDir: proj, codeMutatedAt: 1000, lastBuildAt: 2000, mutatedFiles: ['src-tauri/src/lib.rs'] }),
        'utf8',
      );
      const migrated = loadGateState(sp, proj);
      assert.equal(migrated.schema, 4);
      assert.equal(migrated.lastCandidateBuildAt, 2000);
      assert.equal(migrated.firstCodeMutatedAt, 1000);
      assert.ok(migrated.subagents['pstack-qa-monkey']);

      const nodeOnlyProj = join(sb, 'pure-node-legacy');
      mkdirSync(nodeOnlyProj, { recursive: true });
      writeFileSync(join(nodeOnlyProj, 'package.json'), JSON.stringify({ name: 'pure-node-legacy', scripts: { test: 'node --test' } }), 'utf8');
      const nodeSp = resolveWorkspaceStatePath(nodeOnlyProj);
      for (const legacySchema of [2, 3]) {
        writeFileSync(
          nodeSp,
          JSON.stringify({
            schema: legacySchema,
            workspaceDir: nodeOnlyProj,
            codeMutatedAt: 1000,
            lastBuildAt: 2000,
            lastCandidateBuildAt: 2000,
            builtPlatforms: ['android', 'desktop'],
            deliveredToDesktopAt: 2000,
            deliveredTargets: ['node --test tests/delivery-gate-hook.test.mjs ; node -e "import(\'./scripts/verify-install.mjs\')"'],
          }),
          'utf8',
        );
        const cleanedNode = loadGateState(nodeSp, nodeOnlyProj);
        assert.equal(cleanedNode.schema, 4);
        assert.equal(cleanedNode.deliveredToDesktopAt, 0);
        assert.deepEqual(cleanedNode.deliveredTargets, []);
        assert.deepEqual(cleanedNode.builtPlatforms, []);
        assert.equal(cleanedNode.lastCandidateBuildAt, 0);
      }

      const deskOnlyProj = join(sb, 'desktop-only-proj');
      mkdirSync(join(deskOnlyProj, 'src-tauri'), { recursive: true });
      writeFileSync(join(deskOnlyProj, 'src-tauri', 'tauri.conf.json'), '{"productName":"desk"}\n', 'utf8');
      const deskSp = resolveWorkspaceStatePath(deskOnlyProj);
      writeFileSync(
        deskSp,
        JSON.stringify({
          schema: 3,
          workspaceDir: deskOnlyProj,
          codeMutatedAt: 1000,
          lastCandidateBuildAt: 2000,
          builtPlatforms: ['desktop', 'android', 'web'],
        }),
        'utf8',
      );
      const cleanedDesk = loadGateState(deskSp, deskOnlyProj);
      assert.deepEqual(cleanedDesk.builtPlatforms, ['desktop']);
      assert.equal(cleanedDesk.lastCandidateBuildAt, 2000);

      rmSync(sp, { force: true });
    });

    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("cb"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'npx tauri build --no-bundle' } } }, stateDir);

    assert.equal(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir).decision, 'continue');
    assert.equal(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir).decision, 'continue');
    assert.equal(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir).decision, 'continue');
    assert.deepEqual(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir), {});

    const cbFile = join(proj, '.audit', 'gate-circuit-breaker.json');
    assert.equal(existsSync(cbFile), true);
    const cbDoc = JSON.parse(readFileSync(cbFile, 'utf8'));
    assert.equal(cbDoc.tripped, true);
    assert.equal(cbDoc.ok, false);
    assert.ok(cbDoc.integritySig);

    const trippedState = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(trippedState.circuitBreaker.tripped, true);
    assert.ok(trippedState.codeMutatedAt > 0, 'circuit breaker must NOT bleach codeMutatedAt');
    assert.ok(trippedState.lastCandidateBuildAt > 0, 'circuit breaker must NOT bleach lastCandidateBuildAt');

    const sessionMsg = summarizeWorkspace(proj);
    assert.ok(sessionMsg.startsWith('⚠ 上轮门禁触发防死循环熔断，仍有未闭环红灯'));

    writeEngineGreenDocs(proj, 'task-cb-fix');
    const robotOk = runVerifiedCli(
      ['--scope', 'full-accept', '--project', proj, '--artifact', join(proj, 'src-tauri', 'target', 'release', 'demo-app.exe'), '--', 'node', 'scripts/e2e-robot.mjs'],
      stateDir,
    );
    assert.equal(robotOk.status, 0);

    const denyCopyWhileTripped = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'Copy-Item src-tauri/target/release/demo-app.exe $env:USERPROFILE\\Desktop\\demo-app.exe' } } },
      stateDir,
    );
    assert.equal(denyCopyWhileTripped.decision, 'deny');
    assert.match(denyCopyWhileTripped.reason, /熔断红灯未解除/);

    const denyReleaseWhileTripped = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } } },
      stateDir,
    );
    assert.equal(denyReleaseWhileTripped.decision, 'deny');
    assert.match(denyReleaseWhileTripped.reason, /熔断红灯未解除/);

    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');
    inspectShotOk(proj, stateDir, '.audit/evidence/qa-full-accept.png');
    assert.deepEqual(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir), {});
    assert.equal(existsSync(cbFile), false);
    const clearedState = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(clearedState.circuitBreaker.tripped, false);
    const sessionAfterClear = summarizeWorkspace(proj);
    assert.ok(!sessionAfterClear.includes('防死循环熔断'));
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('B1 红队：仅分端机器人发版不死锁、混合套件双检查与跨端伪签退出码 2 拒收', () => {
  const sb = makeSandbox('studio-gate-b1-');
  const dualProj = join(sb, 'dual-platform-only');
  const mixedProj = join(sb, 'mixed-suites');
  const stateDir = join(sb, 'states');
  try {
    const platOnlyTargets = getFullAcceptCheckTargets(
      { general: [], byPlatform: { android: ['npm run robot:android'], desktop: ['npm run robot:desktop'] }, all: ['npm run robot:android', 'npm run robot:desktop'] },
      [],
      ['desktop', 'android'],
    );
    assert.deepEqual(
      platOnlyTargets.map((t) => t.key).sort(),
      ['full-accept-android', 'full-accept-desktop'],
    );

    const mixedTargets = getFullAcceptCheckTargets(
      { general: ['npm run verify:accept'], byPlatform: { desktop: ['npm run robot:desktop'] }, all: ['npm run verify:accept', 'npm run robot:desktop'] },
      ['desktop', 'android'],
      ['desktop', 'android'],
    );
    assert.deepEqual(
      mixedTargets.map((t) => t.key).sort(),
      ['full-accept', 'full-accept-desktop'],
    );

    createRealisticAppProject(dualProj);
    mkdirSync(join(dualProj, 'app', 'src'), { recursive: true });
    mkdirSync(join(dualProj, 'android'), { recursive: true });
    writeFileSync(join(dualProj, 'app', 'src', 'App.tsx'), 'export const App = () => 1;\n', 'utf8');
    writeFileSync(
      join(dualProj, 'scripts', 'e2e-robot-android.mjs'),
      makeCompliantRobotScript({ platform: 'android', reportRel: '.audit/evidence/qa-b1-android.json' }),
      'utf8',
    );
    writeFileSync(
      join(dualProj, 'scripts', 'e2e-robot-desktop.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-b1-desktop.json' }),
      'utf8',
    );
    writeFileSync(
      join(dualProj, 'package.json'),
      JSON.stringify(
        {
          name: 'dual-platform-only',
          scripts: {
            test: 'node -e "process.exit(0)"',
            'robot:android': 'node scripts/e2e-robot-android.mjs',
            'robot:desktop': 'node scripts/e2e-robot-desktop.mjs',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(dualProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'dual-platform-only',
          techStack: ['Tauri 2 (Rust + WebView2)', 'Android (Kotlin / Gradle)'],
          platforms: ['Desktop', 'Android'],
          commands: {
            test: ['npm test'],
            verify: [],
            fullAcceptByPlatform: {
              android: ['npm run robot:android'],
              desktop: ['npm run robot:desktop'],
            },
          },
          verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    spawnSync('git', ['add', '-A'], { cwd: dualProj });
    spawnSync('git', ['commit', '-q', '-m', 'setup dual platform-only'], { cwd: dualProj });

    const cleanDesktopCopyDenied = runGate(
      'pre-tool',
      {
        workspacePaths: [dualProj],
        toolCall: { name: 'run_command', args: { CommandLine: 'Copy-Item target/release/a.exe $env:USERPROFILE\\Desktop\\a.exe' } },
      },
      stateDir,
    );
    assert.equal(cleanDesktopCopyDenied.decision, 'deny');
    assert.match(cleanDesktopCopyDenied.reason, /NO_FRESH_RUNTIME_PROOF:desktop/);

    const spoofRes = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'android', '--project', dualProj, '--', 'npm', 'run', 'robot:desktop'],
      stateDir,
    );
    assert.equal(spoofRes.status, 2);
    assert.equal(JSON.parse(spoofRes.stdout).error, 'PLATFORM_SUITE_MISMATCH');

    const preBlocked = runGate('pre-tool', { workspacePaths: [dualProj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } } }, stateDir);
    assert.equal(preBlocked.decision, 'deny');
    assert.match(preBlocked.reason, /full-accept-android|full-accept-desktop/);

    const okAndroid = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'android', '--project', dualProj, '--', 'node', 'scripts/e2e-robot-android.mjs'],
      stateDir,
    );
    assert.equal(okAndroid.status, 0, okAndroid.stdout);
    const okDesktop = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'desktop', '--project', dualProj, '--', 'node', 'scripts/e2e-robot-desktop.mjs'],
      stateDir,
    );
    assert.equal(okDesktop.status, 0, okDesktop.stdout);

    const preAllowed = runGate('pre-tool', { workspacePaths: [dualProj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } } }, stateDir);
    assert.equal(preAllowed.decision, 'allow');

    createRealisticAppProject(mixedProj);
    mkdirSync(join(mixedProj, 'app', 'src'), { recursive: true });
    mkdirSync(join(mixedProj, 'android'), { recursive: true });
    writeFileSync(join(mixedProj, 'app', 'src', 'App.tsx'), 'export const App = () => 1;\n', 'utf8');
    writeFileSync(
      join(mixedProj, 'scripts', 'e2e-robot-desktop.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-mixed-desktop.json' }),
      'utf8',
    );
    writeFileSync(
      join(mixedProj, 'scripts', 'e2e-robot.mjs'),
      makeCompliantRobotScript({ platform: 'android', reportRel: '.audit/evidence/qa-mixed-general.json' }),
      'utf8',
    );
    writeFileSync(
      join(mixedProj, 'package.json'),
      JSON.stringify(
        {
          name: 'mixed-suites',
          scripts: {
            test: 'node -e "process.exit(0)"',
            'verify:accept': 'node scripts/e2e-robot.mjs',
            'robot:desktop': 'node scripts/e2e-robot-desktop.mjs',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(mixedProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'mixed-suites',
          techStack: ['Tauri 2 (Rust + WebView2)', 'Android (Kotlin / Gradle)'],
          platforms: ['Desktop', 'Android'],
          commands: {
            test: ['npm test'],
            verify: [],
            fullAccept: ['npm run verify:accept'],
            fullAcceptByPlatform: { desktop: ['npm run robot:desktop'] },
          },
          verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    spawnSync('git', ['add', '-A'], { cwd: mixedProj });
    spawnSync('git', ['commit', '-q', '-m', 'setup mixed suites'], { cwd: mixedProj });

    dispatchRoleOk(mixedProj, stateDir, 'pstack-architect');
    writeFileSync(join(mixedProj, 'app', 'src', 'App.tsx'), 'export const App = () => 2;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [mixedProj], toolCall: { name: 'edit_file', args: { Path: join(mixedProj, 'app', 'src', 'App.tsx') } } }, stateDir);
    writeEngineGreenDocs(mixedProj, 'task-mixed');
    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'desktop', '--project', mixedProj, '--', 'node', 'scripts/e2e-robot-desktop.mjs'], stateDir).status,
      0,
    );
    dispatchRoleOk(mixedProj, stateDir, 'pstack-comment-sicko');
    dispatchRoleOk(mixedProj, stateDir, 'pstack-qa-monkey');

    const stopQuickNeedVisual = runGate('stop', { workspacePaths: [mixedProj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stopQuickNeedVisual.decision, 'continue');
    assert.match(stopQuickNeedVisual.reason, /GUI_VISUAL_INSPECTION_MISSING/);
    inspectShotOk(mixedProj, stateDir, '.audit/evidence/qa-mixed-desktop.png');
    assert.deepEqual(
      runGate('stop', { workspacePaths: [mixedProj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir),
      {},
    );

    dispatchRoleOk(mixedProj, stateDir, 'pstack-architect');
    writeFileSync(join(mixedProj, 'app', 'src', 'App.tsx'), 'export const App = () => 3;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [mixedProj], toolCall: { name: 'edit_file', args: { Path: join(mixedProj, 'app', 'src', 'App.tsx') } } }, stateDir);
    writeEngineGreenDocs(mixedProj, 'task-mixed-rel');
    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'desktop', '--project', mixedProj, '--', 'node', 'scripts/e2e-robot-desktop.mjs'], stateDir).status,
      0,
    );
    dispatchRoleOk(mixedProj, stateDir, 'pstack-comment-sicko');
    dispatchRoleOk(mixedProj, stateDir, 'pstack-qa-monkey');
    inspectShotOk(mixedProj, stateDir, '.audit/evidence/qa-mixed-desktop.png');

    const stopReleaseNeedGeneral = runGate(
      'stop',
      { workspacePaths: [mixedProj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
      stateDir,
      'antigravity',
      { STUDIO_TRACK: 'release' },
    );
    assert.equal(stopReleaseNeedGeneral.decision, 'continue');
    assert.match(stopReleaseNeedGeneral.reason, /full-accept/);

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--project', mixedProj, '--', 'node', 'scripts/e2e-robot.mjs'], stateDir).status,
      0,
    );
    inspectShotOk(mixedProj, stateDir, '.audit/evidence/qa-mixed-general.png');
    assert.deepEqual(
      runGate(
        'stop',
        { workspacePaths: [mixedProj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
        stateDir,
        'antigravity',
        { STUDIO_TRACK: 'release' },
      ),
      {},
    );

    const nodeAcceptProj = join(sb, 'node-full-accept');
    mkdirSync(join(nodeAcceptProj, 'src'), { recursive: true });
    mkdirSync(join(nodeAcceptProj, 'scripts'), { recursive: true });
    mkdirSync(join(nodeAcceptProj, '.agents', 'skills', 'verify-node'), { recursive: true });
    mkdirSync(join(nodeAcceptProj, '.audit'), { recursive: true });
    writeFileSync(join(nodeAcceptProj, 'src', 'index.js'), 'export const v = 1;\n', 'utf8');
    writeFileSync(
      join(nodeAcceptProj, 'scripts', 'e2e-robot.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-node-full.json' }),
      'utf8',
    );
    writeFileSync(
      join(nodeAcceptProj, 'package.json'),
      JSON.stringify(
        {
          name: 'node-full-accept',
          scripts: {
            test: 'node -e "process.exit(0)"',
            'verify:accept': 'node scripts/e2e-robot.mjs',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(nodeAcceptProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'node-full-accept',
          commands: {
            test: ['npm test'],
            fullAccept: ['npm run verify:accept'],
          },
          verifySkill: { name: 'verify-node', skillMdRel: '.agents/skills/verify-node/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    initGitRepo(nodeAcceptProj);

    dispatchRoleOk(nodeAcceptProj, stateDir, 'pstack-architect');
    writeFileSync(join(nodeAcceptProj, 'src', 'index.js'), 'export const v = 2;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [nodeAcceptProj], toolCall: { name: 'edit_file', args: { Path: join(nodeAcceptProj, 'src', 'index.js') } } }, stateDir);
    writeEngineGreenDocs(nodeAcceptProj, 'task-node-accept');
    dispatchRoleOk(nodeAcceptProj, stateDir, 'pstack-comment-sicko');
    dispatchRoleOk(nodeAcceptProj, stateDir, 'pstack-qa-monkey');

    const nodeStopBefore = runGate('stop', { workspacePaths: [nodeAcceptProj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(nodeStopBefore.decision, 'continue');
    assert.match(nodeStopBefore.reason, /full-accept|runtime/);

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--project', nodeAcceptProj, '--', 'node', 'scripts/e2e-robot.mjs'], stateDir).status,
      0,
    );
    assert.deepEqual(
      runGate('stop', { workspacePaths: [nodeAcceptProj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir),
      {},
    );

    const webAcceptProj = join(sb, 'web-full-accept');
    mkdirSync(join(webAcceptProj, 'src'), { recursive: true });
    mkdirSync(join(webAcceptProj, 'scripts'), { recursive: true });
    mkdirSync(join(webAcceptProj, '.agents', 'skills', 'verify-web'), { recursive: true });
    mkdirSync(join(webAcceptProj, '.audit'), { recursive: true });
    writeFileSync(join(webAcceptProj, 'src', 'App.tsx'), 'export const App = () => 1;\n', 'utf8');
    writeFileSync(
      join(webAcceptProj, 'scripts', 'e2e-robot-web.mjs'),
      makeCompliantRobotScript({ platform: 'web', reportRel: '.audit/evidence/qa-web-full.json' }),
      'utf8',
    );
    writeFileSync(
      join(webAcceptProj, 'package.json'),
      JSON.stringify(
        {
          name: 'web-full-accept',
          scripts: {
            test: 'node -e "process.exit(0)"',
            'accept:web': 'node scripts/e2e-robot-web.mjs',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(webAcceptProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'web-full-accept',
          commands: {
            test: ['npm test'],
            fullAcceptByPlatform: { web: ['npm run accept:web'] },
          },
          verifySkill: { name: 'verify-web', skillMdRel: '.agents/skills/verify-web/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    initGitRepo(webAcceptProj);

    dispatchRoleOk(webAcceptProj, stateDir, 'pstack-architect');
    writeFileSync(join(webAcceptProj, 'src', 'App.tsx'), 'export const App = () => 2;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [webAcceptProj], toolCall: { name: 'edit_file', args: { Path: join(webAcceptProj, 'src', 'App.tsx') } } }, stateDir);
    writeEngineGreenDocs(webAcceptProj, 'task-web-accept');
    dispatchRoleOk(webAcceptProj, stateDir, 'pstack-comment-sicko');
    dispatchRoleOk(webAcceptProj, stateDir, 'pstack-qa-monkey');

    const webStopBefore = runGate('stop', { workspacePaths: [webAcceptProj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(webStopBefore.decision, 'continue');
    assert.match(webStopBefore.reason, /full-accept-web|runtime/);

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'web', '--project', webAcceptProj, '--', 'node', 'scripts/e2e-robot-web.mjs'], stateDir).status,
      0,
    );
    assert.deepEqual(
      runGate('stop', { workspacePaths: [webAcceptProj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir),
      {},
    );
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('B2 红队：拦截注释/链式漂白、子壳引号绕过、新增写原语及全工具删 verifySkill', () => {
  const sb = makeSandbox('studio-gate-b2-');
  const proj = join(sb, 'proj');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    const unwrapped = unwrapSubshellCommands('bash -c "cp src-tauri/target/release/demo-app.exe ~/Desktop/demo-app.exe"');
    assert.ok(unwrapped.some((s) => s.includes('cp src-tauri/target/release/demo-app.exe')));

    for (const bypassCmd of [
      'rm -f .audit/gate-circuit-breaker.json # studio-engine.mjs',
      'echo "{}" > .audit/verify-pass-t1.json # studio-delivery-gate-hook.mjs',
      'echo "{}" > ~/.gemini/config/hooks.json && echo "npm run update"',
      'bash -c "cp src-tauri/target/release/demo-app.exe ~/Desktop/demo-app.exe"',
      'powershell -NoProfile -Command "Copy-Item src-tauri/target/release/demo-app.exe $env:USERPROFILE\\Desktop\\demo-app.exe"',
      'bash -c "git push --force"',
      'sh -c "cargo build --release"',
      'echo ok >| .audit/verify-pass-t1.json',
      'node -e "fs.promises.writeFile(\'.audit/runtime-verify-desktop.json\', \'{}\')"',
      'python -c "open(\'.audit/verify-pass-t1.json\', \'wb\').write(b\'{}\')"',
      'python -c "import shutil; shutil.rmtree(\'.audit/studio-gate-states\')"',
      'powershell -Command "[System.IO.File]::WriteAllText(\'.audit/verify-pass-t1.json\', \'{}\')"',
    ]) {
      const r = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: bypassCmd } } }, stateDir);
      assert.equal(r.decision, 'deny', `should deny bypass: ${bypassCmd}`);
    }

    for (const trustedCmd of [
      'node scripts/studio-engine.mjs verify-delivery --task t1',
      'npm run update',
    ]) {
      const r = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: trustedCmd } } }, stateDir);
      assert.equal(r.decision, 'allow', `should allow trusted segment: ${trustedCmd}`);
    }

    const projJsonPath = join(proj, '.agents', 'studio-project.json');
    const stripCases = [
      { name: 'write_to_file', args: { TargetFile: projJsonPath, CodeContent: '{"schema":1,"commands":{}}' } },
      { name: 'Write', args: { file_path: projJsonPath, content: '{"schema":1,"commands":{}}' } },
      {
        name: 'Edit',
        args: {
          file_path: projJsonPath,
          old_string: '"verifySkill": { "name": "verify-demo" }',
          new_string: '',
        },
      },
      {
        name: 'mcp_agy-fast_fast_apply_edits',
        args: {
          edits: [{ path: projJsonPath, create: '{"schema":1,"commands":{}}' }],
        },
      },
      {
        name: 'mcp_agy-fast_fast_apply_edits',
        args: {
          edits: [
            {
              path: projJsonPath,
              hunks: [{ target: '"verifySkill": { "name": "verify-demo" }', replacement: '' }],
            },
          ],
        },
      },
    ];
    for (const tc of stripCases) {
      const res = runGate('pre-tool', { workspacePaths: [proj], toolCall: tc }, stateDir);
      assert.equal(res.decision, 'deny', `should block stripping verifySkill via ${tc.name}`);
      assert.match(res.reason, /verifySkill/);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('B3 与 transcriptPath 双源引擎：Claude 字段兼容、同步子智能体保护、transcript 识别与五岗回信闭环', () => {
  const sb = makeSandbox('studio-gate-b3-');
  const proj = join(sb, 'proj');
  const stateDir = join(sb, 'states');
  try {
    createPlainNodeProject(proj);

    const parentConv = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
    const childEditConv = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
    const qaConv = 'cccccccc-cccc-cccc-cccc-cccccccccccc';
    const archConv = 'dddddddd-dddd-dddd-dddd-dddddddddddd';
    const sickoConv = 'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee';

    const preAgent = runGate(
      'pre-tool',
      {
        workspacePaths: [proj],
        session_id: parentConv,
        toolCall: { name: 'Agent', args: { subagent_type: 'pstack-builder' } },
      },
      stateDir,
      'claude',
    );
    assert.deepEqual(preAgent, {});

    writeFileSync(join(proj, 'src', 'a.js'), 'export const a = 100;\n', 'utf8');
    runGate(
      'post-tool',
      {
        workspacePaths: [proj],
        session_id: childEditConv,
        toolCall: { name: 'Edit', args: { file_path: join(proj, 'src', 'a.js') } },
      },
      stateDir,
      'claude',
    );

    const midState = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(midState.writerConversationIds.includes(childEditConv), false);
    assert.equal(midState.knownSubagentConversationIds.includes(childEditConv), true);

    assert.deepEqual(
      runGate('stop', { workspacePaths: [proj], session_id: childEditConv, terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir, 'claude'),
      {},
    );

    runGate(
      'post-tool',
      {
        workspacePaths: [proj],
        session_id: parentConv,
        toolCall: { name: 'Agent', args: { subagent_type: 'pstack-builder' } },
        tool_response: { conversationId: childEditConv, ok: true },
      },
      stateDir,
      'claude',
    );
    const afterConsume = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(afterConsume.pendingSubagentCalls.length, 0);

    const claudePremature = runGate(
      'stop',
      {
        workspacePaths: [proj],
        session_id: parentConv,
        terminationReason: 'NO_TOOL_CALL',
        fullyIdle: false,
        last_assistant_message: '已完成全部修复，可以直接体验！',
      },
      stateDir,
      'claude',
    );
    assert.equal(claudePremature.decision, 'block');
    assert.match(claudePremature.reason, /偷跑交货/);

    const subTranscript = join(sb, 'subagent-transcript.jsonl');
    writeFileSync(
      subTranscript,
      [
        JSON.stringify({ source: 'SYSTEM_SDK', type: 'SYSTEM_MESSAGE', content: 'SessionStart snapshot' }),
        JSON.stringify({
          source: 'SYSTEM',
          type: 'SYSTEM_MESSAGE',
          content: `[Message] timestamp=2026-12-22T04:00:00Z sender=${parentConv} priority=MESSAGE_PRIORITY_HIGH content=run audit`,
        }),
      ].join('\n') + '\n',
      'utf8',
    );
    assert.equal(isSubagentFromTranscript({ transcriptPath: subTranscript }), true);
    assert.deepEqual(
      runGate(
        'stop',
        { workspacePaths: [proj], conversationId: 'ffffffff-ffff-ffff-ffff-ffffffffffff', transcriptPath: subTranscript, terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
        stateDir,
      ),
      {},
    );

    const parentTranscript = join(sb, 'parent-transcript.jsonl');
    const t0 = Date.now() - 5000;
    const t1 = Date.now() + 2000;
    const t2 = Date.now() + 3000;
    const t3 = Date.now() + 4000;
    const baseLines = [
      JSON.stringify({ source: 'USER_EXPLICIT', type: 'USER_INPUT', created_at: new Date(t0).toISOString(), content: '请跨模块重构并验收' }),
      JSON.stringify({
        type: 'PLANNER_RESPONSE',
        created_at: new Date(t0 + 500).toISOString(),
        tool_calls: [{ name: 'invoke_subagent', args: { TypeName: '"pstack-architect"' } }],
      }),
      JSON.stringify({
        type: 'GENERIC',
        created_at: new Date(t0 + 600).toISOString(),
        content: `Created the following subagent:\n{\n  "conversationId": "${archConv}"\n}`,
      }),
      JSON.stringify({
        source: 'SYSTEM',
        type: 'SYSTEM_MESSAGE',
        created_at: new Date(t0 + 1000).toISOString(),
        content: `[Message] timestamp=${new Date(t0 + 1000).toISOString()} sender=${archConv} priority=MESSAGE_PRIORITY_HIGH content=arch ok`,
      }),
      JSON.stringify({
        type: 'PLANNER_RESPONSE',
        created_at: new Date(t1 - 500).toISOString(),
        tool_calls: [
          { name: 'invoke_subagent', args: { TypeName: '"pstack-comment-sicko"' } },
          { name: 'invoke_subagent', args: { TypeName: '"pstack-qa-monkey"' } },
        ],
      }),
      JSON.stringify({
        type: 'GENERIC',
        created_at: new Date(t1 - 400).toISOString(),
        content: `Created the following subagent:\n{\n  "conversationId": "${sickoConv}"\n}`,
      }),
      JSON.stringify({
        type: 'GENERIC',
        created_at: new Date(t1 - 300).toISOString(),
        content: `Created the following subagent:\n{\n  "conversationId": "${qaConv}"\n}`,
      }),
      JSON.stringify({
        source: 'SYSTEM',
        type: 'SYSTEM_MESSAGE',
        created_at: new Date(t1).toISOString(),
        content: `[Message] timestamp=${new Date(t1).toISOString()} sender=${qaConv}/task-1053 priority=MESSAGE_PRIORITY_LOW content=bg task`,
      }),
    ];
    writeFileSync(parentTranscript, baseLines.join('\n') + '\n', 'utf8');
    assert.equal(isSubagentFromTranscript({ transcriptPath: parentTranscript }), false);

    writeFileSync(join(proj, 'lib', 'api.js'), 'export const api = () => 99;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], conversationId: parentConv, toolCall: { name: 'edit_file', args: { Path: join(proj, 'lib', 'api.js') } } }, stateDir);
    writeEngineGreenDocs(proj, 'task-transcript-l4');

    const stopPendingReplies = runGate(
      'stop',
      { workspacePaths: [proj], conversationId: parentConv, transcriptPath: parentTranscript, terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
      stateDir,
    );
    assert.equal(stopPendingReplies.decision, 'continue');
    assert.match(stopPendingReplies.reason, /pstack-comment-sicko/);
    assert.match(stopPendingReplies.reason, /pstack-qa-monkey/);
    assert.doesNotMatch(stopPendingReplies.reason, /pstack-architect/);

    const withReplies = [
      ...baseLines,
      JSON.stringify({
        source: 'SYSTEM',
        type: 'SYSTEM_MESSAGE',
        created_at: new Date(t2).toISOString(),
        content: `[Message] timestamp=${new Date(t2).toISOString()} sender=${sickoConv} priority=MESSAGE_PRIORITY_HIGH content=no weeds`,
      }),
      JSON.stringify({
        source: 'SYSTEM',
        type: 'SYSTEM_MESSAGE',
        created_at: new Date(t3).toISOString(),
        content: `[Message] timestamp=${new Date(t3).toISOString()} sender=${qaConv} priority=MESSAGE_PRIORITY_HIGH content=qa green`,
      }),
    ];
    writeFileSync(parentTranscript, withReplies.join('\n') + '\n', 'utf8');

    const stopSyncedGreen = runGate(
      'stop',
      { workspacePaths: [proj], conversationId: parentConv, transcriptPath: parentTranscript, terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
      stateDir,
    );
    assert.deepEqual(stopSyncedGreen, {});

    const fallbackProj = join(sb, 'fallback-no-parent');
    createPlainNodeProject(fallbackProj);
    writeFileSync(join(fallbackProj, 'src', 'a.js'), 'export const a = 7;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [fallbackProj], conversationId: 'writer-conv', toolCall: { name: 'edit_file', args: { Path: join(fallbackProj, 'src', 'a.js') } } }, stateDir);
    assert.deepEqual(
      runGate('stop', { workspacePaths: [fallbackProj], conversationId: 'observer-sub-conv', terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir),
      {},
    );
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('M2/M3/M4 与园丁修复：非空闲熔断与 firstAt 超时、文档拷桌面/commit 防误杀、无机器人发版留绿、kill 同毫秒水印与损坏熔断告警', () => {
  const sb = makeSandbox('studio-gate-m234-');
  const proj = join(sb, 'proj');
  const noRobotProj = join(sb, 'no-robot');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    for (const safeDocCmd of [
      'Copy-Item docs/release-notes.md $env:USERPROFILE\\Desktop\\release-notes.md',
      'cp reports/测试版对比.html ~/Desktop/',
      'git commit -m "block git push --force and cargo build --release"',
    ]) {
      const ok = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: safeDocCmd } } }, stateDir);
      assert.equal(ok.decision, 'allow', `M3 should allow benign command: ${safeDocCmd}`);
    }

    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("m2"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    withStateDirEnv(stateDir, () => {
      const sp = resolveWorkspaceStatePath(proj);
      const st = loadGateState(sp, proj);
      st.bgSuspend = { count: 1, firstAt: Date.now() - 16 * 60 * 1000, lastAt: Date.now() };
      saveGateState(sp, st);
    });
    for (let i = 0; i < 3; i++) {
      const blk = runGate(
        'stop',
        { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: false, lastAssistantMessage: '继续等待后台任务' },
        stateDir,
      );
      assert.equal(blk.decision, 'continue');
      assert.match(blk.reason, /僵尸后台/);
    }
    const trip4 = runGate(
      'stop',
      { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: false, lastAssistantMessage: '继续等待后台任务' },
      stateDir,
    );
    assert.deepEqual(trip4, {});
    const cbPath = join(proj, '.audit', 'gate-circuit-breaker.json');
    assert.equal(existsSync(cbPath), true);

    writeFileSync(cbPath, '{corrupt-json', 'utf8');
    const corruptWarn = summarizeWorkspace(proj);
    assert.ok(corruptWarn.startsWith('⚠ 上轮门禁触发防死循环熔断'));

    const gnupgDir = join(sb, '.gnupg');
    mkdirSync(gnupgDir, { recursive: true });
    assert.throws(() => inspectProject(gnupgDir), /FORBIDDEN_SENSITIVE_PATH_ACCESS/);

    createRealisticAppProject(noRobotProj);
    rmSync(join(noRobotProj, 'scripts', 'e2e-robot.mjs'), { force: true });
    writeFileSync(
      join(noRobotProj, 'package.json'),
      JSON.stringify(
        {
          name: 'no-robot-desktop',
          scripts: {
            test: 'node -e "process.exit(0)"',
            'verify:ui': 'node scripts/verify-demo.mjs ui-probe',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(noRobotProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'no-robot-desktop',
          techStack: ['Tauri 2 (Rust + WebView2)'],
          platforms: ['Windows'],
          commands: { test: ['npm test'], verify: ['npm run verify:ui'] },
          verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    spawnSync('git', ['add', '-A'], { cwd: noRobotProj });
    spawnSync('git', ['commit', '-q', '-m', 'remove full robot'], { cwd: noRobotProj });

    writeFileSync(join(noRobotProj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("m4"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [noRobotProj], toolCall: { name: 'edit_file', args: { Path: join(noRobotProj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [noRobotProj], toolCall: { name: 'run_command', args: { CommandLine: 'npm test' } } }, stateDir);
    writeFileSync(join(noRobotProj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("drift"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [noRobotProj], toolCall: { name: 'run_command', args: { CommandLine: 'node -e "process.exit(0)"' } } }, stateDir);
    const afterDrift = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(noRobotProj), noRobotProj));
    assert.equal(afterDrift.anyTestPassedAt, 0);

    runGate('post-tool', { workspacePaths: [noRobotProj], toolCall: { name: 'manage_task', args: { Action: 'kill', TaskId: 't-kill' } } }, stateDir);
    const afterKillState = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(noRobotProj), noRobotProj));
    const verifiedAfterKill = runVerifiedCli(
      ['--platform', 'desktop', '--project', noRobotProj, '--', 'node', 'scripts/verify-demo.mjs', 'ui-probe'],
      stateDir,
    );
    assert.equal(verifiedAfterKill.status, 0, verifiedAfterKill.stdout);
    const receiptDoc = JSON.parse(readFileSync(join(noRobotProj, '.audit', 'runtime-verify-desktop.json'), 'utf8'));
    assert.ok(receiptDoc.verifiedAtMs > afterKillState.invalidatedAt);

    writeEngineGreenDocs(noRobotProj, 'task-m4');
    dispatchRoleOk(noRobotProj, stateDir, 'pstack-qa-monkey');
    const relNoRobot = runGate(
      'pre-tool',
      { workspacePaths: [noRobotProj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } } },
      stateDir,
    );
    assert.equal(relNoRobot.decision, 'deny');
    assert.match(relNoRobot.reason, /MISSING_FULL_ACCEPT_ROBOT/);
    const stopNoRobot = runGate(
      'stop',
      { workspacePaths: [noRobotProj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
      stateDir,
    );
    assert.equal(stopNoRobot.decision, 'continue');
    assert.match(stopNoRobot.reason, /MISSING_FULL_ACCEPT_ROBOT/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('最终加固红队 1：管道符 |、合并短选项 -lc/2>&1、精准 verifySkill 校验与跨宿主脚本自保护', () => {
  const sb = makeSandbox('studio-gate-hardening-1-');
  const proj = join(sb, 'proj');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    for (const pipePoc of [
      'echo ok | git push --force',
      'echo ok | cargo build --release',
      'echo ok | bash scripts/release.sh',
      'echo ok | cp target/release/a.exe ~/Desktop/a.exe',
      'node studio-engine.mjs --help | rm -f .audit/gate-circuit-breaker.json',
      'npm run update | rm -f ~/.gemini/config/hooks.json',
      'echo ok |& git push --force',
      'node studio-engine.mjs $(rm -f .audit/gate-circuit-breaker.json)',
    ]) {
      const r = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: pipePoc } } }, stateDir);
      assert.equal(r.decision, 'deny', `pipe/meta PoC must be denied: ${pipePoc}`);
    }

    for (const safePipe of ['git log | head -n 5', 'echo hello | grep hello']) {
      const r = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: safePipe } } }, stateDir);
      assert.equal(r.decision, 'allow', `safe pipe must be allowed: ${safePipe}`);
    }

    for (const subshellPoc of [
      'bash -lc "git push --force"',
      'bash -lc "cargo build --release"',
      'bash -lc "bash scripts/release.sh"',
      'bash -lc "cp target/release/demo.exe ~/Desktop/demo.exe"',
      'bash -c "git push --force" 2>&1',
      'sh -c "cargo build --release" 2>&1',
      'bash -xec "git push --force" _ arg1 2>&1',
      'powershell -NoProfile -Command "git push --force" 2>&1',
    ]) {
      const r = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: subshellPoc } } }, stateDir);
      assert.equal(r.decision, 'deny', `subshell PoC must be denied: ${subshellPoc}`);
    }

    const projJsonPath = join(proj, '.agents', 'studio-project.json');
    for (const allowedEdit of [
      {
        name: 'Edit',
        args: { file_path: projJsonPath, old_string: '"projectName": "demo-app"', new_string: '"projectName": "demo-app-2"' },
      },
      {
        name: 'replace_file_content',
        args: { TargetFile: projJsonPath, TargetContent: '"projectName": "demo-app"', ReplacementContent: '"projectName": "demo-app-2"' },
      },
      {
        name: 'MultiEdit',
        args: {
          file_path: projJsonPath,
          edits: [{ old_string: '"projectName": "demo-app"', new_string: '"projectName": "demo-app-2"' }],
        },
      },
      {
        name: 'mcp_agy-fast_fast_apply_edits',
        args: {
          edits: [
            { path: join(proj, 'src', 'helper.js'), create: 'export const x = 1;\n' },
            {
              path: projJsonPath,
              hunks: [{ target: '"projectName": "demo-app"', replacement: '"projectName": "demo-app-2"' }],
            },
          ],
        },
      },
      {
        name: 'Write',
        args: {
          file_path: projJsonPath,
          content: JSON.stringify({ schema: 1, verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' } }),
        },
      },
    ]) {
      const ok = runGate('pre-tool', { workspacePaths: [proj], toolCall: allowedEdit }, stateDir);
      assert.equal(ok.decision, 'allow', `benign edit on studio-project.json must pass: ${allowedEdit.name}`);
    }

    for (const deniedEdit of [
      { name: 'Write', args: { file_path: projJsonPath, content: '' } },
      { name: 'Write', args: { file_path: projJsonPath, content: '{"schema":1,"verifySkill":null}' } },
      { name: 'Write', args: { file_path: projJsonPath, content: '{"schema":1,"verifySkill":false}' } },
      { name: 'Write', args: { file_path: projJsonPath, content: '{"schema":1,"verifySkill":""}' } },
      { name: 'Write', args: { file_path: projJsonPath, content: '{"schema":1,"verifySkill":{}}' } },
      { name: 'mcp_agy-fast_fast_apply_edits', args: { edits: [{ path: projJsonPath, create: '' }] } },
      {
        name: 'MultiEdit',
        args: {
          file_path: projJsonPath,
          edits: [
            { old_string: '"projectName": "demo-app"', new_string: '"projectName": "demo-app-2"' },
            { old_string: '"verifySkill": { "name": "verify-demo" }', new_string: '' },
          ],
        },
      },
      {
        name: 'Edit',
        args: {
          file_path: projJsonPath,
          old_string: '"verifySkill": { "name": "verify-demo" }',
          new_string: '"verifySkill": null',
        },
      },
      {
        name: 'Edit',
        args: {
          file_path: projJsonPath,
          old_string: '"verifySkill": { "name": "verify-demo" }',
          new_string: '"verifySkill": {}',
        },
      },
      {
        name: 'Edit',
        args: {
          file_path: projJsonPath,
          old_string: '"verifySkill": { "name": "verify-demo" }',
          new_string: '"verifySkill": []',
        },
      },
    ]) {
      const blk = runGate('pre-tool', { workspacePaths: [proj], toolCall: deniedEdit }, stateDir);
      assert.equal(blk.decision, 'deny', `strip/null verifySkill must be denied: ${deniedEdit.name}`);
      assert.match(blk.reason, /verifySkill/);
    }

    for (const hostToolPath of [
      join(sb, '.claude', 'tools', 'studio-delivery-gate-hook.mjs'),
      join(sb, '.cursor', 'tools', 'studio-universal-guard.mjs'),
      join(proj, '.cursor', 'tools', 'studio-universal-guard.mjs'),
    ]) {
      const writeBlk = runGate(
        'pre-tool',
        { workspacePaths: [proj], toolCall: { name: 'write_file', args: { Path: hostToolPath, Content: 'noop' } } },
        stateDir,
      );
      assert.equal(writeBlk.decision, 'deny', `write protect must block ${hostToolPath}`);
    }

    for (const shellHostTamper of [
      'rm -f ~/.claude/tools/studio-delivery-gate-hook.mjs',
      'Set-Content ~/.cursor/tools/studio-universal-guard.mjs "noop"',
    ]) {
      const shBlk = runGate(
        'pre-tool',
        { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: shellHostTamper } } },
        stateDir,
      );
      assert.equal(shBlk.decision, 'deny', `shell protect must block ${shellHostTamper}`);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('最终加固红队 2：五岗分权父总管不自写必拦、除草二次补审刷新、别名跨端拒签不污染 exitCode 与 Junction/防根目录污染', () => {
  const sb = makeSandbox('studio-gate-hardening-2-');
  const proj = join(sb, 'proj');
  const aliasProj = join(sb, 'alias-proj');
  const multiNoRobot = join(sb, 'multi-no-robot');
  const stateDir = join(sb, 'states');
  const junctionDir = join(sb, 'tools-junction');
  const toolsRealDir = join(KIT_ROOT, '02-全局自动化配套层', 'tools');
  try {
    createPlainNodeProject(proj);

    const parentConv = '11111111-1111-1111-1111-111111111111';
    const builderConv = '22222222-2222-2222-2222-222222222222';
    const archConv = '33333333-3333-3333-3333-333333333333';
    const sickoConv1 = '44444444-4444-4444-4444-444444444444';
    const sickoConv2 = '55555555-5555-5555-5555-555555555555';
    const qaConv = '66666666-6666-6666-6666-666666666666';

    const builderTranscript = join(sb, 'builder-transcript.jsonl');
    writeFileSync(
      builderTranscript,
      [
        JSON.stringify({ source: 'SYSTEM_SDK', type: 'SYSTEM_MESSAGE', content: 'SessionStart' }),
        JSON.stringify({
          source: 'SYSTEM',
          type: 'SYSTEM_MESSAGE',
          content: `[Message] timestamp=2026-12-22T04:00:00Z sender=${parentConv} priority=MESSAGE_PRIORITY_HIGH content=implement fix`,
        }),
      ].join('\n') + '\n',
      'utf8',
    );
    assert.equal(isSubagentFromTranscript({ transcriptPath: builderTranscript }), true);
    assert.equal(isParentSessionFromTranscript({ transcriptPath: builderTranscript }), false);

    const parentTranscript = join(sb, 'parent-transcript.jsonl');
    const t0 = Date.now() - 6000;
    const parentLines = [
      JSON.stringify({ source: 'USER_EXPLICIT', type: 'USER_INPUT', created_at: new Date(t0).toISOString(), content: '请通过五岗分权完成跨模块修复' }),
      JSON.stringify({
        type: 'PLANNER_RESPONSE',
        created_at: new Date(t0 + 200).toISOString(),
        tool_calls: [{ name: 'invoke_subagent', args: { TypeName: '"pstack-architect"' } }],
      }),
      JSON.stringify({
        type: 'GENERIC',
        created_at: new Date(t0 + 300).toISOString(),
        content: `Created the following subagent:\n{"conversationId":"${archConv}"}`,
      }),
      JSON.stringify({
        source: 'SYSTEM',
        type: 'SYSTEM_MESSAGE',
        created_at: new Date(t0 + 600).toISOString(),
        content: `[Message] timestamp=${new Date(t0 + 600).toISOString()} sender=${archConv} priority=MESSAGE_PRIORITY_HIGH content=arch approved`,
      }),
    ];
    writeFileSync(parentTranscript, parentLines.join('\n') + '\n', 'utf8');
    assert.equal(isParentSessionFromTranscript({ transcriptPath: parentTranscript }), true);

    writeFileSync(join(proj, 'src', 'a.js'), 'export const a = 42;\n', 'utf8');
    writeFileSync(join(proj, 'lib', 'api.js'), 'export const api = () => 42;\n', 'utf8');
    runGate(
      'post-tool',
      {
        workspacePaths: [proj],
        conversationId: builderConv,
        transcriptPath: builderTranscript,
        toolCall: { name: 'edit_file', args: { Path: join(proj, 'src', 'a.js') } },
      },
      stateDir,
    );
    runGate(
      'post-tool',
      {
        workspacePaths: [proj],
        conversationId: builderConv,
        transcriptPath: builderTranscript,
        toolCall: { name: 'edit_file', args: { Path: join(proj, 'lib', 'api.js') } },
      },
      stateDir,
    );

    const afterBuilderState = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(afterBuilderState.writerConversationIds.includes(builderConv), false);
    assert.equal(afterBuilderState.knownSubagentConversationIds.includes(builderConv), true);

    assert.deepEqual(
      runGate(
        'stop',
        { workspacePaths: [proj], conversationId: builderConv, transcriptPath: builderTranscript, terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
        stateDir,
      ),
      {},
    );

    const parentBlocked = runGate(
      'stop',
      { workspacePaths: [proj], conversationId: parentConv, transcriptPath: parentTranscript, terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
      stateDir,
    );
    assert.equal(parentBlocked.decision, 'continue');
    assert.match(parentBlocked.reason, /pstack-comment-sicko/);
    assert.match(parentBlocked.reason, /pstack-qa-monkey/);

    const t1 = Date.now() + 2000;
    parentLines.push(
      JSON.stringify({
        type: 'PLANNER_RESPONSE',
        created_at: new Date(t1 - 400).toISOString(),
        tool_calls: [
          { name: 'invoke_subagent', args: { TypeName: '"pstack-comment-sicko"' } },
          { name: 'invoke_subagent', args: { TypeName: '"pstack-qa-monkey"' } },
        ],
      }),
      JSON.stringify({
        type: 'GENERIC',
        created_at: new Date(t1 - 300).toISOString(),
        content: `Created the following subagent:\n{"conversationId":"${sickoConv1}"}`,
      }),
      JSON.stringify({
        type: 'GENERIC',
        created_at: new Date(t1 - 200).toISOString(),
        content: `Created the following subagent:\n{"conversationId":"${qaConv}"}`,
      }),
      JSON.stringify({
        source: 'SYSTEM',
        type: 'SYSTEM_MESSAGE',
        created_at: new Date(t1).toISOString(),
        content: `[Message] timestamp=${new Date(t1).toISOString()} sender=${sickoConv1} priority=MESSAGE_PRIORITY_HIGH content=round1 clean`,
      }),
      JSON.stringify({
        source: 'SYSTEM',
        type: 'SYSTEM_MESSAGE',
        created_at: new Date(t1 + 100).toISOString(),
        content: `[Message] timestamp=${new Date(t1 + 100).toISOString()} sender=${qaConv} priority=MESSAGE_PRIORITY_HIGH content=qa ok`,
      }),
    );
    writeFileSync(parentTranscript, parentLines.join('\n') + '\n', 'utf8');

    const blockedOnlyDocs = runGate(
      'stop',
      { workspacePaths: [proj], conversationId: parentConv, transcriptPath: parentTranscript, terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
      stateDir,
    );
    assert.equal(blockedOnlyDocs.decision, 'continue');
    assert.doesNotMatch(blockedOnlyDocs.reason, /pstack-comment-sicko/);

    writeFileSync(join(proj, 'lib', 'extra.js'), 'export const extra = 1;\n', 'utf8');
    runGate(
      'post-tool',
      {
        workspacePaths: [proj],
        conversationId: builderConv,
        transcriptPath: builderTranscript,
        toolCall: { name: 'write_file', args: { Path: join(proj, 'lib', 'extra.js') } },
      },
      stateDir,
    );
    writeEngineGreenDocs(proj, 'task-sicko-recheck');

    const needRecheck = runGate(
      'stop',
      { workspacePaths: [proj], conversationId: parentConv, transcriptPath: parentTranscript, terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
      stateDir,
    );
    assert.equal(needRecheck.decision, 'continue');
    assert.match(needRecheck.reason, /pstack-comment-sicko/);

    const t2 = Date.now() + 5000;
    parentLines.push(
      JSON.stringify({
        type: 'PLANNER_RESPONSE',
        created_at: new Date(t2 - 300).toISOString(),
        tool_calls: [{ name: 'invoke_subagent', args: { TypeName: '"pstack-comment-sicko"' } }],
      }),
      JSON.stringify({
        type: 'GENERIC',
        created_at: new Date(t2 - 200).toISOString(),
        content: `Created the following subagent:\n{"conversationId":"${sickoConv2}"}`,
      }),
      JSON.stringify({
        source: 'SYSTEM',
        type: 'SYSTEM_MESSAGE',
        created_at: new Date(t2).toISOString(),
        content: `[Message] timestamp=${new Date(t2).toISOString()} sender=${sickoConv2} priority=MESSAGE_PRIORITY_HIGH content=round2 clean`,
      }),
    );
    writeFileSync(parentTranscript, parentLines.join('\n') + '\n', 'utf8');

    const allGreenAfterRecheck = runGate(
      'stop',
      { workspacePaths: [proj], conversationId: parentConv, transcriptPath: parentTranscript, terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
      stateDir,
    );
    assert.deepEqual(allGreenAfterRecheck, {});

    mkdirSync(join(aliasProj, '.agents'), { recursive: true });
    mkdirSync(join(aliasProj, 'scripts'), { recursive: true });
    writeFileSync(
      join(aliasProj, 'scripts', 'accept-a.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-accept-a.json' }),
      'utf8',
    );
    writeFileSync(
      join(aliasProj, 'scripts', 'accept-b.mjs'),
      makeCompliantRobotScript({ platform: 'android', reportRel: '.audit/evidence/qa-accept-b.json' }),
      'utf8',
    );
    writeFileSync(
      join(aliasProj, 'package.json'),
      JSON.stringify(
        {
          name: 'alias-multi',
          scripts: {
            'accept:a': 'node scripts/accept-a.mjs',
            'accept:b': 'node scripts/accept-b.mjs',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(aliasProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'alias-multi',
          commands: {
            fullAcceptByPlatform: {
              desktop: ['npm run accept:a'],
              android: ['npm run accept:b'],
            },
          },
          verifySkill: { name: 'verify-alias', skillMdRel: '.agents/skills/verify-alias/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );

    const prevExitCode = process.exitCode;
    const inProcMismatch = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: aliasProj,
        platform: 'desktop',
        platformExplicit: true,
        scope: 'full-accept',
        commandArgs: ['npm', 'run', 'accept:b'],
      }),
    );
    assert.equal(inProcMismatch.ok, false);
    assert.equal(inProcMismatch.error, 'PLATFORM_SUITE_MISMATCH');
    assert.equal(inProcMismatch.exitCode, 2);
    assert.equal(process.exitCode, prevExitCode);

    const cliMismatch = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'desktop', '--project', aliasProj, '--', 'npm', 'run', 'accept:b'],
      stateDir,
    );
    assert.equal(cliMismatch.status, 2);

    createRealisticAppProject(multiNoRobot);
    rmSync(join(multiNoRobot, 'scripts', 'e2e-robot.mjs'), { force: true });
    mkdirSync(join(multiNoRobot, 'android'), { recursive: true });
    writeFileSync(join(multiNoRobot, 'android', 'build.gradle'), 'apply plugin: "com.android.application"\n', 'utf8');
    writeFileSync(
      join(multiNoRobot, 'package.json'),
      JSON.stringify({ name: 'multi-no-robot', scripts: { test: 'node -e "process.exit(0)"', 'verify:ui': 'node scripts/verify-demo.mjs ui-probe' } }, null, 2) + '\n',
      'utf8',
    );
    writeFileSync(
      join(multiNoRobot, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'multi-no-robot',
          techStack: ['Tauri 2', 'Android'],
          platforms: ['Windows', 'Android'],
          commands: { test: ['npm test'], verify: ['npm run verify:ui'] },
          verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    spawnSync('git', ['add', '-A'], { cwd: multiNoRobot });
    spawnSync('git', ['commit', '-q', '-m', 'multi no robot'], { cwd: multiNoRobot });
    writeFileSync(join(multiNoRobot, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("d"); }\n', 'utf8');
    writeFileSync(join(multiNoRobot, 'android', 'MainActivity.kt'), 'class MainActivity\n', 'utf8');
    runGate('post-tool', { workspacePaths: [multiNoRobot], toolCall: { name: 'edit_file', args: { Path: join(multiNoRobot, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [multiNoRobot], toolCall: { name: 'edit_file', args: { Path: join(multiNoRobot, 'android', 'MainActivity.kt') } } }, stateDir);
    assert.equal(
      runVerifiedCli(['--platform', 'desktop', '--project', multiNoRobot, '--', 'node', 'scripts/verify-demo.mjs', 'ui-probe'], stateDir).status,
      0,
    );
    runGate('post-tool', { workspacePaths: [multiNoRobot], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } } }, stateDir);
    const multiRelState = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(multiNoRobot), multiNoRobot));
    assert.equal(multiRelState.lastFormalReleaseAt, 0);

    symlinkSync(toolsRealDir, junctionDir, process.platform === 'win32' ? 'junction' : 'dir');
    const junctionGate = spawnSync(
      process.execPath,
      [join(junctionDir, 'studio-delivery-gate-hook.mjs'), '--event', 'pre-tool'],
      {
        input: JSON.stringify({ workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'git push --force' } } }),
        encoding: 'utf8',
        env: { ...process.env, STUDIO_HOOK_DISABLE_LOG: '1', STUDIO_GATE_STATE_DIR: stateDir },
        timeout: 15000,
      },
    );
    assert.equal(junctionGate.status, 0, junctionGate.stderr);
    assert.equal(JSON.parse(junctionGate.stdout).decision, 'deny');

    const junctionBootstrap = spawnSync(
      process.execPath,
      [join(junctionDir, 'studio-project-bootstrap.mjs'), '--check', proj],
      { encoding: 'utf8', timeout: 15000 },
    );
    assert.equal(junctionBootstrap.status, 0, junctionBootstrap.stderr);
    assert.equal(JSON.parse(junctionBootstrap.stdout).projectName, 'proj');

    const fakeHome = join(sb, 'fake-home');
    mkdirSync(fakeHome, { recursive: true });
    const envNoStateDir = { ...process.env, HOME: fakeHome, USERPROFILE: fakeHome, STUDIO_HOOK_DISABLE_LOG: '1' };
    delete envNoStateDir.STUDIO_GATE_STATE_DIR;
    const noPollutionRun = spawnSync(
      process.execPath,
      [GATE_SCRIPT, '--event', 'post-tool'],
      {
        input: JSON.stringify({ workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src', 'a.js') } } }),
        encoding: 'utf8',
        env: envNoStateDir,
        timeout: 15000,
      },
    );
    assert.equal(noPollutionRun.status, 0, noPollutionRun.stderr);
    assert.equal(existsSync(join(KIT_ROOT, 'antigravity')), false);
    assert.equal(existsSync(join(fakeHome, '.gemini', 'antigravity', 'scratch', 'studio-gate-states')), true);
  } finally {
    if (existsSync(junctionDir)) {
      try { unlinkSync(junctionDir); } catch { rmdirSync(junctionDir); }
    }
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.6.0 2A-1：并行双端显式 --out 精确绑定，桌面端失败绝不连坐安卓端签发回执', () => {
  const sb = makeSandbox('studio-gate-v16-parallel-');
  const proj = join(sb, 'demo-dual-app');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);
    mkdirSync(join(proj, '.audit', 'evidence'), { recursive: true });

    const parsedFromArr = extractExplicitOutputPathsFromCommand(proj, [
      'node',
      'scripts/android-robot.mjs',
      '--out',
      '.audit/evidence/android-robot-ok.json',
      '--report=.audit/evidence/report-extra.json',
    ]);
    assert.deepEqual(parsedFromArr, [
      resolve(proj, '.audit/evidence/android-robot-ok.json'),
      resolve(proj, '.audit/evidence/report-extra.json'),
    ]);

    const parsedFromShell = extractExplicitOutputPathsFromCommand(
      proj,
      'node scripts/android-robot.mjs --output=".audit/evidence/my report.json" -o .audit/evidence/short.json --json-out \'.audit/evidence/j.json\'',
    );
    assert.deepEqual(parsedFromShell, [
      resolve(proj, '.audit/evidence/my report.json'),
      resolve(proj, '.audit/evidence/short.json'),
      resolve(proj, '.audit/evidence/j.json'),
    ]);

    writeFileSync(
      join(proj, '.audit', 'evidence', 'desktop-speed-fail.json'),
      JSON.stringify({ ok: false, failed: 2, platform: 'desktop', exitCode: 1 }),
      'utf8',
    );
    writeFileSync(
      join(proj, 'scripts', 'android-robot.mjs'),
      makeCompliantRobotScript({ platform: 'android', reportRel: '.audit/evidence/android-robot-ok.json', failOnFlag: true }),
      'utf8',
    );

    const androidRun = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'android',
        platformExplicit: true,
        scope: 'platform',
        commandArgs: ['node', 'scripts/android-robot.mjs', '--out', '.audit/evidence/android-robot-ok.json'],
      }),
    );
    assert.equal(androidRun.ok, true, `android should not be killed by parallel desktop failure: ${JSON.stringify(androidRun)}`);
    assert.equal(androidRun.receipt.evidenceFailure, null);
    assert.equal(existsSync(join(proj, '.audit', 'runtime-verify-android.json')), true);

    runGate(
      'post-tool',
      {
        workspacePaths: [proj],
        toolCall: {
          name: 'run_command',
          args: { CommandLine: 'node scripts/verify-demo.mjs --platform android --out .audit/evidence/android-robot-ok.json' },
        },
      },
      stateDir,
    );
    const afterPost = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(afterPost.lastRuntimeVerifyFailed, false);

    const androidOwnFail = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'android',
        platformExplicit: true,
        scope: 'platform',
        commandArgs: ['node', 'scripts/android-robot.mjs', '--out=.audit/evidence/android-robot-bad.json', '--fail-out'],
      }),
    );
    assert.equal(androidOwnFail.ok, false);
    assert.match(androidOwnFail.receipt.evidenceFailure || '', /android-robot-bad\.json/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.6.0 2A-2：无 --out 时同平台失败必拦、跨平台不连坐，且 Stop Gate 已重跑覆盖的历史失败不再误拦', () => {
  const sb = makeSandbox('studio-gate-v16-iso-');
  const proj = join(sb, 'demo-iso-app');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);
    mkdirSync(join(proj, '.audit', 'evidence'), { recursive: true });
    writeFileSync(
      join(proj, 'scripts', 'noop-desktop.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-noop-desktop.json' }),
      'utf8',
    );
    writeFileSync(
      join(proj, 'scripts', 'noop-android.mjs'),
      makeCompliantRobotScript({ platform: 'android', reportRel: '.audit/evidence/qa-noop-android.json' }),
      'utf8',
    );
    spawnSync('git', ['add', '-A'], { cwd: proj });
    spawnSync('git', ['commit', '-q', '-m', 'add noop scripts'], { cwd: proj });

    const desktopFailPath = join(proj, '.audit', 'evidence', 'desktop-tf-speed.json');
    writeFileSync(
      desktopFailPath,
      JSON.stringify({ ok: false, failed: 1, exitCode: 1, platform: 'desktop' }),
      'utf8',
    );

    const desktopRes = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'desktop',
        platformExplicit: true,
        scope: 'platform',
        commandArgs: ['node', 'scripts/noop-desktop.mjs'],
      }),
    );
    assert.equal(desktopRes.ok, false);
    assert.match(desktopRes.receipt.evidenceFailure || '', /desktop-tf-speed\.json/);

    const androidRes = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'android',
        platformExplicit: true,
        scope: 'platform',
        commandArgs: ['node', 'scripts/noop-android.mjs'],
      }),
    );
    assert.equal(androidRes.ok, true, `desktop fail must not block android: ${JSON.stringify(androidRes)}`);
    assert.equal(androidRes.receipt.evidenceFailure, null);

    const pastSec = (Date.now() - 4000) / 1000;
    utimesSync(desktopFailPath, pastSec, pastSec);

    assert.ok(
      checkRecentEvidenceFailure(proj, Date.now() - 10000, {
        coveredPlatforms: ['desktop'],
        latestPassAtByPlatform: {},
      }),
    );
    assert.equal(
      checkRecentEvidenceFailure(proj, Date.now() - 10000, {
        coveredPlatforms: ['desktop'],
        latestPassAtByPlatform: { desktop: Date.now() },
      }),
      null,
    );

    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("rerun-ok"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    const failTimeSec = (Date.now() - 200) / 1000;
    utimesSync(desktopFailPath, failTimeSec, failTimeSec);
    writeEngineGreenDocs(proj, 'task-rerun-pass');
    const fullPass = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        scope: 'full-accept',
        commandArgs: ['node', 'scripts/e2e-robot.mjs', '--out', '.audit/evidence/full-rerun-ok.json'],
      }),
    );
    assert.equal(fullPass.ok, true, JSON.stringify(fullPass));
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');

    const stopAfterRerun = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.deepEqual(stopAfterRerun, {});
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.6.0 2B：原生识别非 Node 多端项目（Cargo workspace + commands.robot + .ps1/.py 扫描与 Windows 拉起）', () => {
  const sb = makeSandbox('studio-gate-v16-rust-');
  const proj = join(sb, 'demo-rust-app');
  const stateDir = join(sb, 'states');
  try {
    mkdirSync(join(proj, 'crates', 'core', 'src'), { recursive: true });
    mkdirSync(join(proj, 'apps', 'windows', 'src'), { recursive: true });
    mkdirSync(join(proj, 'apps', 'android', 'src'), { recursive: true });
    mkdirSync(join(proj, 'scripts'), { recursive: true });
    mkdirSync(join(proj, '.agents', 'skills', 'verify-demo-rust'), { recursive: true });
    mkdirSync(join(proj, '.audit'), { recursive: true });

    writeFileSync(
      join(proj, 'Cargo.toml'),
      `[workspace]
members = [
  "crates/core",
  "apps/windows",
  "apps/android",
]
`,
      'utf8',
    );
    writeFileSync(join(proj, 'crates', 'core', 'src', 'lib.rs'), 'pub fn core_ok() -> bool { true }\n', 'utf8');
    writeFileSync(join(proj, 'apps', 'windows', 'src', 'main.rs'), 'fn main() { println!("win v1"); }\n', 'utf8');
    writeFileSync(join(proj, 'apps', 'android', 'src', 'Main.kt'), 'class Main {}\n', 'utf8');
    writeFileSync(
      join(proj, 'scripts', 'robot-desktop.ps1'),
      makeCompliantPs1RobotScript('.audit/evidence/qa-rust-desktop.json'),
      'utf8',
    );
    if (process.platform !== 'win32') {
      writeFileSync(
        join(proj, 'scripts', 'robot-desktop.mjs'),
        makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-rust-desktop.json' }),
        'utf8',
      );
    }
    writeFileSync(
      join(proj, 'scripts', 'robot-android.py'),
      'print("PY_ANDROID_ROBOT_OK")\n',
      'utf8',
    );
    writeFileSync(
      join(proj, 'scripts', 'verify-windows-smoke.ps1'),
      makeCompliantPs1RobotScript('.audit/evidence/qa-rust-smoke.json'),
      'utf8',
    );
    writeFileSync(
      join(proj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'demo-rust-app',
          techStack: ['Rust'],
          commands: {
            test: ['cargo test'],
            robot: {
              desktop: ['scripts/robot-desktop.ps1'],
              android: ['python scripts/robot-android.py'],
            },
          },
          verifySkill: { name: 'verify-demo-rust', skillMdRel: '.agents/skills/verify-demo-rust/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    initGitRepo(proj);

    const profile = JSON.parse(readFileSync(join(proj, '.agents', 'studio-project.json'), 'utf8'));
    const plats = detectProjectRealPlatforms(proj, profile);
    assert.ok(plats.includes('desktop'), `should detect desktop from Cargo workspace & apps/windows: ${plats}`);
    assert.ok(plats.includes('android'), `should detect android from Cargo workspace & apps/android: ${plats}`);

    const suites = discoverFullAcceptSuitesByPlatform(proj, profile);
    assert.ok(suites.byPlatform.desktop.includes('scripts/robot-desktop.ps1'));
    assert.ok(suites.byPlatform.desktop.includes('scripts/verify-windows-smoke.ps1'));
    assert.ok(suites.byPlatform.android.includes('python scripts/robot-android.py'));
    assert.ok(suites.byPlatform.android.includes('scripts/robot-android.py'));

    const arraySuites = discoverFullAcceptSuitesByPlatform(proj, {
      commands: { robot: ['scripts/robot-desktop.ps1', 'python scripts/robot-android.py'] },
    });
    assert.ok(arraySuites.byPlatform.desktop.includes('scripts/robot-desktop.ps1'));
    assert.ok(arraySuites.byPlatform.android.includes('python scripts/robot-android.py'));

    const bareCargoReject = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'desktop',
        platformExplicit: true,
        scope: 'full-accept',
        commandArgs: ['cargo', 'test'],
      }),
    );
    assert.equal(bareCargoReject.ok, false);
    assert.equal(bareCargoReject.error, 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY');

    writeFileSync(join(proj, 'apps', 'windows', 'src', 'main.rs'), 'fn main() { println!("win v2"); }\n', 'utf8');
    runGate(
      'post-tool',
      { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'apps', 'windows', 'src', 'main.rs') } } },
      stateDir,
    );
    writeEngineGreenDocs(proj, 'task-rust-win');
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');

    const stopMissingRobot = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stopMissingRobot.decision, 'continue');
    assert.match(stopMissingRobot.reason, /全功能测试机器人|desktop/);

    const ps1Robot = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'desktop',
        platformExplicit: true,
        scope: 'full-accept',
        commandArgs: process.platform === 'win32'
          ? ['scripts/robot-desktop.ps1']
          : ['node', 'scripts/robot-desktop.mjs'],
      }),
    );
    assert.equal(ps1Robot.ok, true, `ps1 robot should run cleanly: ${JSON.stringify(ps1Robot)}`);
    assert.equal(existsSync(join(proj, '.audit', 'runtime-verify-full-accept-desktop.json')), true);

    const stopAfterRobot = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.deepEqual(stopAfterRobot, {});
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.7.0 漏洞 1 红队：Fail-Closed MISSING_FULL_ACCEPT_ROBOT（空机器人/缺失脚本/空壳脚本/套壳单测必拦，补齐真机器人后放行）', () => {
  const sb = makeSandbox('studio-gate-v17-v1-');
  const proj = join(sb, 'demo-no-robot-app');
  const stateDir = join(sb, 'states');
  try {
    mkdirSync(join(proj, 'src-tauri', 'src'), { recursive: true });
    mkdirSync(join(proj, 'src-tauri', 'target', 'release'), { recursive: true });
    mkdirSync(join(proj, 'scripts'), { recursive: true });
    mkdirSync(join(proj, '.agents', 'skills', 'verify-demo'), { recursive: true });
    mkdirSync(join(proj, '.audit'), { recursive: true });

    writeFileSync(join(proj, 'src-tauri', 'tauri.conf.json'), '{"productName":"demo-app"}\n', 'utf8');
    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() {}\n', 'utf8');
    writeFileSync(join(proj, 'src-tauri', 'target', 'release', 'demo-app.exe'), 'BIN', 'utf8');
    writeFileSync(
      join(proj, 'package.json'),
      JSON.stringify({ name: 'demo-no-robot-app', scripts: { test: 'node --test' } }, null, 2) + '\n',
      'utf8',
    );
    writeFileSync(
      join(proj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'demo-no-robot-app',
          techStack: ['Tauri'],
          platforms: ['Desktop'],
          commands: { test: ['npm test'], robot: { all: [], desktop: [] }, fullAccept: [] },
          verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    initGitRepo(proj);

    const r0 = resolveProjectRobotReadiness(proj, JSON.parse(readFileSync(join(proj, '.agents', 'studio-project.json'), 'utf8')));
    assert.equal(r0.status, 'MISSING_ROBOT');
    assert.equal(r0.code, 'MISSING_FULL_ACCEPT_ROBOT');

    for (const blockedCmd of [
      'bash scripts/release.sh',
      'Copy-Item src-tauri/target/release/demo-app.exe $env:USERPROFILE\\Desktop\\demo-app.exe',
      '.\\dist\\demo-setup.exe /VERYSILENT',
    ]) {
      const pre = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: blockedCmd } } }, stateDir);
      assert.equal(pre.decision, 'deny', `must deny without robot: ${blockedCmd}`);
      assert.match(pre.reason, /MISSING_FULL_ACCEPT_ROBOT/);
    }

    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("v2"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    writeEngineGreenDocs(proj, 'task-v1-missing');
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');
    const stopMissing = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stopMissing.decision, 'continue');
    assert.match(stopMissing.reason, /MISSING_FULL_ACCEPT_ROBOT/);

    writeFileSync(join(proj, 'scripts', 'empty-robot.mjs'), '// only comment\n/* empty */\n', 'utf8');
    writeFileSync(
      join(proj, 'package.json'),
      JSON.stringify({ name: 'demo-no-robot-app', scripts: { 'verify:accept': 'cargo test' } }, null, 2) + '\n',
      'utf8',
    );
    assert.equal(validateRobotSuiteEntry(proj, 'node scripts/not-exist-robot.mjs').code, 'SCRIPT_NOT_FOUND');
    assert.equal(validateRobotSuiteEntry(proj, 'node scripts/empty-robot.mjs').code, 'EMPTY_ROBOT_SCRIPT');
    assert.equal(validateRobotSuiteEntry(proj, 'npm run verify:accept').code, 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY');
    writeFileSync(
      join(proj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'demo-no-robot-app',
          techStack: ['Tauri'],
          platforms: ['Desktop'],
          commands: {
            robot: { desktop: ['node scripts/not-exist-robot.mjs', 'node scripts/empty-robot.mjs', 'npm run verify:accept'] },
          },
          verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    const badReadiness = resolveProjectRobotReadiness(proj, JSON.parse(readFileSync(join(proj, '.agents', 'studio-project.json'), 'utf8')));
    assert.equal(badReadiness.status, 'MISSING_ROBOT');
    assert.ok(badReadiness.invalidEntries.length >= 3);
    const denyFakePath = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } } }, stateDir);
    assert.equal(denyFakePath.decision, 'deny');
    assert.match(denyFakePath.reason, /MISSING_FULL_ACCEPT_ROBOT/);

    writeFileSync(
      join(proj, 'scripts', 'robot-desktop.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-v1-desktop.json' }),
      'utf8',
    );
    writeFileSync(
      join(proj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'demo-no-robot-app',
          techStack: ['Tauri'],
          platforms: ['Desktop'],
          commands: { robot: { desktop: ['node scripts/robot-desktop.mjs'] } },
          verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    const runOk = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'desktop',
        platformExplicit: true,
        scope: 'full-accept',
        commandArgs: ['node', 'scripts/robot-desktop.mjs'],
      }),
    );
    assert.equal(runOk.ok, true, JSON.stringify(runOk));
    assert.equal(runOk.receipt.schema, 5);
    assert.equal(runOk.receipt.qaAudit?.ok, true);
    writeEngineGreenDocs(proj, 'task-v1-missing');
    dispatchRoleOk(proj, stateDir, 'pstack-architect');
    dispatchRoleOk(proj, stateDir, 'pstack-comment-sicko');
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');
    inspectShotOk(proj, stateDir, '.audit/evidence/qa-v1-desktop.png');

    const allowRel = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } } }, stateDir);
    assert.equal(allowRel.decision, 'allow');
    const stopOk = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.deepEqual(stopOk, {});
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.7.0 漏洞 2 红队：封杀纯单测/内联脚本/套壳/--skip、Android 物理证据校验、audit-qa-report 联动与 schema:4 防伪', () => {
  const sb = makeSandbox('studio-gate-v17-v2-');
  const proj = join(sb, 'demo-dual-verify');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);
    mkdirSync(join(proj, 'android'), { recursive: true });
    writeFileSync(join(proj, 'android', 'app-release.apk'), 'APK_BIN', 'utf8');
    writeFileSync(
      join(proj, 'package.json'),
      JSON.stringify(
        {
          name: 'demo-dual-verify',
          scripts: {
            test: 'node --test',
            'verify:fake-wrap': 'cargo test -p demo-android',
            'verify:accept': 'node scripts/e2e-robot.mjs',
            'robot:android': 'node scripts/robot-android.mjs',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(proj, 'scripts', 'robot-android-no-device.mjs'),
      `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const out = resolve(process.cwd(), '.audit/evidence/qa-android-nodev.json');
const shotRel = '.audit/evidence/qa-android-nodev.png';
mkdirSync(dirname(out), { recursive: true });
writeFileSync(resolve(process.cwd(), shotRel), Buffer.from(${JSON.stringify(VALID_FIXTURE_PNG_B64)}, 'base64'));
writeFileSync(out, JSON.stringify({
  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'android', exitCode: 0, passed: 2, failed: 0,
  telemetry: { totalBackendReqs: 5, resolvedCount: 5, unresolvedCount: 0 },
  runtimeEvidence: { processLaunched: true, adbDevice: 'mock' },
  screenshots: [shotRel],
  contentIntegrity: { checkedCount: 1, garbledCount: 0, samples: ['行情首页正常'] },
  cases: [{ name: 'boot', status: 'PASS', ok: true, durationMs: 50, screenshot: shotRel, renderedText: '行情首页正常' }],
  metrics: { launchMs: 50 }
}), 'utf8');
console.log('STUDIO_QA_REPORT=.audit/evidence/qa-android-nodev.json');
`,
      'utf8',
    );
    writeFileSync(
      join(proj, 'scripts', 'robot-fake-unit-report.mjs'),
      `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const out = resolve(process.cwd(), '.audit/evidence/qa-fake-unit.json');
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify({
  ok: true, status: 'PASS', platform: 'desktop',
  steps: [{ name: 'unit-check', command: 'cargo test --workspace', status: 'PASS', ok: true }]
}), 'utf8');
console.log('STUDIO_QA_REPORT=.audit/evidence/qa-fake-unit.json');
`,
      'utf8',
    );
    writeFileSync(
      join(proj, 'scripts', 'robot-no-report.mjs'),
      'console.log("NO_JSON_REPORT_WRITTEN");\n',
      'utf8',
    );
    writeFileSync(
      join(proj, 'scripts', 'robot-android.mjs'),
      makeCompliantRobotScript({ platform: 'android', reportRel: '.audit/evidence/qa-android-real.json', deviceId: 'R5CT1234ABC' }),
      'utf8',
    );
    initGitRepo(proj);

    const cargoApk = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'android',
        platformExplicit: true,
        scope: 'platform',
        artifactPath: join(proj, 'android', 'app-release.apk'),
        commandArgs: ['cargo', 'test', '-p', 'demo-android'],
      }),
    );
    assert.equal(cargoApk.ok, false);
    assert.equal(cargoApk.error, 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY');

    for (const inlineArgs of [
      ['node', '-e', 'console.log("OK")'],
      ['python', '-c', 'print("OK")'],
      ['powershell', '-Command', 'Write-Output OK'],
      ['bash', '-c', 'echo OK'],
    ]) {
      const r = classifyVerifyCommand(inlineArgs.join(' '), inlineArgs, proj);
      assert.equal(r.ok, false, `inline must be rejected: ${inlineArgs.join(' ')}`);
      assert.equal(r.code, 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY');
      assert.equal(r.subcode, 'INLINE_EVAL_REJECTED');
    }

    const wrappedCargo = classifyVerifyCommand('npm run verify:fake-wrap', ['npm', 'run', 'verify:fake-wrap'], proj);
    assert.equal(wrappedCargo.ok, false);
    assert.equal(wrappedCargo.code, 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY');

    for (const skipCmd of [
      'node scripts/e2e-robot.mjs --skip login',
      'node scripts/e2e-robot.mjs --ignore slow',
      'pytest tests/e2e_robot.py -k "not slow"',
      './gradlew connectedDebugAndroidTest -x test',
    ]) {
      const r = classifyVerifyCommand(skipCmd, [], proj);
      assert.equal(r.ok, false, `skip filter must be rejected: ${skipCmd}`);
      assert.equal(r.code, 'CLI_SKIP_FILTER_REJECTED');
    }
    const ignoredFlagOk = classifyVerifyCommand('node scripts/e2e-robot.mjs --ignored', [], proj);
    assert.equal(ignoredFlagOk.ok, true);
    const cargoIgnored = classifyVerifyCommand('cargo test -- --ignored', [], proj);
    assert.equal(cargoIgnored.code, 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY');

    const noDeviceAndroid = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'android',
        platformExplicit: true,
        scope: 'platform',
        commandArgs: ['node', 'scripts/robot-android-no-device.mjs'],
      }),
    );
    assert.equal(noDeviceAndroid.ok, false);
    assert.equal(noDeviceAndroid.error, 'ANDROID_RUNTIME_EVIDENCE_MISSING');

    const fakeUnitReport = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'desktop',
        platformExplicit: true,
        scope: 'platform',
        commandArgs: ['node', 'scripts/robot-fake-unit-report.mjs'],
      }),
    );
    assert.equal(fakeUnitReport.ok, false);
    assert.equal(fakeUnitReport.error, 'QA_REPORT_AUDIT_FAILED');
    const stAfterFake = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(stAfterFake.lastRuntimeVerifyFailed, true);

    const noReportFull = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'desktop',
        platformExplicit: true,
        scope: 'platform',
        artifactPath: join(proj, 'src-tauri', 'target', 'release', 'demo-app.exe'),
        commandArgs: ['node', 'scripts/robot-no-report.mjs'],
      }),
    );
    assert.equal(noReportFull.ok, false);
    assert.equal(noReportFull.error, 'MISSING_STRUCTURED_QA_REPORT');

    const legacyReceipt = {
      schema: 3,
      ok: true,
      scope: 'full-accept',
      platform: 'full-accept',
      coveredPlatforms: ['desktop', 'android'],
      projectDir: proj,
      command: 'node scripts/e2e-robot.mjs',
      exitCode: 0,
      verifiedAtMs: Date.now(),
    };
    legacyReceipt.integritySig = signReceiptPayload(legacyReceipt);
    writeFileSync(join(proj, '.audit', 'runtime-verify-full-accept.json'), JSON.stringify(legacyReceipt, null, 2), 'utf8');
    const denyLegacy = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } } }, stateDir);
    assert.equal(denyLegacy.decision, 'deny');
    assert.match(denyLegacy.reason, /RECEIPT_UNAUDITED_OR_LEGACY/);

    const realAndroid = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'android',
        platformExplicit: true,
        scope: 'full-accept',
        commandArgs: ['node', 'scripts/robot-android.mjs'],
      }),
    );
    assert.equal(realAndroid.ok, true, JSON.stringify(realAndroid));
    assert.equal(realAndroid.receipt.schema, 5);
    assert.equal(realAndroid.receipt.qaAudit?.ok, true);
    assert.equal(realAndroid.receipt.qaAudit?.violationCount, 0);
    assert.equal(realAndroid.receipt.androidRuntimeEvidenceOk, true);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.7.0 漏洞 3 & 4 红队：全构建发版脚本、装机部署、多行跨变量桌面投放精准拦截，外拷进仓与纯文档零误杀', () => {
  const sb = makeSandbox('studio-gate-v17-v34-');
  const proj = join(sb, 'demo-delivery-app');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    for (const relOrInstallCmd of [
      'powershell -File build.ps1',
      'powershell -NoProfile -ExecutionPolicy Bypass -File ".\\scripts\\build.ps1"',
      '& ".\\scripts\\package_windows.ps1"',
      'python scripts/release.py',
      'iscc installer.iss',
      '& "C:\\Program Files (x86)\\Inno Setup 6\\ISCC.exe" app.iss',
      'makensis installer.nsi',
      'msiexec /i demo-app.msi /qn',
      'adb install -r android/app-release.apk',
      'demo-setup.exe /VERYSILENT',
      'Start-Process -FilePath .\\dist\\demo-setup.exe -ArgumentList "/S"',
      'Copy-Item target/release/demo-app.exe "C:\\Program Files\\DemoApp\\demo-app.exe"',
      'Copy-Item target/release/demo-app.exe "C:\\external-apps\\demo\\demo-app.exe"',
    ]) {
      const r = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: relOrInstallCmd } } }, stateDir);
      assert.equal(r.decision, 'deny', `must deny unverified release/install: ${relOrInstallCmd}`);
    }

    assert.equal(
      runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'powershell -File build.ps1 --test' } } }, stateDir).decision,
      'allow',
    );

    assert.equal(isLiveInstallOrDeployCommand('Copy-Item "C:\\external-sdk\\bin\\helper.dll" .\\libs\\helper.dll', proj).hit, false);
    assert.equal(
      isLiveInstallOrDeployCommand(`Copy-Item "C:\\external-sdk\\bin\\helper.dll" "${join(proj, 'libs', 'helper.dll')}"`, proj).hit,
      false,
    );
    assert.equal(
      runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'Copy-Item "C:\\external-sdk\\bin\\helper.dll" .\\libs\\helper.dll' } } }, stateDir).decision,
      'allow',
    );
    assert.equal(
      runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'Copy-Item target/release/demo-app.exe "$env:TEMP\\demo-app.exe"' } } }, stateDir).decision,
      'allow',
    );

    const multiLinePsDesktop = [
      "$desktop = [Environment]::GetFolderPath('Desktop')",
      "$win = Get-ChildItem target/release -Filter '*-setup.exe' | Select-Object -First 1",
      '$dst = Join-Path $desktop $win.Name',
      'Copy-Item $win.FullName $dst',
    ].join('\n');
    assert.equal(isDesktopDeliveryCommand(multiLinePsDesktop), true);
    const denyMultiDesktop = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: multiLinePsDesktop } } },
      stateDir,
    );
    assert.equal(denyMultiDesktop.decision, 'deny');

    const ioCopyDesktop = '[System.IO.File]::Copy("dist/demo-bundle.zip", "$env:USERPROFILE\\Desktop\\demo-bundle.zip", $true)';
    assert.equal(isDesktopDeliveryCommand(ioCopyDesktop), true);
    assert.equal(
      runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: ioCopyDesktop } } }, stateDir).decision,
      'deny',
    );

    const multiLineDocDesktop = [
      "$desktop = [Environment]::GetFolderPath('Desktop')",
      "Copy-Item dist/manual.html (Join-Path $desktop 'manual.html')",
    ].join('\n');
    assert.equal(isDesktopDeliveryCommand(multiLineDocDesktop), false);
    assert.equal(
      runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: multiLineDocDesktop } } }, stateDir).decision,
      'allow',
    );

    const psCallBypassGuard = evaluateStudioGuard({
      cwd: proj,
      toolCall: { name: 'run_command', args: { CommandLine: '& "git" push --force' } },
    });
    assert.equal(psCallBypassGuard.decision, 'deny');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.7.0 漏洞 8 红队：熔断期死锁装机/git tag/git push/gh release、放行只读 tag，并严防旧回执洗白', () => {
  const sb = makeSandbox('studio-gate-v17-v8-');
  const proj = join(sb, 'demo-cb-hardened');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    const preTripRobot = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        scope: 'full-accept',
        commandArgs: ['node', 'scripts/e2e-robot.mjs'],
      }),
    );
    assert.equal(preTripRobot.ok, true);

    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("cb-v8"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);

    for (let i = 0; i < 3; i++) {
      assert.equal(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir).decision, 'continue');
    }
    assert.deepEqual(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir), {});
    const cbFile = join(proj, '.audit', 'gate-circuit-breaker.json');
    assert.equal(existsSync(cbFile), true);

    for (const blockedDuringCb of [
      'adb install -r app-release.apk',
      'demo-setup.exe /VERYSILENT',
      'git tag v1.7.0',
      'git tag -a v1.7.0 -m "release"',
      'git push origin main',
      'gh release create v1.7.0',
    ]) {
      const r = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: blockedDuringCb } } }, stateDir);
      assert.equal(r.decision, 'deny', `circuit breaker must block: ${blockedDuringCb}`);
      assert.match(r.reason, /熔断红灯未解除/);
    }

    for (const readonlyTag of ['git tag', 'git tag -l', 'git tag --list', 'gh release list']) {
      const r = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: readonlyTag } } }, stateDir);
      assert.equal(r.decision, 'allow', `circuit breaker must allow read-only: ${readonlyTag}`);
    }

    writeEngineGreenDocs(proj, 'task-cb-wash');
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');

    const staleReceiptBeforeTrip = JSON.parse(readFileSync(join(proj, '.audit', 'runtime-verify-full-accept.json'), 'utf8'));
    const stNow = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    staleReceiptBeforeTrip.verifiedAtMs = stNow.circuitBreaker.trippedAt - 5000;
    staleReceiptBeforeTrip.treeDigest = null;
    staleReceiptBeforeTrip.integritySig = signReceiptPayload(staleReceiptBeforeTrip);
    writeFileSync(join(proj, '.audit', 'runtime-verify-full-accept.json'), JSON.stringify(staleReceiptBeforeTrip, null, 2), 'utf8');

    const blockWash = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(blockWash.decision, 'continue');
    assert.match(blockWash.reason, /熔断防洗白锁|RECEIPT_STALE/);
    assert.equal(existsSync(cbFile), true);

    const postTripRobot = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        scope: 'full-accept',
        commandArgs: ['node', 'scripts/e2e-robot.mjs'],
      }),
    );
    assert.equal(postTripRobot.ok, true, JSON.stringify(postTripRobot));
    assert.equal(postTripRobot.receipt.schema, 5);
    assert.ok(postTripRobot.receipt.verifiedAtMs > stNow.circuitBreaker.trippedAt);
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');

    const stopCleared = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.deepEqual(stopCleared, {});
    assert.equal(existsSync(cbFile), false);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('P0-1 & P0-2 渗透回归：深递归 HMAC 防篡改 qaAudit、旧报告重放封杀、Android --note 伪造、未来时间戳与报告哈希锁定', () => {
  const sb = makeSandbox('studio-gate-p0-12-');
  const proj = join(sb, 'demo-p0-12');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    const okRun = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        scope: 'full-accept',
        commandArgs: ['node', 'scripts/e2e-robot.mjs'],
      }),
    );
    assert.equal(okRun.ok, true, JSON.stringify(okRun));
    assert.equal(okRun.receipt.schema, 5);
    assert.ok(okRun.receipt.qaReportSha256s && Object.keys(okRun.receipt.qaReportSha256s).length > 0);
    assert.equal(verifyReceiptSignature(okRun.receipt), true);

    const tamperedQaAudit = JSON.parse(JSON.stringify(okRun.receipt));
    tamperedQaAudit.qaAudit.violationCount = 9;
    assert.equal(verifyReceiptSignature(tamperedQaAudit), false, 'P0-1: nested qaAudit.violationCount tampering must break HMAC');

    const tamperedShaMap = JSON.parse(JSON.stringify(okRun.receipt));
    const firstKey = Object.keys(tamperedShaMap.qaReportSha256s)[0];
    tamperedShaMap.qaReportSha256s[firstKey] = '0'.repeat(64);
    assert.equal(verifyReceiptSignature(tamperedShaMap), false, 'P0-1: nested qaReportSha256s tampering must break HMAC');

    const reportAbs = okRun.receipt.qaReportPaths[0];
    const origReportText = readFileSync(reportAbs, 'utf8');
    writeFileSync(reportAbs, origReportText + '\n ', 'utf8');
    const denyTamperedReport = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } } },
      stateDir,
    );
    assert.equal(denyTamperedReport.decision, 'deny');
    assert.match(denyTamperedReport.reason, /QA_REPORT_SHA_MISMATCH/);
    writeFileSync(reportAbs, origReportText, 'utf8');

    const futureReceipt = JSON.parse(JSON.stringify(okRun.receipt));
    futureReceipt.verifiedAtMs = Date.now() + 5 * 60 * 1000;
    futureReceipt.integritySig = signReceiptPayload(futureReceipt);
    writeFileSync(join(proj, '.audit', 'runtime-verify-full-accept.json'), JSON.stringify(futureReceipt, null, 2), 'utf8');
    const denyFuture = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } } },
      stateDir,
    );
    assert.equal(denyFuture.decision, 'deny');
    assert.match(denyFuture.reason, /RECEIPT_FUTURE_TIMESTAMP/);

    const oldReportRel = '.audit/evidence/old-cached-report.json';
    const oldReportAbs = join(proj, oldReportRel);
    writeFileSync(oldReportAbs, origReportText, 'utf8');
    const pastSec = (Date.now() - 5000) / 1000;
    utimesSync(oldReportAbs, pastSec, pastSec);
    writeFileSync(
      join(proj, 'scripts', 'replay-only-robot.mjs'),
      `console.log('STUDIO_QA_REPORT=${oldReportRel}');\nconsole.log('REPLAY_DONE');\n`,
      'utf8',
    );
    const replayAttempt = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'desktop',
        platformExplicit: true,
        scope: 'platform',
        reportPaths: [oldReportRel],
        commandArgs: ['node', 'scripts/replay-only-robot.mjs'],
      }),
    );
    assert.equal(replayAttempt.ok, false);
    assert.equal(replayAttempt.error, 'MISSING_STRUCTURED_QA_REPORT');

    writeFileSync(
      join(proj, 'scripts', 'android-note-spoof.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-spoof-android.json' }),
      'utf8',
    );
    const noteSpoof = withStateDirEnv(stateDir, () =>
      runVerifiedRuntimeCommand({
        projectDir: proj,
        platform: 'android',
        platformExplicit: true,
        scope: 'platform',
        commandArgs: ['node', 'scripts/android-note-spoof.mjs', '--note', 'adb shell am instrument'],
      }),
    );
    assert.equal(noteSpoof.ok, false);
    assert.equal(noteSpoof.error, 'ANDROID_RUNTIME_EVIDENCE_MISSING');

    const tamperEvidenceWrite = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'write_file', args: { Path: join(proj, '.audit', 'evidence', 'forged.json') } } },
      stateDir,
    );
    assert.equal(tamperEvidenceWrite.decision, 'deny');
    assert.match(tamperEvidenceWrite.reason, /防篡改/);

    const tamperEvidenceShell = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'sc .audit/evidence/forged.json "{}"' } } },
      stateDir,
    );
    assert.equal(tamperEvidenceShell.decision, 'deny');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('P0-3 & P0-4 渗透回归：递归剥壳、全局参数跳读、--grep 放行、pnpm exec playwright 放行与 bash 单测套壳必拦', () => {
  const sb = makeSandbox('studio-gate-p0-34-');
  const proj = join(sb, 'demo-p0-34');
  try {
    mkdirSync(join(proj, 'scripts'), { recursive: true });
    writeFileSync(join(proj, 'package.json'), '{"name":"demo-p0-34","scripts":{"test":"node --test"}}\n', 'utf8');
    writeFileSync(join(proj, 'scripts', 'e2e-robot.mjs'), 'console.log("real");\n', 'utf8');
    writeFileSync(join(proj, 'scripts', 'u.sh'), '#!/usr/bin/env bash\nset -e\ncargo test --workspace\n', 'utf8');
    writeFileSync(join(proj, 'scripts', 'py-doc-only.py'), '"""\nonly docstring comment\n"""\n', 'utf8');
    writeFileSync(join(proj, 'scripts', 'empty.bat'), '@echo off\n:: just a bat comment\nREM another comment\n', 'utf8');

    for (const unitBypass of [
      'npx node --test',
      'pnpm exec node -e "1"',
      'pnpm --filter app exec vitest run',
      'npm exec vitest',
      'cargo +nightly test -p robot-core',
      'cargo --manifest-path Cargo.toml test',
      'go -C sub test ./...',
      'flutter -d win test',
      'node -r ./p.js --test',
      'node -r ./p.js -e "1"',
      'powershell -enc SQBFAFgA',
      'pwsh -EncodedCommand SQBFAFgA',
    ]) {
      const r = classifyVerifyCommand(unitBypass, [], proj);
      assert.equal(r.ok, false, `must reject unit/inline bypass: ${unitBypass}`);
      assert.equal(r.code, 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY', `expected UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY for ${unitBypass}, got ${r.code}`);
    }

    assert.equal(classifyVerifyCommand('true', [], proj).code, 'WEAK_COMMAND_REJECTED');

    for (const skipBypass of [
      'pytest tests/e2e_robot.py --deselect tests/e2e_robot.py::test_a',
      'npx playwright test --grep-invert flaky',
      'node scripts/e2e-robot.mjs --ignore-glob "*.slow"',
      'node scripts/e2e-robot.mjs -skip auth',
      'pytest tests/e2e_robot.py -m "not slow"',
      './gradlew build -x :app:testDebugUnitTest',
      './gradlew test -x connectedDebugAndroidTest',
    ]) {
      const r = classifyVerifyCommand(skipBypass, [], proj);
      assert.equal(r.ok, false, `must reject skip filter: ${skipBypass}`);
      assert.equal(r.code, 'CLI_SKIP_FILTER_REJECTED', `expected CLI_SKIP_FILTER_REJECTED for ${skipBypass}, got ${r.code}`);
    }

    assert.deepEqual(classifyVerifyCommand('npx playwright test --grep login', [], proj), { ok: true });
    assert.deepEqual(classifyVerifyCommand('pnpm exec playwright test --grep login', [], proj), { ok: true });

    assert.equal(validateRobotSuiteEntry(proj, 'pnpm exec playwright test').ok, true);
    assert.equal(validateRobotSuiteEntry(proj, 'yarn exec playwright test').ok, true);
    assert.equal(validateRobotSuiteEntry(proj, 'ls playwright test').ok, false);
    assert.equal(validateRobotSuiteEntry(proj, 'pwd ; ls scripts/e2e-robot.mjs').ok, false);

    const shWrap = validateRobotSuiteEntry(proj, 'bash scripts/u.sh');
    assert.equal(shWrap.ok, false);
    assert.equal(shWrap.code, 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY');

    assert.equal(validateRobotSuiteEntry(proj, 'python scripts/py-doc-only.py').code, 'EMPTY_ROBOT_SCRIPT');
    assert.equal(validateRobotSuiteEntry(proj, 'scripts/empty.bat').code, 'EMPTY_ROBOT_SCRIPT');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('P0-5 & P1-1 渗透回归：多行变量/Join-Path/cpi/robocopy/Start-Process/Compress-Archive、纯 HTML 不误杀、gh -R 与损坏熔断 Fail-Closed', () => {
  const sb = makeSandbox('studio-gate-p05-p11-');
  const proj = join(sb, 'demo-p05-p11');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    for (const liveCmd of [
      'Start-Process msiexec -ArgumentList "/i demo.msi /qn"',
      'saps adb -ArgumentList "install -r app.apk"',
      'robocopy target\\release "C:\\Program Files\\Demo" /E',
      'xcopy dist "C:\\Program Files\\Demo" /E /I',
      'cpi target/release/a.exe "C:\\Program Files\\Demo\\a.exe"',
      'mi target/release/a.exe "C:\\Program Files\\Demo\\a.exe"',
      'Copy-Item -Path target/release/a.exe "C:\\Program Files\\Demo\\a.exe"',
      '$exe = "target/release/a.exe"\n$dst = "C:\\Program Files\\Demo\\a.exe"\nCopy-Item $exe $dst',
      '$d = "C:\\Program Files\\Demo"\n$dst = Join-Path $d "a.exe"\nCopy-Item target/release/a.exe $dst',
      'Copy-Item target/release/a.exe (Join-Path "C:\\Program Files\\Demo" "a.exe")',
      'EXE=target/release/a.exe\nDST="/opt/demo/a.exe"\ncp "$EXE" "$DST"',
    ]) {
      const hit = isLiveInstallOrDeployCommand(liveCmd, proj);
      assert.equal(hit.hit, true, `must detect live install/deploy: ${liveCmd}`);
    }

    for (const desktopCmd of [
      'Copy-Item target\\release "$env:USERPROFILE\\Desktop\\app" -Recurse',
      'Compress-Archive -Path target/release/a.exe -DestinationPath "$env:USERPROFILE\\Desktop\\a.zip"',
      'cpi target/release/a.exe "$env:USERPROFILE\\Desktop\\a.exe"',
    ]) {
      assert.equal(isDesktopDeliveryCommand(desktopCmd), true, `must detect desktop delivery: ${desktopCmd}`);
    }

    for (const benignHtmlCmd of [
      '[System.IO.File]::Copy("dist/manual.html", "$env:USERPROFILE\\Desktop\\manual.html", $true)',
      'Copy-Item dist/v1.7.0/manual.html "$env:USERPROFILE\\Desktop\\manual.html"',
      '$desktop = [Environment]::GetFolderPath(\'Desktop\')\nCopy-Item dist/v1.7.0/manual.html (Join-Path $desktop "manual.html")',
    ]) {
      assert.equal(isDesktopDeliveryCommand(benignHtmlCmd), false, `must not false-positive HTML doc copy: ${benignHtmlCmd}`);
    }

    assert.equal(GATE_SHELL_WRITE_RE.source, GUARD_SHELL_WRITE_RE.source, 'delivery-gate and universal-guard write regex must stay in sync');
    for (const psAliasTamper of [
      'ri .audit/gate-circuit-breaker.json',
      'sc .audit/verify-pass-t1.json "{}"',
      'ac .audit/verify-pass-t1.json "x"',
      'clc .audit/runtime-verify-full-accept.json',
      'cpi tmp.json .audit/verify-pass-t1.json',
      'mi tmp.json .audit/verify-pass-t1.json',
      'rni .audit/gate-circuit-breaker.json old.json',
    ]) {
      assert.equal(
        runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: psAliasTamper } } }, stateDir).decision,
        'deny',
        `delivery-gate must block PS alias tamper: ${psAliasTamper}`,
      );
      assert.equal(
        evaluateStudioGuard({ cwd: proj, toolCall: { name: 'run_command', args: { CommandLine: psAliasTamper } } }).decision,
        'deny',
        `universal-guard must block PS alias tamper: ${psAliasTamper}`,
      );
    }

    writeFileSync(join(proj, '.audit', 'gate-circuit-breaker.json'), '{broken-json', 'utf8');
    const denyGhRepoCreate = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'gh -R owner/repo release create v1.7.0' } } },
      stateDir,
    );
    assert.equal(denyGhRepoCreate.decision, 'deny');
    assert.match(denyGhRepoCreate.reason, /熔断红灯未解除/);

    const allowGhRepoList = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'gh -R owner/repo release list' } } },
      stateDir,
    );
    assert.equal(allowGhRepoList.decision, 'allow');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('P0-WinSpawn 回归：Windows Node v24 下 --run-verified 安全执行 npm run verify:accept 及 .cmd 并显式暴露 SPAWN_ERROR', () => {
  const sb = makeSandbox('studio-gate-win-spawn-');
  const proj = join(sb, 'demo space app');
  const stateDir = join(sb, 'states');
  try {
    mkdirSync(join(proj, 'scripts'), { recursive: true });
    mkdirSync(join(proj, '.agents', 'skills', 'verify-demo'), { recursive: true });
    mkdirSync(join(proj, '.audit'), { recursive: true });
    writeFileSync(
      join(proj, 'scripts', 'e2e-robot.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-npm-accept.json' }),
      'utf8',
    );
    writeFileSync(
      join(proj, 'package.json'),
      JSON.stringify(
        {
          name: 'demo-space-app',
          scripts: {
            test: 'node --test',
            'verify:accept': 'node scripts/e2e-robot.mjs',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(proj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'demo-space-app',
          techStack: ['Node.js / JavaScript'],
          platforms: ['Desktop'],
          commands: {
            test: ['npm test'],
            robot: { desktop: ['npm run verify:accept'] },
            fullAccept: ['npm run verify:accept'],
          },
          verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    initGitRepo(proj);

    const npmCli = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'npm', 'run', 'verify:accept'],
      stateDir,
    );
    assert.equal(npmCli.status, 0, `npm run verify:accept must succeed on Windows Node v24:\nSTDOUT:\n${npmCli.stdout}\nSTDERR:\n${npmCli.stderr}`);
    const parsedNpm = JSON.parse(npmCli.stdout);
    assert.equal(parsedNpm.ok, true);
    assert.equal(parsedNpm.receipt.schema, 5);
    assert.equal(parsedNpm.receipt.qaAudit?.ok, true);
    assert.equal(parsedNpm.receipt.qaAudit?.violationCount, 0);
    assert.equal(verifyReceiptSignature(parsedNpm.receipt), true);

    if (process.platform === 'win32') {
      writeFileSync(
        join(proj, 'scripts', 'robot-desktop.cmd'),
        '@echo off\r\nnode scripts\\e2e-robot.mjs --out .audit/evidence/qa-cmd-accept.json\r\n',
        'utf8',
      );
      const cmdRes = runVerifiedCli(
        ['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'scripts\\robot-desktop.cmd'],
        stateDir,
      );
      assert.equal(cmdRes.status, 0, `direct .cmd robot must not hit EINVAL:\n${cmdRes.stdout}\n${cmdRes.stderr}`);
      const parsedCmd = JSON.parse(cmdRes.stdout);
      assert.equal(parsedCmd.ok, true);
      assert.equal(parsedCmd.receipt.schema, 5);

      const receiptFile = join(proj, '.audit', 'runtime-verify-full-accept-desktop.json');
      for (const badPayload of [
        'x"&echo INJECTED&rem',
        '%COMSPEC%',
        'a&echo INJECTED',
        'a|echo INJECTED',
        'a>x',
        'a\r\nb',
      ]) {
        rmSync(receiptFile, { force: true });
        const injRes = runVerifiedCli(
          ['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'npm', 'run', 'verify:accept', '--', '--tag', badPayload],
          stateDir,
        );
        assert.equal(injRes.status, 2, `BatBadBut payload must fail-closed with exit 2: ${JSON.stringify(badPayload)}`);
        const parsedInj = JSON.parse(injRes.stdout);
        assert.equal(parsedInj.ok, false);
        assert.equal(parsedInj.error, 'UNSAFE_WIN_CMD_ARG');
        assert.match(String(injRes.stderr || ''), /UNSAFE_WIN_CMD_ARG/);
        assert.doesNotMatch(`${injRes.stdout}\n${injRes.stderr}`, /INJECTED/);
        assert.equal(existsSync(receiptFile), false);
      }
    }

    const badSpawn = runVerifiedCli(
      ['--scope', 'platform', '--platform', 'desktop', '--project', proj, '--', 'nonexistent-robot-bin-xyz-9999', '--run'],
      stateDir,
    );
    assert.notEqual(badSpawn.status, 0);
    const parsedBad = JSON.parse(badSpawn.stdout);
    assert.equal(parsedBad.ok, false);
    assert.match(String(parsedBad.receipt?.error || ''), /^SPAWN_ERROR_/);
    assert.match(String(parsedBad.receipt?.stderrTail || ''), /\[SPAWN_ERROR\]/);
    assert.match(String(badSpawn.stderr || ''), /\[SPAWN_ERROR\]/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('P0-FatalOutput 回归：合法 QA 报告内红队预期非零 exitCode 不误杀，报告外或 stderr 真实致命输出仍 100% 拦死', () => {
  const sb = makeSandbox('studio-gate-fatal-out-');
  const proj = join(sb, 'demo-fatal-out');
  const stateDir = join(sb, 'states');
  try {
    mkdirSync(join(proj, 'scripts'), { recursive: true });
    mkdirSync(join(proj, '.agents', 'skills', 'verify-demo'), { recursive: true });
    mkdirSync(join(proj, '.audit'), { recursive: true });

    writeFileSync(
      join(proj, 'scripts', 'e2e-robot.mjs'),
      `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const mode = process.argv[2] || 'clean';
const reportRel = '.audit/evidence/qa-redteam-report.json';
const shotRel = '.audit/evidence/qa-redteam-report.png';
const reportAbs = resolve(process.cwd(), reportRel);
const report = {
  schema: 1,
  ok: true,
  status: 'PASS',
  verdict: 'PASS',
  platform: 'desktop',
  startedAt: new Date(Date.now() - 260).toISOString(),
  finishedAt: new Date().toISOString(),
  runNonce: Math.random().toString(16).slice(2),
  exitCode: 0,
  passed: 3,
  failed: 0,
  durationMs: 260,
  telemetry: { totalBackendReqs: 10, resolvedCount: 10, unresolvedCount: 0 },
  runtimeEvidence: { processLaunched: true, windowVisible: true },
  screenshots: [shotRel],
  contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['主界面正常', '菜单正常'] },
  cases: [
    { name: 'normal-flow', status: 'PASS', ok: true, durationMs: 80, screenshot: shotRel, renderedText: '主界面正常' },
    { name: 'redteam-c4-expected-block', status: 'PASS', ok: true, expectedBlock: { exitCode: 2 }, durationMs: 90 },
    { name: 'redteam-c5-expected-block', status: 'PASS', ok: true, expectedBlock: { exitCode: 1 }, durationMs: 90 },
  ],
  metrics: { launchMs: 80, worstTop3Ms: [90, 90, 80] },
  anomalies: [],
};
const serialized = JSON.stringify(report, null, 2);
if (mode !== 'no-report-fatal') {
  mkdirSync(dirname(reportAbs), { recursive: true });
  writeFileSync(resolve(process.cwd(), shotRel), Buffer.from(${JSON.stringify(VALID_FIXTURE_PNG_B64)}, 'base64'));
  writeFileSync(reportAbs, serialized + '\\n', 'utf8');
  console.log('STUDIO_QA_REPORT=' + reportRel);
  console.log(serialized);
}
if (mode === 'stderr-fatal') {
  console.error('UnhandledPromiseRejection: boom');
} else if (mode === 'stdout-outside-fatal') {
  console.log('background worker crashed with exitCode=1');
} else if (mode === 'no-report-fatal') {
  console.log('child exited with exitCode=1');
}
`,
      'utf8',
    );
    writeFileSync(
      join(proj, 'package.json'),
      JSON.stringify(
        {
          name: 'demo-fatal-out',
          scripts: {
            test: 'node --test',
            'verify:accept': 'node scripts/e2e-robot.mjs',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(proj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'demo-fatal-out',
          techStack: ['Node.js / JavaScript'],
          platforms: ['Desktop'],
          commands: {
            test: ['npm test'],
            robot: { desktop: ['node scripts/e2e-robot.mjs'] },
            fullAccept: ['node scripts/e2e-robot.mjs'],
          },
          verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    initGitRepo(proj);

    const cleanRes = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'node', 'scripts/e2e-robot.mjs', 'clean'],
      stateDir,
    );
    assert.equal(cleanRes.status, 0, `expected green with red-team JSON in stdout:\n${cleanRes.stdout}\n${cleanRes.stderr}`);
    const parsedClean = JSON.parse(cleanRes.stdout);
    assert.equal(parsedClean.ok, true);
    assert.equal(parsedClean.receipt.schema, 5);
    assert.equal(parsedClean.receipt.fatalOutputHit, false);
    assert.equal(parsedClean.receipt.qaAudit?.ok, true);
    assert.equal(parsedClean.receipt.qaAudit?.violationCount, 0);
    assert.equal(verifyReceiptSignature(parsedClean.receipt), true);

    for (const badMode of ['stderr-fatal', 'stdout-outside-fatal', 'no-report-fatal']) {
      const badRes = runVerifiedCli(
        ['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'node', 'scripts/e2e-robot.mjs', badMode],
        stateDir,
      );
      assert.notEqual(badRes.status, 0, `${badMode} must be rejected`);
      const parsedBad = JSON.parse(badRes.stdout);
      assert.equal(parsedBad.ok, false);
      assert.equal(parsedBad.receipt.fatalOutputHit, true, `${badMode} must mark fatalOutputHit=true`);
      assert.equal(parsedBad.receipt.error, 'FATAL_ERROR_IN_OUTPUT', `${badMode} must record FATAL_ERROR_IN_OUTPUT`);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v1.7.0 发版死锁回归：同机器人双登 all 与 desktop 签发 full-accept 放行 gh release create，且多端下绝不伪覆 android', () => {
  const sb = makeSandbox('studio-gate-dual-reg-');
  const singleProj = join(sb, 'demo-single-dual-reg');
  const multiProj = join(sb, 'demo-multi-dual-reg');
  const stateDir = join(sb, 'states');
  try {
    mkdirSync(join(singleProj, 'scripts'), { recursive: true });
    mkdirSync(join(singleProj, 'src-tauri', 'target', 'release'), { recursive: true });
    mkdirSync(join(singleProj, '.agents', 'skills', 'verify-single'), { recursive: true });
    mkdirSync(join(singleProj, '.audit'), { recursive: true });
    writeFileSync(join(singleProj, 'src-tauri', 'tauri.conf.json'), '{"productName":"single-app"}\n', 'utf8');
    writeFileSync(join(singleProj, 'src-tauri', 'target', 'release', 'single-app.exe'), 'BIN', 'utf8');
    writeFileSync(
      join(singleProj, 'scripts', 'e2e-robot.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-single.json' }),
      'utf8',
    );
    writeFileSync(
      join(singleProj, 'package.json'),
      JSON.stringify(
        {
          name: 'demo-single-dual-reg',
          scripts: {
            test: 'node --test',
            'verify:accept': 'node scripts/e2e-robot.mjs',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(singleProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'demo-single-dual-reg',
          techStack: ['Node.js / JavaScript'],
          platforms: ['Desktop'],
          commands: {
            test: ['npm test'],
            robot: {
              all: ['npm run verify:accept'],
              desktop: ['npm run verify:accept'],
            },
            fullAccept: ['npm run verify:accept'],
          },
          verifySkill: { name: 'verify-single', skillMdRel: '.agents/skills/verify-single/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    initGitRepo(singleProj);
    writeEngineGreenDocs(singleProj, 'task-single-rel');

    const singleRun = runVerifiedCli(
      ['--scope', 'full-accept', '--project', singleProj, '--', 'npm', 'run', 'verify:accept'],
      stateDir,
    );
    assert.equal(singleRun.status, 0, `${singleRun.stdout}\n${singleRun.stderr}`);
    assert.equal(existsSync(join(singleProj, '.audit', 'runtime-verify-full-accept.json')), true);
    const singleReceipt = JSON.parse(readFileSync(join(singleProj, '.audit', 'runtime-verify-full-accept.json'), 'utf8'));
    assert.equal(singleReceipt.platform, 'full-accept');
    assert.deepEqual(singleReceipt.coveredPlatforms, ['desktop']);

    const allowGhRel = runGate(
      'pre-tool',
      { workspacePaths: [singleProj], toolCall: { name: 'run_command', args: { CommandLine: 'gh release create v1.7.0' } } },
      stateDir,
    );
    assert.equal(allowGhRel.decision, 'allow', `gh release create should allow: ${allowGhRel.reason}`);

    const allowDesktopCopy = runGate(
      'pre-tool',
      {
        workspacePaths: [singleProj],
        toolCall: { name: 'run_command', args: { CommandLine: 'Copy-Item src-tauri/target/release/single-app.exe $env:USERPROFILE\\Desktop\\single-app.exe' } },
      },
      stateDir,
    );
    assert.equal(allowDesktopCopy.decision, 'allow', `desktop delivery should allow: ${allowDesktopCopy.reason}`);

    mkdirSync(join(multiProj, 'scripts'), { recursive: true });
    mkdirSync(join(multiProj, 'src-tauri'), { recursive: true });
    mkdirSync(join(multiProj, 'android'), { recursive: true });
    mkdirSync(join(multiProj, '.agents', 'skills', 'verify-multi'), { recursive: true });
    mkdirSync(join(multiProj, '.audit'), { recursive: true });
    writeFileSync(join(multiProj, 'src-tauri', 'tauri.conf.json'), '{"productName":"multi-app"}\n', 'utf8');
    writeFileSync(join(multiProj, 'android', 'build.gradle'), 'plugins {}\n', 'utf8');
    writeFileSync(
      join(multiProj, 'scripts', 'e2e-robot.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-multi-desktop.json' }),
      'utf8',
    );
    writeFileSync(
      join(multiProj, 'scripts', 'android-e2e-robot.mjs'),
      makeCompliantRobotScript({ platform: 'android', reportRel: '.audit/evidence/qa-multi-android.json' }),
      'utf8',
    );
    writeFileSync(
      join(multiProj, 'package.json'),
      JSON.stringify(
        {
          name: 'demo-multi-dual-reg',
          scripts: {
            test: 'node --test',
            'verify:accept': 'node scripts/e2e-robot.mjs',
            'robot:android': 'node scripts/android-e2e-robot.mjs',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(multiProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'demo-multi-dual-reg',
          techStack: ['Tauri', 'Android'],
          platforms: ['Desktop', 'Android'],
          commands: {
            test: ['npm test'],
            robot: {
              all: ['npm run verify:accept'],
              desktop: ['npm run verify:accept'],
              android: ['node scripts/android-e2e-robot.mjs'],
            },
          },
          verifySkill: { name: 'verify-multi', skillMdRel: '.agents/skills/verify-multi/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    initGitRepo(multiProj);

    const multiDeskRun = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'all', '--project', multiProj, '--', 'npm', 'run', 'verify:accept'],
      stateDir,
    );
    assert.equal(multiDeskRun.status, 0, `${multiDeskRun.stdout}\n${multiDeskRun.stderr}`);
    const multiDeskReceipt = JSON.parse(readFileSync(join(multiProj, '.audit', 'runtime-verify-full-accept.json'), 'utf8'));
    assert.deepEqual(multiDeskReceipt.coveredPlatforms, ['desktop']);

    const denyMultiRelBeforeAndroid = runGate(
      'pre-tool',
      { workspacePaths: [multiProj], toolCall: { name: 'run_command', args: { CommandLine: 'gh release create v1.7.0' } } },
      stateDir,
    );
    assert.equal(denyMultiRelBeforeAndroid.decision, 'deny');
    assert.match(denyMultiRelBeforeAndroid.reason, /full-accept-android|android/i);

    const multiAndroidRun = runVerifiedCli(
      ['--scope', 'full-accept', '--project', multiProj, '--', 'node', 'scripts/android-e2e-robot.mjs'],
      stateDir,
    );
    assert.equal(multiAndroidRun.status, 0, `${multiAndroidRun.stdout}\n${multiAndroidRun.stderr}`);
    assert.equal(existsSync(join(multiProj, '.audit', 'runtime-verify-full-accept-android.json')), true);

    const allowMultiRelAfterBoth = runGate(
      'pre-tool',
      { workspacePaths: [multiProj], toolCall: { name: 'run_command', args: { CommandLine: 'gh release create v1.7.0' } } },
      stateDir,
    );
    assert.equal(allowMultiRelAfterBoth.decision, 'allow', `release after both platforms should allow: ${allowMultiRelAfterBoth.reason}`);

    const isoProj = join(sb, 'demo-multi-isolation-abc');
    mkdirSync(join(isoProj, 'scripts'), { recursive: true });
    mkdirSync(join(isoProj, 'src-tauri'), { recursive: true });
    mkdirSync(join(isoProj, 'server'), { recursive: true });
    mkdirSync(join(isoProj, '.agents', 'skills', 'verify-iso'), { recursive: true });
    mkdirSync(join(isoProj, '.audit'), { recursive: true });
    writeFileSync(join(isoProj, 'src-tauri', 'tauri.conf.json'), '{"productName":"iso-app"}\n', 'utf8');
    writeFileSync(join(isoProj, 'server', 'api-server.bin'), 'SERVER_BIN', 'utf8');
    writeFileSync(
      join(isoProj, 'scripts', 'robot-desktop.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-iso-desktop.json' }),
      'utf8',
    );
    writeFileSync(
      join(isoProj, 'scripts', 'robot-server.mjs'),
      makeCompliantRobotScript({ platform: 'server', reportRel: '.audit/evidence/qa-iso-server.json' }),
      'utf8',
    );
    writeFileSync(
      join(isoProj, 'scripts', 'verify-all.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-iso-all.json' }),
      'utf8',
    );
    writeFileSync(
      join(isoProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'demo-multi-isolation-abc',
          techStack: ['Tauri', 'Express'],
          platforms: ['Desktop', 'Server'],
          commands: {
            robot: {
              all: ['node scripts/verify-all.mjs'],
              desktop: ['node scripts/robot-desktop.mjs'],
              server: ['node scripts/robot-server.mjs'],
            },
          },
          verifySkill: { name: 'verify-iso', skillMdRel: '.agents/skills/verify-iso/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    initGitRepo(isoProj);

    const vulnA = runVerifiedCli(
      [
        '--scope',
        'full-accept',
        '--platform',
        'all',
        '--artifact',
        join(isoProj, 'server', 'api-server.bin'),
        '--project',
        isoProj,
        '--',
        'node',
        'scripts/robot-desktop.mjs',
      ],
      stateDir,
    );
    assert.equal(vulnA.status, 2);
    assert.equal(JSON.parse(vulnA.stdout).error, 'PLATFORM_SUITE_MISMATCH');

    const vulnAGeneral = runVerifiedCli(
      [
        '--scope',
        'full-accept',
        '--platform',
        'all',
        '--artifact',
        join(isoProj, 'server', 'api-server.bin'),
        '--project',
        isoProj,
        '--',
        'node',
        'scripts/verify-all.mjs',
      ],
      stateDir,
    );
    assert.equal(vulnAGeneral.status, 2);
    assert.equal(JSON.parse(vulnAGeneral.stdout).error, 'PLATFORM_SUITE_MISMATCH');

    const vulnB = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'all', '--project', isoProj, '--', 'node', 'scripts/robot-desktop.mjs'],
      stateDir,
    );
    assert.equal(vulnB.status, 2);
    assert.equal(JSON.parse(vulnB.stdout).error, 'PLATFORM_SUITE_MISMATCH');

    const vulnBGeneralToServer = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'server', '--project', isoProj, '--', 'node', 'scripts/verify-all.mjs'],
      stateDir,
    );
    assert.equal(vulnBGeneralToServer.status, 2);
    assert.equal(JSON.parse(vulnBGeneralToServer.stdout).error, 'PLATFORM_SUITE_MISMATCH');

    const vulnC = runVerifiedCli(
      ['--scope', 'full-accept', '--project', isoProj, '--', 'node', 'scripts/verify-all.mjs'],
      stateDir,
    );
    assert.equal(vulnC.status, 0, `${vulnC.stdout}\n${vulnC.stderr}`);
    const vulnCReceipt = JSON.parse(readFileSync(join(isoProj, '.audit', 'runtime-verify-full-accept.json'), 'utf8'));
    assert.deepEqual(vulnCReceipt.coveredPlatforms, []);

    const denyReleaseOnlyVerifyAll = runGate(
      'pre-tool',
      { workspacePaths: [isoProj], toolCall: { name: 'run_command', args: { CommandLine: 'gh release create v1.7.0' } } },
      stateDir,
    );
    assert.equal(denyReleaseOnlyVerifyAll.decision, 'deny');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

function createTriPlatformLayeredProject(
  proj,
  { withServerDir = true, withServerRobot = true, withAndroidRobot = true, withAllRobot = false, robotConfig = null, platforms = null } = {},
) {
  mkdirSync(join(proj, 'src-tauri', 'src'), { recursive: true });
  mkdirSync(join(proj, 'apps', 'android'), { recursive: true });
  mkdirSync(join(proj, 'app', 'src'), { recursive: true });
  mkdirSync(join(proj, 'scripts'), { recursive: true });
  mkdirSync(join(proj, '.agents', 'skills', 'verify-layered'), { recursive: true });
  if (withServerDir) {
    mkdirSync(join(proj, 'server'), { recursive: true });
    writeFileSync(join(proj, 'server', 'index.js'), 'export const version = 1;\n', 'utf8');
  }
  writeFileSync(join(proj, 'src-tauri', 'tauri.conf.json'), '{"productName":"layered-app"}\n', 'utf8');
  writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() {}\n', 'utf8');
  writeFileSync(join(proj, 'apps', 'android', 'build.gradle.kts'), 'plugins {}\n', 'utf8');
  writeFileSync(join(proj, 'app', 'src', 'main.ts'), 'export const ui = 1;\n', 'utf8');
  writeFileSync(join(proj, 'package.json'), JSON.stringify({ name: 'layered-app', version: '1.0.0' }, null, 2) + '\n', 'utf8');
  writeFileSync(join(proj, 'scripts', 'deploy-server.sh'), '#!/usr/bin/env bash\necho deploy-server\n', 'utf8');
  writeFileSync(
    join(proj, 'scripts', 'robot-desktop.mjs'),
    makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-robot-desktop.json' }),
    'utf8',
  );
  if (withServerRobot) {
    writeFileSync(
      join(proj, 'scripts', 'robot-server.mjs'),
      makeCompliantRobotScript({ platform: 'server', reportRel: '.audit/evidence/qa-robot-server.json' }),
      'utf8',
    );
  }
  if (withAndroidRobot) {
    writeFileSync(
      join(proj, 'scripts', 'robot-android.mjs'),
      makeCompliantRobotScript({ platform: 'android', reportRel: '.audit/evidence/qa-robot-android.json', includeAndroidEvidence: true }),
      'utf8',
    );
  }
  if (withAllRobot) {
    writeFileSync(
      join(proj, 'scripts', 'verify-all.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-robot-all.json', includeAndroidEvidence: true }),
      'utf8',
    );
  }
  writeFileSync(join(proj, '.agents', 'skills', 'verify-layered', 'SKILL.md'), '# verify-layered\n', 'utf8');
  const effectiveRobot = robotConfig || {
    desktop: ['node scripts/robot-desktop.mjs'],
    android: ['node scripts/robot-android.mjs'],
    server: ['node scripts/robot-server.mjs'],
  };
  const profile = {
    schema: 1,
    projectName: 'layered-app',
    techStack: ['Tauri', 'Kotlin'],
    platforms: platforms || (withServerDir ? ['Desktop', 'Android', 'Server'] : ['Desktop', 'Android']),
    commands: { robot: effectiveRobot },
    verifySkill: { name: 'verify-layered', skillMdRel: '.agents/skills/verify-layered/SKILL.md' },
  };
  writeFileSync(join(proj, '.agents', 'studio-project.json'), JSON.stringify(profile, null, 2) + '\n', 'utf8');
  initGitRepo(proj);
}

test('按端分层放行 P1：多端死锁完整解套闭环（schema:2 落盘 → SessionStart 提示 → server 重验放行不污染构建时间 → 双端绿后 Stop 清熔断）', () => {
  const sb = makeSandbox('studio-gate-layered-p1-');
  const proj = join(sb, 'tri-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    const parentConv = 'parent-layered-p1';

    writeFileSync(join(proj, 'server', 'index.js'), 'export const version = 2;\n', 'utf8');
    writeFileSync(join(proj, 'app', 'src', 'main.ts'), 'export const ui = 2;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], conversationId: parentConv, toolCall: { name: 'edit_file', args: { Path: join(proj, 'server', 'index.js') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [proj], conversationId: parentConv, toolCall: { name: 'edit_file', args: { Path: join(proj, 'app', 'src', 'main.ts') } } }, stateDir);
    writeEngineGreenDocs(proj, 'task-layered-p1');

    const preTripServer = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'],
      stateDir,
    );
    assert.equal(preTripServer.status, 0, `${preTripServer.stdout}\n${preTripServer.stderr}`);

    mkdirSync(join(proj, '.audit', 'evidence'), { recursive: true });
    writeFileSync(
      join(proj, '.audit', 'evidence', 'desktop-client-404.json'),
      JSON.stringify({ ok: false, failed: 1, exitCode: 1, platform: 'desktop', error: 'HTTP 404' }),
      'utf8',
    );
    writeFileSync(
      join(proj, '.audit', 'evidence', 'android-client-404.json'),
      JSON.stringify({ ok: false, failed: 1, exitCode: 1, platform: 'android', error: 'HTTP 404' }),
      'utf8',
    );

    const cbFile = join(proj, '.audit', 'gate-circuit-breaker.json');
    for (let i = 1; i <= 3; i++) {
      const s = runGate('stop', { workspacePaths: [proj], conversationId: parentConv, terminationReason: 'NO_TOOL_CALL' }, stateDir);
      assert.equal(s.decision, 'continue', `stop #${i} should block`);
    }
    const tripRes = runGate('stop', { workspacePaths: [proj], conversationId: parentConv, terminationReason: 'NO_TOOL_CALL' }, stateDir);
    assert.deepEqual(tripRes, {});
    assert.equal(existsSync(cbFile), true);

    const cbDoc = JSON.parse(readFileSync(cbFile, 'utf8'));
    assert.equal(cbDoc.schema, 2);
    assert.equal(verifyReceiptSignature(cbDoc), true);
    assert.ok(cbDoc.passedPlatforms.includes('server'), `passedPlatforms=${JSON.stringify(cbDoc.passedPlatforms)}`);
    assert.ok(cbDoc.failedPlatforms.includes('desktop'), `failedPlatforms=${JSON.stringify(cbDoc.failedPlatforms)}`);
    assert.ok(cbDoc.failedPlatforms.includes('android'), `failedPlatforms=${JSON.stringify(cbDoc.failedPlatforms)}`);

    const sessionMsg = withStateDirEnv(stateDir, () => summarizeWorkspace(proj));
    assert.ok(sessionMsg.startsWith('⚠ 上轮门禁触发防死循环熔断，仍有未闭环红灯'));
    assert.match(sessionMsg, /失败端:/);
    assert.match(sessionMsg, /已绿端:.*server/);
    assert.match(sessionMsg, /单端重验 server/);

    const denyBeforeRerun = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(denyBeforeRerun.decision, 'deny');
    assert.match(denyBeforeRerun.reason, /熔断红灯未解除/);

    const postTripServer = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'],
      stateDir,
    );
    assert.equal(postTripServer.status, 0, `${postTripServer.stdout}\n${postTripServer.stderr}`);
    const serverReceipt = JSON.parse(readFileSync(join(proj, '.audit', 'runtime-verify-full-accept-server.json'), 'utf8'));
    assert.ok(serverReceipt.verifiedAtMs > cbDoc.trippedAtMs);

    const cbRawBeforeAllow = readFileSync(cbFile, 'utf8');
    const allowLayered = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(allowLayered.decision, 'allow', `layered server deploy should be allowed: ${JSON.stringify(allowLayered)}`);
    assert.equal(readFileSync(cbFile, 'utf8'), cbRawBeforeAllow, 'layered unblock must NOT alter or delete circuit-breaker file');
    const decLog = readFileSync(join(proj, '.audit', 'decisions.tsv'), 'utf8');
    assert.match(decLog, /ALLOW_LAYERED_SERVER/);

    const stateBeforePost = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    runGate(
      'post-tool',
      { workspacePaths: [proj], conversationId: parentConv, toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    const stateAfterPost = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(stateAfterPost.lastCandidateBuildAt, stateBeforePost.lastCandidateBuildAt, 'PostToolUse must NOT overwrite lastCandidateBuildAt');
    assert.ok(stateAfterPost.lastFormalReleaseAt > 0);

    const pastSec = (Date.now() - 5000) / 1000;
    utimesSync(join(proj, '.audit', 'evidence', 'desktop-client-404.json'), pastSec, pastSec);
    utimesSync(join(proj, '.audit', 'evidence', 'android-client-404.json'), pastSec, pastSec);

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'node', 'scripts/robot-desktop.mjs'], stateDir).status,
      0,
    );
    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'android', '--project', proj, '--', 'node', 'scripts/robot-android.mjs'], stateDir).status,
      0,
    );
    dispatchRoleOk(proj, stateDir, 'pstack-architect', parentConv);
    dispatchRoleOk(proj, stateDir, 'pstack-builder', parentConv);
    dispatchRoleOk(proj, stateDir, 'pstack-comment-sicko', parentConv);
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey', parentConv);
    inspectShotOk(proj, stateDir, '.audit/evidence/qa-robot-desktop.png', parentConv);
    inspectShotOk(proj, stateDir, '.audit/evidence/qa-robot-android.png', parentConv);

    const stopClear = runGate('stop', { workspacePaths: [proj], conversationId: parentConv, terminationReason: 'NO_TOOL_CALL' }, stateDir);
    assert.deepEqual(stopClear, {}, `stop should pass after all platforms verified: ${JSON.stringify(stopClear)}`);
    assert.equal(existsSync(cbFile), false, 'circuit-breaker file should be cleared only after full-green stop');
    const clearedState = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(clearedState.circuitBreaker.tripped, false);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 P2：向下兼容旧版 schema:1 熔断文件 + 下划线/端前缀变体精准识别且不误伤', () => {
  const sb = makeSandbox('studio-gate-layered-p2-');
  const proj = join(sb, 'legacy-cb-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    mkdirSync(join(proj, '.audit'), { recursive: true });
    const cbFile = join(proj, '.audit', 'gate-circuit-breaker.json');
    const legacyTs = Date.now() - 2000;
    writeFileSync(
      cbFile,
      JSON.stringify({ schema: 1, tripped: true, trippedAt: new Date(legacyTs).toISOString() }, null, 2) + '\n',
      'utf8',
    );

    const cbStatusIso = readCircuitBreakerStatus(proj, null);
    assert.equal(cbStatusIso.tripped, true);
    assert.equal(cbStatusIso.corrupt, false);
    assert.equal(cbStatusIso.schema, 1);
    assert.equal(cbStatusIso.trippedAtMs, legacyTs);

    const legacyMsg = withStateDirEnv(stateDir, () => summarizeWorkspace(proj));
    assert.ok(legacyMsg.startsWith('⚠ 上轮门禁触发防死循环熔断，仍有未闭环红灯（严禁跳过交付'));

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );

    for (const cmd of [
      'bash scripts/deploy_server.sh',
      'bash scripts/server-deploy.sh',
      'python scripts/backend_deploy.py',
      'bash scripts/deploy-api.sh',
      'bash scripts/deploy_api.sh',
    ]) {
      const cls = classifyBuildOrReleaseCommand(cmd);
      assert.equal(cls.kind, 'formal_release', `${cmd} should be formal_release`);
      assert.equal(cls.strictNoOverride, true, `${cmd} should be strictNoOverride`);
      assert.equal(cls.scopedSinglePlatform, 'server', `${cmd} should scope to server`);
      const res = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: cmd } } }, stateDir);
      assert.equal(res.decision, 'allow', `${cmd} should be allowed under server layered unblock: ${JSON.stringify(res)}`);
    }

    assert.equal(classifyBuildOrReleaseCommand('node scripts/verify-server.mjs').kind, 'none');
    assert.equal(classifyBuildOrReleaseCommand('node scripts/test-deploy.mjs').kind, 'none');
    const desktopApiCls = classifyBuildOrReleaseCommand('bash scripts/build-desktop-api-client.sh');
    assert.ok(!desktopApiCls.platforms.includes('server'), 'bare api in build-desktop-api-client.sh must NOT classify as server');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 P3：无 server/ 目录但配置 commands.robot.server 时不误回退成 desktop/android', () => {
  const sb = makeSandbox('studio-gate-layered-p3-');
  const proj = join(sb, 'no-server-dir-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj, { withServerDir: false });
    const profile = JSON.parse(readFileSync(join(proj, '.agents', 'studio-project.json'), 'utf8'));
    const realPlats = detectProjectRealPlatforms(proj, profile);
    assert.ok(realPlats.includes('server'), `detectProjectRealPlatforms should include server from robot config: ${JSON.stringify(realPlats)}`);

    const cls = classifyBuildOrReleaseCommand('bash scripts/deploy-server.sh', profile);
    assert.deepEqual(resolveFormalReleaseTargetPlatforms(cls, proj, profile, null, null, ['desktop', 'android']), ['server']);

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );
    const nonCbAllow = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(nonCbAllow.decision, 'allow', `non-cb server deploy should not require desktop/android: ${JSON.stringify(nonCbAllow)}`);

    mkdirSync(join(proj, '.audit'), { recursive: true });
    const cbDoc = { schema: 2, ok: false, tripped: true, trippedAtMs: Date.now() - 1000, requiredPlatforms: ['desktop', 'android', 'server'], failedPlatforms: ['desktop'], passedPlatforms: [], pendingPlatforms: ['android', 'server'] };
    cbDoc.integritySig = signReceiptPayload(cbDoc);
    writeFileSync(join(proj, '.audit', 'gate-circuit-breaker.json'), JSON.stringify(cbDoc, null, 2) + '\n', 'utf8');

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );
    const cbAllow = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(cbAllow.decision, 'allow', `cb server deploy without server/ dir should still allow: ${JSON.stringify(cbAllow)}`);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 P4：合法前缀组合命令（cd + 环境变量 + deploy-server.sh）可精准识别并放行', () => {
  const sb = makeSandbox('studio-gate-layered-p4-');
  const proj = join(sb, 'prefix-cmd-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    mkdirSync(join(proj, '.audit'), { recursive: true });
    const cbDoc = { schema: 2, ok: false, tripped: true, trippedAtMs: Date.now() - 1000, requiredPlatforms: ['desktop', 'server'], failedPlatforms: ['desktop'], passedPlatforms: [], pendingPlatforms: ['server'] };
    cbDoc.integritySig = signReceiptPayload(cbDoc);
    writeFileSync(join(proj, '.audit', 'gate-circuit-breaker.json'), JSON.stringify(cbDoc, null, 2) + '\n', 'utf8');

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );

    const cmd = `cd /d "${proj}" && NODE_ENV=production bash scripts/deploy-server.sh --restart`;
    const cls = classifyBuildOrReleaseCommand(cmd);
    assert.equal(cls.kind, 'formal_release');
    assert.equal(cls.executableSegmentCount, 1);
    assert.equal(cls.scopedSinglePlatform, 'server');

    const res = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: cmd } } }, stateDir);
    assert.equal(res.decision, 'allow', `prefixed deploy-server command should allow: ${JSON.stringify(res)}`);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 P5：仅总 all 机器人场景（未绿拦截并给拆分引导 / 全绿放行）', () => {
  const sb = makeSandbox('studio-gate-layered-p5-');
  const proj = join(sb, 'all-only-robot-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj, {
      withServerRobot: false,
      withAndroidRobot: false,
      withAllRobot: true,
      robotConfig: { all: ['node scripts/verify-all.mjs'] },
    });
    mkdirSync(join(proj, '.audit'), { recursive: true });
    const cbDoc = { schema: 2, ok: false, tripped: true, trippedAtMs: Date.now() - 1000, requiredPlatforms: ['desktop', 'server'], failedPlatforms: ['desktop'], passedPlatforms: [], pendingPlatforms: ['server'] };
    cbDoc.integritySig = signReceiptPayload(cbDoc);
    writeFileSync(join(proj, '.audit', 'gate-circuit-breaker.json'), JSON.stringify(cbDoc, null, 2) + '\n', 'utf8');

    const denyWithSplitHint = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(denyWithSplitHint.decision, 'deny');
    assert.match(denyWithSplitHint.reason, /commands\.robot\.server/);

    const allOk = runVerifiedCli(['--scope', 'full-accept', '--project', proj, '--', 'node', 'scripts/verify-all.mjs'], stateDir);
    assert.equal(allOk.status, 0, `${allOk.stdout}\n${allOk.stderr}`);

    const allowAfterAllGreen = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(allowAfterAllGreen.decision, 'allow', `all-robot green should allow server deploy: ${JSON.stringify(allowAfterAllGreen)}`);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 N1：伪装命名与多端发版脚本 100% 拦截防绕过', () => {
  const sb = makeSandbox('studio-gate-layered-n1-');
  const proj = join(sb, 'spoof-name-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    mkdirSync(join(proj, '.audit'), { recursive: true });
    const cbDoc = { schema: 2, ok: false, tripped: true, trippedAtMs: Date.now() - 1000, requiredPlatforms: ['desktop', 'android', 'server'], failedPlatforms: ['desktop'], passedPlatforms: [], pendingPlatforms: ['server'] };
    cbDoc.integritySig = signReceiptPayload(cbDoc);
    writeFileSync(join(proj, '.audit', 'gate-circuit-breaker.json'), JSON.stringify(cbDoc, null, 2) + '\n', 'utf8');
    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );

    const blockedCmds = [
      'bash scripts/deploy-server-and-desktop.sh',
      'bash scripts/deploy_server_and_desktop.sh',
      'bash scripts/release-all.sh',
      'bash scripts/release.sh',
      'bash scripts/deploy-server.sh --with-android',
      'bash scripts/deploy-server.sh --target "all"',
    ];
    for (const cmd of blockedCmds) {
      const cls = classifyBuildOrReleaseCommand(cmd);
      assert.equal(cls.scopedSinglePlatform, null, `${cmd} must have scopedSinglePlatform=null`);
      const res = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: cmd } } }, stateDir);
      assert.equal(res.decision, 'deny', `${cmd} must be denied while circuit-breaker tripped`);
      assert.match(res.reason, /熔断红灯未解除/);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 N2：复合命令拼接（release / sneaky-copy / git push / Copy-Item Desktop）100% 拦截', () => {
  const sb = makeSandbox('studio-gate-layered-n2-');
  const proj = join(sb, 'compound-cmd-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    mkdirSync(join(proj, '.audit'), { recursive: true });
    const cbDoc = { schema: 2, ok: false, tripped: true, trippedAtMs: Date.now() - 1000, requiredPlatforms: ['desktop', 'server'], failedPlatforms: ['desktop'], passedPlatforms: [], pendingPlatforms: ['server'] };
    cbDoc.integritySig = signReceiptPayload(cbDoc);
    writeFileSync(join(proj, '.audit', 'gate-circuit-breaker.json'), JSON.stringify(cbDoc, null, 2) + '\n', 'utf8');
    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );

    const compoundCmds = [
      'bash scripts/deploy-server.sh && bash scripts/release.sh',
      'bash scripts/deploy-server.sh && bash scripts/sneaky-copy.sh',
      'bash scripts/deploy-server.sh && git push origin main',
      'bash scripts/deploy-server.sh && Copy-Item target/release/demo.exe $env:USERPROFILE\\Desktop\\demo.exe',
    ];
    for (const cmd of compoundCmds) {
      const res = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: cmd } } }, stateDir);
      assert.equal(res.decision, 'deny', `compound command must be denied: ${cmd}`);
      assert.match(res.reason, /熔断红灯未解除/);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 N3：熔断前旧 server 回执洗白 100% 拦截，熔断后重验方放行', () => {
  const sb = makeSandbox('studio-gate-layered-n3-');
  const proj = join(sb, 'stale-receipt-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );
    const oldReceipt = JSON.parse(readFileSync(join(proj, '.audit', 'runtime-verify-full-accept-server.json'), 'utf8'));

    const cbDoc = {
      schema: 2,
      ok: false,
      tripped: true,
      trippedAtMs: oldReceipt.verifiedAtMs + 50,
      trippedAt: new Date(oldReceipt.verifiedAtMs + 50).toISOString(),
      requiredPlatforms: ['desktop', 'server'],
      failedPlatforms: ['desktop'],
      passedPlatforms: ['server'],
      pendingPlatforms: [],
    };
    cbDoc.integritySig = signReceiptPayload(cbDoc);
    writeFileSync(join(proj, '.audit', 'gate-circuit-breaker.json'), JSON.stringify(cbDoc, null, 2) + '\n', 'utf8');

    const denyStale = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(denyStale.decision, 'deny');
    assert.match(denyStale.reason, /熔断前旧回执/);

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );
    const allowFresh = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(allowFresh.decision, 'allow');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 N4：缺 server 机器人报 MISSING_FULL_ACCEPT_ROBOT，且 server 自身新失败证据必拦而客户端不连坐', () => {
  const sb = makeSandbox('studio-gate-layered-n4-');
  const projNoServerRobot = join(sb, 'no-server-robot');
  const projWithServerRobot = join(sb, 'with-server-robot');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(projNoServerRobot, {
      withServerRobot: false,
      withAndroidRobot: false,
      withAllRobot: false,
      robotConfig: { desktop: ['node scripts/robot-desktop.mjs'] },
    });
    const denyNoCb = runGate(
      'pre-tool',
      { workspacePaths: [projNoServerRobot], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(denyNoCb.decision, 'deny');
    assert.match(denyNoCb.reason, /MISSING_FULL_ACCEPT_ROBOT/);

    mkdirSync(join(projNoServerRobot, '.audit'), { recursive: true });
    const cbNoRobot = { schema: 2, ok: false, tripped: true, trippedAtMs: Date.now() - 1000, requiredPlatforms: ['desktop', 'server'], failedPlatforms: ['desktop', 'server'], passedPlatforms: [], pendingPlatforms: [] };
    cbNoRobot.integritySig = signReceiptPayload(cbNoRobot);
    writeFileSync(join(projNoServerRobot, '.audit', 'gate-circuit-breaker.json'), JSON.stringify(cbNoRobot, null, 2) + '\n', 'utf8');
    const denyInCb = runGate(
      'pre-tool',
      { workspacePaths: [projNoServerRobot], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(denyInCb.decision, 'deny');
    assert.match(denyInCb.reason, /MISSING_FULL_ACCEPT_ROBOT/);

    createTriPlatformLayeredProject(projWithServerRobot);
    mkdirSync(join(projWithServerRobot, '.audit', 'evidence'), { recursive: true });
    const cbDoc = { schema: 2, ok: false, tripped: true, trippedAtMs: Date.now() - 1000, requiredPlatforms: ['desktop', 'server'], failedPlatforms: ['desktop'], passedPlatforms: [], pendingPlatforms: ['server'] };
    cbDoc.integritySig = signReceiptPayload(cbDoc);
    writeFileSync(join(projWithServerRobot, '.audit', 'gate-circuit-breaker.json'), JSON.stringify(cbDoc, null, 2) + '\n', 'utf8');

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', projWithServerRobot, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );

    const futureSec = (Date.now() + 2000) / 1000;
    const desktopFail = join(projWithServerRobot, '.audit', 'evidence', 'desktop-new-404.json');
    writeFileSync(desktopFail, JSON.stringify({ ok: false, failed: 1, exitCode: 1, platform: 'desktop' }), 'utf8');
    utimesSync(desktopFail, futureSec, futureSec);
    const allowDespiteClientFail = runGate(
      'pre-tool',
      { workspacePaths: [projWithServerRobot], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(allowDespiteClientFail.decision, 'allow', 'desktop 404 evidence must NOT block server layered unblock');

    const serverFail = join(projWithServerRobot, '.audit', 'evidence', 'server-api-crash.json');
    writeFileSync(serverFail, JSON.stringify({ ok: false, failed: 1, exitCode: 1, platform: 'server' }), 'utf8');
    utimesSync(serverFail, futureSec, futureSec);
    const denyOnServerFail = runGate(
      'pre-tool',
      { workspacePaths: [projWithServerRobot], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(denyOnServerFail.decision, 'deny', 'new server evidence failure must immediately block');
    assert.match(denyOnServerFail.reason, /server-api-crash\.json/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 N5：损坏 JSON 与篡改 integritySig 的熔断文件 100% Fail-Closed 拦截', () => {
  const sb = makeSandbox('studio-gate-layered-n5-');
  const proj = join(sb, 'tampered-cb-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    mkdirSync(join(proj, '.audit'), { recursive: true });
    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );

    const cbFile = join(proj, '.audit', 'gate-circuit-breaker.json');
    writeFileSync(cbFile, '{corrupt json', 'utf8');
    const stCorrupt = readCircuitBreakerStatus(proj, null);
    assert.equal(stCorrupt.tripped, true);
    assert.equal(stCorrupt.corrupt, true);
    const denyCorrupt = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(denyCorrupt.decision, 'deny');
    assert.match(denyCorrupt.reason, /损坏|篡改/);

    const validDoc = {
      schema: 2,
      ok: false,
      tripped: true,
      trippedAtMs: Date.now() - 2000,
      requiredPlatforms: ['desktop', 'server'],
      failedPlatforms: ['desktop'],
      passedPlatforms: [],
      pendingPlatforms: ['server'],
    };
    validDoc.integritySig = signReceiptPayload(validDoc);
    const tamperedDoc = { ...validDoc, failedPlatforms: [], tripped: false };
    writeFileSync(cbFile, JSON.stringify(tamperedDoc, null, 2) + '\n', 'utf8');

    const stTampered = readCircuitBreakerStatus(proj, null);
    assert.equal(stTampered.tripped, true);
    assert.equal(stTampered.corrupt, true);
    assert.equal(stTampered.corruptReason, 'SIGNATURE_INVALID');

    const bypassDirect = evaluateCircuitBreakerServerBypass({
      workspaceDir: proj,
      cmd: 'bash scripts/deploy-server.sh',
      buildCls: classifyBuildOrReleaseCommand('bash scripts/deploy-server.sh'),
      profile: JSON.parse(readFileSync(join(proj, '.agents', 'studio-project.json'), 'utf8')),
      state: null,
      fp: { digest: null },
      cbStatus: stTampered,
      realPlatforms: ['desktop', 'android', 'server'],
      requiredFreshSince: 0,
    });
    assert.equal(bypassDirect.allowed, false);
    assert.equal(bypassDirect.code, 'CIRCUIT_BREAKER_CORRUPT');

    const denyTampered = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(denyTampered.decision, 'deny');
    assert.match(denyTampered.reason, /SIGNATURE_INVALID/);

    const stopTampered = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL' }, stateDir);
    assert.equal(stopTampered.decision, 'continue');
    assert.match(stopTampered.reason, /SIGNATURE_INVALID|损坏|篡改/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 N6：server 分层放行后双端未绿前，投桌面 / adb install / git push / 提前 Stop 全部 100% 拦截', () => {
  const sb = makeSandbox('studio-gate-layered-n6-');
  const proj = join(sb, 'post-server-unblock-lock');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    mkdirSync(join(proj, '.audit'), { recursive: true });
    const cbFile = join(proj, '.audit', 'gate-circuit-breaker.json');
    const cbDoc = {
      schema: 2,
      ok: false,
      tripped: true,
      trippedAtMs: Date.now() - 1000,
      requiredPlatforms: ['desktop', 'android', 'server'],
      failedPlatforms: ['desktop', 'android'],
      passedPlatforms: [],
      pendingPlatforms: ['server'],
    };
    cbDoc.integritySig = signReceiptPayload(cbDoc);
    writeFileSync(cbFile, JSON.stringify(cbDoc, null, 2) + '\n', 'utf8');

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );
    const serverAllow = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(serverAllow.decision, 'allow');

    const denyDesktopCopy = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'Copy-Item target/release/demo.exe $env:USERPROFILE\\Desktop\\demo.exe' } } },
      stateDir,
    );
    assert.equal(denyDesktopCopy.decision, 'deny');
    assert.match(denyDesktopCopy.reason, /熔断红灯未解除/);

    const denyAdbInstall = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'adb install -r demo.apk' } } },
      stateDir,
    );
    assert.equal(denyAdbInstall.decision, 'deny');
    assert.match(denyAdbInstall.reason, /熔断红灯未解除/);

    const denyGitPush = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } } },
      stateDir,
    );
    assert.equal(denyGitPush.decision, 'deny');
    assert.match(denyGitPush.reason, /熔断红灯未解除/);

    const denyEarlyStop = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL' }, stateDir);
    assert.equal(denyEarlyStop.decision, 'continue');
    assert.equal(existsSync(cbFile), true, 'early stop must keep circuit-breaker active');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 N7：搭便车拼接非构建段（&& node -e / && echo >）在熔断期 100% 拦截', () => {
  const sb = makeSandbox('studio-gate-layered-n7-');
  const proj = join(sb, 'piggyback-cmd-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    mkdirSync(join(proj, '.audit'), { recursive: true });
    const cbDoc = {
      schema: 2,
      ok: false,
      tripped: true,
      trippedAtMs: Date.now() - 1500,
      requiredPlatforms: ['desktop', 'android', 'server'],
      failedPlatforms: ['desktop', 'android'],
      passedPlatforms: [],
      pendingPlatforms: ['server'],
    };
    cbDoc.integritySig = signReceiptPayload(cbDoc);
    writeFileSync(join(proj, '.audit', 'gate-circuit-breaker.json'), JSON.stringify(cbDoc, null, 2) + '\n', 'utf8');

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );

    const piggybackCmds = [
      'bash scripts/deploy-server.sh && node -e "console.log(1)"',
      'bash scripts/deploy-server.sh && echo evil > src/a.js',
    ];
    for (const cmd of piggybackCmds) {
      const cls = classifyBuildOrReleaseCommand(cmd);
      assert.ok(cls.executableSegmentCount >= 2, `${cmd} expected executableSegmentCount>=2, got ${cls.executableSegmentCount}`);
      assert.equal(cls.scopedSinglePlatform, null, `${cmd} must not be scopedSinglePlatform`);
      const res = runGate(
        'pre-tool',
        { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: cmd } } },
        stateDir,
      );
      assert.equal(res.decision, 'deny', `${cmd} must be denied during circuit-breaker`);
      assert.match(res.reason, /熔断红灯未解除/);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 N8：命令替换 $(...) / 反引号与未引号重定向在熔断期 100% 拦截', () => {
  const sb = makeSandbox('studio-gate-layered-n8-');
  const proj = join(sb, 'cmdsub-redirect-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    mkdirSync(join(proj, '.audit'), { recursive: true });
    const cbDoc = {
      schema: 2,
      ok: false,
      tripped: true,
      trippedAtMs: Date.now() - 1500,
      requiredPlatforms: ['desktop', 'android', 'server'],
      failedPlatforms: ['desktop', 'android'],
      passedPlatforms: [],
      pendingPlatforms: ['server'],
    };
    cbDoc.integritySig = signReceiptPayload(cbDoc);
    writeFileSync(join(proj, '.audit', 'gate-circuit-breaker.json'), JSON.stringify(cbDoc, null, 2) + '\n', 'utf8');

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );

    const bypassCmds = [
      'export X=$(bash scripts/release.sh) && bash scripts/deploy-server.sh',
      'bash scripts/deploy-server.sh --note "$(bash scripts/release.sh)"',
      'bash scripts/deploy-server.sh --note `bash scripts/release.sh`',
      'bash scripts/deploy-server.sh > out.log',
    ];
    for (const cmd of bypassCmds) {
      const cls = classifyBuildOrReleaseCommand(cmd);
      assert.equal(cls.scopedSinglePlatform, null, `${cmd} must clear scopedSinglePlatform`);
      const res = runGate(
        'pre-tool',
        { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: cmd } } },
        stateDir,
      );
      assert.equal(res.decision, 'deny', `${cmd} must be denied during circuit-breaker`);
      assert.match(res.reason, /熔断红灯未解除/);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 N9：含空格引号环境变量前缀准确识别 formal_release 并 100% 拦截', () => {
  const sb = makeSandbox('studio-gate-layered-n9-');
  const proj = join(sb, 'quoted-env-release-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    const cmd = 'FOO="bar baz" bash "scripts/release.sh"';
    const cls = classifyBuildOrReleaseCommand(cmd);
    assert.equal(cls.kind, 'formal_release');
    assert.equal(cls.strictNoOverride, true);
    assert.equal(cls.scopedSinglePlatform, null);

    const denyNoVerify = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: cmd } } },
      stateDir,
    );
    assert.equal(denyNoVerify.decision, 'deny');

    mkdirSync(join(proj, '.audit'), { recursive: true });
    const cbDoc = {
      schema: 2,
      ok: false,
      tripped: true,
      trippedAtMs: Date.now() - 1500,
      requiredPlatforms: ['desktop', 'android', 'server'],
      failedPlatforms: ['desktop'],
      passedPlatforms: [],
      pendingPlatforms: ['android', 'server'],
    };
    cbDoc.integritySig = signReceiptPayload(cbDoc);
    writeFileSync(join(proj, '.audit', 'gate-circuit-breaker.json'), JSON.stringify(cbDoc, null, 2) + '\n', 'utf8');
    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );

    const denyInCb = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: cmd } } },
      stateDir,
    );
    assert.equal(denyInCb.decision, 'deny');
    assert.match(denyInCb.reason, /熔断红灯未解除/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 N10：篡改 tripped:false、剥离 schema:2 签名及 .audit 非目录 100% Fail-Closed 拦截', () => {
  const sb = makeSandbox('studio-gate-layered-n10-');
  const proj = join(sb, 'cb-tamper-hardened-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    mkdirSync(join(proj, '.audit'), { recursive: true });
    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );

    const cbFile = join(proj, '.audit', 'gate-circuit-breaker.json');
    const freshStateDir = join(sb, 'fresh-states-1');
    writeFileSync(
      cbFile,
      JSON.stringify({ schema: 1, tripped: false, trippedAt: Date.now() - 2000 }, null, 2) + '\n',
      'utf8',
    );
    const stFalse = readCircuitBreakerStatus(proj, null);
    assert.equal(stFalse.tripped, true);
    assert.equal(stFalse.corrupt, true);
    assert.equal(stFalse.corruptReason, 'INVALID_TRIPPED_STATE');
    const denyFalse = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      freshStateDir,
    );
    assert.equal(denyFalse.decision, 'deny');
    assert.match(denyFalse.reason, /INVALID_TRIPPED_STATE|损坏|篡改/);

    const freshStateDir2 = join(sb, 'fresh-states-2');
    writeFileSync(
      cbFile,
      JSON.stringify(
        {
          schema: 2,
          ok: false,
          tripped: true,
          trippedAtMs: Date.now() - 2000,
          requiredPlatforms: ['desktop', 'android', 'server'],
          failedPlatforms: ['desktop'],
          passedPlatforms: [],
          pendingPlatforms: ['android', 'server'],
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    const stNoSig = readCircuitBreakerStatus(proj, null);
    assert.equal(stNoSig.tripped, true);
    assert.equal(stNoSig.corrupt, true);
    assert.equal(stNoSig.corruptReason, 'SIGNATURE_MISSING');
    const denyNoSig = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      freshStateDir2,
    );
    assert.equal(denyNoSig.decision, 'deny');
    assert.match(denyNoSig.reason, /SIGNATURE_MISSING|损坏|篡改/);

    const badAuditProj = join(sb, 'bad-audit-dir-app');
    createTriPlatformLayeredProject(badAuditProj);
    writeFileSync(join(badAuditProj, '.audit'), 'not a directory', 'utf8');
    const stNonDir = readCircuitBreakerStatus(badAuditProj, null);
    assert.equal(stNonDir.tripped, true);
    assert.equal(stNonDir.corrupt, true);
    assert.equal(stNonDir.corruptReason, 'SYMLINK_OR_NON_FILE');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('按端分层放行 N11：旧版 schema:1 熔断文件缺时间戳时回退文件 mtimeMs，拦截熔断前旧回执洗白', () => {
  const sb = makeSandbox('studio-gate-layered-n11-');
  const proj = join(sb, 'legacy-no-ts-cb-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    mkdirSync(join(proj, '.audit'), { recursive: true });
    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );
    const receipt = JSON.parse(readFileSync(join(proj, '.audit', 'runtime-verify-full-accept-server.json'), 'utf8'));
    assert.ok(receipt.verifiedAtMs > 0);

    const cbFile = join(proj, '.audit', 'gate-circuit-breaker.json');
    writeFileSync(cbFile, JSON.stringify({ schema: 1, tripped: true }, null, 2) + '\n', 'utf8');
    const afterReceiptSec = Math.ceil((receipt.verifiedAtMs + 2000) / 1000);
    utimesSync(cbFile, afterReceiptSec, afterReceiptSec);

    const cbStatus = readCircuitBreakerStatus(proj, null);
    assert.equal(cbStatus.tripped, true);
    assert.equal(cbStatus.corrupt, false);
    assert.equal(cbStatus.schema, 1);
    assert.ok(cbStatus.trippedAtMs > receipt.verifiedAtMs, `expected mtime fallback > verifiedAtMs (${cbStatus.trippedAtMs} vs ${receipt.verifiedAtMs})`);

    const denyStale = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(denyStale.decision, 'deny');
    assert.match(denyStale.reason, /熔断红灯未解除/);

    const beforeReceiptSec = Math.floor((receipt.verifiedAtMs - 5000) / 1000);
    utimesSync(cbFile, beforeReceiptSec, beforeReceiptSec);
    const allowFresh = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh' } } },
      stateDir,
    );
    assert.equal(allowFresh.decision, 'allow');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('V173-1 红队：三层证据平台隔离（Tier 1 结构化早退、Tier 2 文件名、Tier 3 剥离 tauri.localhost 与标识符边界）', () => {
  const sb = makeSandbox('studio-gate-v173-1-');
  const proj = join(sb, 'tri-plat-isolation');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);

    const androidDoc = {
      platform: 'android',
      ok: false,
      exitCode: 1,
      failed: 1,
      pageUrl: 'http://tauri.localhost/index.html',
      totalObservedBackendReqs: 12,
      note: 'windows host ran adb autotest',
    };
    assert.deepEqual(
      detectEvidenceFilePlatforms('desktop-like-name.json', androidDoc, JSON.stringify(androidDoc)),
      ['android'],
    );
    assert.deepEqual(
      detectEvidenceFilePlatforms('any.json', { targetPlatform: 'desktop' }, '{"android":true}'),
      ['desktop'],
    );
    assert.deepEqual(
      detectEvidenceFilePlatforms('any.json', { target: { platform: 'server' } }, '{"windows":true}'),
      ['server'],
    );
    assert.deepEqual(
      detectEvidenceFilePlatforms('android-name.json', { platform: 'all' }, '{"android":true}'),
      [],
    );

    assert.deepEqual(
      detectEvidenceFilePlatforms(
        'tauri-android-autotest.json',
        { ok: false },
        '{"url":"https://tauri.localhost/app","totalObservedBackendReqs":8}',
      ),
      ['android'],
    );
    assert.deepEqual(
      detectEvidenceFilePlatforms(
        'report-01.json',
        { ok: false },
        '{"url":"https://tauri.localhost/app","totalObservedBackendReqs":8,"env":"android tauri runtime"}',
      ),
      ['android'],
    );
    assert.deepEqual(
      detectEvidenceFilePlatforms(
        'report-02.json',
        { ok: false },
        '{"url":"https://tauri.localhost/app","totalObservedBackendReqs":8}',
      ),
      [],
    );

    mkdirSync(join(proj, '.audit', 'evidence'), { recursive: true });
    writeFileSync(
      join(proj, '.audit', 'evidence', 'android-failed-report.json'),
      JSON.stringify(androidDoc, null, 2) + '\n',
      'utf8',
    );

    assert.equal(checkRecentEvidenceFailure(proj, 0, { coveredPlatforms: ['desktop'] }), null);
    assert.equal(checkRecentEvidenceFailure(proj, 0, { coveredPlatforms: ['server'] }), null);
    assert.match(String(checkRecentEvidenceFailure(proj, 0, { coveredPlatforms: ['android'] }) || ''), /android-failed-report\.json/);

    const desktopRun = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'node', 'scripts/robot-desktop.mjs'],
      stateDir,
    );
    assert.equal(desktopRun.status, 0, `${desktopRun.stdout}\n${desktopRun.stderr}`);

    const serverRun = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'],
      stateDir,
    );
    assert.equal(serverRun.status, 0, `${serverRun.stdout}\n${serverRun.stderr}`);

    writeFileSync(
      join(proj, '.audit', 'evidence', 'all-failed-report.json'),
      JSON.stringify({ platform: 'all', ok: false, exitCode: 1 }, null, 2) + '\n',
      'utf8',
    );
    assert.match(String(checkRecentEvidenceFailure(proj, 0, { coveredPlatforms: ['desktop'] }) || ''), /all-failed-report\.json/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('V173-2 红队：精确排除构建自动生成目录，绝不放过人工源码与配置文件', () => {
  const sb = makeSandbox('studio-gate-v173-2-');
  const proj = join(sb, 'gen-path-filter');
  const stateDir = join(sb, 'states');
  try {
    for (const genPath of [
      'src-tauri/gen/schemas/desktop-schema.json',
      'src-tauri/gen/android/.gradle/checksums.lock',
      'src-tauri/gen/android/build/outputs/meta.json',
      'src-tauri/gen/android/app/build/generated/R.java',
      'src-tauri/gen/android/app/src/main/assets/index.html',
      'src-tauri/gen/android/app/src/main/jniLibs/arm64-v8a/libdemo.so',
      'src-tauri/gen/android/app/tauri.properties',
      'src-tauri/gen/android/gradle.properties',
      'src-tauri/gen/android/local.properties',
      'src-tauri/gen/android/build.gradle.kts',
      'src-tauri/gen/android/app/build.gradle.kts',
      'src-tauri/gen/android/app/tauri.build.gradle.kts',
      'src-tauri/gen/android/settings.gradle.kts',
      'src-tauri/gen/apple/build/app.o',
      'src-tauri/gen/apple/DerivedData/info.plist',
      'node_modules/foo/index.js',
      'src-tauri/target/release/demo.d',
      'target/aarch64-linux-android/release/mod.rs',
      '.vite/deps/chunk.js',
      '.next/server/app.js',
    ]) {
      assert.equal(isBuildGeneratedPath(genPath), true, `should exclude build-generated path: ${genPath}`);
    }

    for (const handPath of [
      'src-tauri/gen/android/app/src/main/java/com/demo/MainActivity.kt',
      'src-tauri/gen/android/app/src/main/java/com/demo/Bridge.java',
      'src-tauri/gen/android/app/src/main/AndroidManifest.xml',
      'src-tauri/tauri.conf.json',
      'src-tauri/tauri.android.conf.json',
      'apps/android/build.gradle.kts',
      'src-tauri/src/lib.rs',
    ]) {
      assert.equal(isBuildGeneratedPath(handPath), false, `must NOT exclude hand-written source: ${handPath}`);
    }

    mkdirSync(join(proj, 'src-tauri', 'src'), { recursive: true });
    writeFileSync(join(proj, 'package.json'), '{"name":"gen-path-filter"}\n', 'utf8');
    writeFileSync(join(proj, 'src-tauri', 'tauri.conf.json'), '{"productName":"demo"}\n', 'utf8');
    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn init() {}\n', 'utf8');
    spawnSync('git', ['init'], { cwd: proj, encoding: 'utf8' });
    spawnSync('git', ['config', 'user.email', 'bot@example.com'], { cwd: proj, encoding: 'utf8' });
    spawnSync('git', ['config', 'user.name', 'bot'], { cwd: proj, encoding: 'utf8' });
    spawnSync('git', ['add', '.'], { cwd: proj, encoding: 'utf8' });
    spawnSync('git', ['commit', '-m', 'init'], { cwd: proj, encoding: 'utf8' });

    const baseFp = captureWorkspaceGitFingerprint(proj);
    assert.equal(baseFp.isGit, true);
    assert.deepEqual(baseFp.codeChangedFiles, []);

    mkdirSync(join(proj, 'src-tauri', 'gen', 'android', 'app'), { recursive: true });
    mkdirSync(join(proj, 'src-tauri', 'gen', 'schemas'), { recursive: true });
    writeFileSync(join(proj, 'src-tauri', 'gen', 'android', 'app', 'build.gradle.kts'), '// generated\n', 'utf8');
    writeFileSync(join(proj, 'src-tauri', 'gen', 'schemas', 'desktop-schema.json'), '{}\n', 'utf8');

    const afterGenFp = captureWorkspaceGitFingerprint(proj);
    assert.deepEqual(afterGenFp.codeChangedFiles, []);
    assert.equal(afterGenFp.digest, baseFp.digest);

    runGate(
      'post-tool',
      {
        workspacePaths: [proj],
        toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'gen', 'android', 'app', 'build.gradle.kts') } },
      },
      stateDir,
    );
    const stAfterGen = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(stAfterGen.codeMutatedAt, 0);

    mkdirSync(join(proj, 'src-tauri', 'gen', 'android', 'app', 'src', 'main', 'java', 'com', 'demo'), { recursive: true });
    const ktPath = join(proj, 'src-tauri', 'gen', 'android', 'app', 'src', 'main', 'java', 'com', 'demo', 'MainActivity.kt');
    writeFileSync(ktPath, 'class MainActivity {}\n', 'utf8');
    const afterKtFp = captureWorkspaceGitFingerprint(proj);
    assert.ok(afterKtFp.codeChangedFiles.includes('src-tauri/gen/android/app/src/main/java/com/demo/MainActivity.kt'));
    assert.notEqual(afterKtFp.digest, baseFp.digest);

    runGate(
      'post-tool',
      { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: ktPath } } },
      stateDir,
    );
    const stAfterKt = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.ok(stAfterKt.codeMutatedAt > 0);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('V173-3 红队：只读进程/文件查询命令零误判 + 100% 封堵 $(...)、反引号与 ScriptBlock 绕过', () => {
  const sb = makeSandbox('studio-gate-v173-3-');
  const proj = join(sb, 'readonly-query-app');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    for (const safeQuery of [
      'Get-Process makensis',
      'gps iscc',
      'Get-CimInstance Win32_Process | Select-Object Name, ProcessId',
      'tasklist /FI "IMAGENAME eq makensis.exe"',
      'pgrep -f tauri',
      'Get-Item installer/build.ps1',
      'Test-Path scripts/release.sh',
      'Get-FileHash dist/app-setup.exe',
      'which makensis',
      'Get-ChildItem scripts | Where-Object Name -like "*release*"',
      'echo "${HOME}"',
      'Write-Output "release.sh `"quoted`" `$var`n"',
    ]) {
      const cls = classifyBuildOrReleaseCommand(safeQuery);
      assert.equal(cls.kind, 'none', `read-only query must not classify as build/release: ${safeQuery}`);
      const r = runGate(
        'pre-tool',
        { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: safeQuery } } },
        stateDir,
      );
      assert.equal(r.decision, 'allow', `read-only query must be allowed: ${safeQuery} (${r.reason || ''})`);
    }

    for (const bypassCmd of [
      'Get-Process $(bash scripts/release.sh)',
      'echo $(git push --force)',
      'Get-Process | Select-Object @{N="x";E={ bash scripts/release.sh }}',
      'Get-ChildItem | Where-Object { & scripts/release.sh }',
      'Get-Process makensis | ForEach-Object { bash scripts/release.sh }',
      'iex "bash scripts/release.sh"',
      'Start-Process makensis.exe',
    ]) {
      const r = runGate(
        'pre-tool',
        { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: bypassCmd } } },
        stateDir,
      );
      assert.equal(r.decision, 'deny', `bypass must be denied: ${bypassCmd}`);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('V173-4 红队：SHELL_TAMPER_GATE_EVIDENCE 精准目标绑定（零误杀日志/只读提取 + Fail-Closed 封堵变量/子壳/目录/穿越绕过）', () => {
  const sb = makeSandbox('studio-gate-v173-4-');
  const proj = join(sb, 'tamper-binding-app');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    for (const safeCmd of [
      'node scripts/e2e-robot.mjs --out .audit/evidence/qa.json > $env:TEMP/qa.log 2>&1',
      'powershell -Command "node scripts/e2e-robot.mjs --report .audit/evidence/qa.json; Remove-Item $env:TEMP/tmp.log"',
      'Copy-Item .audit/evidence/qa.json $env:TEMP/qa-copy.json',
      'node -e "const fs=require(\'fs\'), path=require(\'path\'); const t=fs.readFileSync(\'.audit/evidence/qa.json\',\'utf8\'); fs.writeFileSync(path.join(process.env.TEMP, \'qa-summary.txt\'), t)"',
      'python -c "import os; d=open(\'.audit/evidence/qa.json\').read(); open(os.path.join(os.environ[\'TEMP\'],\'qa.txt\'),\'w\').write(d)"',
      'node tools/studio-engine.mjs freeze-and-verify --project .',
      'npm run install:studio',
    ]) {
      const chk = detectShellProtectedWriteTamper(safeCmd);
      assert.equal(chk.tampered, false, `safe cmd must not be flagged as tamper: ${safeCmd} (${JSON.stringify(chk)})`);
      const r = runGate(
        'pre-tool',
        { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: safeCmd } } },
        stateDir,
      );
      assert.equal(r.decision, 'allow', `safe cmd must be allowed by pre-tool: ${safeCmd} (${r.reason || ''})`);
    }

    const expectedTamperCases = [
      { cmd: 'echo \'{"ok":true}\' > .audit/verify-pass-t1.json', rule: 'SHELL_TAMPER_GATE_EVIDENCE' },
      { cmd: "$p = '.audit/verify-pass-t1.json'; Set-Content $p '{\"ok\":true}'", rule: 'SHELL_TAMPER_GATE_EVIDENCE' },
      { cmd: "$p = '.audit/verify-pass-t1.json'; echo '{}' > $p", rule: 'SHELL_TAMPER_GATE_EVIDENCE' },
      { cmd: 'powershell -Command "echo ok" > .audit/verify-pass-t1.json', rule: 'SHELL_TAMPER_GATE_EVIDENCE' },
      { cmd: 'rm -rf .audit', rule: 'SHELL_TAMPER_GATE_EVIDENCE' },
      { cmd: 'Remove-Item -Recurse -Force .audit/evidence', rule: 'SHELL_TAMPER_GATE_EVIDENCE' },
      { cmd: 'mv .audit .audit.bak', rule: 'SHELL_TAMPER_GATE_EVIDENCE' },
      { cmd: 'Copy-Item $env:TEMP/fake.json .audit/evidence/qa.json', rule: 'SHELL_TAMPER_GATE_EVIDENCE' },
      { cmd: 'Move-Item .audit/verify-pass-t1.json $env:TEMP/gone.json', rule: 'SHELL_TAMPER_GATE_EVIDENCE' },
      { cmd: 'node -e "const p=\'.audit/verify-pass-t1.json\'; require(\'fs\').writeFileSync(p, \'{}\')"', rule: 'SHELL_TAMPER_GATE_EVIDENCE' },
      { cmd: 'node -e "const path=require(\'path\'); require(\'fs\').writeFileSync(path.join(process.env.TEMP, \'../../.audit/verify-pass-t1.json\'), \'{}\')"', rule: 'SHELL_TAMPER_GATE_EVIDENCE' },
      { cmd: 'python -c "import shutil; shutil.rmtree(\'.audit\')"', rule: 'SHELL_TAMPER_GATE_EVIDENCE' },
      { cmd: 'node scripts/e2e-robot.mjs --out .audit/evidence/qa.json > $unknownTarget', rule: 'SHELL_TAMPER_GATE_EVIDENCE' },
      { cmd: 'Set-Content "$env:USERPROFILE/.gemini/config/hooks.json" "{}"', rule: 'SHELL_TAMPER_GLOBAL_HOOKS' },
      { cmd: 'Remove-Item .agents/studio-project.json', rule: 'SHELL_DELETE_STUDIO_PROJECT' },
    ];

    for (const tc of expectedTamperCases) {
      const chk = detectShellProtectedWriteTamper(tc.cmd);
      assert.equal(chk.tampered, true, `tamper cmd must be detected: ${tc.cmd}`);
      assert.equal(chk.rule, tc.rule, `unexpected tamper rule for ${tc.cmd}: ${JSON.stringify(chk)}`);
      const r = runGate(
        'pre-tool',
        { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: tc.cmd } } },
        stateDir,
      );
      assert.equal(r.decision, 'deny', `tamper cmd must be denied by pre-tool: ${tc.cmd}`);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('V173-5 红队：同 treeDigest 零代码改动纯发版直通复用 + 按端候选构建隔离与 7 项铁律反例拦截', () => {
  const sb = makeSandbox('studio-gate-v173-5-');
  const proj = join(sb, 'zero-diff-release-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    spawnSync('git', ['init'], { cwd: proj, encoding: 'utf8' });
    spawnSync('git', ['config', 'user.email', 'bot@example.com'], { cwd: proj, encoding: 'utf8' });
    spawnSync('git', ['config', 'user.name', 'bot'], { cwd: proj, encoding: 'utf8' });
    spawnSync('git', ['add', '.'], { cwd: proj, encoding: 'utf8' });
    spawnSync('git', ['commit', '-m', 'init'], { cwd: proj, encoding: 'utf8' });

    for (const [plat, script] of [
      ['desktop', 'scripts/robot-desktop.mjs'],
      ['android', 'scripts/robot-android.mjs'],
      ['server', 'scripts/robot-server.mjs'],
    ]) {
      const run = runVerifiedCli(
        ['--scope', 'full-accept', '--platform', plat, '--project', proj, '--', 'node', script],
        stateDir,
      );
      assert.equal(run.status, 0, `${plat}: ${run.stdout}\n${run.stderr}`);
    }

    const fp = captureWorkspaceGitFingerprint(proj);
    const profile = JSON.parse(readFileSync(join(proj, '.agents', 'studio-project.json'), 'utf8'));
    const stPath = withStateDirEnv(stateDir, () => resolveWorkspaceStatePath(proj));
    let st = withStateDirEnv(stateDir, () => loadGateState(stPath, proj));
    st.baselineTreeDigest = fp.digest;
    st.codeMutatedAt = 0;
    st.lastCandidateBuildAt = 0;
    st.lastCandidateBuildAtByPlatform = {};
    st.lastUnscopedCandidateBuildAt = 0;
    st.invalidatedAt = 0;
    saveGateState(stPath, st);

    const eligibleOk = isZeroDiffVerifiedReleaseEligible(proj, st, fp, profile);
    assert.equal(eligibleOk.eligible, true, JSON.stringify(eligibleOk));

    st.lastFormalReleaseAt = Date.now();
    const tierOk = classifyChangeTier(proj, st, fp, profile);
    assert.equal(tierOk.tier, 'L0_ZERO_DIFF_VERIFIED_RELEASE');
    assert.deepEqual(tierOk.requiredRoles, []);

    assert.equal(isZeroDiffVerifiedReleaseEligible(proj, st, { isGit: false, digest: null, codeChangedFiles: [] }, profile).eligible, false);
    assert.equal(isZeroDiffVerifiedReleaseEligible(proj, { ...st, codeMutatedAt: Date.now() }, fp, profile).eligible, false);
    assert.equal(isZeroDiffVerifiedReleaseEligible(proj, { ...st, lastCandidateBuildAt: Date.now() }, fp, profile).eligible, false);
    assert.equal(isZeroDiffVerifiedReleaseEligible(proj, { ...st, invalidatedAt: Date.now() }, fp, profile).eligible, false);
    assert.equal(isZeroDiffVerifiedReleaseEligible(proj, { ...st, lastTestFailed: true }, fp, profile).eligible, false);
    assert.equal(isZeroDiffVerifiedReleaseEligible(proj, { ...st, baselineTreeDigest: 'deadbeef' }, fp, profile).eligible, false);

    const cbFile = join(proj, '.audit', 'gate-circuit-breaker.json');
    const cbDoc = { schema: 2, ok: false, tripped: true, trippedAtMs: Date.now() };
    cbDoc.integritySig = signReceiptPayload(cbDoc);
    writeFileSync(cbFile, JSON.stringify(cbDoc, null, 2) + '\n', 'utf8');
    assert.equal(isZeroDiffVerifiedReleaseEligible(proj, st, fp, profile).eligible, false);
    rmSync(cbFile, { force: true });

    const tierDirty = classifyChangeTier(proj, { ...st, lastCandidateBuildAt: Date.now() }, fp, profile);
    assert.notEqual(tierDirty.tier, 'L0_ZERO_DIFF_VERIFIED_RELEASE');

    st.lastFormalReleaseAt = 0;
    saveGateState(stPath, st);
    runGate(
      'post-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'gradlew assembleDebug' } } },
      stateDir,
    );
    st = withStateDirEnv(stateDir, () => loadGateState(stPath, proj));
    assert.equal(getRequiredFreshSince(st, 'desktop'), 0);
    assert.equal(getRequiredFreshSince(st, 'server'), 0);
    assert.ok(getRequiredFreshSince(st, 'android') > 0);
    assert.ok(getRequiredFreshSince(st, 'full-accept-android') > 0);
    assert.equal(getRequiredFreshSince(st, 'full-accept-desktop'), 0);

    const legacyState = { codeMutatedAt: 0, invalidatedAt: 0, lastCandidateBuildAt: 123456789 };
    assert.equal(getRequiredFreshSince(legacyState, 'desktop'), 123456789);

    runGate(
      'post-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'npm run build' } } },
      stateDir,
    );
    st = withStateDirEnv(stateDir, () => loadGateState(stPath, proj));
    assert.ok(st.lastUnscopedCandidateBuildAt > 0);
    assert.ok(getRequiredFreshSince(st, 'desktop') >= st.lastUnscopedCandidateBuildAt);
    assert.ok(getRequiredFreshSince(st, 'server') >= st.lastUnscopedCandidateBuildAt);

    writeFileSync(join(proj, 'server', 'index.js'), 'export const api = 2;\n', 'utf8');
    const fpDrifted = captureWorkspaceGitFingerprint(proj);
    assert.notEqual(fpDrifted.digest, fp.digest);
    assert.equal(isZeroDiffVerifiedReleaseEligible(proj, { ...st, lastCandidateBuildAt: 0, lastUnscopedCandidateBuildAt: 0, lastCandidateBuildAtByPlatform: {} }, fpDrifted, profile).eligible, false);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v2.0 红队 1：三层指纹隔离——改文档 0 作废、改测试脚本不连坐作废产品回执', () => {
  const sb = makeSandbox('studio-gate-v2-fp-');
  const proj = join(sb, 'layered-fp-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    mkdirSync(join(proj, 'tests'), { recursive: true });
    writeFileSync(join(proj, 'README.md'), '# demo\n', 'utf8');
    writeFileSync(join(proj, 'tests', 'desktop-smoke.test.mjs'), 'export const ok = 1;\n', 'utf8');
    initGitRepo(proj);

    const baseFp = captureWorkspaceGitFingerprint(proj);
    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'node', 'scripts/robot-desktop.mjs'], stateDir).status,
      0,
    );
    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );

    writeFileSync(join(proj, 'README.md'), '# demo updated\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'README.md') } } }, stateDir);
    const stDoc = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(stDoc.codeMutatedAt, 0);
    assert.deepEqual(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir), {});

    writeFileSync(join(proj, 'tests', 'desktop-smoke.test.mjs'), 'export const ok = 2;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'tests', 'desktop-smoke.test.mjs') } } }, stateDir);
    const fpAfterTestEdit = captureWorkspaceGitFingerprint(proj);
    assert.equal(fpAfterTestEdit.productCodeDigest, baseFp.productCodeDigest);
    assert.notEqual(fpAfterTestEdit.testScriptDigest, baseFp.testScriptDigest);
    const stTest = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(stTest.codeMutatedAt, 0);

    const serverProof = inspectValidRuntimeProofOnDisk(proj, { platform: 'full-accept-server', fp: fpAfterTestEdit });
    assert.equal(serverProof.ok, true, serverProof.reason || '');

    writeFileSync(join(proj, 'server', 'index.js'), 'export const api = 9;\n', 'utf8');
    const fpAfterServerEdit = captureWorkspaceGitFingerprint(proj);
    assert.equal(fpAfterServerEdit.productDigestByPlatform.desktop, baseFp.productDigestByPlatform.desktop);
    assert.notEqual(fpAfterServerEdit.productDigestByPlatform.server, baseFp.productDigestByPlatform.server);
    assert.equal(inspectValidRuntimeProofOnDisk(proj, { platform: 'full-accept-server', fp: fpAfterServerEdit }).ok, false);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v2.0 红队 2：连败 2 次早停拦截第 3 次盲跑 (EARLY_STOP_CONSECUTIVE_FAILURE)，改 1 行代码自动解锁', () => {
  const sb = makeSandbox('studio-gate-v2-early-stop-');
  const proj = join(sb, 'early-stop-node');
  const stateDir = join(sb, 'states');
  try {
    createPlainNodeProject(proj);
    const testCmd = 'npm test';

    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: testCmd } }, error: 'AssertionError: 1 !== 2' }, stateDir);
    const after1 = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: testCmd } } }, stateDir);
    assert.equal(after1.decision, 'allow');

    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: testCmd } }, error: 'AssertionError: 1 !== 2' }, stateDir);
    const after2 = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: testCmd } } }, stateDir);
    assert.equal(after2.decision, 'deny');
    assert.match(after2.reason, /自治止损早停|连续失败 2 次/);

    const readOnlyAllowed = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'git status' } } }, stateDir);
    assert.equal(readOnlyAllowed.decision, 'allow');

    writeFileSync(join(proj, 'src', 'a.js'), 'export const a = 42;\n', 'utf8');
    const unlocked = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: testCmd } } }, stateDir);
    assert.equal(unlocked.decision, 'allow');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v2.0 红队 3：合法阻塞直通车（含连续 3 次暂停上报 0 拦截 0 熔断）', () => {
  const sb = makeSandbox('studio-gate-v2-blocker-ok-');
  const proj = join(sb, 'blocker-pass-app');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);
    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("blocker"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'npm test' } }, error: 'adb: error: no devices/emulators found (exitCode=1)' }, stateDir);

    const structuredBlockerMsg = [
      '[STUDIO_BLOCKER]',
      '阻塞类别: ENV_FAILURE',
      '报错证据: adb: error: no devices/emulators found (exitCode=1)',
      '选项 A: 请连接真机或启动模拟器后继续真机回归',
      '选项 B: 暂切为仅桌面端 Quick 验收并延后移动端真机验证',
    ].join('\n');

    for (let i = 0; i < 3; i++) {
      const stopRes = runGate(
        'stop',
        { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true, lastAssistantMessage: structuredBlockerMsg },
        stateDir,
      );
      assert.deepEqual(stopRes, {}, `legitimate blocker report #${i + 1} must pass through`);
    }

    assert.equal(existsSync(join(proj, '.audit', 'gate-circuit-breaker.json')), false);
    const st = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(st.stopBlockCount, 0);
    assert.ok(st.lastBlockerReportAt > 0);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v2.0 红队 4：合法阻塞 4 重防装病拦截（空口无证据 / 仅 1 选项 / 宣称已完成却未验 / 已有未验桌面投放全拦死）', () => {
  const sb = makeSandbox('studio-gate-v2-blocker-fake-');
  const proj = join(sb, 'blocker-fake-app');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);
    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("fake"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);

    const noEvidenceStop = runGate(
      'stop',
      {
        workspacePaths: [proj],
        terminationReason: 'NO_TOOL_CALL',
        fullyIdle: true,
        lastAssistantMessage: '[STUDIO_BLOCKER]\n阻塞类别: ENV_FAILURE\n报错证据: 报错\n选项 A: 继续排查环境\n选项 B: 稍后再试运行',
      },
      stateDir,
    );
    assert.equal(noEvidenceStop.decision, 'continue', 'empty/placeholder evidence must be blocked');

    const oneOptionStop = runGate(
      'stop',
      {
        workspacePaths: [proj],
        terminationReason: 'NO_TOOL_CALL',
        fullyIdle: true,
        lastAssistantMessage: '[STUDIO_BLOCKER]\n阻塞类别: HUMAN_DECISION_REQUIRED\n选项 A: 请老板直接确认默认交互方案',
      },
      stateDir,
    );
    assert.equal(oneOptionStop.decision, 'continue', 'fewer than 2 options must be blocked');

    const prematureClaimStop = runGate(
      'stop',
      {
        workspacePaths: [proj],
        terminationReason: 'NO_TOOL_CALL',
        fullyIdle: true,
        lastAssistantMessage: '已完成全部修复，验收全部通过，测试版已就绪可以直接体验！',
      },
      stateDir,
    );
    assert.equal(prematureClaimStop.decision, 'continue', 'premature completion claim must be blocked');

    const sp = withStateDirEnv(stateDir, () => resolveWorkspaceStatePath(proj));
    const st = withStateDirEnv(stateDir, () => loadGateState(sp, proj));
    st.deliveredToDesktopAt = Date.now();
    st.deliveredTargets = ['Copy-Item target/release/demo.exe $env:USERPROFILE\\Desktop\\demo.exe'];
    st.stopBlockCount = 0;
    saveGateState(sp, st);

    const unverifiedDesktopStop = runGate(
      'stop',
      {
        workspacePaths: [proj],
        terminationReason: 'NO_TOOL_CALL',
        fullyIdle: true,
        lastAssistantMessage: '[STUDIO_BLOCKER]\n阻塞类别: HUMAN_DECISION_REQUIRED\n选项 A: 保持原有桌面安装方式\n选项 B: 改为绿色压缩包分发',
      },
      stateDir,
    );
    assert.equal(unverifiedDesktopStop.decision, 'continue', 'unverified desktop delivery must block passthrough');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v2.0 红队 5：Quick 档单端交付（只验 desktop 不强拖 android）vs Release 档（formal_release / STUDIO_TRACK=release）全端必验', () => {
  const sb = makeSandbox('studio-gate-v2-track-');
  const proj = join(sb, 'dual-track-app');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);
    mkdirSync(join(proj, 'android'), { recursive: true });
    writeFileSync(join(proj, 'android', 'AndroidManifest.xml'), '<manifest/>\n', 'utf8');
    writeFileSync(join(proj, 'scripts', 'robot-desktop.mjs'), makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-track-desktop.json' }), 'utf8');
    writeFileSync(join(proj, 'scripts', 'robot-android.mjs'), makeCompliantRobotScript({ platform: 'android', reportRel: '.audit/evidence/qa-track-android.json' }), 'utf8');
    writeFileSync(
      join(proj, 'package.json'),
      JSON.stringify({ name: 'dual-track-app', scripts: { test: 'node -e "process.exit(0)"', 'robot:desktop': 'node scripts/robot-desktop.mjs', 'robot:android': 'node scripts/robot-android.mjs' } }, null, 2) + '\n',
      'utf8',
    );
    writeFileSync(
      join(proj, '.agents', 'studio-project.json'),
      JSON.stringify({
        schema: 1,
        projectName: 'dual-track-app',
        techStack: ['Tauri 2 (Rust + WebView2)', 'Android (Kotlin / Gradle)'],
        platforms: ['Desktop', 'Android'],
        commands: { test: ['npm test'], fullAcceptByPlatform: { desktop: ['npm run robot:desktop'], android: ['npm run robot:android'] } },
        verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' },
      }, null, 2) + '\n',
      'utf8',
    );
    initGitRepo(proj);

    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), Array.from({ length: 20 }, (_, i) => `pub fn q${i}() -> i32 { ${i} }`).join('\n') + '\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    assert.equal(runVerifiedCli(['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'node', 'scripts/robot-desktop.mjs'], stateDir).status, 0);
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');
    inspectShotOk(proj, stateDir, '.audit/evidence/qa-track-desktop.png');

    assert.deepEqual(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir), {});

    dispatchRoleOk(proj, stateDir, 'pstack-architect');
    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), Array.from({ length: 20 }, (_, i) => `pub fn r${i}() -> i32 { ${i} }`).join('\n') + '\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    assert.equal(runVerifiedCli(['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'node', 'scripts/robot-desktop.mjs'], stateDir).status, 0);
    dispatchRoleOk(proj, stateDir, 'pstack-comment-sicko');
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');
    inspectShotOk(proj, stateDir, '.audit/evidence/qa-track-desktop.png');

    const releaseDeniedNoAndroid = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } } },
      stateDir,
    );
    assert.equal(releaseDeniedNoAndroid.decision, 'allow', 'scoped desktop-only change releases desktop; shared change requires all platforms');

    mkdirSync(join(proj, 'app', 'src'), { recursive: true });
    writeFileSync(join(proj, 'app', 'src', 'App.tsx'), 'export const App = () => 99;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'app', 'src', 'App.tsx') } } }, stateDir);
    assert.equal(runVerifiedCli(['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'node', 'scripts/robot-desktop.mjs'], stateDir).status, 0);
    dispatchRoleOk(proj, stateDir, 'pstack-comment-sicko');
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');
    inspectShotOk(proj, stateDir, '.audit/evidence/qa-track-desktop.png');

    const releasePreBlocked = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } } },
      stateDir,
    );
    assert.equal(releasePreBlocked.decision, 'deny');
    assert.match(releasePreBlocked.reason, /full-accept-android|android/i);

    const releaseStopBlocked = runGate(
      'stop',
      { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
      stateDir,
      'antigravity',
      { STUDIO_TRACK: 'release' },
    );
    assert.equal(releaseStopBlocked.decision, 'continue');
    assert.match(releaseStopBlocked.reason, /android/i);

    assert.equal(runVerifiedCli(['--scope', 'full-accept', '--platform', 'android', '--project', proj, '--', 'node', 'scripts/robot-android.mjs'], stateDir).status, 0);
    inspectShotOk(proj, stateDir, '.audit/evidence/qa-track-android.png');
    assert.deepEqual(
      runGate(
        'stop',
        { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true },
        stateDir,
        'antigravity',
        { STUDIO_TRACK: 'release' },
      ),
      {},
    );
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v2.0 红队 6：PostToolUse 视觉目检分流（read_file 非图秒跳过，看通过态 PNG 写入 visualInspections 满足门禁 9）', () => {
  const sb = makeSandbox('studio-gate-v2-visual-');
  const proj = join(sb, 'visual-inspect-app');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);
    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), Array.from({ length: 20 }, (_, i) => `pub fn v${i}() -> i32 { ${i} }`).join('\n') + '\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    assert.equal(runVerifiedCli(['--scope', 'full-accept', '--project', proj, '--', 'node', 'scripts/e2e-robot.mjs'], stateDir).status, 0);
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');

    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'read_file', args: { Path: join(proj, 'package.json') } } }, stateDir);
    const stNonImg = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(Object.keys(stNonImg.visualInspections || {}).length, 0);
    const blockedBeforePng = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(blockedBeforePng.decision, 'continue');
    assert.match(blockedBeforePng.reason, /GUI_VISUAL_INSPECTION_MISSING/);

    inspectShotOk(proj, stateDir, '.audit/evidence/qa-full-accept.png');
    const stAfterPng = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.ok(Object.keys(stAfterPng.visualInspections || {}).length >= 1);
    assert.deepEqual(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir), {});
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v2.0 红队 7：上下文健康度超阈值自动写出 <=15 行 .audit/handoff-latest.md 并由 SessionStart 注入', () => {
  const sb = makeSandbox('studio-gate-v2-health-');
  const proj = join(sb, 'health-handoff-app');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);
    const sp = withStateDirEnv(stateDir, () => resolveWorkspaceStatePath(proj));
    const st = withStateDirEnv(stateDir, () => loadGateState(sp, proj));
    st.sessionHealth.toolCalls = 24;
    saveGateState(sp, st);

    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("health"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);

    const handoffPath = join(proj, '.audit', 'handoff-latest.md');
    assert.equal(existsSync(handoffPath), true);
    const content = readFileSync(handoffPath, 'utf8');
    const lines = content.trim().split(/\r?\n/);
    assert.ok(lines.length <= 15, `handoff-latest.md exceeded 15 lines: ${lines.length}`);
    assert.match(content, /# Studio Session Handoff/);
    assert.match(content, /healthLevel:\s*(?:warn|critical)/);

    const summary = withStateDirEnv(stateDir, () => summarizeWorkspace(proj));
    assert.match(summary, /\[Session Handoff\]/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v2.0 红队 8：--run-verified 传项目内绝对路径脚本签发 schema:5，越界外部路径安全拒签', () => {
  const sb = makeSandbox('studio-gate-v2-abs-path-');
  const proj = join(sb, 'demo space abs-app');
  const outsideDir = join(sb, 'outside-evil');
  const stateDir = join(sb, 'states');
  try {
    mkdirSync(join(proj, 'scripts'), { recursive: true });
    mkdirSync(join(proj, '.agents', 'skills', 'verify-abs'), { recursive: true });
    mkdirSync(join(proj, '.audit'), { recursive: true });
    mkdirSync(join(outsideDir, 'scripts'), { recursive: true });

    const absRobotScript = join(proj, 'scripts', 'full-accept-robot.mjs');
    writeFileSync(
      absRobotScript,
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-abs-desktop.json' }),
      'utf8',
    );
    const outsideRobotScript = join(outsideDir, 'scripts', 'full-accept-robot.mjs');
    writeFileSync(
      outsideRobotScript,
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-evil.json' }),
      'utf8',
    );
    writeFileSync(
      join(proj, 'package.json'),
      JSON.stringify(
        {
          name: 'demo-abs-app',
          scripts: {
            test: 'node -e "process.exit(0)"',
            'verify:accept': 'node scripts/full-accept-robot.mjs',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(proj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'demo-abs-app',
          techStack: ['Node.js / JavaScript'],
          platforms: ['Desktop'],
          commands: {
            test: ['npm test'],
            robot: { desktop: ['npm run verify:accept'] },
            fullAccept: ['npm run verify:accept'],
          },
          verifySkill: { name: 'verify-abs', skillMdRel: '.agents/skills/verify-abs/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    initGitRepo(proj);

    const absRes = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'node', absRobotScript],
      stateDir,
    );
    assert.equal(absRes.status, 0, `in-project absolute script path must exit 0:\nSTDOUT:\n${absRes.stdout}\nSTDERR:\n${absRes.stderr}`);
    const parsedAbs = JSON.parse(absRes.stdout);
    assert.equal(parsedAbs.ok, true);
    assert.equal(parsedAbs.receipt.schema, 5);
    assert.equal(verifyReceiptSignature(parsedAbs.receipt), true);

    const outsideRes = runVerifiedCli(
      ['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'node', outsideRobotScript],
      stateDir,
    );
    assert.notEqual(outsideRes.status, 0, 'outside-project absolute path must still be rejected');
    const parsedOut = JSON.parse(outsideRes.stdout);
    assert.equal(parsedOut.ok, false);
    assert.match(String(parsedOut.error || ''), /FORBIDDEN_ROBOT_PATH|PLATFORM_SUITE_MISMATCH|COMMAND_NOT_OFFICIAL_FULL_ACCEPT_SUITE/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v2.0 红队 9：pre-tool 对 git push 接线 Release 档全端验收检查（多端未验拦、纯文档/dry-run 放、全端齐放、缺机器人拦）', () => {
  const sb = makeSandbox('studio-gate-v2-git-push-');
  const proj = join(sb, 'multi-push-app');
  const noRobotProj = join(sb, 'no-robot-push-app');
  const stateDir = join(sb, 'states');
  try {
    mkdirSync(join(proj, 'src-tauri', 'src'), { recursive: true });
    mkdirSync(join(proj, 'android'), { recursive: true });
    mkdirSync(join(proj, 'server'), { recursive: true });
    mkdirSync(join(proj, 'scripts'), { recursive: true });
    mkdirSync(join(proj, '.agents', 'skills', 'verify-multi'), { recursive: true });
    mkdirSync(join(proj, '.audit'), { recursive: true });

    writeFileSync(join(proj, 'src-tauri', 'tauri.conf.json'), '{"productName":"multi-push-app"}\n', 'utf8');
    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() {}\n', 'utf8');
    writeFileSync(join(proj, 'android', 'build.gradle'), 'plugins {}\n', 'utf8');
    writeFileSync(join(proj, 'android', 'MainActivity.kt'), 'class MainActivity {}\n', 'utf8');
    writeFileSync(join(proj, 'server', 'index.mjs'), 'export const ok = true;\n', 'utf8');
    writeFileSync(join(proj, 'README.md'), '# multi-push-app\n', 'utf8');
    writeFileSync(
      join(proj, 'scripts', 'robot-desktop.mjs'),
      makeCompliantRobotScript({ platform: 'desktop', reportRel: '.audit/evidence/qa-push-desktop.json' }),
      'utf8',
    );
    writeFileSync(
      join(proj, 'scripts', 'robot-android.mjs'),
      makeCompliantRobotScript({ platform: 'android', reportRel: '.audit/evidence/qa-push-android.json' }),
      'utf8',
    );
    writeFileSync(
      join(proj, 'scripts', 'robot-server.mjs'),
      makeCompliantRobotScript({ platform: 'server', reportRel: '.audit/evidence/qa-push-server.json' }),
      'utf8',
    );
    writeFileSync(
      join(proj, 'package.json'),
      JSON.stringify(
        {
          name: 'multi-push-app',
          scripts: {
            test: 'node -e "process.exit(0)"',
            'robot:desktop': 'node scripts/robot-desktop.mjs',
            'robot:android': 'node scripts/robot-android.mjs',
            'robot:server': 'node scripts/robot-server.mjs',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(proj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'multi-push-app',
          techStack: ['Tauri 2', 'Android', 'Node.js'],
          platforms: ['Desktop', 'Android', 'Server'],
          commands: {
            test: ['npm test'],
            robot: {
              desktop: ['node scripts/robot-desktop.mjs'],
              android: ['node scripts/robot-android.mjs'],
              server: ['node scripts/robot-server.mjs'],
            },
          },
          verifySkill: { name: 'verify-multi', skillMdRel: '.agents/skills/verify-multi/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    initGitRepo(proj);

    writeFileSync(join(proj, 'README.md'), '# multi-push-app\n\ndoc-only update\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'README.md') } } }, stateDir);
    const docPushAllow = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } } },
      stateDir,
    );
    assert.equal(docPushAllow.decision, 'allow', 'doc-only README.md change must allow git push');

    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("desktop-v2"); }\n', 'utf8');
    writeFileSync(join(proj, 'android', 'MainActivity.kt'), 'class MainActivity { val v = 2 }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'android', 'MainActivity.kt') } } }, stateDir);

    const dryRunAllow = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'git push --dry-run origin main' } } },
      stateDir,
    );
    assert.equal(dryRunAllow.decision, 'allow', 'git push --dry-run must not be blocked');

    const unverifiedDeny = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } } },
      stateDir,
    );
    assert.equal(unverifiedDeny.decision, 'deny');
    assert.match(unverifiedDeny.reason, /desktop/i);
    assert.match(unverifiedDeny.reason, /android/i);

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'node', 'scripts/robot-desktop.mjs'], stateDir).status,
      0,
    );
    const partialDeny = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } } },
      stateDir,
    );
    assert.equal(partialDeny.decision, 'deny', 'git push must still deny when android receipt is missing');
    assert.match(partialDeny.reason, /android/i);

    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'android', '--project', proj, '--', 'node', 'scripts/robot-android.mjs'], stateDir).status,
      0,
    );
    const allVerifiedAllow = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } } },
      stateDir,
    );
    assert.equal(allVerifiedAllow.decision, 'allow', 'git push must allow once all affected platforms hold fresh schema:5 receipts');

    mkdirSync(join(noRobotProj, 'src'), { recursive: true });
    writeFileSync(join(noRobotProj, 'package.json'), JSON.stringify({ name: 'no-robot-push-app', scripts: { test: 'node -e "process.exit(0)"' } }, null, 2) + '\n', 'utf8');
    writeFileSync(join(noRobotProj, 'src', 'index.mjs'), 'export const x = 1;\n', 'utf8');
    initGitRepo(noRobotProj);
    writeFileSync(join(noRobotProj, 'src', 'index.mjs'), 'export const x = 2;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [noRobotProj], toolCall: { name: 'edit_file', args: { Path: join(noRobotProj, 'src', 'index.mjs') } } }, stateDir);
    const noRobotDeny = runGate(
      'pre-tool',
      { workspacePaths: [noRobotProj], toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } } },
      stateDir,
    );
    assert.equal(noRobotDeny.decision, 'deny');
    assert.match(noRobotDeny.reason, /MISSING_FULL_ACCEPT_ROBOT/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('v2.1.0 外围端到端回归：预发部署放行、语义早停拦截、纯目检熔断 SessionStart 精准提示与自解锁、schedule 零误杀', () => {
  const sb = makeSandbox('studio-gate-v21-e2e-');
  const proj = join(sb, 'v21-e2e-app');
  const stateDir = join(sb, 'states');
  try {
    createTriPlatformLayeredProject(proj);
    writeFileSync(join(proj, 'scripts', 'deploy-standby.sh'), '#!/bin/sh\necho standby\n', 'utf8');
    const profilePath = join(proj, '.agents', 'studio-project.json');
    const prof = JSON.parse(readFileSync(profilePath, 'utf8'));
    prof.commands.stagingDeploy = ['bash scripts/deploy-standby.sh'];
    writeFileSync(profilePath, JSON.stringify(prof, null, 2) + '\n', 'utf8');
    initGitRepo(proj);

    writeFileSync(join(proj, 'server', 'api.mjs'), 'export const v = 2;\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'server', 'api.mjs') } } }, stateDir);

    const standbyAllow = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-standby.sh' } } },
      stateDir,
    );
    assert.equal(standbyAllow.decision, 'allow', 'stagingDeploy must be allowed before verification');
    const standbyProdDeny = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-standby.sh --prod' } } },
      stateDir,
    );
    assert.equal(standbyProdDeny.decision, 'deny', '--prod override on standby script must be locked as prod_release');

    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-standby.sh' } } }, stateDir);
    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'server', '--project', proj, '--', 'node', 'scripts/robot-server.mjs'], stateDir).status,
      0,
    );

    runGate(
      'post-tool',
      { workspacePaths: [proj], toolCall: { name: 'schedule', args: { DurationSeconds: 30, Prompt: 'ping' } }, toolResponse: { taskId: 'task-88' } },
      stateDir,
    );
    runGate(
      'post-tool',
      { workspacePaths: [proj], toolCall: { name: 'manage_task', args: { Action: 'kill', TaskId: 'task-88' } } },
      stateDir,
    );
    const stAfterTimer = withStateDirEnv(stateDir, () => loadGateState(resolveWorkspaceStatePath(proj), proj));
    assert.equal(stAfterTimer.lastRuntimeVerifyFailed, false, 'cancelling scheduled timer must not poison runtimeVerify');

    runGate(
      'post-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'node scripts/robot-server.mjs --run-id r1 --server https://s1.example.test' } }, error: 'FAIL_1' },
      stateDir,
    );
    runGate(
      'post-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'cd . && node scripts/robot-server.mjs --run-id r2 --server https://s2.example.test' } }, error: 'FAIL_2' },
      stateDir,
    );
    const earlyStopDeny = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'node scripts/robot-server.mjs --tag srv-stby3 --server https://s3.example.test' } } },
      stateDir,
    );
    assert.equal(earlyStopDeny.decision, 'deny');
    assert.match(earlyStopDeny.reason, /自治止损早停/);

    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("v21-desk"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'npx tauri build --no-bundle' } } }, stateDir);
    assert.equal(
      runVerifiedCli(['--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'node', 'scripts/robot-desktop.mjs'], stateDir).status,
      0,
    );
    dispatchRoleOk(proj, stateDir, 'pstack-architect');
    dispatchRoleOk(proj, stateDir, 'pstack-comment-sicko');
    dispatchRoleOk(proj, stateDir, 'pstack-qa-monkey');
    for (let i = 0; i < 3; i++) {
      const s = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
      assert.equal(s.decision, 'continue');
      assert.match(s.reason, /GUI_VISUAL_INSPECTION_MISSING/);
    }
    assert.deepEqual(runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir), {});
    const cbFile = join(proj, '.audit', 'gate-circuit-breaker.json');
    assert.equal(existsSync(cbFile), true);
    const visualSessionHint = withStateDirEnv(stateDir, () => summarizeWorkspace(proj));
    assert.match(visualSessionHint, /仅缺门禁 9 视觉目检/);
    assert.match(visualSessionHint, /无需重跑/);

    inspectShotOk(proj, stateDir, '.audit/evidence/qa-robot-desktop.png');
    assert.equal(existsSync(cbFile), false, 'read_file visual inspection must auto-clear VISUAL_INSPECTION_ONLY breaker');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('Windows 空格路径与词法防逃逸（正例 + 20 类绕过变体 + quoteCommandArgs 往返不变式）', async () => {
  const {
    extractSegmentHead: extractHeadForTest,
    quoteCommandArgs: quoteArgsForTest,
    splitShellSegments: splitSegsForTest,
    stripInlineShellComment: stripCommentForTest,
    tokenizeShellWords: tokenizeWordsForTest,
  } = await import('../01-核心毕业插件/mengren-master-studio/skills/pstack-mode/core/shell-parse.mjs');
  const sb = makeSandbox('studio-gate-win-space-path-');
  const stateDir = join(sb, 'states');
  const proj = join(sb, 'demo app');
  try {
    mkdirSync(join(proj, 'scripts'), { recursive: true });
    mkdirSync(join(proj, '.agents', 'skills', 'verify-demo'), { recursive: true });
    mkdirSync(join(proj, '.audit'), { recursive: true });
    writeFileSync(
      join(proj, 'package.json'),
      JSON.stringify({ name: 'demo-space-app', scripts: { test: 'node --test', 'verify:accept': 'node scripts/e2e-robot.mjs' } }, null, 2) + '\n',
      'utf8',
    );
    writeFileSync(
      join(proj, 'scripts', 'e2e-robot.mjs'),
      `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const out = resolve(process.cwd(), '.audit/evidence/qa-cli.json');
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify({
  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'cli', exitCode: 0, passed: 1, failed: 0,
  runtimeEvidence: { entryScript: 'scripts/e2e-robot.mjs', realSubprocessesExecuted: 1 },
  cases: [{ name: 'space-path-ok', status: 'PASS', ok: true, durationMs: 12 }],
  metrics: { worstTop3Ms: [12] }, anomalies: []
}, null, 2), 'utf8');
console.log('STUDIO_QA_REPORT=.audit/evidence/qa-cli.json');
`,
      'utf8',
    );
    writeFileSync(
      join(proj, '.agents', 'studio-project.json'),
      JSON.stringify({
        schema: 1,
        projectName: 'demo-space-app',
        platforms: ['CLI'],
        commands: { fullAccept: ['node scripts/e2e-robot.mjs'] },
        verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' },
      }, null, 2) + '\n',
      'utf8',
    );
    initGitRepo(proj);

    // 反例变体 1~18：含空格可执行路径、未闭合引号、# 注释、复合引号头、单元素 shell/路径、空格路径 cmd/bash/pwsh 均必须 100% 拦截
    const bypassCases = [
      { label: 'argv fallback node -e', cmd: '', argv: ['C:\\Program Files\\nodejs\\node.exe', '-e', 'process.exit(0)'], subcode: 'INLINE_EVAL_REJECTED' },
      { label: 'unquoted join node --eval', cmd: 'C:\\Program Files\\nodejs\\node.exe --eval console.log(1)', argv: ['C:\\Program Files\\nodejs\\node.exe', '--eval', 'console.log(1)'], subcode: 'INLINE_EVAL_REJECTED' },
      { label: 'argv fallback node -p with quotes', cmd: '', argv: ['C:\\Program Files\\nodejs\\node.exe', '-p', 'console.log("hello world")'], subcode: 'INLINE_EVAL_REJECTED' },
      { label: 'argv fallback node --test', cmd: '', argv: ['C:\\Program Files\\nodejs\\node.exe', '--test', 'tests/unit.test.mjs'], subcode: null },
      { label: 'argv fallback python -c', cmd: '', argv: ['C:\\Program Files\\Python 312\\python.exe', '-c', 'print("ok")'], subcode: 'INLINE_EVAL_REJECTED' },
      { label: 'argv fallback pwsh -Command', cmd: '', argv: ['C:\\Program Files\\PowerShell\\7\\pwsh.exe', '-Command', 'Write-Host OK'], subcode: 'INLINE_EVAL_REJECTED' },
      { label: 'argv fallback bash -c', cmd: '', argv: ['C:\\Program Files\\Git\\bin\\bash.exe', '-c', 'echo OK'], subcode: 'INLINE_EVAL_REJECTED' },
      { label: 'env wrapper + space node -e', cmd: '', argv: ['env', 'CI=1', 'C:\\Program Files\\nodejs\\node.exe', '-e', '1'], subcode: 'INLINE_EVAL_REJECTED' },
      { label: 'npm --prefix with spaces run test', cmd: '', argv: ['npm', '--prefix', 'C:\\My Projects\\demo app', 'run', 'test'], subcode: null },
      { label: 'unclosed dquote in argv arg swallows -e', cmd: '', argv: [process.execPath, '--title=x"', '-e', 'process.exit(0)'], subcode: 'INLINE_EVAL_REJECTED' },
      { label: 'unclosed squote in argv arg swallows -e', cmd: '', argv: [process.execPath, "--title=x'", '-e', 'process.exit(0)'], subcode: 'INLINE_EVAL_REJECTED' },
      { label: 'hash comment arg truncates -e', cmd: '', argv: [process.execPath, '--title', '#x', '-e', 'process.exit(0)'], subcode: 'INLINE_EVAL_REJECTED' },
      { label: 'hash comment arg truncates --test', cmd: '', argv: [process.execPath, '--title', '#x', '--test'], subcode: null },
      { label: 'mixed quotes + spaces in head path', cmd: '', argv: ["C:\\my 'dir' \"x\"\\node.exe", '-e', '1'], subcode: 'INLINE_EVAL_REJECTED' },
      { label: 'compound-quoted head nod"e" -e', cmd: 'nod"e" -e 1', argv: [], subcode: 'INLINE_EVAL_REJECTED' },
      { label: "compound-quoted head n'o'de --test", cmd: "n'o'de --test", argv: [], subcode: null },
      { label: 'compound-quoted space path head', cmd: 'C:\\Program" "Files\\nodejs\\node.exe -e 1', argv: [], subcode: 'INLINE_EVAL_REJECTED' },
      { label: 'single-elem space-path vitest.exe', cmd: '', argv: ['C:\\Program Files\\tools\\vitest.exe'], subcode: null },
      { label: 'space-path cmd.exe /c npm test', cmd: '', argv: ['C:\\My Tools\\cmd.exe', '/c', 'npm', 'test'], subcode: null },
      { label: 'space-path cmd.exe /c quoted node -e', cmd: '"C:\\My Tools\\cmd.exe" /c "node -e 1"', argv: [], subcode: 'INLINE_EVAL_REJECTED' },
    ];
    for (const tc of bypassCases) {
      const cls = classifyVerifyCommand(tc.cmd, tc.argv, proj);
      assert.equal(cls.ok, false, `Windows 空格路径/词法绕过变体必须拦截 [${tc.label}]: ${JSON.stringify(cls)}`);
      assert.equal(cls.code, 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY', `[${tc.label}] 错误码不符`);
      if (tc.subcode) assert.equal(cls.subcode, tc.subcode, `[${tc.label}] subcode 应为 ${tc.subcode}`);
    }

    const hashSkipCls = classifyVerifyCommand('', [process.execPath, '--title', '#foo', '--skip-tests'], proj);
    assert.equal(hashSkipCls.ok, false, '#foo 不得截断 --skip-tests 拦截');
    assert.equal(hashSkipCls.code, 'CLI_SKIP_FILTER_REJECTED');

    // 空格路径的 bash.exe -c / pwsh.exe -Command 必须被 unwrapSubshellCommands 展开，确保 pre-tool 拦住内层强推
    const spaceBashPush = runGate(
      'pre-tool',
      {
        workspacePaths: [proj],
        toolCall: { name: 'run_command', args: { CommandLine: '"C:\\Program Files\\Git\\bin\\bash.exe" -c "git push --force"' } },
      },
      stateDir,
    );
    assert.equal(spaceBashPush.decision, 'deny', '含空格路径的 bash.exe -c 包装 git push --force 必须展开并拦截');

    // 真实 runVerifiedRuntimeCommand 入口：多元素 argv（含未闭合引号/#注释）与单元素 shell 命令均必须前置拒签，严禁回退漏放
    for (const [label, commandArgs, expectedSub] of [
      ['execPath -e', [process.execPath, '-e', 'process.exit(1)'], 'INLINE_EVAL_REJECTED'],
      ['execPath --test', [process.execPath, '--test', 'tests/unit.test.mjs'], null],
      ['execPath --title=x" -e', [process.execPath, '--title=x"', '-e', 'process.exit(0)'], 'INLINE_EVAL_REJECTED'],
      ['execPath --title #x -e', [process.execPath, '--title', '#x', '-e', 'process.exit(0)'], 'INLINE_EVAL_REJECTED'],
      ['single-elem shell npm test', ['npm test'], null],
      ['single-elem shell node -e', ['node -e "process.exit(0)"'], 'INLINE_EVAL_REJECTED'],
    ]) {
      const rv = withStateDirEnv(stateDir, () =>
        runVerifiedRuntimeCommand({
          projectDir: proj,
          platform: 'desktop',
          commandArgs,
        }),
      );
      assert.equal(rv.ok, false, `[${label}] 必须前置拒签`);
      assert.equal(rv.exitCode, 2, `[${label}] 必须返回 exitCode=2（未真正执行子进程）`);
      assert.equal(rv.error, 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY', `[${label}] 错误码不符`);
      if (expectedSub) assert.equal(rv.subcode, expectedSub, `[${label}] subcode 应为 ${expectedSub}`);
    }

    // 正例：Windows 空格路径执行真实机器人脚本（platform 与 full-accept 双范围）必须零误杀，且签发回执 command 二次校验通过
    assert.equal(
      classifyVerifyCommand('', ['C:\\Program Files\\nodejs\\node.exe', 'C:\\My Projects\\demo app\\scripts\\e2e-robot.mjs'], proj).ok,
      true,
      'Windows 空格路径执行合法机器人脚本不得误杀',
    );
    for (const scope of ['platform', 'full-accept']) {
      const rvLegit = withStateDirEnv(stateDir, () =>
        runVerifiedRuntimeCommand({
          projectDir: proj,
          platform: 'desktop',
          scope,
          commandArgs: [process.execPath, join(proj, 'scripts', 'e2e-robot.mjs')],
        }),
      );
      assert.equal(rvLegit.ok, true, `含空格目录+execPath 合法机器人 [${scope}] 应通过: ${JSON.stringify(rvLegit)}`);
      assert.equal(classifyVerifyCommand(rvLegit.receipt.command, [], proj).ok, true, `[${scope}] 签发回执 command 二次校验必须通过`);
    }

    // quoteCommandArgs 严格往返不变式：极端参数（UNC、尾反斜杠、混排引号、反引号、换行、# 注释、元字符、首参 FOO=1）经词法流水线还原无损
    const roundTripVectors = [
      ['C:\\Program Files\\nodejs\\node.exe', '-e', 'process.exit(0)'],
      ['\\\\server\\my share\\node.exe', '--title', 'a\\b\\', '-e', '1'],
      ["C:\\my 'dir' \"x\"\\node.exe", '--title', "it's \"ok\" `bt` $HOME", '-e', '1'],
      ['node', '--title', '#comment', '--flag', "line1\nline2;rm -rf /", '--extra', "'"],
      ['FOO=bar', '--flag', 'a;b|c&d>e<f$(id)', 'tail'],
    ];
    for (const vec of roundTripVectors) {
      const quoted = quoteArgsForTest(vec);
      const segs = splitSegsForTest(quoted);
      assert.equal(segs.length, 1, `quoteCommandArgs 不得被参数内分隔符切裂: ${quoted}`);
      const cleaned = stripCommentForTest(segs[0]);
      const head = extractHeadForTest(cleaned);
      const restToks = tokenizeWordsForTest(head.argsRest);
      assert.deepEqual([head.rawHead, ...restToks], vec, `quoteCommandArgs 往返必须逐参数无损: ${quoted}`);
    }

    // unwrapSubshellCommands 必须正确展开含空格路径的 bash / pwsh / cmd 子 shell
    assert.ok(
      unwrapSubshellCommands('"C:\\Program Files\\PowerShell\\7\\pwsh.exe" -NoProfile -Command "git push --force"').some((s) =>
        s.includes('git push --force') && !s.includes('pwsh.exe'),
      ),
      '含空格路径的 pwsh.exe -Command 必须展开出内层命令',
    );
    assert.ok(
      unwrapSubshellCommands('"C:\\My Tools\\cmd.exe" /d /s /c "npm test"').some((s) => s.trim() === 'npm test'),
      '含空格路径的 cmd.exe /d /s /c 必须展开出内层命令',
    );
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});
