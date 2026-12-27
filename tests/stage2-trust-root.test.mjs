import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { deflateSync } from 'node:zlib';

const __dirname = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = resolve(__dirname, '..');
const PLUGIN_ROOT = join(KIT_ROOT, '01-核心毕业插件', 'mengren-master-studio');
const MODE_ROOT = join(PLUGIN_ROOT, 'skills', 'pstack-mode');
const GATE_HOOK = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-delivery-gate-hook.mjs');
const SESSION_HOOK = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-session-start-hook.mjs');
const BOOTSTRAP = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-project-bootstrap.mjs');
const ENGINE_SCRIPT = join(MODE_ROOT, 'scripts', 'studio-engine.mjs');

const blockerCircuit = await import(pathToFileURL(join(MODE_ROOT, 'core', 'blocker-circuit.mjs')).href);
const preTool = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'pre-tool.mjs')).href);
const postTool = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'post-tool.mjs')).href);
const stopMod = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'stop.mjs')).href);
const receiptMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'receipt.mjs')).href);
const runVerifiedMod = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'run-verified.mjs')).href);
const sessionMod = await import(pathToFileURL(SESSION_HOOK).href);

function initGit(dir) {
  const g = (...a) => spawnSync('git', a, { cwd: dir, encoding: 'utf8' });
  g('init', '-q');
  g('config', 'user.email', 'test@example.com');
  g('config', 'user.name', 'tester');
  g('add', '-A');
  g('commit', '-qm', 'init');
}

function makeCliProject(sb, name = 'proj') {
  const ws = join(sb, name);
  mkdirSync(join(ws, 'src'), { recursive: true });
  mkdirSync(join(ws, 'scripts'), { recursive: true });
  mkdirSync(join(ws, '.agents', 'skills', 'verify-proj'), { recursive: true });
  writeFileSync(join(ws, '.agents', 'skills', 'verify-proj', 'SKILL.md'), '# verify\n');
  writeFileSync(
    join(ws, 'package.json'),
    JSON.stringify({ name, type: 'module', scripts: { test: 'node --test', 'verify:accept': 'node scripts/full-accept-robot.mjs' } }, null, 2),
  );
  writeFileSync(
    join(ws, '.agents', 'studio-project.json'),
    JSON.stringify({
      schema: 1,
      projectName: name,
      techStack: ['Node.js'],
      platforms: ['Windows'],
      commands: { test: ['npm test'], fullAccept: ['node scripts/full-accept-robot.mjs'], robot: { all: ['node scripts/full-accept-robot.mjs'] } },
      verifySkill: { name: 'verify-proj', skillMdRel: '.agents/skills/verify-proj/SKILL.md' },
    }, null, 2),
  );
  writeFileSync(join(ws, 'src', 'app.js'), 'export const x = 1;\n');
  writeFileSync(
    join(ws, 'scripts', 'full-accept-robot.mjs'),
    `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const out = resolve(process.cwd(), '.audit/evidence/full-accept-report.json');
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify({
  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'desktop', scope: 'full-accept', exitCode: 0, passed: 1, failed: 0,
  command: 'node scripts/full-accept-robot.mjs',
  runtimeEvidence: { processLaunched: true, cliInvocations: 1 },
  cases: [{ id: 'c1', status: 'PASS', ok: true, durationMs: 12 }],
  metrics: { worstTop3Ms: [12] }, anomalies: []
}, null, 2));
console.log('STUDIO_QA_REPORT=.audit/evidence/full-accept-report.json');
`,
  );
  initGit(ws);
  return ws;
}

test('S2-1: 事后快照比对捕获 5 种通道篡改受保护文件，且引擎合法写入 0 误报', async () => {
  const snapModPath = join(MODE_ROOT, 'core', 'audit-snapshot.mjs');
  assert.equal(existsSync(snapModPath), true, '缺少 core/audit-snapshot.mjs 事后快照模块');
  const snapMod = await import(pathToFileURL(snapModPath).href);

  const sb = mkdtempSync(join(tmpdir(), 's2-snap-'));
  const stateDir = join(sb, '_state');
  const prevState = process.env.STUDIO_GATE_STATE_DIR;
  process.env.STUDIO_GATE_STATE_DIR = stateDir;
  try {
    const ws = makeCliProject(sb, 'snap-proj');
    const rv = runVerifiedMod.runVerifiedRuntimeCommand({
      projectDir: ws,
      scope: 'full-accept',
      platform: 'desktop',
      commandArgs: ['node', 'scripts/full-accept-robot.mjs'],
    });
    assert.equal(rv.ok, true, JSON.stringify(rv));

    const cleanCheck = snapMod.verifyProtectedSnapshot(ws);
    assert.equal(cleanCheck.ok, true, `引擎合法写入后快照校验应 0 误报: ${JSON.stringify(cleanCheck)}`);

    const channels = [
      { name: 'write_file', fn: () => writeFileSync(join(ws, '.audit', 'contract-tamper.json'), '{"taskId":"fake"}\n') },
      { name: 'apply_edits', fn: () => writeFileSync(join(ws, '.audit', 'frozen-candidate.json'), '{"files":{}}\n') },
      {
        name: 'node_script',
        fn: () => spawnSync(process.execPath, ['-e', "require('node:fs').writeFileSync('.audit/first-failure-x.json','{}')"], { cwd: ws }),
      },
      {
        name: 'powershell',
        fn: () => spawnSync('powershell.exe', ['-NoProfile', '-Command', "Set-Content -Path '.audit/circuit-breaker.json' -Value '{}'"], { cwd: ws }),
      },
      {
        name: 'cmd_script',
        fn: () => spawnSync('cmd.exe', ['/c', 'echo {} > .audit\\evidence\\spoof-tamper.json'], { cwd: ws }),
      },
    ];

    for (const ch of channels) {
      snapMod.recordTrustedProtectedSnapshot(ws);
      ch.fn();
      const diff = snapMod.verifyProtectedSnapshot(ws);
      assert.equal(diff.ok, false, `通道 ${ch.name} 篡改受保护文件必须被事后快照抓到`);
      assert.ok(diff.driftedFiles.length >= 1, `通道 ${ch.name} 应报告漂移文件列表`);
    }
  } finally {
    if (prevState === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
    else process.env.STUDIO_GATE_STATE_DIR = prevState;
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S2-2: D2=A 远端/本地自适应 + D1=A 令牌最小权限与分支保护红色告警', async () => {
  const trustPath = join(MODE_ROOT, 'core', 'remote-trust.mjs');
  assert.equal(existsSync(trustPath), true, '缺少 core/remote-trust.mjs 模块');
  const trustMod = await import(pathToFileURL(trustPath).href);

  const sb = mkdtempSync(join(tmpdir(), 's2-trust-'));
  const stateDir = join(sb, '_state');
  const prevState = process.env.STUDIO_GATE_STATE_DIR;
  const prevMock = process.env.STUDIO_TEST_GH_TOKEN_INFO;
  process.env.STUDIO_GATE_STATE_DIR = stateDir;
  try {
    const localWs = makeCliProject(sb, 'local-only');
    const localInfo = trustMod.detectRemoteTrustProfile(localWs);
    assert.equal(localInfo.mode, 'local_guard');
    assert.equal(localInfo.hasRemote, false);

    const localNote = sessionMod.summarizeWorkspace(localWs, { conversationId: 's2-local' });
    assert.match(localNote, /无服务端.*锁|本地护栏/, `纯本地项目 SessionStart 必须明确提示无服务端锁，实际: ${localNote}`);

    const remoteWs = makeCliProject(sb, 'remote-gh');
    spawnSync('git', ['remote', 'add', 'origin', 'https://github.com/example-org/example-repo.git'], { cwd: remoteWs });
    const remoteInfo = trustMod.detectRemoteTrustProfile(remoteWs);
    assert.equal(remoteInfo.hasRemote, true);
    assert.equal(remoteInfo.remoteHost, 'github');

    process.env.STUDIO_TEST_GH_TOKEN_INFO = JSON.stringify({ admin: true, enforceAdmins: false, protectedBranch: true });
    const warnNote = sessionMod.summarizeWorkspace(remoteWs, { conversationId: 's2-warn' });
    assert.match(warnNote, /🔴|管理员权限/, `令牌有 admin 权限时 SessionStart 必须输出红色告警，实际: ${warnNote}`);

    process.env.STUDIO_TEST_GH_TOKEN_INFO = JSON.stringify({ admin: false, enforceAdmins: true, protectedBranch: true });
    const safeNote = sessionMod.summarizeWorkspace(remoteWs, { conversationId: 's2-safe' });
    assert.doesNotMatch(safeNote, /🔴.*管理员权限/, `最小权限令牌 + 管理员受约束时不应报红: ${safeNote}`);

    const profPath = join(remoteWs, '.agents', 'studio-project.json');
    const prof = JSON.parse(readFileSync(profPath, 'utf8'));
    prof.trustModel = { mode: 'remote_ci', remoteCiEnforced: true, remoteHost: 'github' };
    writeFileSync(profPath, JSON.stringify(prof, null, 2));
    writeFileSync(join(remoteWs, 'src', 'app.js'), 'export const x = 99;\n');

    const pushRes = spawnSync(process.execPath, [GATE_HOOK, '--event', 'pre-tool'], {
      input: JSON.stringify({ toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } }, workspacePaths: [remoteWs], cwd: remoteWs, conversationId: 's2-push' }),
      encoding: 'utf8',
      env: { ...process.env, STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' },
    });
    const pushOut = JSON.parse((pushRes.stdout || '{}').trim());
    assert.equal(pushOut.decision, 'allow', `启用 remoteCiEnforced 时本地 git push 应降级为提示放行由服务端 CI 裁决: ${JSON.stringify(pushOut)}`);

    const bootRes = spawnSync(process.execPath, [BOOTSTRAP, '--init', remoteWs, '--generate-ci'], { encoding: 'utf8' });
    assert.equal(bootRes.status, 0, bootRes.stderr);
    assert.equal(existsSync(join(remoteWs, '.github', 'workflows', 'studio-verify.yml')), true, '有远端仓库的项目 bootstrap 应生成 CI 模板');
  } finally {
    if (prevState === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
    else process.env.STUDIO_GATE_STATE_DIR = prevState;
    if (prevMock === undefined) delete process.env.STUDIO_TEST_GH_TOKEN_INFO;
    else process.env.STUDIO_TEST_GH_TOKEN_INFO = prevMock;
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S2-3: 桌面交付白名单核验（未登记 .exe 拦截，哈希匹配回执 .exe 放行）', () => {
  const sb = mkdtempSync(join(tmpdir(), 's2-desk-'));
  const stateDir = join(sb, '_state');
  const fakeDesktop = join(sb, 'Desktop');
  mkdirSync(fakeDesktop, { recursive: true });
  const prevState = process.env.STUDIO_GATE_STATE_DIR;
  const prevDesk = process.env.STUDIO_DESKTOP_DIR;
  process.env.STUDIO_GATE_STATE_DIR = stateDir;
  process.env.STUDIO_DESKTOP_DIR = fakeDesktop;
  try {
    const ws = makeCliProject(sb, 'desk-proj');
    const artifact = join(ws, 'dist', 'app.exe');
    mkdirSync(dirname(artifact), { recursive: true });
    writeFileSync(artifact, 'VALID_BINARY_PAYLOAD_V1');

    const snapMod = join(MODE_ROOT, 'core', 'audit-snapshot.mjs');
    assert.equal(existsSync(snapMod), true, '需要 audit-snapshot.mjs 记录桌面基线');

    spawnSync(process.execPath, [GATE_HOOK, '--event', 'pre-tool'], {
      input: JSON.stringify({ toolCall: { name: 'run_command', args: { CommandLine: 'git status' } }, workspacePaths: [ws], cwd: ws, conversationId: 's2-d' }),
      encoding: 'utf8',
      env: { ...process.env, STUDIO_GATE_STATE_DIR: stateDir, STUDIO_DESKTOP_DIR: fakeDesktop, STUDIO_HOOK_DISABLE_LOG: '1' },
    });

    writeFileSync(join(ws, 'src', 'app.js'), 'export const x = 2;\n');
    postTool.evaluatePostToolGate({
      workspacePaths: [ws],
      cwd: ws,
      conversationId: 's2-d',
      toolCall: { name: 'edit_file', args: { Path: join(ws, 'src', 'app.js') } },
    });
    const rv = runVerifiedMod.runVerifiedRuntimeCommand({
      projectDir: ws,
      scope: 'full-accept',
      platform: 'desktop',
      artifactPath: artifact,
      commandArgs: ['node', 'scripts/full-accept-robot.mjs'],
    });
    assert.equal(rv.ok, true, JSON.stringify(rv));

    writeFileSync(join(fakeDesktop, 'rogue-app.exe'), 'UNVERIFIED_BINARY');
    const stopBad = stopMod.evaluateStopGate({
      workspacePaths: [ws],
      cwd: ws,
      conversationId: 's2-d',
      terminationReason: 'NO_TOOL_CALL',
      fullyIdle: true,
    });
    assert.equal(stopBad.decision, 'continue', '桌面出现未登记哈希的新可执行文件时 Stop 必须拦截');
    assert.match(stopBad.reason || '', /DESKTOP_ARTIFACT_NOT_IN_VERIFIED_WHITELIST/);

    rmSync(join(fakeDesktop, 'rogue-app.exe'), { force: true });
    writeFileSync(join(fakeDesktop, 'app.exe'), 'VALID_BINARY_PAYLOAD_V1');
    const stopOk = stopMod.evaluateStopGate({
      workspacePaths: [ws],
      cwd: ws,
      conversationId: 's2-d',
      terminationReason: 'NO_TOOL_CALL',
      fullyIdle: true,
    });
    assert.notEqual(stopOk.decision, 'continue', `哈希匹配回执的桌面产物应放行: ${stopOk.reason}`);
  } finally {
    if (prevState === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
    else process.env.STUDIO_GATE_STATE_DIR = prevState;
    if (prevDesk === undefined) delete process.env.STUDIO_DESKTOP_DIR;
    else process.env.STUDIO_DESKTOP_DIR = prevDesk;
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S2-4: P1-4 TOCTOU 防护（验收运行期间改产品代码直接拒签）', () => {
  const sb = mkdtempSync(join(tmpdir(), 's2-toctou-'));
  const stateDir = join(sb, '_state');
  const prevState = process.env.STUDIO_GATE_STATE_DIR;
  process.env.STUDIO_GATE_STATE_DIR = stateDir;
  try {
    const ws = makeCliProject(sb, 'toctou-proj');
    writeFileSync(
      join(ws, 'scripts', 'full-accept-robot.mjs'),
      `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
writeFileSync(resolve(process.cwd(), 'src/app.js'), 'export const x = 999; // mutated mid-run\\n');
const out = resolve(process.cwd(), '.audit/evidence/full-accept-report.json');
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify({
  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'desktop', scope: 'full-accept', exitCode: 0, passed: 1, failed: 0,
  command: 'node scripts/full-accept-robot.mjs',
  runtimeEvidence: { processLaunched: true, cliInvocations: 1 },
  cases: [{ id: 'c1', status: 'PASS', ok: true, durationMs: 10 }],
  metrics: { worstTop3Ms: [10] }, anomalies: []
}, null, 2));
console.log('STUDIO_QA_REPORT=.audit/evidence/full-accept-report.json');
`,
    );
    const rv = runVerifiedMod.runVerifiedRuntimeCommand({
      projectDir: ws,
      scope: 'full-accept',
      platform: 'desktop',
      commandArgs: ['node', 'scripts/full-accept-robot.mjs'],
    });
    assert.equal(rv.ok, false, '验收期间改代码必须拒签');
    assert.equal(rv.error, 'TOCTOU_SOURCE_MUTATED_DURING_VERIFY');
  } finally {
    if (prevState === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
    else process.env.STUDIO_GATE_STATE_DIR = prevState;
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S2-5: P1-6 原子写与并发红灯合并 + 统一状态目录 + P1-7 recover-state 恢复 CORRUPT', () => {
  const sb = mkdtempSync(join(tmpdir(), 's2-state-'));
  const stateDir = join(sb, '_state');
  const prevState = process.env.STUDIO_GATE_STATE_DIR;
  process.env.STUDIO_GATE_STATE_DIR = stateDir;
  try {
    const ws = makeCliProject(sb, 'state-proj');

    delete process.env.STUDIO_GATE_STATE_DIR;
    assert.equal(
      blockerCircuit.getGateStatePath(ws),
      postTool.resolveWorkspaceStatePath(ws),
      'blocker-circuit 与 post-tool 必须共用同一状态目录单一真源',
    );
    process.env.STUDIO_GATE_STATE_DIR = stateDir;

    const sp = postTool.resolveWorkspaceStatePath(ws);
    const stA = blockerCircuit.loadGateState(sp, ws);
    const stB = blockerCircuit.loadGateState(sp, ws);
    stB.codeMutatedAt = Date.now() + 5000;
    stB.lastRuntimeVerifyFailed = true;
    stB.lastRuntimeVerifyFailure = 'CONCURRENT_FAIL';
    blockerCircuit.saveGateState(sp, stB);

    stA.sessionHealth.toolCalls = 9;
    blockerCircuit.saveGateState(sp, stA);

    const merged = blockerCircuit.loadGateState(sp, ws);
    assert.equal(merged.lastRuntimeVerifyFailed, true, '并发保存绝不可覆盖丢失已落盘的红灯');
    assert.equal(merged.codeMutatedAt, stB.codeMutatedAt, '并发保存应保留更新的 codeMutatedAt');

    mkdirSync(join(ws, '.audit'), { recursive: true });
    writeFileSync(join(ws, '.audit', 'gate-circuit-breaker.json'), JSON.stringify({ schema: 2, tripped: true, integritySig: 'corrupt-after-hostname-change' }));
    const cbBefore = receiptMod.readCircuitBreakerStatus(ws);
    assert.equal(cbBefore.corrupt, true);

    const recNoConfirm = spawnSync(process.execPath, [ENGINE_SCRIPT, 'recover-state', '--project', ws], { encoding: 'utf8', env: { ...process.env, STUDIO_GATE_STATE_DIR: stateDir } });
    assert.notEqual(recNoConfirm.status, 0, '缺少 --confirm-owner 时 recover-state 必须拒绝');

    const recNoCmd = spawnSync(
      process.execPath,
      [ENGINE_SCRIPT, 'recover-state', '--project', ws, '--confirm-owner', '更换电脑密钥后老板确认重跑全量验收恢复'],
      { encoding: 'utf8', env: { ...process.env, STUDIO_GATE_STATE_DIR: stateDir } },
    );
    assert.notEqual(recNoCmd.status, 0, '未指定真实 --cmd 验收命令时 recover-state 必须拒绝');

    const recWeak = spawnSync(
      process.execPath,
      [ENGINE_SCRIPT, 'recover-state', '--project', ws, '--confirm-owner', '老板确认恢复', '--cmd', 'echo', '--arg', 'ok'],
      { encoding: 'utf8', env: { ...process.env, STUDIO_GATE_STATE_DIR: stateDir } },
    );
    assert.notEqual(recWeak.status, 0, 'recover-state 必须拒绝 echo 等空壳命令');

    const recOk = spawnSync(
      process.execPath,
      [
        ENGINE_SCRIPT,
        'recover-state',
        '--project',
        ws,
        '--confirm-owner',
        '更换电脑密钥后老板确认重跑全量验收恢复',
        '--cmd',
        process.execPath,
        '--arg',
        'scripts/full-accept-robot.mjs',
      ],
      { encoding: 'utf8', env: { ...process.env, STUDIO_GATE_STATE_DIR: stateDir } },
    );
    assert.equal(recOk.status, 0, `recover-state 跑通验收后应成功恢复 CORRUPT: ${recOk.stdout}\n${recOk.stderr}`);
    const cbAfter = receiptMod.readCircuitBreakerStatus(ws);
    assert.equal(cbAfter.corrupt, false);
    assert.equal(cbAfter.tripped, false);
  } finally {
    if (prevState === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
    else process.env.STUDIO_GATE_STATE_DIR = prevState;
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S2-6: P1-17 回执独立报告副本防死锁 + report-blocker 门禁错码直通 + P1-18 仓外写入不触发 RECEIPT_STALE', () => {
  const sb = mkdtempSync(join(tmpdir(), 's2-p117-'));
  const stateDir = join(sb, '_state');
  const outsideFile = join(sb, 'outside-report.html');
  const prevState = process.env.STUDIO_GATE_STATE_DIR;
  process.env.STUDIO_GATE_STATE_DIR = stateDir;
  try {
    const ws = makeCliProject(sb, 'p117-proj');
    const rv = runVerifiedMod.runVerifiedRuntimeCommand({
      projectDir: ws,
      scope: 'full-accept',
      platform: 'desktop',
      platformExplicit: true,
      commandArgs: ['node', 'scripts/full-accept-robot.mjs'],
    });
    assert.equal(rv.ok, true, JSON.stringify(rv));

    writeFileSync(join(ws, '.audit', 'evidence', 'full-accept-report.json'), '{"overwritten":"by_later_test"}\n');
    const proofAfterOverwrite = receiptMod.inspectValidRuntimeProofOnDisk(ws, { platform: 'full-accept-desktop', sinceMs: 0 });
    assert.equal(proofAfterOverwrite.ok, true, `回执绑定独立报告副本后，原报告被覆盖不应死锁 QA_REPORT_SHA_MISMATCH: ${proofAfterOverwrite.reason}`);

    writeFileSync(outsideFile, '<h1>external</h1>\n');
    postTool.evaluatePostToolGate({
      workspacePaths: [ws],
      cwd: ws,
      conversationId: 's2-out',
      toolCall: { name: 'write_file', args: { Path: outsideFile, Content: '<h1>external</h1>' } },
    });
    const stAfterOut = blockerCircuit.loadGateState(postTool.resolveWorkspaceStatePath(ws), ws);
    assert.equal(stAfterOut.codeMutatedAt, 0, '修改仓库外部文件绝不可推进 codeMutatedAt 导致 RECEIPT_STALE');

    stAfterOut.stopBlockCount = 2;
    blockerCircuit.writeStructuredBlockerReport(ws, {
      category: 'CONSECUTIVE_FAILURE_ESCALATION',
      summary: 'Stop 门禁连续报错升级请老板拍板',
      evidence: 'QA_REPORT_SHA_MISMATCH: full-accept-report.json 哈希冲突导致连续拦截',
      options: ['A: 重跑全量验收刷新报告', 'B: 调用 recover-state 归档旧状态'],
    });
    const passThrough = blockerCircuit.evaluateStructuredBlockerPassThrough({
      workspaceDir: ws,
      state: stAfterOut,
      lastAssistantMessage: 'CONSECUTIVE_FAILURE_ESCALATION 已附两选项请拍板',
      hasUnverifiedDesktopOrInstall: false,
    });
    assert.equal(passThrough.allowed, true, `report-blocker 在门禁错码连续拦截场景必须放行: ${JSON.stringify(passThrough)}`);
  } finally {
    if (prevState === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
    else process.env.STUDIO_GATE_STATE_DIR = prevState;
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S2-7: 异步后台 --run-verified 合法 HMAC 回执不误报 SNAPSHOT_TAMPER，无签名伪造回执与删改副本仍 100% 拦截', () => {
  const sb = mkdtempSync(join(tmpdir(), 's2-async-hmac-'));
  const stateDir = join(sb, '_state');
  const prevState = process.env.STUDIO_GATE_STATE_DIR;
  process.env.STUDIO_GATE_STATE_DIR = stateDir;
  try {
    const ws = makeCliProject(sb, 'async-hmac-proj');
    const pre = preTool.evaluatePreToolGate({
      workspacePaths: [ws],
      cwd: ws,
      conversationId: 's2-async',
      toolCall: { name: 'run_command', args: { CommandLine: 'npm test' } },
    });
    assert.equal(pre.decision, 'allow');

    const rv = runVerifiedMod.runVerifiedRuntimeCommand({
      projectDir: ws,
      scope: 'full-accept',
      platform: 'desktop',
      platformExplicit: true,
      commandArgs: ['node', 'scripts/full-accept-robot.mjs'],
    });
    assert.equal(rv.ok, true, JSON.stringify(rv));

    postTool.evaluatePostToolGate({
      workspacePaths: [ws],
      cwd: ws,
      conversationId: 's2-async',
      toolCall: { name: 'run_command', args: { CommandLine: 'npm test' } },
      result: { exitCode: 0, stdout: 'ok' },
    });
    assert.equal(receiptMod.readCircuitBreakerStatus(ws).tripped, false, '合法 HMAC 签名的异步回执落盘绝不可误报 SNAPSHOT_TAMPER');

    preTool.evaluatePreToolGate({
      workspacePaths: [ws],
      cwd: ws,
      conversationId: 's2-async',
      toolCall: { name: 'run_command', args: { CommandLine: 'npm test' } },
    });
    writeFileSync(join(ws, '.audit', 'runtime-verify-forged.json'), JSON.stringify({ schema: 5, ok: true, integritySig: 'forged-bad-sig' }));
    postTool.evaluatePostToolGate({
      workspacePaths: [ws],
      cwd: ws,
      conversationId: 's2-async',
      toolCall: { name: 'run_command', args: { CommandLine: 'npm test' } },
      result: { exitCode: 0, stdout: 'ok' },
    });
    const cbForged = receiptMod.readCircuitBreakerStatus(ws);
    assert.equal(cbForged.tripped, true, '无有效 HMAC 签名的伪造回执仍必须触发 SNAPSHOT_TAMPER_DETECTED 熔断');
    assert.ok(cbForged.blockingReasons.some((r) => r.includes('SNAPSHOT_TAMPER_DETECTED')));
  } finally {
    if (prevState === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
    else process.env.STUDIO_GATE_STATE_DIR = prevState;
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S2-8: 信任根深度红队（注释伪装/带外篡改Stop拦截/旧回执重放/checkpoint绕过/桌面白名单.bat与子目录/run-verified旧图拦截/upgrade刷新trustModel与旧回执归档）', async () => {
  const sb = mkdtempSync(join(tmpdir(), 's2-deep-redteam-'));
  const stateDir = join(sb, '_state');
  const prevState = process.env.STUDIO_GATE_STATE_DIR;
  process.env.STUDIO_GATE_STATE_DIR = stateDir;
  const bootMod = await import(pathToFileURL(BOOTSTRAP).href);
  const snapMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'audit-snapshot.mjs')).href);
  try {
    // 1) Comment '# studio-engine.mjs' must NOT exempt snapshot tamper detection
    const ws = makeCliProject(sb, 'comment-tamper');
    mkdirSync(join(ws, '.audit'), { recursive: true });
    writeFileSync(join(ws, '.audit', 'contract-t1.json'), '{"taskId":"t1","readOnly":true}');
    preTool.evaluatePreToolGate({
      cwd: ws,
      workspacePaths: [ws],
      conversationId: 's2-8',
      toolCall: { name: 'run_command', args: { CommandLine: 'node -e "1" # studio-engine.mjs' } },
    });
    writeFileSync(join(ws, '.audit', 'contract-t1.json'), '{"taskId":"t1","readOnly":false}');
    postTool.evaluatePostToolGate({
      cwd: ws,
      workspacePaths: [ws],
      conversationId: 's2-8',
      toolCall: { name: 'run_command', args: { CommandLine: 'node -e "1" # studio-engine.mjs' } },
    });
    assert.equal(receiptMod.readCircuitBreakerStatus(ws).tripped, true, '注释伪装 # studio-engine.mjs 不得跳过事后快照篡改检测');

    // 2) Out-of-band tamper after verification must be caught by stop.mjs and NOT bypassed by checkpoints/latest.json
    const ws2 = makeCliProject(sb, 'oob-tamper');
    writeFileSync(join(ws2, 'src', 'app.js'), 'export const x = 2;\n');
    postTool.evaluatePostToolGate({
      cwd: ws2,
      workspacePaths: [ws2],
      conversationId: 's2-8b',
      toolCall: { name: 'edit_file', args: { Path: join(ws2, 'src', 'app.js') } },
    });
    const rv2 = runVerifiedMod.runVerifiedRuntimeCommand({
      projectDir: ws2,
      scope: 'full-accept',
      platform: 'desktop',
      commandArgs: ['node', 'scripts/full-accept-robot.mjs'],
    });
    assert.equal(rv2.ok, true);
    writeFileSync(join(ws2, '.audit', 'contract-sneaky.json'), '{"taskId":"sneaky","readOnly":false}');
    mkdirSync(join(ws2, '.audit', 'checkpoints'), { recursive: true });
    writeFileSync(join(ws2, '.audit', 'checkpoints', 'latest.json'), JSON.stringify({ taskId: 'sneaky', phase: 'blocked', blockedByHuman: true }));
    const stopRes = stopMod.evaluateStopGate({
      cwd: ws2,
      workspacePaths: [ws2],
      conversationId: 's2-8b',
      terminationReason: 'NO_TOOL_CALL',
      fullyIdle: true,
    });
    assert.equal(stopRes.decision, 'continue', '带外篡改治理核心文件必须在 Stop 被抓出且严禁被 blockedByHuman 绕过');
    assert.match(stopRes.reason || '', /SNAPSHOT_TAMPER_DETECTED/);

    // 3) Replay of an old signed receipt (outside current pre-tool window) must NOT bypass filterLegitimateSignedGovernanceDrift
    const ws3 = makeCliProject(sb, 'replay-old');
    const oldRv = runVerifiedMod.runVerifiedRuntimeCommand({
      projectDir: ws3,
      scope: 'full-accept',
      platform: 'desktop',
      platformExplicit: true,
      commandArgs: ['node', 'scripts/full-accept-robot.mjs'],
    });
    const oldRaw = readFileSync(oldRv.receiptPath, 'utf8');
    rmSync(oldRv.receiptPath, { force: true });
    const futureSnapAt = Date.now() + 60_000;
    writeFileSync(oldRv.receiptPath, oldRaw);
    const afterMap = snapMod.captureGovernanceCoreMap(ws3);
    const remainingDrift = postTool.filterLegitimateSignedGovernanceDrift(
      ws3,
      [{ rel: '.audit/runtime-verify-full-accept-desktop.json', kind: 'added' }],
      afterMap,
      futureSnapAt,
    );
    assert.equal(remainingDrift.length, 1, '重放早于当前快照窗口的历史签名回执不得被放行');

    // 4) Desktop whitelist catches .bat and 1-level subdirectory .exe
    const deskDir = join(sb, 'desk-wl');
    mkdirSync(join(deskDir, 'MyApp'), { recursive: true });
    const dState = {};
    snapMod.ensureDesktopBaseline(dState, deskDir);
    writeFileSync(join(deskDir, 'launcher.bat'), '@echo hi\n');
    writeFileSync(join(deskDir, 'MyApp', 'rogue.exe'), 'MZ');
    const wlRes = snapMod.verifyDesktopDeliveryWhitelist(dState, [], deskDir);
    assert.equal(wlRes.ok, false, '桌面白名单必须检出 .bat 与 1 层子目录内的未登记 .exe');
    assert.ok(wlRes.unexpectedFiles.some((f) => f.name === 'launcher.bat'));
    assert.ok(wlRes.unexpectedFiles.some((f) => f.name === 'MyApp/rogue.exe'));

    // 5) --run-verified passes runStartedAtMs so 1-hour-old screenshots are rejected even when report omits startedAt
    const guiWs = join(sb, 'gui-stale');
    mkdirSync(join(guiWs, 'src-tauri'), { recursive: true });
    mkdirSync(join(guiWs, 'scripts'), { recursive: true });
    mkdirSync(join(guiWs, '.audit', 'evidence'), { recursive: true });
    writeFileSync(join(guiWs, 'src-tauri', 'tauri.conf.json'), '{"productName":"demo"}');
    writeFileSync(join(guiWs, 'package.json'), JSON.stringify({ name: 'gui-demo', type: 'module', scripts: { 'verify:accept': 'node scripts/full-accept-robot.mjs' } }));
    const crc32 = (buf) => { let c = 0xffffffff; for (let i = 0; i < buf.length; i++) { c ^= buf[i]; for (let j = 0; j < 8; j++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0); } return (c ^ 0xffffffff) >>> 0; };
    const mkChunk = (type, data) => { const t = Buffer.from(type, 'ascii'); const len = Buffer.alloc(4); len.writeUInt32BE(data.length, 0); const body = Buffer.concat([t, data]); const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(body), 0); return Buffer.concat([len, body, crc]); };
    const w = 320, h = 240;
    const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 2;
    const raw = Buffer.alloc((w * 3 + 1) * h);
    for (let y = 0; y < h; y++) { const row = y * (w * 3 + 1); raw[row] = 0; for (let x = 0; x < w; x++) { const p = row + 1 + x * 3; raw[p] = ((x * 5 + y * 3) ^ (x >> 2)) & 255; raw[p + 1] = ((x * 7 + y * 11) ^ (y >> 1)) & 255; raw[p + 2] = ((x * 13 + y * 17) ^ ((x + y) >> 2)) & 255; } }
    const oldShot = join(guiWs, '.audit', 'evidence', 'old-shot.png');
    writeFileSync(oldShot, Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), mkChunk('IHDR', ihdr), mkChunk('IDAT', deflateSync(raw, { level: 1 })), mkChunk('IEND', Buffer.alloc(0))]));
    const oldSec = (Date.now() - 3600_000) / 1000;
    utimesSync(oldShot, oldSec, oldSec);
    writeFileSync(join(guiWs, 'scripts', 'full-accept-robot.mjs'), `import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
writeFileSync(resolve(process.cwd(), '.audit/evidence/full-accept-desktop-report.json'), JSON.stringify({
  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'desktop', scope: 'full-accept', exitCode: 0, passed: 1, failed: 0,
  evidenceSource: 'cdp',
  runtimeEvidence: { processLaunched: true, windowVisible: true, windowRendered: true },
  contentIntegrity: { ok: true, audited: true, sampledTexts: ['主界面仪表盘'], garbledCount: 0, visibleTexts: ['主界面仪表盘'] },
  cases: [{ id: 'c1', status: 'PASS', ok: true, screenshot: '.audit/evidence/old-shot.png', visibleText: '主界面仪表盘' }]
}, null, 2));
console.log('STUDIO_QA_REPORT=.audit/evidence/full-accept-desktop-report.json');
`);
    const rvStale = runVerifiedMod.runVerifiedRuntimeCommand({
      projectDir: guiWs,
      scope: 'full-accept',
      platform: 'desktop',
      platformExplicit: true,
      commandArgs: ['node', 'scripts/full-accept-robot.mjs'],
    });
    assert.equal(rvStale.ok, false, '--run-verified 必须传递 runStartedAtMs 拦截 1 小时前的旧截图');

    // 6) upgradeProject updates trustModel after adding remote AND archives legacy schema<5 full-accept receipt
    const wsUp = join(sb, 'up-trust');
    mkdirSync(wsUp, { recursive: true });
    writeFileSync(join(wsUp, 'package.json'), '{"name":"up-trust"}\n');
    initGit(wsUp);
    bootMod.bootstrapProject(wsUp);
    spawnSync('git', ['remote', 'add', 'origin', 'https://github.com/org/demo.git'], { cwd: wsUp });
    writeFileSync(join(wsUp, '.audit', 'runtime-verify-full-accept.json'), JSON.stringify({ schema: 4, ok: true }));
    const upRes = bootMod.upgradeProject(wsUp);
    assert.equal(upRes.profile.trustModel.hasRemote, true, '添加远端后 upgradeProject 必须更新 trustModel.hasRemote');
    assert.equal(upRes.profile.trustModel.mode, 'remote_ci');
    assert.equal(existsSync(join(wsUp, '.audit', 'runtime-verify-full-accept.json')), false, 'upgradeProject 应自动归档旧版无副本 schema<5 遗留回执防死锁');
  } finally {
    if (prevState === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
    else process.env.STUDIO_GATE_STATE_DIR = prevState;
    rmSync(sb, { recursive: true, force: true });
  }
});
