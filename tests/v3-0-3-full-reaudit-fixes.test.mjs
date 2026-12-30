import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = resolve(__dirname, '..');
const PLUGIN_ROOT = join(KIT_ROOT, '01-核心毕业插件', 'mengren-master-studio');
const MODE_ROOT = join(PLUGIN_ROOT, 'skills', 'pstack-mode');
const ENGINE_SCRIPT = join(MODE_ROOT, 'scripts', 'studio-engine.mjs');

const contractMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'contract.mjs')).href);
const deliveryMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'delivery.mjs')).href);
const testRunnersMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'test-runners.mjs')).href);
const qaMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'qa-auditor.mjs')).href);
const fpMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'fingerprint.mjs')).href);
const receiptMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'receipt.mjs')).href);
const snapMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'audit-snapshot.mjs')).href);
const blockerMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'blocker-circuit.mjs')).href);
const remoteMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'remote-trust.mjs')).href);
const postToolMod = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'post-tool.mjs')).href);
const preflightMod = await import(pathToFileURL(join(KIT_ROOT, 'scripts', 'release-preflight.mjs')).href);

function withEnv(overrides, fn) {
  const prev = {};
  for (const [k, v] of Object.entries(overrides)) {
    prev[k] = process.env[k];
    if (v === undefined || v === null) delete process.env[k];
    else process.env[k] = String(v);
  }
  try {
    return fn();
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

function makeIsoEnv(sb) {
  const gDir = join(sb, '.gemini');
  const cfgDir = join(gDir, 'config');
  const stateDir = join(gDir, 'antigravity', 'scratch', 'studio-gate-states');
  mkdirSync(cfgDir, { recursive: true });
  mkdirSync(stateDir, { recursive: true });
  return {
    STUDIO_GEMINI_DIR: gDir,
    STUDIO_GEMINI_CONFIG_DIR: cfgDir,
    STUDIO_GATE_STATE_DIR: stateDir,
    STUDIO_GATE_SEAL_KEY_FILE: join(cfgDir, '.studio-seal.key'),
    STUDIO_HOOK_DISABLE_LOG: '1',
    STUDIO_DISABLE_COLLAB_LOG: '1',
    STUDIO_ZOMBIE_SWEEP_DISABLE: '1',
  };
}

function runNode(scriptPath, args = [], opts = {}) {
  return spawnSync(process.execPath, [scriptPath, ...args], {
    cwd: opts.cwd || KIT_ROOT,
    env: { ...process.env, ...(opts.env || {}) },
    encoding: 'utf8',
    windowsHide: true,
    timeout: 45_000,
  });
}

function initGit(dir) {
  const g = (...a) => spawnSync('git', a, { cwd: dir, encoding: 'utf8', windowsHide: true });
  g('init', '-q');
  g('config', 'user.email', 'reaudit-test@example.com');
  g('config', 'user.name', 'Reaudit Tester');
  g('add', '-A');
  g('commit', '-qm', 'init');
}

test('RA-A (A1~A7): 安装器坏配置自动回滚保 Codex/hooks、卸载仅删自有项、update --dry-run 不拉远端、GC 预览与执行一致且护用户文件', () => {
  const sb = mkdtempSync(join(tmpdir(), 'v303-ra-a-'));
  try {
    const fakeHome = join(sb, 'home');
    const codexPersonal = join(fakeHome, '.codex', 'skills', 'pstack-mode', 'personal.txt');
    const geminiHooks = join(fakeHome, '.gemini', 'config', 'hooks.json');
    mkdirSync(dirname(codexPersonal), { recursive: true });
    mkdirSync(dirname(geminiHooks), { recursive: true });
    writeFileSync(codexPersonal, 'KEEP_MY_CODEX_PERSONAL_FILE\n', 'utf8');
    const origHooksRaw = '{"broken": ';
    writeFileSync(geminiHooks, origHooksRaw, 'utf8');

    const env = { HOME: fakeHome, USERPROFILE: fakeHome };
    const badRes = runNode(
      join(KIT_ROOT, 'scripts', 'install.mjs'),
      ['--target-home', fakeHome, '--core-only', '--yes', '--skip-tests'],
      { env },
    );
    assert.notEqual(badRes.status, 0, '损坏 hooks.json 时安装器应失败并自动回滚');
    assert.equal(readFileSync(codexPersonal, 'utf8'), 'KEEP_MY_CODEX_PERSONAL_FILE\n', '自动回滚后 Codex 私有文件必须完好');
    assert.equal(readFileSync(geminiHooks, 'utf8'), origHooksRaw, '自动回滚后原 hooks.json 内容必须保持原样');

    const home2 = join(sb, 'home-uninstall');
    const customSkill = join(home2, '.codex', 'skills', 'my-private-skill', 'SKILL.md');
    mkdirSync(dirname(customSkill), { recursive: true });
    writeFileSync(customSkill, '# Private User Skill\n', 'utf8');
    const uniInst = runNode(
      join(KIT_ROOT, 'scripts', 'install-universal.mjs'),
      ['--action', 'install', '--target', 'codex', '--home', home2],
      { env: { HOME: home2, USERPROFILE: home2 } },
    );
    assert.equal(uniInst.status, 0, `codex 安装应成功: ${uniInst.stderr}`);
    assert.equal(existsSync(join(home2, '.codex', 'skills', 'pstack-mode')), true);
    const uniUn = runNode(
      join(KIT_ROOT, 'scripts', 'install-universal.mjs'),
      ['--action', 'uninstall', '--target', 'codex', '--home', home2],
      { env: { HOME: home2, USERPROFILE: home2 } },
    );
    assert.equal(uniUn.status, 0, `codex 卸载应成功: ${uniUn.stderr}`);
    assert.equal(existsSync(join(home2, '.codex', 'skills', 'pstack-mode')), false, '卸载必须清除自有 pstack-mode');
    assert.equal(readFileSync(customSkill, 'utf8'), '# Private User Skill\n', '卸载严禁误删用户自定义技能');

    const unk = runNode(join(KIT_ROOT, 'scripts', 'install.mjs'), ['--unknown-reaudit-flag'], { env });
    assert.notEqual(unk.status, 0, '未知 CLI 参数必须严格报错拒绝');
    const unkUpd = runNode(join(KIT_ROOT, 'scripts', 'update.mjs'), ['--unknown-update-flag'], { env });
    assert.notEqual(unkUpd.status, 0, 'update.mjs 未知 CLI 参数必须严格报错拒绝');
    const uniStatus = runNode(
      join(KIT_ROOT, 'scripts', 'install-universal.mjs'),
      ['--action', 'status', '--home', fakeHome],
      { env },
    );
    assert.equal(uniStatus.status, 0, `install-universal status 应成功: ${uniStatus.stderr}`);
    const parsedStatus = JSON.parse(uniStatus.stdout);
    assert.equal(typeof parsedStatus.ok, 'boolean');

    const updDry = runNode(
      join(KIT_ROOT, 'scripts', 'update.mjs'),
      ['--dry-run', '--skip-pull', '--skip-tests', '--target-home', fakeHome],
      { env },
    );
    assert.equal(updDry.status, 0, `update --dry-run --skip-pull 应成功: ${updDry.stderr}\n${updDry.stdout}`);
    const parsedDry = JSON.parse(updDry.stdout);
    assert.equal(parsedDry.dryRun, true);
    assert.equal(parsedDry.updatedFromGit, false);

    withEnv(makeIsoEnv(sb), () => {
      const ws = join(sb, 'gc-ws');
      const auditDir = join(ws, '.audit');
      mkdirSync(join(auditDir, 'receipt-reports'), { recursive: true });
      mkdirSync(join(auditDir, 'evidence'), { recursive: true });
      const userNote = join(auditDir, 'user-notes.md');
      writeFileSync(userNote, '# My private audit notes\n', 'utf8');
      const oldContract = join(auditDir, 'contract-old-expired.json');
      const oldOrphan = join(auditDir, 'receipt-reports', 'orphan-old.json');
      writeFileSync(oldContract, JSON.stringify({ taskId: 'old-expired', status: 'completed' }), 'utf8');
      writeFileSync(oldOrphan, JSON.stringify({ ok: true }), 'utf8');
      const oldDate = new Date(Date.now() - 20 * 86_400_000);
      utimesSync(oldContract, oldDate, oldDate);
      utimesSync(oldOrphan, oldDate, oldDate);
      contractMod.generateOnePageContract({
        projectDir: ws,
        taskId: 'active-pending',
        plainRequest: '实现订单金额校验',
        platforms: ['cli'],
      });
      snapMod.recordTrustedProtectedSnapshot(ws);

      const dryGc = receiptMod.runAuditGarbageCollection({ workspaceDir: ws, dryRun: true });
      const realGc = receiptMod.runAuditGarbageCollection({ workspaceDir: ws, dryRun: false });
      assert.equal(dryGc.ok, true, `GC dryRun 应成功: ${JSON.stringify(dryGc)}`);
      assert.equal(realGc.ok, true, `GC real 应成功: ${JSON.stringify(realGc)}`);
      assert.deepEqual(realGc.removed, dryGc.removed, 'GC dryRun 预览清单必须与实际删除清单完全一致');
      assert.ok(realGc.removed.includes('.audit/receipt-reports/orphan-old.json'), '孤儿旧回执报告应被回收');
      assert.equal(existsSync(userNote), true, 'GC 严禁删除用户自定义文件 .audit/user-notes.md');
      assert.ok(contractMod.findExistingContract(ws, 'active-pending'), 'GC 严禁误删未完成待办合同');
    });
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('RA-B1~B2 (B1~B2): QA 报告语义一致性全检（子失败/跳过/空数组/异常/缺或倒置时间/负耗时/重ID/预期不符）+ 多端恢复覆盖门禁', () => {
  const sb = mkdtempSync(join(tmpdir(), 'v303-ra-b1-'));
  try {
    const ws = join(sb, 'qa-proj');
    mkdirSync(join(ws, '.audit', 'evidence'), { recursive: true });
    const now = Date.now();
    const base = () => ({
      schema: 1,
      startedAt: new Date(now - 500).toISOString(),
      finishedAt: new Date(now).toISOString(),
      ok: true,
      status: 'PASS',
      verdict: 'PASS',
      platform: 'cli',
      scope: 'full-accept',
      exitCode: 0,
      passed: 1,
      failed: 0,
      command: 'node scripts/full-accept-robot.mjs',
      runtimeEvidence: { processLaunched: true, cliInvocations: 1 },
      cases: [{ id: 'c1', status: 'PASS', ok: true, durationMs: 12, expected: '14', observed: '14', operator: '===' }],
      anomalies: [],
    });

    const runOne = (name, mut) => {
      const doc = base();
      mut(doc);
      const p = join(ws, '.audit', 'evidence', `${name}.json`);
      writeFileSync(p, JSON.stringify(doc, null, 2), 'utf8');
      return qaMod.auditQaReport(ws, p, { targetPlatform: 'cli' });
    };

    assert.equal(runOne('healthy', () => {}).ok, true, '合规报告应 0 违规通过');
    assert.equal(runOne('child-fail', (d) => { d.cases[0].ok = false; d.cases[0].status = 'FAIL'; }).ok, false);
    assert.equal(runOne('child-skip', (d) => { d.cases[0].skipped = true; }).ok, false);
    assert.equal(runOne('empty-cases', (d) => { d.cases = []; d.passed = 0; }).ok, false);
    assert.equal(runOne('unresolved-anomaly', (d) => { d.anomalies = ['fatal crash']; }).ok, false);
    assert.equal(runOne('no-time', (d) => { delete d.startedAt; delete d.finishedAt; }).ok, false);
    assert.equal(runOne('inverted-time', (d) => { d.finishedAt = new Date(now - 2000).toISOString(); }).ok, false);
    assert.equal(runOne('neg-duration', (d) => { d.cases[0].durationMs = -5; }).ok, false);
    assert.equal(runOne('dup-id', (d) => { d.cases.push({ ...d.cases[0] }); d.passed = 2; }).ok, false);
    assert.equal(runOne('expected-mismatch', (d) => { d.cases[0].observed = '99'; }).ok, false);

    const mpEnv = makeIsoEnv(sb);
    withEnv(mpEnv, () => {
      const mpWs = join(sb, 'mp-proj');
      mkdirSync(join(mpWs, 'src-tauri'), { recursive: true });
      mkdirSync(join(mpWs, 'android', 'app'), { recursive: true });
      mkdirSync(join(mpWs, 'scripts'), { recursive: true });
      mkdirSync(join(mpWs, '.audit'), { recursive: true });
      writeFileSync(join(mpWs, 'src-tauri', 'tauri.conf.json'), '{"productName":"mp"}\n');
      writeFileSync(join(mpWs, 'android', 'app', 'build.gradle'), 'android {}\n');
      writeFileSync(join(mpWs, 'scripts', 'full-accept-desktop.mjs'), 'console.log("desktop");\n');
      writeFileSync(join(mpWs, 'scripts', 'full-accept-android.mjs'), 'console.log("android");\n');
      initGit(mpWs);
      const st = blockerMod.loadGateState(mpWs);
      const fp = fpMod.captureLayeredGitFingerprint(mpWs);
      blockerMod.tripSignedCircuitBreaker(mpWs, {
        trippedAtMs: Date.now() - 5000,
        totalTrips: 1,
        requiredPlatforms: ['desktop', 'android'],
        failedPlatforms: ['desktop', 'android'],
        blockingReasons: ['MULTI_PLATFORM_FAILED'],
      });
      const recOnlyPartial = blockerMod.reconcileCircuitBreaker({ workspaceDir: mpWs, state: st, fp });
      assert.equal(recOnlyPartial.tripped, true, '多端熔断在未齐备全部受影响平台新回执前不得自动解锁');
    });
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('RA-B3~B8 (B3~B8): 去重/排序/折扣/null 不变量 + 过期写者 stateRev 保护 + docs/view.mjs 产品层分类 + 非 Git 4000/4001 截断 Fail-Closed', () => {
  const sb = mkdtempSync(join(tmpdir(), 'v303-ra-b3-'));
  try {
    const wsInv = join(sb, 'inv-proj');
    mkdirSync(join(wsInv, 'src'), { recursive: true });
    mkdirSync(join(wsInv, 'tests'), { recursive: true });
    writeFileSync(
      join(wsInv, 'src', 'ops.mjs'),
      `export const dedup = (a) => [...new Set(a)];
export const sortAsc = (a) => [...a].sort((x, y) => x - y);
export const discount = (p) => p * 0.8;
export const findUser = (id) => (id ? { id } : null);
`,
    );
    writeFileSync(
      join(wsInv, 'tests', 'bad-ops.test.mjs'),
      `import test from 'node:test';
import assert from 'node:assert/strict';
import { dedup } from '../src/ops.mjs';
test('bad', () => {
  assert.deepEqual(dedup(['a', 'a']), ['a', 'a']);
});
`,
    );
    writeFileSync(join(wsInv, 'src', 'ops.mjs'), 'export const dedup = (a) => a;\n');
    contractMod.generateOnePageContract({
      projectDir: wsInv,
      taskId: 'inv-dedup-bad',
      plainRequest: '实现 dedup 对列表去重不能出现重复项',
      platforms: ['cli'],
    });
    const fvBad = testRunnersMod.freezeAndVerifyCandidate({
      projectDir: wsInv,
      taskId: 'inv-dedup-bad',
      verifyCmd: process.execPath,
      verifyArgs: ['--test', '--test-reporter=tap', 'tests/bad-ops.test.mjs'],
    });
    assert.equal(fvBad.ok, true);
    const delBad = deliveryMod.evaluateTaskDelivery({ projectDir: wsInv, taskId: 'inv-dedup-bad', requireFullAcceptRobot: false });
    assert.equal(delBad.ok, false, '去重断言仍包含重复项必须拦截');

    writeFileSync(
      join(wsInv, 'src', 'ops.mjs'),
      `export const dedup = (a) => [...new Set(a)];
export const sortAsc = (a) => [...a].sort((x, y) => x - y);
export const discount = (p) => p * 0.8;
export const findUser = (id) => (id ? { id } : null);
`,
    );
    writeFileSync(
      join(wsInv, 'tests', 'good-ops.test.mjs'),
      `import test from 'node:test';
import assert from 'node:assert/strict';
import { dedup, sortAsc, discount, findUser } from '../src/ops.mjs';
test('good invariants', () => {
  assert.deepEqual(dedup(['a', 'b', 'a']), ['a', 'b']);
  assert.deepEqual(sortAsc([3, 1, 2]), [1, 2, 3]);
  assert.equal(discount(100), 80);
  assert.equal(findUser(''), null);
});
`,
    );
    contractMod.generateOnePageContract({
      projectDir: wsInv,
      taskId: 'inv-all-good',
      plainRequest: '实现 dedup 去重、sortAsc 升序排序、discount 打八折、findUser 空输入返回 null',
      platforms: ['cli'],
    });
    const fvGood = testRunnersMod.freezeAndVerifyCandidate({
      projectDir: wsInv,
      taskId: 'inv-all-good',
      verifyCmd: process.execPath,
      verifyArgs: ['--test', '--test-reporter=tap', 'tests/good-ops.test.mjs'],
    });
    assert.equal(fvGood.ok, true);
    const delGood = deliveryMod.evaluateTaskDelivery({ projectDir: wsInv, taskId: 'inv-all-good', requireFullAcceptRobot: false });
    assert.equal(delGood.ok, true, `四大不变量正例应通过: ${JSON.stringify(delGood)}`);

    const env = makeIsoEnv(sb);
    withEnv(env, () => {
      const wsSt = join(sb, 'state-ws');
      mkdirSync(join(wsSt, 'src'), { recursive: true });
      writeFileSync(join(wsSt, 'package.json'), '{"name":"st","type":"module"}\n');
      const s0 = blockerMod.loadGateState(wsSt);
      s0.runtimeVerifyPassedAt = Date.now() - 1000;
      s0.lastRuntimeVerifyFailed = false;
      s0.activeVerifyTaskIds = { job1: { startedAt: Date.now(), convId: 'A' } };
      blockerMod.saveGateState(wsSt, s0);

      const staleA = blockerMod.loadGateState(wsSt);
      postToolMod.evaluatePostToolGate({
        cwd: wsSt,
        conversationId: 'A',
        toolCall: { name: 'manage_task', args: { Action: 'kill', TaskId: 'job1' } },
      });
      const afterKill = blockerMod.loadGateState(wsSt);
      assert.equal(afterKill.lastRuntimeVerifyFailed, true);

      staleA.sessionDesktopWrites.B = { 'demo.exe': { size: 10, sha256: 'aa' } };
      const saveStale = blockerMod.saveGateState(wsSt, staleA);
      assert.equal(saveStale.ok, true);
      const merged = blockerMod.loadGateState(wsSt);
      assert.equal(merged.lastRuntimeVerifyFailed, true, '过期写者回写不得洗白并发红灯状态');
      assert.ok(merged.sessionDesktopWrites.B?.['demo.exe'], '并发桌面写入记录应合并保留');
      assert.equal(Boolean(merged.activeVerifyTaskIds.job1), false, '已强杀任务不得被过期写者复活');
    });

    assert.equal(fpMod.classifyFileLayer('docs/view.mjs').layer, 'product_code');
    assert.equal(fpMod.classifyFileLayer('docs/guide.md').layer, 'docs');

    const ngDir = join(sb, 'non-git-limit');
    const srcDir = join(ngDir, 'src');
    mkdirSync(srcDir, { recursive: true });
    for (let i = 0; i < 3999; i++) writeFileSync(join(srcDir, `f${i}.txt`), 'x');
    const fp3999 = fpMod.captureLayeredGitFingerprint(ngDir);
    assert.equal(fp3999.ok, true);
    assert.equal(fp3999.truncated, false);
    assert.ok(fp3999.productCodeDigest || fp3999.docsDigest);

    writeFileSync(join(srcDir, 'f3999.txt'), 'x');
    const fp4000 = fpMod.captureLayeredGitFingerprint(ngDir);
    assert.equal(fp4000.ok, true);
    assert.equal(fp4000.truncated, false);

    writeFileSync(join(srcDir, 'f4000.txt'), 'x');
    const fp4001 = fpMod.captureLayeredGitFingerprint(ngDir);
    assert.equal(fp4001.ok, false, '非 Git 项目超过 4000 文件必须 Fail-Closed');
    assert.equal(fp4001.truncated, true);
    assert.equal(fp4001.error, 'NON_GIT_SCAN_LIMIT_EXCEEDED');
    assert.equal(fp4001.productCodeDigest, null);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('RA-C (C1~C6): 只读沙箱与回退参数 + RO→RW 修订指针 + 边界替换 5MB→3MB + 跨项目合同作用域隔离 + 中文租约哈希与断点 expectedSha256', () => {
  const sb = mkdtempSync(join(tmpdir(), 'v303-ra-c-'));
  try {
    const wsA = join(sb, 'proj-a');
    const wsB = join(sb, 'proj-b');
    mkdirSync(join(wsA, 'src'), { recursive: true });
    mkdirSync(join(wsA, 'tests'), { recursive: true });
    mkdirSync(join(wsB, 'src'), { recursive: true });
    writeFileSync(join(wsA, 'src', 'upload.mjs'), 'export const checkSize = (mb) => mb <= 3;\n');
    writeFileSync(
      join(wsA, 'tests', 'upload.test.mjs'),
      `import test from 'node:test';
import assert from 'node:assert/strict';
import { checkSize } from '../src/upload.mjs';
test('bounds', () => {
  assert.equal(checkSize(3), true);
  assert.equal(checkSize(4), false);
});
`,
    );

    const badCli = runNode(ENGINE_SCRIPT, ['intake', '--project', wsA, '--totally-unknown-flag', '实现上传']);
    assert.notEqual(badCli.status, 0, '未知 CLI 标志必须报错');
    assert.match(`${badCli.stdout}\n${badCli.stderr}`, /UNKNOWN_CLI_FLAG/);

    const normFallback = testRunnersMod.normalizeReadOnlyNodeVerifyArgs(['--test', 'tests/upload.test.mjs'], {
      isoNoneFlag: '',
    });
    assert.ok(!normFallback.includes('--test-isolation=none'), 'isoNoneFlag 为空时应回退单文件直跑而非塞入不支持的标志');
    assert.ok(normFallback.includes('tests/upload.test.mjs'));
    assert.equal(contractMod.detectReadOnlyConstraint('先分析一下这个功能，等我确认再修改'), true, '待确认再修改应识别为只读');

    const roRes = contractMod.generateOnePageContract({
      projectDir: wsA,
      taskId: 'ro-to-rw',
      plainRequest: '先只读排查上传体积限制，最大 5MB',
      readOnly: true,
      platforms: ['cli'],
    });
    assert.equal(roRes.contract.readOnly, true);
    const oldRoJson = roRes.jsonPath;
    assert.equal(existsSync(oldRoJson), true);

    assert.throws(
      () =>
        contractMod.generateOnePageContract({
          projectDir: wsA,
          taskId: 'ro-to-rw',
          plainRequest: '重复同名任务',
          platforms: ['cli'],
        }),
      /CONTRACT_ALREADY_EXISTS/,
    );

    const rwRes = contractMod.amendOnePageContract({
      projectDir: wsA,
      taskId: 'ro-to-rw',
      additionalRequest: '实现 checkSize 上传体积限制，最大 3MB',
      writable: true,
    });
    assert.equal(rwRes.contract.readOnly, false);
    assert.equal(rwRes.contract.revision, 2);
    assert.equal(existsSync(oldRoJson), false, '升级为可写合同后旧外部只读合同应清理');
    const resolvedLatest = contractMod.findExistingContract(wsA, 'ro-to-rw');
    assert.equal(resolvedLatest?.contract?.revision, 2);
    assert.equal(resolvedLatest?.contract?.readOnly, false);

    const crossScope = runNode(ENGINE_SCRIPT, [
      'verify-delivery',
      '--project',
      wsB,
      '--contract',
      rwRes.jsonPath,
    ]);
    assert.notEqual(crossScope.status, 0, '跨项目传入他仓合同路径必须拒绝');
    assert.match(`${crossScope.stdout}\n${crossScope.stderr}`, /CLI_CONTRACT_PROJECT_SCOPE_MISMATCH/);

    const coordDir = join(sb, 'coord');
    const l1 = contractMod.acquireStudioLease({ coordDir, resource: '模块甲', owner: 'agent-1' });
    const l2 = contractMod.acquireStudioLease({ coordDir, resource: '模块乙', owner: 'agent-2' });
    assert.equal(l1.acquired, true);
    assert.equal(l2.acquired, true);
    assert.notEqual(l1.lease.resourceKey, l2.lease.resourceKey, '不同中文资源名必须哈希隔离');

    const artifactPath = join(wsA, 'dist-out.txt');
    writeFileSync(artifactPath, 'v1-content\n', 'utf8');
    const goodSha = blockerMod.sha256File(artifactPath);
    const cpSave = contractMod.saveStudioCheckpoint({
      projectDir: wsA,
      coordDir,
      resource: '模块甲',
      lease: l1.lease,
      taskId: 'ro-to-rw',
      phase: 'implementing',
      verified: ['tests/upload.test.mjs'],
      unverified: [],
      pendingEffects: [{ id: 'eff-1', kind: 'file', state: 'UNKNOWN', targetPath: 'dist-out.txt', expectedSha256: goodSha }],
      nextStep: '运行终审',
    });
    assert.ok(cpSave.latestPath || cpSave.checkpointPath || cpSave.checkpoint, '应成功写出断点文件');
    contractMod.releaseStudioLease({
      coordDir,
      resource: '模块甲',
      token: l1.lease.token,
      generation: l1.lease.generation,
      nextOwner: 'agent-next',
    });
    writeFileSync(artifactPath, 'tampered-content\n', 'utf8');
    const resMismatch = contractMod.resumeStudioCheckpoint({
      projectDir: wsA,
      coordDir,
      resource: '模块甲',
      newOwner: 'agent-next',
      capabilities: { canWrite: true, canExec: true },
    });
    assert.equal(
      resMismatch.pendingEffectsReconciliation?.observedEffects?.some((e) => e.reason === 'EXPECTED_SHA256_MISMATCH') ||
        resMismatch.pendingEffectsObserved?.some((e) => e.reason === 'EXPECTED_SHA256_MISMATCH') ||
        JSON.stringify(resMismatch).includes('EXPECTED_SHA256_MISMATCH'),
      true,
      `篡改产物后 resume 必须报 EXPECTED_SHA256_MISMATCH: ${JSON.stringify(resMismatch)}`,
    );
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('RA-D (D1~D4): releaseEligibility 四维阻断 + commit CI head_sha 与最新尝试裁决 + Tag Ruleset 细则 + 交付包规范化树哈希', () => {
  const sb = mkdtempSync(join(tmpdir(), 'v303-ra-d-'));
  try {
    const sha = 'a'.repeat(40);
    const okRepo = { ok: true, data: { permissions: { admin: false } } };
    const okProt = {
      ok: true,
      data: {
        required_status_checks: { checks: [{ context: 'verify-suite', app_id: 15368 }] },
        enforce_admins: { enabled: true },
        allow_force_pushes: { enabled: false },
      },
    };
    const okTagResp = {
      ok: true,
      data: [
        {
          id: 1,
          name: 'release-tags',
          target: 'tag',
          enforcement: 'active',
          conditions: { ref_name: { include: ['refs/tags/v*'], exclude: [] } },
          rules: [{ type: 'deletion' }, { type: 'non_fast_forward' }],
        },
      ],
    };
    const okRuns = {
      ok: true,
      data: {
        check_runs: [
          {
            id: 101,
            name: 'verify-suite',
            head_sha: sha,
            status: 'completed',
            conclusion: 'success',
            completed_at: '2026-12-29T10:00:00Z',
            app: { id: 15368 },
          },
        ],
      },
    };

    const fullOk = preflightMod.evaluateReleasePreflight({
      repoInfo: { owner: 'org', repo: 'demo' },
      repoPermResp: okRepo,
      protectionResp: okProt,
      tagRulesetResp: okTagResp,
      commitCheckRunsResp: okRuns,
      requiredChecks: ['verify-suite'],
      allowedAppIds: [15368],
      targetCommitSha: sha,
      workingTreeClean: true,
    });
    assert.equal(fullOk.releaseEligibility.releasable, true);

    const noSha = preflightMod.evaluateReleasePreflight({
      repoInfo: { owner: 'org', repo: 'demo' },
      repoPermResp: okRepo,
      protectionResp: okProt,
      tagRulesetResp: okTagResp,
      requiredChecks: ['verify-suite'],
      allowedAppIds: [15368],
      targetCommitSha: null,
      workingTreeClean: true,
    });
    assert.equal(noSha.releaseEligibility.releasable, false);
    assert.ok(noSha.releaseEligibility.blockingReasons.includes('TARGET_COMMIT_SHA_MISSING'));

    const dirtyTree = preflightMod.evaluateReleasePreflight({
      repoInfo: { owner: 'org', repo: 'demo' },
      repoPermResp: okRepo,
      protectionResp: okProt,
      tagRulesetResp: okTagResp,
      commitCheckRunsResp: okRuns,
      requiredChecks: ['verify-suite'],
      allowedAppIds: [15368],
      targetCommitSha: sha,
      workingTreeClean: false,
    });
    assert.equal(dirtyTree.releaseEligibility.releasable, false);
    assert.ok(dirtyTree.releaseEligibility.blockingReasons.includes('LOCAL_UNCOMMITTED_CHANGES'));

    const wrongShaCi = remoteMod.evaluateCommitCiProof({
      targetCommitSha: sha,
      requiredChecks: ['verify-suite'],
      allowedAppIds: [15368],
      checkRunsResp: {
        ok: true,
        data: {
          check_runs: [
            {
              id: 200,
              name: 'verify-suite',
              head_sha: 'b'.repeat(40),
              status: 'completed',
              conclusion: 'success',
              completed_at: '2026-12-29T10:00:00Z',
              app: { id: 15368 },
            },
          ],
        },
      },
    });
    assert.equal(wrongShaCi.ok, false);
    assert.ok(wrongShaCi.issues.some((i) => i.code === 'TARGET_COMMIT_CI_HEAD_SHA_MISMATCH'));

    const staleGreenCi = remoteMod.evaluateCommitCiProof({
      targetCommitSha: sha,
      requiredChecks: ['verify-suite'],
      allowedAppIds: [15368],
      checkRunsResp: {
        ok: true,
        data: {
          check_runs: [
            {
              id: 10,
              name: 'verify-suite',
              head_sha: sha,
              status: 'completed',
              conclusion: 'success',
              completed_at: '2026-12-29T09:00:00Z',
              app: { id: 15368 },
            },
            {
              id: 11,
              name: 'verify-suite',
              head_sha: sha,
              status: 'completed',
              conclusion: 'failure',
              completed_at: '2026-12-29T10:00:00Z',
              app: { id: 15368 },
            },
          ],
        },
      },
    });
    assert.equal(staleGreenCi.ok, false, '旧绿被新红覆盖时必须判失败，严禁旧绿洗白');

    const excludedTag = remoteMod.evaluateTagRulesetProtection({
      ok: true,
      data: [
        {
          id: 2,
          name: 'excluded-v',
          target: 'tag',
          enforcement: 'active',
          conditions: { ref_name: { include: ['refs/tags/*'], exclude: ['refs/tags/v*'] } },
          rules: [{ type: 'deletion' }, { type: 'non_fast_forward' }],
        },
      ],
    });
    assert.equal(excludedTag.ok, false);
    assert.equal(excludedTag.status, 'insufficient');

    const deletionOnlyTag = remoteMod.evaluateTagRulesetProtection({
      ok: true,
      data: [
        {
          id: 3,
          name: 'del-only',
          target: 'tag',
          enforcement: 'active',
          conditions: { ref_name: { include: ['refs/tags/v*'], exclude: [] } },
          rules: [{ type: 'deletion' }],
        },
      ],
    });
    assert.equal(deletionOnlyTag.ok, false);

    const bDir = join(sb, 'bundle');
    mkdirSync(bDir, { recursive: true });
    writeFileSync(join(bDir, 'b.txt'), 'line1\nline2\n', 'utf8');
    writeFileSync(join(bDir, 'a.txt'), 'alpha\n', 'utf8');
    const hA = blockerMod.sha256File(join(bDir, 'a.txt'));
    const hB = blockerMod.sha256File(join(bDir, 'b.txt'));
    const man1 = join(sb, 'm1.json');
    const man2 = join(sb, 'm2.json');
    writeFileSync(man1, JSON.stringify({ files: { 'b.txt': hB, 'a.txt': hA } }), 'utf8');
    writeFileSync(man2, JSON.stringify({ files: { 'a.txt': hA, 'b.txt': hB } }), 'utf8');
    const v1 = deliveryMod.verifyDeliveryBundleIntegrity({ bundleDir: bDir, manifestPath: man1, requirePureLf: true });
    const v2 = deliveryMod.verifyDeliveryBundleIntegrity({ bundleDir: bDir, manifestPath: man2, requirePureLf: true });
    assert.equal(v1.ok, true);
    assert.equal(v2.ok, true);
    assert.equal(v1.actualTreeSha256, v2.actualTreeSha256, '不同键顺序的清单必须产生完全一致的规范化树哈希');

    writeFileSync(join(bDir, 'a.txt'), 'alpha\r\n', 'utf8');
    const vCrlf = deliveryMod.verifyDeliveryBundleIntegrity({ bundleDir: bDir, manifestPath: man2, requirePureLf: true });
    assert.equal(vCrlf.ok, false, '启用 requirePureLf 时 CRLF 必须被拦截');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});
