import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  acquireStudioLease,
  backfillStudioLesson,
  collectProjectSourceHashes,
  evaluatePathExclusionPolicy,
  evaluateTaskDelivery,
  freezeAndVerifyCandidate,
  generateOnePageContract,
  inspectStudioCheckpoint,
  parseTestRunnerOutput,
  releaseStudioLease,
  resumeStudioCheckpoint,
  saveStudioCheckpoint,
  syncProjectRegressionGate,
  verifyDeliveryBundleIntegrity,
  verifyFrozenCandidateUnchanged,
} from '../skills/pstack-mode/scripts/studio-engine.mjs';

const THIS_DIR = resolve(fileURLToPath(new URL('.', import.meta.url)));
const CANDIDATE_CONFIG_DIR = resolve(THIS_DIR, '..', '..', '..');
const HOOK_SCRIPT = join(CANDIDATE_CONFIG_DIR, 'tools', 'studio-session-start-hook.mjs');
const BOOTSTRAP_SCRIPT = join(CANDIDATE_CONFIG_DIR, 'tools', 'studio-project-bootstrap.mjs');
const PYTEST_PYTHON = existsSync('D:\\mengren-desktop\\.venv\\Scripts\\python.exe')
  ? 'D:\\mengren-desktop\\.venv\\Scripts\\python.exe'
  : 'python';

function makeTempDir(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

function writeText(root, rel, content) {
  const full = join(root, rel);
  mkdirSync(resolve(full, '..'), { recursive: true });
  writeFileSync(full, content, 'utf8');
  return full;
}

function invokeSessionHook(workspaceDir) {
  const run = spawnSync(
    process.execPath,
    ['--permission', '--allow-fs-read=*', HOOK_SCRIPT],
    {
      input: JSON.stringify({ workspacePaths: [workspaceDir], conversationId: 'test-conv' }),
      encoding: 'utf8',
      windowsHide: true,
    },
  );
  assert.equal(run.status, 0, `hook exited ${run.status}: ${run.stderr}`);
  const parsed = JSON.parse((run.stdout || '{}').trim() || '{}');
  return parsed?.injectSteps?.[0]?.systemMessage?.systemMessage || '';
}

test('Fix 1: trusted path exclusion blocks private dirs, Junction bypass, and preserves normal source drift detection', () => {
  const base = makeTempDir('studio-fix1-');
  const proj = join(base, 'synthetic-proj');
  const outsideSecret = join(base, 'outside-secret');
  const junctionToPrivate = join(proj, 'src', 'link-to-private');
  const junctionToOutside = join(proj, 'src', 'link-outside');
  try {
    writeText(proj, 'mengren/private/key.txt', 'NON_SECRET_PLACEHOLDER_SHURUFA');
    writeText(proj, 'private-signing/cert.txt', 'NON_SECRET_PLACEHOLDER_KUAICHUAN');
    writeText(proj, 'secrets/api.txt', 'NON_SECRET_PLACEHOLDER_SECRET');
    writeText(proj, 'custom-vault/vault.txt', 'NON_SECRET_PLACEHOLDER_VAULT');
    writeText(proj, 'src/app.mjs', 'export const val = 1;\n');
    writeText(proj, 'src/sample.txt', 'NORMAL_DATA_V1\n');
    writeText(proj, 'test.mjs', "import test from 'node:test';import assert from 'node:assert/strict';import {val} from './src/app.mjs';test('val check',()=>assert.equal(val,2));\n");
    writeText(outsideSecret, 'external.txt', 'OUTSIDE_PLACEHOLDER');

    writeText(
      proj,
      '.agents/studio-project.json',
      JSON.stringify(
        {
          projectName: 'synthetic-proj',
          excludedSensitivePaths: [
            'mengren/private',
            'private-signing',
            'custom-vault',
            'src',
            'src/app.mjs',
            '*',
            '../outside-secret',
          ],
        },
        null,
        2,
      ),
    );

    symlinkSync(join(proj, 'mengren', 'private'), junctionToPrivate, 'junction');
    symlinkSync(outsideSecret, junctionToOutside, 'junction');

    const policy = evaluatePathExclusionPolicy(proj);
    assert.ok(policy.acceptedProjectExclusions.includes('custom-vault'));
    assert.ok(policy.rejectedProjectExclusions.some((r) => r.raw === 'src'));
    assert.ok(policy.rejectedProjectExclusions.some((r) => r.raw === 'src/app.mjs'));
    assert.ok(policy.rejectedProjectExclusions.some((r) => r.raw === '*'));
    assert.ok(policy.rejectedProjectExclusions.some((r) => r.raw === '../outside-secret'));

    const hashes = collectProjectSourceHashes(proj);
    const keys = Object.keys(hashes);
    assert.ok(keys.includes('src/app.mjs'), 'normal business source must remain hashed');
    assert.ok(keys.includes('src/sample.txt'), 'normal regular file must remain hashed');
    assert.ok(!keys.some((k) => k.includes('mengren/private')), 'mengren/private must be excluded');
    assert.ok(!keys.some((k) => k.includes('private-signing')), 'private-signing must be excluded');
    assert.ok(!keys.some((k) => k.includes('secrets/')), 'secrets must be excluded');
    assert.ok(!keys.some((k) => k.includes('custom-vault/')), 'trusted custom-vault must be excluded');
    assert.ok(!keys.some((k) => k.includes('link-to-private')), 'Junction to private must not be followed');
    assert.ok(!keys.some((k) => k.includes('link-outside')), 'Junction outside root must not be followed');

    const first = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'fix1-check',
      verifyCmd: process.execPath,
      verifyArgs: ['--test', '--test-reporter=tap', 'test.mjs'],
    });
    assert.equal(first.ok, false);
    assert.equal(first.code, 'VERIFY_FAILED');
    const ffDoc = JSON.parse(readFileSync(first.firstFailurePreservedAt, 'utf8'));
    const snapKeys = Object.keys(ffDoc.sourceSnapshot || {});
    assert.ok(snapKeys.includes('src/app.mjs'));
    assert.ok(snapKeys.includes('src/sample.txt'));
    assert.ok(!snapKeys.some((k) => /mengren\/private|private-signing|secrets\/|custom-vault|link-to-private|link-outside/.test(k)));

    const coord = join(base, 'coord');
    const lease = acquireStudioLease({ coordDir: coord, resource: 'fix1', owner: 'w1' }).lease;
    const cp = saveStudioCheckpoint({
      projectDir: proj,
      coordDir: coord,
      resource: 'fix1',
      lease,
      taskId: 'fix1-check',
      phase: 'in_progress',
      nextStep: 'fix app',
    });
    const cpKeys = Object.keys(cp.record.fileHashes || {});
    assert.ok(!cpKeys.some((k) => /mengren\/private|private-signing|secrets\/|custom-vault|link-to-private|link-outside/.test(k)));

    writeText(proj, 'src/sample.txt', 'NORMAL_DATA_V2\n');
    const drift = verifyFrozenCandidateUnchanged(proj);
    assert.equal(drift.ok, false);
    assert.ok(drift.modified.includes('src/sample.txt'));

    const bundleManifest = join(base, 'bundle-manifest.json');
    writeFileSync(bundleManifest, JSON.stringify({ files: { 'src/app.mjs': hashes['src/app.mjs'] } }), 'utf8');
    const bundleCheck = verifyDeliveryBundleIntegrity({ bundleDir: proj, manifestPath: bundleManifest });
    assert.equal(bundleCheck.ok, false);
    assert.ok(bundleCheck.forbiddenFound.some((p) => p.includes('private-signing') || p.includes('mengren/private')));
    assert.ok(bundleCheck.symlinksFound.some((p) => p.includes('link-to-private')));
  } finally {
    try { rmSync(junctionToPrivate, { force: true }); } catch {}
    try { rmSync(junctionToOutside, { force: true }); } catch {}
    rmSync(base, { recursive: true, force: true });
  }
});

test('Fix 2: unified latest.json checkpoint contract handles in_progress, completed, corrupt, redaction, fencing, and effect reconciliation', () => {
  const base = makeTempDir('studio-fix2-');
  const proj = join(base, 'cp-proj');
  const coord = join(base, 'coord');
  try {
    writeText(proj, 'package.json', JSON.stringify({ name: 'cp-proj', scripts: { test: 'node --test' } }));
    writeText(proj, 'src/a.mjs', 'export const x = 1;\n');

    const initRun = spawnSync(process.execPath, [BOOTSTRAP_SCRIPT, '--init', proj], { encoding: 'utf8', windowsHide: true });
    assert.equal(initRun.status, 0, initRun.stderr);
    const verifyRun = spawnSync(process.execPath, [BOOTSTRAP_SCRIPT, '--verify', proj], { encoding: 'utf8', windowsHide: true });
    assert.equal(verifyRun.status, 0, verifyRun.stderr);

    const govText = readFileSync(join(proj, '.agents', 'rules', 'studio-governance.md'), 'utf8');
    assert.ok(govText.includes('.audit/checkpoints/latest.json'));
    assert.ok(!govText.includes('.audit/checkpoint-*.json'));

    const msgNone = invokeSessionHook(proj);
    assert.ok(msgNone.includes('[Studio Context Loaded]'));
    assert.ok(msgNone.includes('检查点: 无'));

    const l1 = acquireStudioLease({ coordDir: coord, resource: 'cp-res', owner: 'win-1', now: 1000 });
    assert.equal(l1.acquired, true);
    const extTarget = join(proj, 'out.txt');
    const cp1 = saveStudioCheckpoint({
      projectDir: proj,
      coordDir: coord,
      resource: 'cp-res',
      lease: l1.lease,
      taskId: 'job-cp-1',
      phase: 'in_progress',
      verified: ['step-a'],
      unverified: ['step-b'],
      pendingEffects: [{ id: 'eff-1', state: 'UNKNOWN', targetPath: extTarget, expectedContent: 'DONE_MARKER', expectedTaskMarker: 'job-cp-1', token: 'SUPER_SECRET_EFF_TOKEN' }],
      nextStep: 'verify export api_key=SECRET_KEY_123 Bearer JWT_ABC_999',
      now: 1100,
    });
    const latestRaw = readFileSync(cp1.latestPath, 'utf8');
    assert.ok(!latestRaw.includes('SECRET_KEY_123'));
    assert.ok(!latestRaw.includes('JWT_ABC_999'));
    assert.ok(!latestRaw.includes('SUPER_SECRET_EFF_TOKEN'));
    assert.ok(!latestRaw.includes(l1.lease.token));
    assert.deepEqual(cp1.record.inheritedPermissions, { liveFunds: false, productionRelease: false });

    const msgInProgress = invokeSessionHook(proj);
    assert.ok(msgInProgress.includes('未完结断点'));
    assert.ok(msgInProgress.includes('job-cp-1'));
    assert.ok(msgInProgress.includes('verify export'));
    assert.ok(!msgInProgress.includes('SECRET_KEY_123'));
    assert.ok(!msgInProgress.includes('JWT_ABC_999'));

    const busyAttempt = resumeStudioCheckpoint({
      projectDir: proj,
      coordDir: coord,
      resource: 'cp-res',
      newOwner: 'win-2',
      capabilities: { canWrite: true, canExec: true },
      now: 1200,
    });
    assert.equal(busyAttempt.ok, false);
    assert.equal(busyAttempt.code, 'LIVE_LEASE_PROTECTED');
    assert.equal(busyAttempt.holder.token, '***REDACTED***');

    writeFileSync(extTarget, 'DONE_MARKER job-cp-1', 'utf8');
    releaseStudioLease({ coordDir: coord, resource: 'cp-res', token: l1.lease.token, generation: l1.lease.generation, nextOwner: 'win-2', now: 1300 });
    const takeover = resumeStudioCheckpoint({
      projectDir: proj,
      coordDir: coord,
      resource: 'cp-res',
      newOwner: 'win-2',
      capabilities: { canWrite: true, canExec: true },
      now: 1400,
    });
    assert.equal(takeover.ok, true);
    assert.equal(takeover.mode, 'active_takeover');
    assert.equal(takeover.reconciledEffects.length, 1);
    assert.equal(takeover.reconciledEffects[0].reconciledState, 'ALREADY_COMPLETED_DO_NOT_REPEAT');
    assert.deepEqual(takeover.inheritedPermissions, { liveFunds: false, productionRelease: false });

    assert.throws(
      () => saveStudioCheckpoint({ projectDir: proj, coordDir: coord, resource: 'cp-res', lease: l1.lease, taskId: 'job-cp-1', phase: 'in_progress', nextStep: 'stale', now: 1500 }),
      /FENCING_TOKEN_SUPERSEDED/,
    );

    saveStudioCheckpoint({
      projectDir: proj,
      coordDir: coord,
      resource: 'cp-res',
      lease: takeover.newLease,
      taskId: 'job-cp-1',
      phase: 'completed',
      verified: ['step-a', 'step-b'],
      unverified: [],
      pendingEffects: [],
      nextStep: '已完成',
      now: 1600,
    });
    const msgDone = invokeSessionHook(proj);
    assert.ok(msgDone.includes('已完结（无需续跑）'));
    assert.ok(!msgDone.includes('未完结断点'));
    const resumeDone = resumeStudioCheckpoint({
      projectDir: proj,
      coordDir: coord,
      resource: 'cp-res',
      newOwner: 'win-3',
      capabilities: { canWrite: true, canExec: true },
      now: 1700,
    });
    assert.equal(resumeDone.ok, true);
    assert.equal(resumeDone.mode, 'already_completed');
    assert.equal(resumeDone.alreadyCompleted, true);
    assert.equal(resumeDone.nextStep, null);

    writeFileSync(cp1.latestPath, '{broken json', 'utf8');
    const inspectCorrupt = inspectStudioCheckpoint(proj);
    assert.equal(inspectCorrupt.state, 'corrupt');
    const msgCorrupt = invokeSessionHook(proj);
    assert.ok(msgCorrupt.includes('[Checkpoint Corrupt]'));
    assert.ok(!msgCorrupt.includes('检查点: 无'));
    assert.throws(
      () => resumeStudioCheckpoint({ projectDir: proj, coordDir: coord, resource: 'cp-res', newOwner: 'win-3', now: 1800 }),
      /CHECKPOINT_CORRUPT/,
    );

    const linkedProj = join(base, 'linked-cp-proj');
    const linkedPriv = join(linkedProj, 'private-signing');
    const linkedCpDir = join(linkedProj, '.audit', 'checkpoints');
    writeText(linkedProj, '.agents/studio-project.json', JSON.stringify({ projectName: 'linked-cp-proj', techStack: ['Node'], verifySkill: { skillMdRel: '.agents/skills/verify-x/SKILL.md' } }));
    writeText(linkedProj, 'private-signing/latest.json', JSON.stringify({ taskId: 'dummy-private-task', phase: 'in_progress', nextStep: 'should never read', generation: 1 }));
    mkdirSync(join(linkedProj, '.audit'), { recursive: true });
    symlinkSync(linkedPriv, linkedCpDir, 'junction');
    try {
      const hookLinkedMsg = invokeSessionHook(linkedProj);
      assert.ok(hookLinkedMsg.includes('[Checkpoint Corrupt]'));
      assert.ok(!hookLinkedMsg.includes('dummy-private-task'));
      const inspectLinked = inspectStudioCheckpoint(linkedProj);
      assert.equal(inspectLinked.code, 'CHECKPOINT_PATH_BLOCKED');
      assert.equal(inspectLinked.taskId, undefined);
      const lLink = acquireStudioLease({ coordDir: coord, resource: 'linked-res', owner: 'win-link', now: 1900 });
      assert.throws(
        () => saveStudioCheckpoint({ projectDir: linkedProj, coordDir: coord, resource: 'linked-res', lease: lLink.lease, taskId: 't-link', phase: 'in_progress', nextStep: 'blocked', now: 1910 }),
        /CHECKPOINT_PATH_BLOCKED/,
      );
      assert.equal(existsSync(join(linkedPriv, 'history.jsonl')), false);
    } finally {
      try { rmSync(linkedCpDir, { force: true }); } catch {}
    }
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test('Fix 3a: Cargo real pass/fail/skip/empty/syntax-check plus full fix-lesson-regression relapse interception', () => {
  const base = makeTempDir('studio-fix3-cargo-');
  const proj = join(base, 'rust-app');
  const cargoTargetDir = join(base, 'cargo-target');
  const prevTarget = process.env.CARGO_TARGET_DIR;
  process.env.CARGO_TARGET_DIR = cargoTargetDir;
  try {
    writeText(proj, 'Cargo.toml', '[package]\nname = "demo_calc"\nversion = "0.1.0"\nedition = "2021"\n');
    writeText(proj, 'src/lib.rs', 'pub fn add_fee(n: i32) -> i32 { n }\n');
    writeText(proj, 'tests/calc_test.rs', 'use demo_calc::add_fee;\n#[test]\nfn fee_adds_ten() { assert_eq!(add_fee(5), 15); }\n');

    generateOnePageContract({
      projectDir: proj,
      taskId: 'cargo-fix-1',
      plainRequest: '修复 add_fee 计算遗漏手续费 10 的问题',
      platforms: ['windows-desktop'],
    });

    const syntaxOnly = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'cargo-fix-1',
      verifyCmd: 'cargo',
      verifyArgs: ['check', '--offline'],
    });
    assert.equal(syntaxOnly.ok, false);
    assert.equal(syntaxOnly.code, 'VERIFY_SYNTAX_ONLY_NOT_ACCEPTED');

    const firstFail = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'cargo-fix-1',
      verifyCmd: 'cargo',
      verifyArgs: ['test', '--offline'],
    });
    assert.equal(firstFail.ok, false);
    assert.equal(firstFail.code, 'VERIFY_FAILED');
    assert.ok(firstFail.firstFailurePreservedAt);

    writeText(proj, 'tests/calc_test.rs', 'use demo_calc::add_fee;\n#[test]\n#[ignore]\nfn fee_adds_ten() { assert_eq!(add_fee(5), 15); }\n');
    const skipAttempt = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'cargo-skip-check',
      verifyCmd: 'cargo',
      verifyArgs: ['test', '--offline'],
    });
    assert.equal(skipAttempt.ok, false);
    assert.equal(skipAttempt.code, 'VERIFY_SKIPPED_OR_TODO_REJECTED');

    writeText(proj, 'tests/calc_test.rs', 'use demo_calc::add_fee;\n#[allow(dead_code)]\nfn helper() -> i32 { add_fee(1) }\n');
    const emptyAttempt = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'cargo-empty-check',
      verifyCmd: 'cargo',
      verifyArgs: ['test', '--offline'],
    });
    assert.equal(emptyAttempt.ok, false);
    assert.equal(emptyAttempt.code, 'VERIFY_ZERO_REAL_PASSED_TESTS');

    writeText(proj, 'src/lib.rs', 'pub fn add_fee(n: i32) -> i32 { n + 10 }\n');
    writeText(proj, 'tests/calc_test.rs', 'use demo_calc::add_fee;\n#[test]\nfn fee_adds_ten() { assert_eq!(add_fee(5), 15); }\n');

    const synced = syncProjectRegressionGate({
      projectDir: proj,
      defectId: 'DEF-CARGO-1',
      symptom: 'add_fee 漏加 10',
      regressionTestRelPath: 'tests/calc_test.rs',
      verifyCmd: 'cargo',
      verifyArgs: ['test', '--offline', '--test', 'calc_test'],
    });
    assert.equal(synced.ok, true);

    const passRes = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'cargo-fix-1',
      verifyCmd: 'cargo',
      verifyArgs: ['test', '--offline'],
    });
    assert.equal(passRes.ok, true, JSON.stringify(passRes));
    assert.equal(passRes.testSummary.runnerKind, 'cargo');
    assert.equal(passRes.testSummary.realPassedCount, 1);
    assert.ok(passRes.testSummary.passedCases.includes('fee_adds_ten'));

    const lesson = backfillStudioLesson({
      projectDir: proj,
      taskId: 'cargo-fix-1',
      defectId: 'DEF-CARGO-1',
      symptom: 'add_fee 漏加 10',
      rootCause: '直接返回了原始参数 n',
      regressionTestRelPath: 'tests/calc_test.rs',
      firstFailureEvidenceRelPath: '.audit/first-failure-cargo-fix-1.json',
      fixPassEvidenceRelPath: '.audit/verify-pass-cargo-fix-1.json',
      regressionVerifyCmd: 'cargo',
      regressionVerifyArgs: ['test', '--offline', '--test', 'calc_test'],
    });
    assert.equal(lesson.ok, true);
    assert.equal(lesson.item.counterfactualReintroduction.verified, true);

    const delivery = evaluateTaskDelivery({ projectDir: proj, taskId: 'cargo-fix-1' });
    assert.equal(delivery.ok, true, JSON.stringify(delivery));

    generateOnePageContract({
      projectDir: proj,
      taskId: 'cargo-relapse-2',
      plainRequest: '新增辅助函数并确保旧缺陷不复发',
      platforms: ['windows-desktop'],
    });
    writeText(proj, 'src/lib.rs', 'pub fn add_fee(n: i32) -> i32 { n }\npub fn double(n: i32) -> i32 { n * 2 }\n');
    writeText(proj, 'tests/other_test.rs', 'use demo_calc::double;\n#[test]\nfn double_ok() { assert_eq!(double(3), 6); }\n');
    const relapseBlocked = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'cargo-relapse-2',
      verifyCmd: 'cargo',
      verifyArgs: ['test', '--offline', '--test', 'other_test'],
    });
    assert.equal(relapseBlocked.ok, false);
    assert.equal(relapseBlocked.code, 'MANDATORY_REGRESSION_FAILED');
  } finally {
    if (prevTarget === undefined) delete process.env.CARGO_TARGET_DIR;
    else process.env.CARGO_TARGET_DIR = prevTarget;
    rmSync(base, { recursive: true, force: true });
  }
});

test('Fix 3b: Python pytest and unittest handle pass/fail/all-skip/empty/py_compile/read-text plus full lesson & relapse gate', () => {
  const base = makeTempDir('studio-fix3-py-');
  const proj = join(base, 'py-app');
  try {
    writeText(proj, 'calc.py', 'def clean_price(v):\n    return v\n');
    writeText(
      proj,
      'tests/test_calc.py',
      'import unittest\nfrom calc import clean_price\nclass TestCalc(unittest.TestCase):\n    def test_strip_tax(self):\n        self.assertEqual(clean_price(100), 90)\n',
    );

    generateOnePageContract({
      projectDir: proj,
      taskId: 'py-fix-1',
      plainRequest: '修复 clean_price 未扣除 10% 税额的问题',
      platforms: ['windows-desktop'],
    });

    const pyCompile = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'py-fix-1',
      verifyCmd: 'python',
      verifyArgs: ['-B', '-m', 'py_compile', 'calc.py'],
    });
    assert.equal(pyCompile.ok, false);
    assert.equal(pyCompile.code, 'VERIFY_SYNTAX_ONLY_NOT_ACCEPTED');

    const readTextOnly = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'py-fix-1',
      verifyCmd: 'powershell.exe',
      verifyArgs: ['-NoProfile', '-Command', 'Get-Content calc.py'],
    });
    assert.equal(readTextOnly.ok, false);
    assert.equal(readTextOnly.code, 'VERIFY_SYNTAX_ONLY_NOT_ACCEPTED');

    const firstFail = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'py-fix-1',
      verifyCmd: 'python',
      verifyArgs: ['-B', '-m', 'unittest', '-v', 'tests/test_calc.py'],
    });
    assert.equal(firstFail.ok, false);
    assert.equal(firstFail.code, 'VERIFY_FAILED');

    const skipProj = join(base, 'py-skip');
    writeText(
      skipProj,
      'tests/test_skip.py',
      "import unittest\nclass T(unittest.TestCase):\n    @unittest.skip('skip')\n    def test_s(self):\n        self.fail()\n",
    );
    const utSkip = freezeAndVerifyCandidate({
      projectDir: skipProj,
      taskId: 'ut-skip',
      verifyCmd: 'python',
      verifyArgs: ['-B', '-m', 'unittest', 'discover', '-s', 'tests'],
    });
    assert.equal(utSkip.ok, false);
    assert.equal(utSkip.code, 'VERIFY_SKIPPED_OR_TODO_REJECTED');

    const ptSkip = freezeAndVerifyCandidate({
      projectDir: skipProj,
      taskId: 'pt-skip',
      verifyCmd: PYTEST_PYTHON,
      verifyArgs: ['-B', '-m', 'pytest', '-p', 'no:cacheprovider', '-q'],
    });
    assert.equal(ptSkip.ok, false);
    assert.equal(ptSkip.code, 'VERIFY_SKIPPED_OR_TODO_REJECTED');

    const emptyProj = join(base, 'py-empty');
    writeText(emptyProj, 'tests/test_empty.py', 'import unittest\n');
    const ptEmpty = freezeAndVerifyCandidate({
      projectDir: emptyProj,
      taskId: 'pt-empty',
      verifyCmd: PYTEST_PYTHON,
      verifyArgs: ['-B', '-m', 'pytest', '-p', 'no:cacheprovider', '-q'],
    });
    assert.equal(ptEmpty.ok, false);

    writeText(proj, 'calc.py', 'def clean_price(v):\n    return int(v * 0.9)\n');
    const synced = syncProjectRegressionGate({
      projectDir: proj,
      defectId: 'DEF-PY-1',
      symptom: 'clean_price 未扣税',
      regressionTestRelPath: 'tests/test_calc.py',
      verifyCmd: PYTEST_PYTHON,
      verifyArgs: ['-B', '-m', 'pytest', '-p', 'no:cacheprovider', '-v', 'tests/test_calc.py'],
    });
    assert.equal(synced.ok, true);

    const utPass = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'py-fix-1',
      verifyCmd: 'python',
      verifyArgs: ['-B', '-m', 'unittest', '-v', 'tests/test_calc.py'],
    });
    assert.equal(utPass.ok, true, JSON.stringify(utPass));
    assert.equal(utPass.testSummary.runnerKind, 'unittest');
    assert.equal(utPass.testSummary.realPassedCount, 1);
    assert.ok(utPass.testSummary.passedCases.some((c) => c.includes('test_strip_tax')));

    const lesson = backfillStudioLesson({
      projectDir: proj,
      taskId: 'py-fix-1',
      defectId: 'DEF-PY-1',
      symptom: 'clean_price 未扣税',
      rootCause: '未乘 0.9 税后系数',
      regressionTestRelPath: 'tests/test_calc.py',
      firstFailureEvidenceRelPath: '.audit/first-failure-py-fix-1.json',
      fixPassEvidenceRelPath: '.audit/verify-pass-py-fix-1.json',
      regressionVerifyCmd: PYTEST_PYTHON,
      regressionVerifyArgs: ['-B', '-m', 'pytest', '-p', 'no:cacheprovider', '-v', 'tests/test_calc.py'],
    });
    assert.equal(lesson.ok, true);
    assert.equal(lesson.item.counterfactualReintroduction.verified, true);

    const pyDelivery = evaluateTaskDelivery({ projectDir: proj, taskId: 'py-fix-1' });
    assert.equal(pyDelivery.ok, true, JSON.stringify(pyDelivery));

    const ptPass = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'py-pytest-single',
      verifyCmd: PYTEST_PYTHON,
      verifyArgs: ['-B', '-m', 'pytest', '-p', 'no:cacheprovider', '-v', 'tests/test_calc.py'],
    });
    assert.equal(ptPass.ok, true, JSON.stringify(ptPass));
    assert.equal(ptPass.testSummary.runnerKind, 'pytest');
    assert.equal(ptPass.testSummary.realPassedCount, 1);
    assert.ok(ptPass.testSummary.passedCases.some((c) => c.includes('test_strip_tax')));

    generateOnePageContract({
      projectDir: proj,
      taskId: 'py-relapse-2',
      plainRequest: '新增折扣函数并确保旧缺陷不复发',
      platforms: ['windows-desktop'],
    });
    writeText(proj, 'calc.py', 'def clean_price(v):\n    return v\ndef half(v):\n    return v // 2\n');
    writeText(
      proj,
      'tests/test_other.py',
      'import unittest\nfrom calc import half\nclass TestOther(unittest.TestCase):\n    def test_half(self):\n        self.assertEqual(half(10), 5)\n',
    );
    const relapseBlocked = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'py-relapse-2',
      verifyCmd: PYTEST_PYTHON,
      verifyArgs: ['-B', '-m', 'pytest', '-p', 'no:cacheprovider', '-v', 'tests/test_other.py'],
    });
    assert.equal(relapseBlocked.ok, false);
    assert.equal(relapseBlocked.code, 'MANDATORY_REGRESSION_FAILED');
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test('Fix 3c: Flutter output parser handles real +2 pass, fail, skip, empty, JSON reporter, and flutter analyze rejection', () => {
  const realSnippet = [
    '00:00 +0: loading L:/app/test/app_version_test.dart',
    '00:00 +0: Windows package exposes Chinese executable and matching firewall path',
    '00:00 +1: displayed versions match pubspec and Windows title',
    '00:00 +2: All tests passed!',
  ].join('\n');
  const passParsed = parseTestRunnerOutput({
    cmd: 'powershell.exe',
    args: ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', '.\\scripts\\flutter.ps1', 'test', 'test/app_version_test.dart'],
    stdout: realSnippet,
    exitCode: 0,
  });
  assert.equal(passParsed.runnerKind, 'flutter');
  assert.equal(passParsed.isTestRunner, true);
  assert.equal(passParsed.realPassedCount, 2);
  assert.equal(passParsed.skipCount, 0);
  assert.equal(passParsed.failCount, 0);
  assert.deepEqual(passParsed.passedCases, [
    'Windows package exposes Chinese executable and matching firewall path',
    'displayed versions match pubspec and Windows title',
  ]);

  const skipParsed = parseTestRunnerOutput({
    cmd: 'flutter',
    args: ['test', 'test/a_test.dart'],
    stdout: '00:00 +0 ~1: skipped version check (skipped)\n00:00 +0 ~1: All tests passed!\n',
    exitCode: 0,
  });
  assert.equal(skipParsed.realPassedCount, 0);
  assert.equal(skipParsed.skipCount, 1);
  assert.deepEqual(skipParsed.skippedCases, ['skipped version check']);

  const failParsed = parseTestRunnerOutput({
    cmd: 'flutter',
    args: ['test', 'test/a_test.dart'],
    stdout: '00:00 +0: version check\n00:00 +0 -1: version check [E]\n00:00 +0 -1: Some tests failed.\n',
    exitCode: 1,
  });
  assert.equal(failParsed.realPassedCount, 0);
  assert.equal(failParsed.failCount, 1);
  assert.deepEqual(failParsed.failedCases, ['version check']);

  const emptyParsed = parseTestRunnerOutput({
    cmd: 'flutter',
    args: ['test', 'test/empty_test.dart'],
    stdout: '00:00 +0: No tests ran.\n',
    exitCode: 0,
  });
  assert.equal(emptyParsed.realPassedCount, 0);

  const analyzeParsed = parseTestRunnerOutput({
    cmd: 'powershell.exe',
    args: ['-File', '.\\scripts\\flutter.ps1', 'analyze'],
    stdout: 'No issues found!\n',
    exitCode: 0,
  });
  assert.equal(analyzeParsed.isSyntaxOnly, true);
  assert.equal(analyzeParsed.isTestRunner, false);

  const jsonParsed = parseTestRunnerOutput({
    cmd: 'flutter',
    args: ['test', '--reporter', 'json', 'test/a_test.dart'],
    stdout: [
      JSON.stringify({ type: 'testStart', test: { id: 1, name: 'loading test/a_test.dart' } }),
      JSON.stringify({ type: 'testStart', test: { id: 2, name: 'version check passes' } }),
      JSON.stringify({ type: 'testDone', testID: 2, result: 'success', skipped: false, hidden: false }),
      JSON.stringify({ type: 'testStart', test: { id: 3, name: 'skipped case' } }),
      JSON.stringify({ type: 'testDone', testID: 3, result: 'success', skipped: true, hidden: false }),
    ].join('\n'),
    exitCode: 0,
  });
  assert.equal(jsonParsed.realPassedCount, 1);
  assert.equal(jsonParsed.skipCount, 1);
  assert.deepEqual(jsonParsed.passedCases, ['version check passes']);
  assert.deepEqual(jsonParsed.skippedCases, ['skipped case']);

  const base = makeTempDir('studio-fix3-flutter-');
  const proj = join(base, 'fl-synthetic');
  try {
    writeText(proj, 'private-signing/dummy.jks', 'NON_SECRET_PLACEHOLDER');
    writeText(proj, 'app/pubspec.yaml', 'name: fl_synthetic\nversion: 1.0.0\n');
    writeText(proj, 'app/lib/version.dart', 'const appVersion = "0.9.0";\n');
    writeText(proj, 'app/test/app_version_test.dart', "import '../lib/version.dart';\nvoid main() {\n  test('displayed version matches pubspec', () {\n    expect(appVersion, equals('1.0.0'));\n  });\n}\n");
    writeText(
      proj,
      'scripts/flutter.ps1',
      [
        'param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Args)',
        'if ($Args -contains "analyze") { Write-Output "No issues found!"; exit 0 }',
        '$target = $Args[-1]',
        '$verFile = Join-Path $PSScriptRoot "..\\app\\lib\\version.dart"',
        '$testFile = Join-Path $PSScriptRoot ("..\\app\\" + $target)',
        '$vText = Get-Content -Raw -LiteralPath $verFile',
        '$tText = Get-Content -Raw -LiteralPath $testFile',
        'Write-Output "00:00 +0: loading $target"',
        'if ($tText -match "skip:\\s*true") { Write-Output "00:00 +0 ~1: displayed version matches pubspec (skipped)"; Write-Output "00:00 +0 ~1: All tests passed!"; exit 0 }',
        'if ($tText -match "EMPTY_SUITE") { Write-Output "00:00 +0: No tests ran."; exit 0 }',
        'Write-Output "00:00 +0: displayed version matches pubspec"',
        'if ($vText -match "1\\.0\\.0") { Write-Output "00:00 +1: All tests passed!"; exit 0 }',
        'Write-Output "00:00 +0 -1: displayed version matches pubspec [E]"',
        'Write-Output "00:00 +0 -1: Some tests failed."',
        'exit 1',
      ].join('\n') + '\n',
    );
    const flArgs = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', '.\\scripts\\flutter.ps1', 'test', 'test/app_version_test.dart'];

    generateOnePageContract({
      projectDir: proj,
      taskId: 'fl-fix-1',
      plainRequest: '修复 appVersion 与 pubspec 版本不一致的问题',
      platforms: ['windows-desktop'],
    });

    const flAnalyze = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'fl-fix-1',
      verifyCmd: 'powershell.exe',
      verifyArgs: ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', '.\\scripts\\flutter.ps1', 'analyze'],
    });
    assert.equal(flAnalyze.ok, false);
    assert.equal(flAnalyze.code, 'VERIFY_SYNTAX_ONLY_NOT_ACCEPTED');

    const flFirstFail = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'fl-fix-1',
      verifyCmd: 'powershell.exe',
      verifyArgs: flArgs,
    });
    assert.equal(flFirstFail.ok, false);
    assert.equal(flFirstFail.code, 'VERIFY_FAILED');
    const flFfDoc = JSON.parse(readFileSync(flFirstFail.firstFailurePreservedAt, 'utf8'));
    assert.ok(!Object.keys(flFfDoc.sourceSnapshot || {}).some((k) => k.includes('private-signing')));

    writeText(proj, 'app/lib/version.dart', 'const appVersion = "1.0.0";\n');
    const flSynced = syncProjectRegressionGate({
      projectDir: proj,
      defectId: 'DEF-FL-1',
      symptom: 'version.dart 未对齐 pubspec',
      regressionTestRelPath: 'app/test/app_version_test.dart',
      verifyCmd: 'powershell.exe',
      verifyArgs: flArgs,
    });
    assert.equal(flSynced.ok, true);

    const flPass = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'fl-fix-1',
      verifyCmd: 'powershell.exe',
      verifyArgs: flArgs,
    });
    assert.equal(flPass.ok, true, JSON.stringify(flPass));
    assert.equal(flPass.testSummary.runnerKind, 'flutter');
    assert.equal(flPass.testSummary.realPassedCount, 1);

    const flLesson = backfillStudioLesson({
      projectDir: proj,
      taskId: 'fl-fix-1',
      defectId: 'DEF-FL-1',
      symptom: 'version.dart 未对齐 pubspec',
      rootCause: '硬编码了旧版本 0.9.0',
      regressionTestRelPath: 'app/test/app_version_test.dart',
      firstFailureEvidenceRelPath: '.audit/first-failure-fl-fix-1.json',
      fixPassEvidenceRelPath: '.audit/verify-pass-fl-fix-1.json',
      regressionVerifyCmd: 'powershell.exe',
      regressionVerifyArgs: flArgs,
    });
    assert.equal(flLesson.ok, true);
    assert.equal(flLesson.item.counterfactualReintroduction.verified, true);

    const flDeliv = evaluateTaskDelivery({ projectDir: proj, taskId: 'fl-fix-1' });
    assert.equal(flDeliv.ok, true, JSON.stringify(flDeliv));

    generateOnePageContract({
      projectDir: proj,
      taskId: 'fl-relapse-2',
      plainRequest: '新增次级测试并确保旧版本缺陷不复发',
      platforms: ['windows-desktop'],
    });
    writeText(proj, 'app/lib/version.dart', 'const appVersion = "0.9.0";\n');
    writeText(proj, 'app/test/other_test.dart', "void main() { test('other', () {}); }\n");
    const flRelapse = freezeAndVerifyCandidate({
      projectDir: proj,
      taskId: 'fl-relapse-2',
      verifyCmd: 'powershell.exe',
      verifyArgs: ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', '.\\scripts\\flutter.ps1', 'test', 'test/other_test.dart'],
    });
    assert.equal(flRelapse.ok, false);

    const flUnrelProj = join(base, 'fl-unrelated');
    writeText(flUnrelProj, 'app/pubspec.yaml', 'name: fl_unrel\nversion: 1.0.0\n');
    writeText(flUnrelProj, 'app/lib/calc.dart', 'int cleanPrice(int v) => v == 100 ? 90 : v;\nint half(int v) => v ~/ 2;\n');
    writeText(flUnrelProj, 'app/test/half_test.dart', "import '../lib/calc.dart';\nvoid main() {\n  test('half only', () {\n    expect(half(10), equals(5));\n  });\n}\n");
    writeText(flUnrelProj, 'app/test/partial_test.dart', "import '../lib/calc.dart';\nvoid main() {\n  test('price 100 only', () {\n    expect(cleanPrice(100), equals(90));\n  });\n}\n");
    writeText(
      flUnrelProj,
      'scripts/flutter.ps1',
      [
        'param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Args)',
        '$target = $Args[-1]',
        '$title = if ($target -match "half") { "half only" } else { "price 100 only" }',
        'Write-Output "00:00 +0: loading $target"',
        'Write-Output "00:00 +0: $title"',
        'Write-Output "00:00 +1: All tests passed!"',
        'exit 0',
      ].join('\n') + '\n',
    );
    generateOnePageContract({
      projectDir: flUnrelProj,
      taskId: 'fl-unrel',
      plainRequest: '修复 cleanPrice 未扣除 10% 税额的问题。输入 100 必须返回 90，输入 200 必须返回 180。',
      platforms: ['windows-desktop'],
    });
    const flUnrelFreeze = freezeAndVerifyCandidate({
      projectDir: flUnrelProj,
      taskId: 'fl-unrel',
      verifyCmd: 'powershell.exe',
      verifyArgs: ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', '.\\scripts\\flutter.ps1', 'test', 'test/half_test.dart'],
    });
    assert.equal(flUnrelFreeze.ok, true);
    const flUnrelDeliv = evaluateTaskDelivery({ projectDir: flUnrelProj, taskId: 'fl-unrel' });
    assert.equal(flUnrelDeliv.ok, false);
    assert.equal(flUnrelDeliv.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');

    generateOnePageContract({
      projectDir: flUnrelProj,
      taskId: 'fl-partial',
      plainRequest: '修复 cleanPrice 未扣除 10% 税额的问题。输入 100 必须返回 90，输入 200 必须返回 180。',
      platforms: ['windows-desktop'],
    });
    const flPartialFreeze = freezeAndVerifyCandidate({
      projectDir: flUnrelProj,
      taskId: 'fl-partial',
      verifyCmd: 'powershell.exe',
      verifyArgs: ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', '.\\scripts\\flutter.ps1', 'test', 'test/partial_test.dart'],
    });
    assert.equal(flPartialFreeze.ok, true);
    const flPartialDeliv = evaluateTaskDelivery({ projectDir: flUnrelProj, taskId: 'fl-partial' });
    assert.equal(flPartialDeliv.ok, false);
    assert.equal(flPartialDeliv.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});
