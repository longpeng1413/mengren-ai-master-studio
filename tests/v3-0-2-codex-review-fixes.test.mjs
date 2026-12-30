import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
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
const surfaceMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'surface.mjs')).href);
const fpMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'fingerprint.mjs')).href);
const receiptMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'receipt.mjs')).href);
const snapMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'audit-snapshot.mjs')).href);
const blockerMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'blocker-circuit.mjs')).href);
const remoteMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'remote-trust.mjs')).href);
const runVerifiedMod = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'run-verified.mjs')).href);
const preToolMod = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'pre-tool.mjs')).href);
const postToolMod = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'post-tool.mjs')).href);
const stopMod = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'stop.mjs')).href);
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

function initGit(dir) {
  const g = (...a) => spawnSync('git', a, { cwd: dir, encoding: 'utf8', windowsHide: true });
  g('init', '-q');
  g('config', 'user.email', 'codex-test@example.com');
  g('config', 'user.name', 'Codex Tester');
  g('add', '-A');
  g('commit', '-qm', 'init');
}

function makeCliRobotProject(sb, name = 'cli-proj') {
  const ws = join(sb, name);
  mkdirSync(join(ws, 'src'), { recursive: true });
  mkdirSync(join(ws, 'tests'), { recursive: true });
  mkdirSync(join(ws, 'scripts'), { recursive: true });
  mkdirSync(join(ws, '.agents', 'skills', `verify-${name}`), { recursive: true });
  writeFileSync(join(ws, '.agents', 'skills', `verify-${name}`, 'SKILL.md'), '# verify\n');
  writeFileSync(
    join(ws, 'package.json'),
    JSON.stringify(
      { name, type: 'module', scripts: { test: 'node --test', 'verify:accept': 'node scripts/full-accept-robot.mjs' } },
      null,
      2,
    ),
  );
  writeFileSync(
    join(ws, '.agents', 'studio-project.json'),
    JSON.stringify(
      {
        schema: 1,
        projectName: name,
        techStack: ['Node.js'],
        platforms: ['Windows'],
        commands: {
          test: ['npm test'],
          fullAccept: ['node scripts/full-accept-robot.mjs'],
          robot: { all: ['node scripts/full-accept-robot.mjs'] },
        },
        verifySkill: { name: `verify-${name}`, skillMdRel: `.agents/skills/verify-${name}/SKILL.md` },
      },
      null,
      2,
    ),
  );
  writeFileSync(join(ws, 'src', 'app.mjs'), 'export const ping = () => "pong";\n');
  writeFileSync(join(ws, 'src', 'cli.mjs'), "import { ping } from './app.mjs';\nconsole.log(ping());\n");
  writeFileSync(
    join(ws, 'tests', 'shared.test.mjs'),
    "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { ping } from '../src/app.mjs';\ntest('ping', () => assert.equal(ping(), 'pong'));\n",
  );
  writeFileSync(
    join(ws, 'scripts', 'full-accept-robot.mjs'),
    `import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const wCli = process.env.STUDIO_EXEC_WITNESS_CLI;
const wFile = process.env.STUDIO_EXEC_WITNESS_FILE;
const r = wCli && wFile
  ? spawnSync(process.execPath, [wCli, '--exec-target', '--label', 'ping-cli', '--', process.execPath, 'src/cli.mjs'], { encoding: 'utf8', windowsHide: true })
  : spawnSync(process.execPath, ['src/cli.mjs'], { encoding: 'utf8', windowsHide: true });
if (r.status !== 0 || !String(r.stdout || '').includes('pong')) process.exit(1);
const out = resolve(process.cwd(), '.audit/evidence/full-accept-report.json');
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify({
  schema: 1, startedAt: new Date(Date.now() - 20).toISOString(), finishedAt: new Date().toISOString(),
  ok: true, status: 'PASS', verdict: 'PASS', platform: 'desktop', scope: 'full-accept', exitCode: 0, passed: 1, failed: 0,
  command: 'node scripts/full-accept-robot.mjs',
  runtimeEvidence: { processLaunched: true, cliInvocations: 1 },
  cases: [{ id: 'c1', status: 'PASS', ok: true, durationMs: 8, observed: String(r.stdout || '').trim() }],
  metrics: { worstTop3Ms: [8] }, anomalies: []
}, null, 2));
console.log('STUDIO_QA_REPORT=.audit/evidence/full-accept-report.json');
`,
  );
  initGit(ws);
  return ws;
}

test('CR-1 (Codex #1): 损坏 login + 无关 cart 测试/互换绑定(含附挂报告)必拒；修复后真测空密码通过；P1-3 边界约束挂载且核验', () => {
  const sb = mkdtempSync(join(tmpdir(), 'cr1-req-'));
  try {
    const reqs = contractMod.extractVerifiableRequirements(
      '实现文件上传功能，最大 5MB，不要动其他模块',
      'feature-delivery',
      ['cli'],
    );
    assert.equal(reqs.length, 1);
    assert.equal(reqs[0].constraints?.numericBounds?.[0]?.value, 5);
    assert.equal(reqs[0].constraints?.numericBounds?.[0]?.unit, 'MB');
    assert.equal(reqs[0].constraints?.noTouchScopes?.[0]?.target, 'other_modules');

    const ws = join(sb, 'login-cart-proj');
    mkdirSync(join(ws, 'src'), { recursive: true });
    mkdirSync(join(ws, 'tests'), { recursive: true });
    writeFileSync(join(ws, 'package.json'), '{"name":"login-cart","type":"module"}\n');
    writeFileSync(join(ws, 'src', 'login.mjs'), 'export function login(u, p) { return true; }\n');
    writeFileSync(
      join(ws, 'src', 'cart.mjs'),
      'export function calcCart(items) { return items.reduce((a, b) => a + b, 0); }\n',
    );
    writeFileSync(
      join(ws, 'tests', 'cart.test.mjs'),
      `import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { calcCart } from '../src/cart.mjs';\ntest('cart total', () => { assert.equal(calcCart([10, 20]), 30); });\n`,
    );
    initGit(ws);

    const taskId = 'cr1-broken-login';
    contractMod.generateOnePageContract({
      projectDir: ws,
      taskId,
      plainRequest: '修复 login 函数空密码校验，空密码必须拒绝登录',
      platforms: ['cli'],
    });
    const fvBad = testRunnersMod.freezeAndVerifyCandidate({
      projectDir: ws,
      taskId,
      verifyCmd: process.execPath,
      verifyArgs: ['--test', '--test-reporter=tap', 'tests/cart.test.mjs'],
    });
    assert.equal(fvBad.ok, true);
    const delivBad = deliveryMod.evaluateTaskDelivery({ projectDir: ws, taskId, requireFullAcceptRobot: false });
    assert.equal(delivBad.ok, false, '损坏 login 仅跑真实 cart 测试绝不得通过交付验收');
    assert.equal(delivBad.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');

    const bindTask = 'cr1-swapped-bind';
    writeFileSync(
      join(ws, 'src', 'login.mjs'),
      'export function login(u, p) { return Boolean(u && String(p || "").trim()); }\n',
    );
    writeFileSync(
      join(ws, 'tests', 'login.test.mjs'),
      `import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { login } from '../src/login.mjs';\ntest('login rejects empty password', () => {\n  assert.equal(login('alice', ''), false);\n  assert.equal(login('alice', 'secret'), true);\n});\n`,
    );
    contractMod.generateOnePageContract({
      projectDir: ws,
      taskId: bindTask,
      plainRequest: '修复 login 函数空密码拦截，并且支持 calcCart 汇总金额',
      platforms: ['cli'],
    });
    const fvBoth = testRunnersMod.freezeAndVerifyCandidate({
      projectDir: ws,
      taskId: bindTask,
      verifyCmd: process.execPath,
      verifyArgs: ['--test', '--test-reporter=tap', 'tests/login.test.mjs', 'tests/cart.test.mjs'],
    });
    assert.equal(fvBoth.ok, true);
    const bindPath = join(ws, '.audit', `requirement-bindings-${bindTask}.json`);
    writeFileSync(
      bindPath,
      JSON.stringify({
        schema: 1,
        taskId: bindTask,
        contractRevision: 1,
        bindings: [
          {
            reqId: 'REQ-1',
            businessFiles: ['src/login.mjs'],
            testFiles: ['tests/cart.test.mjs'],
            testCases: ['cart total'],
          },
          {
            reqId: 'REQ-2',
            businessFiles: ['src/cart.mjs'],
            testFiles: ['tests/login.test.mjs'],
            testCases: ['login rejects empty password'],
          },
        ],
      }),
    );
    const delivSwapped = deliveryMod.evaluateTaskDelivery({
      projectDir: ws,
      taskId: bindTask,
      requireFullAcceptRobot: false,
    });
    assert.equal(delivSwapped.ok, false, '互换 REQ-1/REQ-2 绑定清单必须拒绝，禁止回退全局断言池');
    assert.equal(delivSwapped.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');

    const dummyQaRel = '.audit/evidence/qa-pass-decoy.json';
    mkdirSync(join(ws, '.audit', 'evidence'), { recursive: true });
    writeFileSync(
      join(ws, dummyQaRel),
      JSON.stringify({
        schema: 1,
        ok: true,
        status: 'PASS',
        verdict: 'PASS',
        platform: 'cli',
        exitCode: 0,
        passed: 1,
        failed: 0,
        runtimeEvidence: { processLaunched: true, cliInvocations: 1 },
        cases: [{ id: 'c1', status: 'PASS', ok: true, durationMs: 5 }],
        metrics: { worstTop3Ms: [5] },
        anomalies: [],
      }),
    );
    writeFileSync(
      bindPath,
      JSON.stringify({
        schema: 1,
        taskId: bindTask,
        contractRevision: 1,
        bindings: [
          {
            reqId: 'REQ-1',
            businessFiles: ['src/login.mjs'],
            testFiles: ['tests/cart.test.mjs'],
            testCases: ['cart total'],
            qaReports: [dummyQaRel],
          },
          {
            reqId: 'REQ-2',
            businessFiles: ['src/cart.mjs'],
            testFiles: ['tests/login.test.mjs'],
            testCases: ['login rejects empty password'],
            qaReports: [dummyQaRel],
          },
        ],
      }),
    );
    const delivSwappedWithQa = deliveryMod.evaluateTaskDelivery({
      projectDir: ws,
      taskId: bindTask,
      requireFullAcceptRobot: false,
      auditQaReports: false,
    });
    assert.equal(delivSwappedWithQa.ok, false, '互换 testCases 时顺手附挂 qaReports 仍必须进语义核验并拒绝');
    assert.equal(delivSwappedWithQa.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');

    writeFileSync(
      bindPath,
      JSON.stringify({
        schema: 1,
        taskId: bindTask,
        contractRevision: 1,
        bindings: [
          {
            reqId: 'REQ-1',
            candidateManifestSha256: fvBoth.manifestSha256,
            businessFiles: ['src/login.mjs'],
            testFiles: ['tests/login.test.mjs'],
            testCases: ['login rejects empty password'],
          },
          {
            reqId: 'REQ-2',
            candidateManifestSha256: fvBoth.manifestSha256,
            businessFiles: ['src/cart.mjs'],
            testFiles: ['tests/cart.test.mjs'],
            testCases: ['cart total'],
          },
        ],
      }),
    );
    const delivGood = deliveryMod.evaluateTaskDelivery({
      projectDir: ws,
      taskId: bindTask,
      requireFullAcceptRobot: false,
      auditQaReports: false,
    });
    assert.equal(delivGood.ok, true, `正确绑定与真实空密码断言应通过: ${JSON.stringify(delivGood)}`);
    assert.equal(delivGood.requirementBindings['REQ-1'].candidateManifestSha256, fvBoth.manifestSha256);
    assert.ok(delivGood.requirementBindings['REQ-1'].boundAssertions.length >= 1);

    const noTouchTask = 'cr1-no-touch-guard';
    contractMod.generateOnePageContract({
      projectDir: ws,
      taskId: noTouchTask,
      plainRequest: '优化 login 校验逻辑，不要动其他模块',
      platforms: ['cli'],
    });
    writeFileSync(
      join(ws, 'src', 'login.mjs'),
      'export function login(u, p) { return Boolean(u && String(p || "").trim().length > 0); }\n',
    );
    writeFileSync(
      join(ws, 'src', 'cart.mjs'),
      'export function calcCart(items) { return items.reduce((a, b) => a + b, 0) + 0; }\n',
    );
    const fvNoTouch = testRunnersMod.freezeAndVerifyCandidate({
      projectDir: ws,
      taskId: noTouchTask,
      verifyCmd: process.execPath,
      verifyArgs: ['--test', '--test-reporter=tap', 'tests/login.test.mjs'],
    });
    assert.equal(fvNoTouch.ok, true);
    const delivNoTouch = deliveryMod.evaluateTaskDelivery({
      projectDir: ws,
      taskId: noTouchTask,
      requireFullAcceptRobot: false,
      auditQaReports: false,
    });
    assert.equal(delivNoTouch.ok, false, '声明「不要动其他模块」却同时改动 src/cart.mjs 时交付核验必须拒绝');
    assert.equal(delivNoTouch.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
  } finally {
    try {
      rmSync(sb, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    } catch {}
  }
});

test('CR-2 (Codex #2): CLI 项目 QA 自动发现 vs 显式报告 vs 显式回执结论 100% 一致，且伪造签名/改名信封/篡改 SHA 必拦', () => {
  const sb = mkdtempSync(join(tmpdir(), 'cr2-qa-'));
  const stateDir = join(sb, '_state');
  const keyFile = join(sb, '.studio-seal.key');
  try {
    withEnv(
      { STUDIO_GATE_STATE_DIR: stateDir, STUDIO_GATE_SEAL_KEY_FILE: keyFile, STUDIO_GATE_SEAL_KEY: undefined },
      () => {
        const ws = makeCliRobotProject(sb, 'cli-consistency');
        const rv = runVerifiedMod.runVerifiedRuntimeCommand({
          projectDir: ws,
          scope: 'full-accept',
          platform: 'desktop',
          platformExplicit: true,
          commandArgs: [process.execPath, 'scripts/full-accept-robot.mjs'],
        });
        assert.equal(rv.ok, true, JSON.stringify(rv));

        const receiptPath = join(ws, '.audit', 'runtime-verify-full-accept-desktop.json');
        const rawReportPath = join(ws, '.audit', 'evidence', 'full-accept-report.json');
        assert.equal(existsSync(receiptPath), true);
        assert.equal(existsSync(rawReportPath), true);

        const discovered = qaMod.discoverProjectQaReports(ws);
        assert.ok(discovered.length === 1, `应只发现 1 份原始报告，实际=${JSON.stringify(discovered)}`);
        assert.equal(
          discovered.some((p) => /runtime-verify-|receipt-reports/i.test(p)),
          false,
        );

        const audAuto = qaMod.auditQaReport({ projectDir: ws });
        const audExplicitReport = qaMod.auditQaReport({ projectDir: ws, reportPaths: [rawReportPath] });
        const audExplicitReceipt = qaMod.auditQaReport({ projectDir: ws, reportPaths: [receiptPath] });
        assert.equal(audAuto.ok, true, `自动发现应通过: ${JSON.stringify(audAuto.violations)}`);
        assert.equal(audExplicitReport.ok, true, `显式报告应通过: ${JSON.stringify(audExplicitReport.violations)}`);
        assert.equal(
          audExplicitReceipt.ok,
          true,
          `显式回执解包应通过: ${JSON.stringify(audExplicitReceipt.violations)}`,
        );

        const guiWs = join(sb, 'disguised-gui');
        mkdirSync(join(guiWs, 'src-tauri'), { recursive: true });
        writeFileSync(join(guiWs, 'src-tauri', 'tauri.conf.json'), '{"productName":"demo"}\n');
        const disguised = surfaceMod.classifyQaReportSurface({
          doc: { ok: true, platform: 'cli', visualEvidence: { required: false, images: [] } },
          projectDir: guiWs,
        });
        assert.equal(disguised.isGui, true, '真 GUI 项目伪装 cli 必须继续拦截');
        assert.equal(disguised.downgradeAttempt, true);

        const forgedPath = join(ws, '.audit', 'runtime-verify-forged.json');
        const origDoc = JSON.parse(readFileSync(receiptPath, 'utf8'));
        writeFileSync(forgedPath, JSON.stringify({ ...origDoc, integritySig: '0'.repeat(64) }));
        const audForged = qaMod.auditQaReport({ projectDir: ws, reportPaths: [forgedPath] });
        assert.equal(audForged.ok, false);
        assert.ok(audForged.violations.some((v) => v.code === 'RECEIPT_SIGNATURE_INVALID'));

        const renamedForgedPath = join(ws, '.audit', 'evidence', 'qa-renamed-receipt.json');
        writeFileSync(renamedForgedPath, JSON.stringify({ ...origDoc, integritySig: '0'.repeat(64) }));
        const audRenamedForged = qaMod.auditQaReport({ projectDir: ws, reportPaths: [renamedForgedPath] });
        assert.equal(audRenamedForged.ok, false, '改名后的伪造回执信封同样必须按回执验签拒绝');
        assert.ok(audRenamedForged.violations.some((v) => v.code === 'RECEIPT_SIGNATURE_INVALID'));

        const boundCopy = origDoc.qaReportPaths[0];
        writeFileSync(boundCopy, JSON.stringify({ ok: true, tampered: true }));
        const audTampered = qaMod.auditQaReport({ projectDir: ws, reportPaths: [receiptPath] });
        assert.equal(audTampered.ok, false);
        assert.ok(audTampered.violations.some((v) => v.code === 'RECEIPT_QA_REPORT_SHA_MISMATCH'));
      },
    );
  } finally {
    try {
      rmSync(sb, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    } catch {}
  }
});

test('CR-3 (Codex #3): 验证期间篡改测试脚本触发 TOCTOU_TEST_MUTATED_DURING_VERIFY；验后改通用测试使平台回执失效；纯文档仍隔离', () => {
  const sb = mkdtempSync(join(tmpdir(), 'cr3-toctou-'));
  const stateDir = join(sb, '_state');
  const keyFile = join(sb, '.studio-seal.key');
  try {
    withEnv(
      { STUDIO_GATE_STATE_DIR: stateDir, STUDIO_GATE_SEAL_KEY_FILE: keyFile, STUDIO_GATE_SEAL_KEY: undefined },
      () => {
        const ws = makeCliRobotProject(sb, 'toctou-proj');
        const rvOk = runVerifiedMod.runVerifiedRuntimeCommand({
          projectDir: ws,
          scope: 'full-accept',
          platform: 'desktop',
          commandArgs: [process.execPath, 'scripts/full-accept-robot.mjs'],
        });
        assert.equal(rvOk.ok, true, JSON.stringify(rvOk));

        writeFileSync(join(ws, 'README.md'), '# doc edit\n');
        const fpDoc = fpMod.captureLayeredGitFingerprint(ws);
        const proofAfterDoc = receiptMod.inspectValidRuntimeProofOnDisk(ws, {
          platform: 'full-accept-desktop',
          fp: fpDoc,
        });
        assert.equal(proofAfterDoc.ok, true, `改纯文档不应废止回执: ${JSON.stringify(proofAfterDoc)}`);

        writeFileSync(
          join(ws, 'tests', 'shared.test.mjs'),
          "import test from 'node:test';\ntest('mutated', () => {});\n",
        );
        const fpMutTest = fpMod.captureLayeredGitFingerprint(ws);
        const proofAfterTest = receiptMod.inspectValidRuntimeProofOnDisk(ws, {
          platform: 'full-accept-desktop',
          fp: fpMutTest,
        });
        assert.equal(proofAfterTest.ok, false, '验后篡改通用测试文件必须让 desktop 回执失效');
        assert.match(String(proofAfterTest.reason || ''), /RECEIPT_TEST_SCRIPT_DRIFT/);

        writeFileSync(
          join(ws, 'scripts', 'full-accept-robot.mjs'),
          `import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
appendFileSync(resolve(process.cwd(), 'tests/shared.test.mjs'), '\\n// mutated during run\\n');
const out = resolve(process.cwd(), '.audit/evidence/full-accept-report.json');
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify({
  schema: 1, startedAt: new Date(Date.now() - 20).toISOString(), finishedAt: new Date().toISOString(),
  ok: true, status: 'PASS', verdict: 'PASS', platform: 'desktop', scope: 'full-accept', exitCode: 0, passed: 1, failed: 0,
  command: 'node scripts/full-accept-robot.mjs',
  runtimeEvidence: { processLaunched: true, cliInvocations: 1 },
  cases: [{ id: 'c1', status: 'PASS', ok: true, durationMs: 6 }],
  metrics: { worstTop3Ms: [6] }, anomalies: []
}, null, 2));
console.log('STUDIO_QA_REPORT=.audit/evidence/full-accept-report.json');
`,
        );
        const rvMut = runVerifiedMod.runVerifiedRuntimeCommand({
          projectDir: ws,
          scope: 'full-accept',
          platform: 'desktop',
          commandArgs: [process.execPath, 'scripts/full-accept-robot.mjs'],
        });
        assert.equal(rvMut.ok, false, '验证期间篡改测试脚本必须拒签');
        assert.equal(rvMut.error, 'TOCTOU_TEST_MUTATED_DURING_VERIFY');
      },
    );
  } finally {
    try {
      rmSync(sb, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    } catch {}
  }
});

test('CR-4 (Codex #4): 仓内 Copy-Item 遇并发他窗写桌面 0 误伤归因（连跑 3 轮），自身无验写桌面与变量改名拷桌面仍拦截', () => {
  const sb = mkdtempSync(join(tmpdir(), 'cr4-desk-'));
  const stateDir = join(sb, '_state');
  const deskDir = join(sb, '_desktop');
  const keyFile = join(sb, '.studio-seal.key');
  mkdirSync(deskDir, { recursive: true });
  try {
    withEnv(
      {
        STUDIO_GATE_STATE_DIR: stateDir,
        STUDIO_DESKTOP_DIR: deskDir,
        STUDIO_GATE_SEAL_KEY_FILE: keyFile,
        STUDIO_GATE_SEAL_KEY: undefined,
      },
      () => {
        const ws = makeCliRobotProject(sb, 'concurrent-win');
        writeFileSync(join(ws, 'README.md'), '# hello\n');
        const convId = 'conv-clean-copy';

        for (let round = 1; round <= 3; round++) {
          const cmd = `Copy-Item README.md notes-${round}.md`;
          const pre = preToolMod.evaluatePreToolGate({
            cwd: ws,
            workspacePaths: [ws],
            conversationId: convId,
            toolCall: { id: `call-${round}`, name: 'run_command', args: { CommandLine: cmd } },
          });
          assert.equal(pre.decision, 'allow');

          mkdirSync(join(deskDir, 'OtherProject'), { recursive: true });
          writeFileSync(join(deskDir, 'OtherProject', `other-${round}.exe`), `bin-${round}`);

          postToolMod.evaluatePostToolGate({
            cwd: ws,
            workspacePaths: [ws],
            conversationId: convId,
            toolCall: { id: `call-${round}`, name: 'run_command', args: { CommandLine: cmd } },
          });

          const st = blockerMod.loadGateState(ws);
          assert.equal(st.deliveredToDesktopAt, 0, `第 ${round} 轮仓内 Copy-Item 绝不得误归因他窗桌面写入`);
          assert.equal(Object.keys(st.sessionDesktopWrites?.[convId] || {}).length, 0);
        }

        const stopRes = stopMod.evaluateStopGate({ cwd: ws, workspacePaths: [ws], conversationId: convId });
        assert.notEqual(stopRes.decision, 'continue', '无本会话桌面写入时 Stop 不得因他窗产物误拦');

        const varCmd = '$n = "evil"; Copy-Item README.md "$env:USERPROFILE\\Desktop\\${n}.exe"';
        const preVarUnverified = preToolMod.evaluatePreToolGate({
          cwd: ws,
          workspacePaths: [ws],
          conversationId: 'conv-var-desk',
          toolCall: { id: 'call-var-unv', name: 'run_command', args: { CommandLine: varCmd } },
        });
        assert.equal(preVarUnverified.decision, 'deny', '未过验时含变量改名拷桌面 .exe 必须被前置拦截');

        const rvPass = runVerifiedMod.runVerifiedRuntimeCommand({
          projectDir: ws,
          scope: 'full-accept',
          platform: 'desktop',
          commandArgs: [process.execPath, 'scripts/full-accept-robot.mjs'],
        });
        assert.equal(rvPass.ok, true, JSON.stringify(rvPass));

        const preVarAllowed = preToolMod.evaluatePreToolGate({
          cwd: ws,
          workspacePaths: [ws],
          conversationId: 'conv-var-desk',
          toolCall: { id: 'call-var-desk', name: 'run_command', args: { CommandLine: varCmd } },
        });
        assert.equal(preVarAllowed.decision, 'allow');
        const stVar = blockerMod.loadGateState(ws);
        assert.equal(
          stVar.pendingDesktopPreSnapshot?.targetScope?.kind,
          'desktop_dir_any',
          '含未展开变量 ${n}.exe 的桌面写入命令必须回退 desktop_dir_any 全目录归因',
        );
        writeFileSync(join(deskDir, 'evil.exe'), 'payload');
        postToolMod.evaluatePostToolGate({
          cwd: ws,
          workspacePaths: [ws],
          conversationId: 'conv-var-desk',
          toolCall: { id: 'call-var-desk', name: 'run_command', args: { CommandLine: varCmd } },
        });
        const stVarAfter = blockerMod.loadGateState(ws);
        assert.ok(
          stVarAfter.sessionDesktopWrites?.['conv-var-desk']?.['evil.exe'],
          '变量改名写入桌面的 evil.exe 必须记入本会话追责',
        );

        writeFileSync(join(ws, 'src', 'app.mjs'), 'export const ping = () => "v2";\n');
        const ownCopy = preToolMod.evaluatePreToolGate({
          cwd: ws,
          workspacePaths: [ws],
          conversationId: 'conv-writer',
          toolCall: {
            id: 'call-desk',
            name: 'run_command',
            args: { CommandLine: `Copy-Item dist/app.exe "${deskDir}\\app.exe"` },
          },
        });
        assert.equal(ownCopy.decision, 'deny', '自身未验证的桌面可执行交付必须继续拦截');
      },
    );
  } finally {
    try {
      rmSync(sb, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    } catch {}
  }
});

test('CR-5 (Codex #5): 状态锁活跃冲突不覆写 + 双进程真并发保数据 + recover-state 强验真 + 500 历史证据 <40ms + 核心守护覆盖真实实现', async () => {
  const sb = mkdtempSync(join(tmpdir(), 'cr5-lock-rec-'));
  const stateDir = join(sb, '_state');
  const keyFile = join(sb, '.studio-seal.key');
  try {
    await withEnv(
      {
        STUDIO_GATE_STATE_DIR: stateDir,
        STUDIO_GATE_SEAL_KEY_FILE: keyFile,
        STUDIO_GATE_SEAL_KEY: undefined,
        STUDIO_LOCK_WAIT_MS: '60',
      },
      async () => {
        const ws = makeCliRobotProject(sb, 'lock-proj');
        const sp = blockerMod.getGateStatePath(ws);
        const st1 = blockerMod.loadGateState(sp, ws);
        st1.codeMutatedAt = 111111;
        const okSave = blockerMod.saveGateState(sp, st1);
        assert.equal(okSave.ok, true);
        assert.equal(okSave.written, true);
        const beforeRaw = readFileSync(sp, 'utf8');

        const held = blockerMod.lockState(sp);
        assert.equal(held.ok, true);
        try {
          const st2 = blockerMod.loadGateState(sp, ws);
          st2.codeMutatedAt = 999999;
          const busySave = blockerMod.saveGateState(sp, st2, { maxWaitMs: 50 });
          assert.equal(busySave.ok, false, '活跃锁被占时 saveGateState 必须返回失败，禁止无锁覆盖');
          assert.equal(busySave.written, false);
          assert.equal(busySave.status, 'busy');
          assert.equal(readFileSync(sp, 'utf8'), beforeRaw, '锁冲突时磁盘状态文件内容必须原封不动');
        } finally {
          held.release();
        }
      },
    );

    const wsConc = makeCliRobotProject(sb, 'conc-proc');
    const spConc = blockerMod.getGateStatePath(wsConc);
    const workerCode = `
      import { pathToFileURL } from 'node:url';
      const mod = await import(pathToFileURL(${JSON.stringify(join(MODE_ROOT, 'core', 'blocker-circuit.mjs'))}).href);
      const sp = ${JSON.stringify(spConc)};
      const ws = ${JSON.stringify(wsConc)};
      const tag = process.argv[1];
      for (let i = 0; i < 6; i++) {
        const st = mod.loadGateState(sp, ws);
        st.sessionDesktopWrites[tag] = { ...(st.sessionDesktopWrites[tag] || {}), ['f' + i + '.exe']: { size: i + 1, sha256: tag + i } };
        const r = mod.saveGateState(sp, st, { maxWaitMs: 2000 });
        if (!r.ok) {
          console.error(JSON.stringify(r));
          process.exit(2);
        }
      }
    `;
    const runWorker = (tag) =>
      new Promise((resolveP, rejectP) => {
        let settled = false;
        let errOut = '';
        const p = spawn(process.execPath, ['--input-type=module', '-e', workerCode, tag], {
          env: { ...process.env, STUDIO_GATE_STATE_DIR: stateDir, STUDIO_GATE_SEAL_KEY_FILE: keyFile },
          windowsHide: true,
        });
        p.stderr?.on('data', (d) => (errOut += String(d)));
        p.on('error', (err) => {
          if (!settled) ((settled = true), rejectP(err));
        });
        p.on('close', (code, signal) => {
          if (settled) return;
          settled = true;
          if (code === 0) resolveP();
          else
            rejectP(
              new Error(
                `worker ${tag} exit ${code}${signal ? ` signal=${signal}` : ''}${errOut ? ` stderr=${errOut.trim()}` : ''}`,
              ),
            );
        });
      });
    const workerResults = await Promise.allSettled([runWorker('winA'), runWorker('winB')]);
    const firstRejected = workerResults.find((x) => x.status === 'rejected');
    if (firstRejected) throw firstRejected.reason;
    withEnv(
      { STUDIO_GATE_STATE_DIR: stateDir, STUDIO_GATE_SEAL_KEY_FILE: keyFile, STUDIO_GATE_SEAL_KEY: undefined },
      () => {
        const merged = blockerMod.loadGateState(spConc, wsConc);
        assert.equal(Object.keys(merged.sessionDesktopWrites.winA || {}).length, 6, '并发进程 winA 写入必须全部保留');
        assert.equal(Object.keys(merged.sessionDesktopWrites.winB || {}).length, 6, '并发进程 winB 写入必须全部保留');

        const wsRec = makeCliRobotProject(sb, 'rec-strict');
        mkdirSync(join(wsRec, '.audit'), { recursive: true });
        writeFileSync(join(wsRec, '.audit', 'gate-circuit-breaker.json'), '{ corrupt');
        const realRobotSrc = readFileSync(join(wsRec, 'scripts', 'full-accept-robot.mjs'), 'utf8');
        writeFileSync(
          join(wsRec, 'scripts', 'full-accept-robot.mjs'),
          'console.log("pretend ok without qa report");\n',
        );
        const recNoQa = blockerMod.recoverCorruptStudioState({
          workspaceDir: wsRec,
          confirmOwner: '老板授权恢复损坏熔断文件测试',
          verifyCmd: process.execPath,
          verifyArgs: ['scripts/full-accept-robot.mjs'],
        });
        assert.equal(recNoQa.ok, false, '不产出新鲜 QA 报告的退出 0 脚本绝不得通过 recover-state');
        assert.equal(recNoQa.code, 'RECOVER_MISSING_FRESH_QA_REPORT');
        assert.equal(receiptMod.readCircuitBreakerStatus(wsRec).corrupt, true, '失败恢复不得提前清空损坏熔断');

        writeFileSync(
          join(wsRec, 'scripts', 'full-accept-robot.mjs'),
          `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const out = resolve(process.cwd(), '.audit/evidence/full-accept-report.json');
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify({
  schema: 1, startedAt: new Date(Date.now() - 20).toISOString(), finishedAt: new Date().toISOString(),
  ok: true, status: 'PASS', verdict: 'PASS', platform: 'desktop', scope: 'full-accept', exitCode: 0, passed: 1, failed: 0,
  command: 'node scripts/full-accept-robot.mjs', runtimeEvidence: { processLaunched: true, cliInvocations: 1 },
  cases: [{ id: 'c1', status: 'PASS', ok: true, durationMs: 5 }], metrics: { worstTop3Ms: [5] }, anomalies: []
}));
console.log('STUDIO_QA_REPORT=.audit/evidence/full-accept-report.json');
`,
        );
        const recScriptOnly = blockerMod.recoverCorruptStudioState({
          workspaceDir: wsRec,
          confirmOwner: '老板授权测试仅写JSON脚本不得过recover-state',
          verifyCmd: process.execPath,
          verifyArgs: ['scripts/full-accept-robot.mjs'],
        });
        assert.equal(recScriptOnly.ok, false, '仅写新鲜 JSON 但未观察到真实目标进程的脚本不得通过 recover-state');
        assert.equal(recScriptOnly.code, 'RECOVER_TARGET_PROCESS_NOT_OBSERVED');
        assert.equal(recScriptOnly.evidenceTrustScope, 'script_self_reported');
        assert.equal(receiptMod.readCircuitBreakerStatus(wsRec).corrupt, true);

        writeFileSync(join(wsRec, 'scripts', 'full-accept-robot.mjs'), realRobotSrc);
        const recReal = blockerMod.recoverCorruptStudioState({
          workspaceDir: wsRec,
          confirmOwner: '老板授权重跑真实验收并恢复状态',
          verifyCmd: process.execPath,
          verifyArgs: ['scripts/full-accept-robot.mjs'],
        });
        assert.equal(recReal.ok, true, JSON.stringify(recReal));
        assert.equal(recReal.evidenceTrustScope, 'target_process_observed');
        assert.equal(receiptMod.readCircuitBreakerStatus(wsRec).tripped, false);
        assert.ok(recReal.recoveryReceiptPath && existsSync(recReal.recoveryReceiptPath));
        const recReceipt = JSON.parse(readFileSync(recReal.recoveryReceiptPath, 'utf8'));
        assert.equal(recReceipt.schema, 5);
        assert.equal(recReceipt.evidenceTrustScope, 'target_process_observed');
        assert.ok((recReceipt.targetProcessWitness?.observedTargetCount || 0) >= 1);
        assert.equal(receiptMod.verifyReceiptSignature(recReceipt, wsRec), true);

        const ws500 = makeCliRobotProject(sb, 'perf-500-ev');
        const evDir = join(ws500, '.audit', 'evidence');
        mkdirSync(evDir, { recursive: true });
        for (let i = 0; i < 500; i++)
          writeFileSync(join(evDir, `hist-${i}.json`), JSON.stringify({ i, ok: true, pad: 'x'.repeat(256) }));
        snapMod.recordTrustedProtectedSnapshot(ws500);
        const t0 = performance.now();
        const coreMap = snapMod.captureGovernanceCoreMap(ws500);
        const coreCheck = snapMod.verifyGovernanceCoreSnapshot(ws500);
        const elapsed = performance.now() - t0;
        assert.equal(coreCheck.ok, true);
        assert.equal(
          Object.keys(coreMap).some((k) => k.startsWith('.audit/evidence/')),
          false,
        );
        assert.ok(elapsed < 40, `500 份历史证据下核心快照校验应极快 (<40ms)，实际=${elapsed.toFixed(1)}ms`);

        const fakeGeminiCfg = join(sb, 'fake-gemini-cfg');
        const fakeModeRoot = join(fakeGeminiCfg, 'plugins', 'mengren-master-studio', 'skills', 'pstack-mode');
        cpSync(MODE_ROOT, fakeModeRoot, { recursive: true });
        const wsGuard = makeCliRobotProject(sb, 'core-guard-impl');
        withEnv({ STUDIO_GEMINI_CONFIG_DIR: fakeGeminiCfg }, () => {
          snapMod.recordTrustedProtectedSnapshot(wsGuard);
          assert.equal(snapMod.verifyGovernanceCoreSnapshot(wsGuard).ok, true);
          writeFileSync(
            join(fakeModeRoot, 'core', 'shell-parse.mjs'),
            `${readFileSync(join(fakeModeRoot, 'core', 'shell-parse.mjs'), 'utf8')}\n`,
          );
          const driftShell = snapMod.verifyGovernanceCoreSnapshot(wsGuard);
          assert.equal(driftShell.ok, false, '篡改承载核心规则的 core/shell-parse.mjs 必须触发 pluginCoreSha256 漂移');
          assert.ok(driftShell.driftedFiles.some((d) => d.rel === '<runtime-guard:plugin-core>'));

          snapMod.recordTrustedProtectedSnapshot(wsGuard);
          writeFileSync(
            join(fakeModeRoot, 'core', 'qa-auditor.mjs'),
            `${readFileSync(join(fakeModeRoot, 'core', 'qa-auditor.mjs'), 'utf8')}\n`,
          );
          const driftQa = snapMod.verifyGovernanceCoreSnapshot(wsGuard);
          assert.equal(driftQa.ok, false, '篡改承载反假绿审计的 core/qa-auditor.mjs 必须触发 pluginCoreSha256 漂移');
          assert.ok(driftQa.driftedFiles.some((d) => d.rel === '<runtime-guard:plugin-core>'));
        });
      },
    );
  } finally {
    try {
      rmSync(sb, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    } catch {}
  }
});

test('CR-6 (Codex #6): 远端预检校对检查名清单、app_id 严拒 -1/null、分支不匹配拒收、workflow 自动推导与三态诊断', () => {
  assert.deepEqual(
    preflightMod.deriveRequiredChecksFromWorkflows(KIT_ROOT),
    ['verify (20)', 'verify (24)'],
    'release-preflight 必须能从本仓 .github/workflows/studio-verify.yml 自动推导出双矩阵检查名',
  );

  const repoOk = { ok: true, httpStatus: 200, data: { default_branch: 'main', permissions: { admin: false } } };
  const policy = {
    expectedBranch: 'main',
    requiredChecks: [
      { context: 'verify (20)', appId: 15368 },
      { context: 'verify (24)', appId: 15368 },
    ],
    allowedAppIds: [15368],
  };

  const rMiss = remoteMod.evaluateGitHubProtectionProbe({
    branch: 'main',
    ...policy,
    repoResp: repoOk,
    protectionResp: {
      ok: true,
      data: {
        required_status_checks: { checks: [{ context: 'verify (20)', app_id: 15368 }] },
        enforce_admins: { enabled: true },
        allow_force_pushes: { enabled: false },
      },
    },
  });
  assert.equal(rMiss.ok, false);
  assert.equal(rMiss.verificationState, 'failed');
  assert.ok(rMiss.issues.some((i) => i.code === 'REQUIRED_STATUS_CHECK_MISSING'));

  const rAnyApp = remoteMod.evaluateGitHubProtectionProbe({
    branch: 'main',
    ...policy,
    repoResp: repoOk,
    protectionResp: {
      ok: true,
      data: {
        required_status_checks: {
          checks: [
            { context: 'verify (20)', app_id: -1 },
            { context: 'verify (24)', app_id: 15368 },
          ],
        },
        enforce_admins: { enabled: true },
        allow_force_pushes: { enabled: false },
      },
    },
  });
  assert.equal(rAnyApp.ok, false);
  assert.ok(rAnyApp.issues.some((i) => i.code === 'REQUIRED_STATUS_CHECK_APP_MISMATCH'));

  const rWrongBranch = remoteMod.evaluateGitHubProtectionProbe({
    branch: 'dev',
    ...policy,
    repoResp: repoOk,
    protectionResp: {
      ok: true,
      data: {
        required_status_checks: {
          checks: [
            { context: 'verify (20)', app_id: 15368 },
            { context: 'verify (24)', app_id: 15368 },
          ],
        },
        enforce_admins: { enabled: true },
        allow_force_pushes: { enabled: false },
      },
    },
  });
  assert.equal(rWrongBranch.ok, false);
  assert.ok(rWrongBranch.issues.some((i) => i.code === 'TARGET_BRANCH_MISMATCH'));

  const rFull = preflightMod.evaluateReleasePreflight({
    repoInfo: { owner: 'org', repo: 'demo' },
    branch: 'main',
    ...policy,
    repoPermResp: repoOk,
    protectionResp: {
      ok: true,
      data: {
        required_status_checks: {
          checks: [
            { context: 'verify (20)', app_id: 15368 },
            { context: 'verify (24)', app_id: 15368 },
          ],
        },
        enforce_admins: { enabled: true },
        allow_force_pushes: { enabled: false },
      },
    },
  });
  assert.equal(rFull.ok, true);
  assert.equal(rFull.verificationState, 'verified');

  const rPat = preflightMod.evaluateReleasePreflight({
    repoInfo: { owner: 'org', repo: 'demo' },
    branch: 'main',
    ...policy,
    repoPermResp: { ok: true, httpStatus: 200, data: { default_branch: 'main', permissions: { admin: true } } },
    protectionResp: {
      ok: false,
      httpStatus: 403,
      error: 'gh: Resource not accessible by personal access token (HTTP 403)',
      data: null,
    },
    branchResp: {
      ok: true,
      httpStatus: 200,
      data: {
        protected: true,
        protection: {
          enabled: true,
          required_status_checks: {
            enforcement_level: 'everyone',
            checks: [
              { context: 'verify (20)', app_id: 15368 },
              { context: 'verify (24)', app_id: 15368 },
            ],
          },
        },
      },
    },
  });
  assert.equal(rPat.ok, true);
  assert.equal(rPat.verificationState, 'partial_restricted');
});

test('CR-7 (Codex #7): 19 条子命令计数与真实 CLI 同步，用户文档 0 条「零误杀」夸大声明，且文档标明跨栈自测前置依赖', () => {
  const helpRun = spawnSync(process.execPath, [ENGINE_SCRIPT, '--help'], { encoding: 'utf8', windowsHide: true });
  assert.equal(helpRun.status, 0);
  const m = helpRun.stdout.match(/Available Commands \((\d+)\):/);
  assert.ok(m, 'engine --help 必须列出子命令数');
  const actualCount = Number(m[1]);
  assert.equal(actualCount, 19);

  const readme = readFileSync(join(KIT_ROOT, 'README.md'), 'utf8');
  const skillMd = readFileSync(join(MODE_ROOT, 'SKILL.md'), 'utf8');
  assert.ok(readme.includes(`${actualCount} 条子命令`), 'README.md 子命令计数必须与 studio-engine.mjs 一致');
  assert.ok(skillMd.includes(`${actualCount} 条子命令`), 'SKILL.md 子命令计数必须与 studio-engine.mjs 一致');
  assert.ok(
    /Rust\s*\/\s*Cargo/i.test(readme) && /Python\s*3/i.test(readme),
    'README.md 必须说明跨栈自测的 Rust/Python 依赖',
  );

  for (const rel of [
    'README.md',
    '00-先读我-快速开始与目录导览.md',
    '01-核心毕业插件/mengren-master-studio/README.md',
    '01-核心毕业插件/mengren-master-studio/plugin.json',
    '04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html',
    '04-安装指南与方法论传授手册/核心方法论与设计原理-分享讲义.md',
    '05-校验清单与安全声明/隐私脱敏与已知边界声明.md',
  ]) {
    const txt = readFileSync(join(KIT_ROOT, rel), 'utf8');
    assert.equal(txt.includes('零误杀'), false, `${rel} 不得保留「零误杀」绝对化夸大词`);
  }
});

test('CR-8 (Re-audit Finding 01): 契约独立期望拒相反断言、空用户名不可替代空密码、歧义参数待人工复核、正确实现通过', () => {
  const sb = mkdtempSync(join(tmpdir(), 'cr8-f01-'));
  try {
    const wsOpp = join(sb, 'opp');
    mkdirSync(join(wsOpp, 'src'), { recursive: true });
    mkdirSync(join(wsOpp, 'tests'), { recursive: true });
    writeFileSync(join(wsOpp, 'package.json'), '{"name":"opp","type":"module"}\n');
    writeFileSync(join(wsOpp, 'src', 'auth.mjs'), 'export function checkCred(username, password) { return true; }\n');
    writeFileSync(
      join(wsOpp, 'tests', 'auth.test.mjs'),
      "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { checkCred } from '../src/auth.mjs';\ntest('buggy', () => { assert.equal(checkCred('alice', ''), true); });\n",
    );
    initGit(wsOpp);
    contractMod.generateOnePageContract({
      projectDir: wsOpp,
      taskId: 'f01-opp',
      plainRequest: '修复 checkCred 函数空密码校验，空密码必须返回 false',
      platforms: ['cli'],
    });
    assert.equal(
      testRunnersMod.freezeAndVerifyCandidate({
        projectDir: wsOpp,
        taskId: 'f01-opp',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-reporter=tap', 'tests/auth.test.mjs'],
      }).ok,
      true,
    );
    const dOpp = deliveryMod.evaluateTaskDelivery({
      projectDir: wsOpp,
      taskId: 'f01-opp',
      requireFullAcceptRobot: false,
    });
    assert.equal(dOpp.ok, false, '测试断言与契约期望相反时必须拒收');
    assert.equal(dOpp.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
    assert.match(JSON.stringify(dOpp.requirementGapDetails || {}), /CONTRACT_EXPECTATION_MISMATCH/);

    const wsWrongParam = join(sb, 'wrong-param');
    mkdirSync(join(wsWrongParam, 'src'), { recursive: true });
    mkdirSync(join(wsWrongParam, 'tests'), { recursive: true });
    writeFileSync(join(wsWrongParam, 'package.json'), '{"name":"wp","type":"module"}\n');
    writeFileSync(
      join(wsWrongParam, 'src', 'auth.mjs'),
      'export function checkCred(username, password) { return Boolean(username); }\n',
    );
    writeFileSync(
      join(wsWrongParam, 'tests', 'auth.test.mjs'),
      "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { checkCred } from '../src/auth.mjs';\ntest('empty user only', () => { assert.equal(checkCred('', 'secret'), false); });\n",
    );
    initGit(wsWrongParam);
    contractMod.generateOnePageContract({
      projectDir: wsWrongParam,
      taskId: 'f01-wp',
      plainRequest: '修复 checkCred 函数空密码校验，空密码必须返回 false',
      platforms: ['cli'],
    });
    assert.equal(
      testRunnersMod.freezeAndVerifyCandidate({
        projectDir: wsWrongParam,
        taskId: 'f01-wp',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-reporter=tap', 'tests/auth.test.mjs'],
      }).ok,
      true,
    );
    const dWp = deliveryMod.evaluateTaskDelivery({
      projectDir: wsWrongParam,
      taskId: 'f01-wp',
      requireFullAcceptRobot: false,
    });
    assert.equal(dWp.ok, false, '空用户名配非空密码绝不得冒充空密码用例通过');
    assert.match(JSON.stringify(dWp.requirementGapDetails || {}), /WRONG_PARAM_EMPTY:password/);

    const wsAmb = join(sb, 'amb');
    mkdirSync(join(wsAmb, 'src'), { recursive: true });
    mkdirSync(join(wsAmb, 'tests'), { recursive: true });
    writeFileSync(join(wsAmb, 'package.json'), '{"name":"amb","type":"module"}\n');
    writeFileSync(join(wsAmb, 'src', 'auth.mjs'), 'export function checkCred(a, b) { return Boolean(a && b); }\n');
    writeFileSync(
      join(wsAmb, 'tests', 'auth.test.mjs'),
      "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { checkCred } from '../src/auth.mjs';\ntest('ambiguous params', () => { assert.equal(checkCred('alice', ''), false); });\n",
    );
    initGit(wsAmb);
    contractMod.generateOnePageContract({
      projectDir: wsAmb,
      taskId: 'f01-amb',
      plainRequest: '修复 checkCred 函数空密码校验，空密码必须返回 false',
      platforms: ['cli'],
    });
    assert.equal(
      testRunnersMod.freezeAndVerifyCandidate({
        projectDir: wsAmb,
        taskId: 'f01-amb',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-reporter=tap', 'tests/auth.test.mjs'],
      }).ok,
      true,
    );
    const dAmb = deliveryMod.evaluateTaskDelivery({
      projectDir: wsAmb,
      taskId: 'f01-amb',
      requireFullAcceptRobot: false,
    });
    assert.equal(dAmb.ok, false, '无法明确对应 password 角色的歧义参数不得自动判为合格');
    assert.match(JSON.stringify(dAmb.requirementGapDetails || {}), /PARAM_ROLE_AMBIGUOUS_PENDING_REVIEW/);

    writeFileSync(
      join(wsWrongParam, 'src', 'auth.mjs'),
      'export function checkCred(username, password) { return Boolean(username && String(password || "").trim()); }\n',
    );
    writeFileSync(
      join(wsWrongParam, 'tests', 'auth.test.mjs'),
      "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { checkCred } from '../src/auth.mjs';\ntest('good', () => { assert.equal(checkCred('alice', ''), false); assert.equal(checkCred('alice', 'secret'), true); });\n",
    );
    contractMod.generateOnePageContract({
      projectDir: wsWrongParam,
      taskId: 'f01-good',
      plainRequest: '修复 checkCred 函数空密码校验，空密码必须返回 false',
      platforms: ['cli'],
    });
    assert.equal(
      testRunnersMod.freezeAndVerifyCandidate({
        projectDir: wsWrongParam,
        taskId: 'f01-good',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-reporter=tap', 'tests/auth.test.mjs'],
      }).ok,
      true,
    );
    const dGood = deliveryMod.evaluateTaskDelivery({
      projectDir: wsWrongParam,
      taskId: 'f01-good',
      requireFullAcceptRobot: false,
    });
    assert.equal(dGood.ok, true, `正确实现与空密码拒绝断言应通过: ${JSON.stringify(dGood)}`);
  } finally {
    try {
      rmSync(sb, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    } catch {}
  }
});

test('CR-9 (Re-audit Finding 02): 数值边界同时允许 5 与 6 必拒、仅测 5 必拒、正确界内放行+界外拒绝通过', () => {
  const sb = mkdtempSync(join(tmpdir(), 'cr9-f02-'));
  try {
    const ws = join(sb, 'upload-proj');
    mkdirSync(join(ws, 'src'), { recursive: true });
    mkdirSync(join(ws, 'tests'), { recursive: true });
    writeFileSync(join(ws, 'package.json'), '{"name":"up","type":"module"}\n');
    writeFileSync(join(ws, 'src', 'quota.mjs'), 'export function acceptFile(sizeMb) { return true; }\n');
    writeFileSync(
      join(ws, 'tests', 'quota.test.mjs'),
      "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { acceptFile } from '../src/quota.mjs';\ntest('buggy allows 5 and 6', () => { assert.equal(acceptFile(5), true); assert.equal(acceptFile(6), true); });\n",
    );
    initGit(ws);

    contractMod.generateOnePageContract({
      projectDir: ws,
      taskId: 'f02-both-allow',
      plainRequest: '实现 acceptFile 校验功能，最大 5MB',
      platforms: ['cli'],
    });
    assert.equal(
      testRunnersMod.freezeAndVerifyCandidate({
        projectDir: ws,
        taskId: 'f02-both-allow',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-reporter=tap', 'tests/quota.test.mjs'],
      }).ok,
      true,
    );
    const dBoth = deliveryMod.evaluateTaskDelivery({
      projectDir: ws,
      taskId: 'f02-both-allow',
      requireFullAcceptRobot: false,
    });
    assert.equal(dBoth.ok, false, '同时允许 5MB 和 6MB 必须按最高优先级冲突拒绝');
    assert.match(JSON.stringify(dBoth.requirementGapDetails || {}), /BOUNDARY_OUT_OF_BOUNDS_ALLOWED/);

    writeFileSync(
      join(ws, 'tests', 'quota.test.mjs'),
      "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { acceptFile } from '../src/quota.mjs';\ntest('only 5', () => { assert.equal(acceptFile(5), true); });\n",
    );
    contractMod.generateOnePageContract({
      projectDir: ws,
      taskId: 'f02-only5',
      plainRequest: '实现 acceptFile 校验功能，最大 5MB',
      platforms: ['cli'],
    });
    assert.equal(
      testRunnersMod.freezeAndVerifyCandidate({
        projectDir: ws,
        taskId: 'f02-only5',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-reporter=tap', 'tests/quota.test.mjs'],
      }).ok,
      true,
    );
    const dOnly5 = deliveryMod.evaluateTaskDelivery({
      projectDir: ws,
      taskId: 'f02-only5',
      requireFullAcceptRobot: false,
    });
    assert.equal(dOnly5.ok, false, '仅测 5MB 缺少越界拒绝不得通过');
    assert.match(JSON.stringify(dOnly5.requirementGapDetails || {}), /BOUNDARY_MISSING_OUT_OF_BOUNDS_REJECTION/);

    writeFileSync(
      join(ws, 'src', 'quota.mjs'),
      'export function acceptFile(sizeMb) { return sizeMb >= 0 && sizeMb <= 5; }\n',
    );
    writeFileSync(
      join(ws, 'tests', 'quota.test.mjs'),
      "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { acceptFile } from '../src/quota.mjs';\ntest('boundary ok', () => { assert.equal(acceptFile(4), true); assert.equal(acceptFile(5), true); assert.equal(acceptFile(6), false); });\n",
    );
    contractMod.generateOnePageContract({
      projectDir: ws,
      taskId: 'f02-good',
      plainRequest: '实现 acceptFile 校验功能，最大 5MB',
      platforms: ['cli'],
    });
    assert.equal(
      testRunnersMod.freezeAndVerifyCandidate({
        projectDir: ws,
        taskId: 'f02-good',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-reporter=tap', 'tests/quota.test.mjs'],
      }).ok,
      true,
    );
    const dGood = deliveryMod.evaluateTaskDelivery({
      projectDir: ws,
      taskId: 'f02-good',
      requireFullAcceptRobot: false,
    });
    assert.equal(dGood.ok, true, `完整界内+边界+越界拒绝应通过: ${JSON.stringify(dGood)}`);
  } finally {
    try {
      rmSync(sb, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    } catch {}
  }
});

test('CR-10 (Re-audit Finding 03): 不要动其他模块从第 1 个改动文件即检查（单改无关文件/重命名/范围歧义全拒，仅改目标模块通过）', () => {
  const sb = mkdtempSync(join(tmpdir(), 'cr10-f03-'));
  try {
    const ws = join(sb, 'scope-proj');
    mkdirSync(join(ws, 'src'), { recursive: true });
    mkdirSync(join(ws, 'tests'), { recursive: true });
    writeFileSync(join(ws, 'package.json'), '{"name":"scope","type":"module"}\n');
    writeFileSync(join(ws, 'src', 'auth.mjs'), 'export function auth(u, p) { return Boolean(u && p); }\n');
    writeFileSync(join(ws, 'src', 'billing.mjs'), 'export function charge(n) { return n; }\n');
    writeFileSync(
      join(ws, 'tests', 'auth.test.mjs'),
      "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { auth } from '../src/auth.mjs';\ntest('auth ok', () => { assert.equal(auth('a', 'b'), true); assert.equal(auth('a', ''), false); });\n",
    );
    initGit(ws);

    contractMod.generateOnePageContract({
      projectDir: ws,
      taskId: 'f03-one-unrelated',
      plainRequest: '优化 auth 校验逻辑，不要动其他模块',
      platforms: ['cli'],
    });
    writeFileSync(join(ws, 'src', 'billing.mjs'), 'export function charge(n) { return n + 1; }\n');
    assert.equal(
      testRunnersMod.freezeAndVerifyCandidate({
        projectDir: ws,
        taskId: 'f03-one-unrelated',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-reporter=tap', 'tests/auth.test.mjs'],
      }).ok,
      true,
    );
    const dOne = deliveryMod.evaluateTaskDelivery({
      projectDir: ws,
      taskId: 'f03-one-unrelated',
      requireFullAcceptRobot: false,
    });
    assert.equal(dOne.ok, false, '仅改动 1 个无关模块 src/billing.mjs 时必须拒收');
    assert.match(JSON.stringify(dOne.requirementGapDetails || {}), /NO_TOUCH_SCOPE_VIOLATION:src\/billing\.mjs/);

    writeFileSync(join(ws, 'src', 'billing.mjs'), 'export function charge(n) { return n; }\n');
    contractMod.generateOnePageContract({
      projectDir: ws,
      taskId: 'f03-good',
      plainRequest: '优化 auth 校验逻辑，不要动其他模块',
      platforms: ['cli'],
    });
    writeFileSync(
      join(ws, 'src', 'auth.mjs'),
      'export function auth(u, p) { return Boolean(u && String(p || "").trim()); }\n',
    );
    assert.equal(
      testRunnersMod.freezeAndVerifyCandidate({
        projectDir: ws,
        taskId: 'f03-good',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-reporter=tap', 'tests/auth.test.mjs'],
      }).ok,
      true,
    );
    const dGood = deliveryMod.evaluateTaskDelivery({
      projectDir: ws,
      taskId: 'f03-good',
      requireFullAcceptRobot: false,
    });
    assert.equal(dGood.ok, true, `仅修改目标模块 src/auth.mjs 应通过: ${JSON.stringify(dGood)}`);
  } finally {
    try {
      rmSync(sb, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    } catch {}
  }
});

test('CR-11 (Re-audit Finding 04 & 05): recover-state 持锁提交+全阶段故障注入原子回滚，且见证器拒绝空壳/自身脚本', () => {
  const sb = mkdtempSync(join(tmpdir(), 'cr11-f04-f05-'));
  const stateDir = join(sb, '_state');
  const keyFile = join(sb, '.studio-seal.key');
  try {
    withEnv(
      {
        STUDIO_GATE_STATE_DIR: stateDir,
        STUDIO_GATE_SEAL_KEY_FILE: keyFile,
        STUDIO_GATE_SEAL_KEY: undefined,
        STUDIO_LOCK_WAIT_MS: '40',
      },
      () => {
        const ws = makeCliRobotProject(sb, 'atomic-rec');
        const sp = blockerMod.getGateStatePath(ws);
        const cbPath = join(ws, '.audit', 'gate-circuit-breaker.json');
        const receiptPath = join(ws, '.audit', 'runtime-verify-full-accept.json');
        mkdirSync(join(ws, '.audit'), { recursive: true });
        const corruptRaw = '{ corrupt_cb';
        writeFileSync(cbPath, corruptRaw);

        const lock = blockerMod.lockState(sp);
        assert.equal(lock.ok, true);
        try {
          const recBusy = blockerMod.recoverCorruptStudioState({
            workspaceDir: ws,
            confirmOwner: '老板授权测试锁忙时不得半提交',
            verifyCmd: process.execPath,
            verifyArgs: ['scripts/full-accept-robot.mjs'],
          });
          assert.equal(recBusy.ok, false);
          assert.equal(recBusy.code, 'STATE_LOCK_BUSY');
          assert.equal(readFileSync(cbPath, 'utf8'), corruptRaw, '锁忙失败后损坏熔断必须原样保留');
          assert.equal(existsSync(receiptPath), false, '锁忙失败后不得残留恢复回执');
        } finally {
          lock.release();
        }

        for (const fault of ['archive', 'state_write', 'receipt_commit', 'snapshot']) {
          const rFault = blockerMod.recoverCorruptStudioState({
            workspaceDir: ws,
            confirmOwner: `老板授权故障注入回滚验证-${fault}`,
            verifyCmd: process.execPath,
            verifyArgs: ['scripts/full-accept-robot.mjs'],
            _injectFault: fault,
          });
          assert.equal(rFault.ok, false, `故障注入 ${fault} 必须返回失败`);
          assert.equal(rFault.rolledBack, true, `故障注入 ${fault} 必须触发事务回滚`);
          assert.equal(readFileSync(cbPath, 'utf8'), corruptRaw, `故障注入 ${fault} 回滚后损坏熔断必须原样恢复`);
          assert.equal(existsSync(receiptPath), false, `故障注入 ${fault} 回滚后绝不得残留有效签发回执`);
        }

        const wNoop = receiptMod.runWitnessedTargetProcess({ workspaceDir: ws, commandArgs: ['echo', 'fake'] });
        assert.equal(wNoop.ok, false);
        assert.equal(wNoop.error, 'WITNESS_NOOP_CMD_FORBIDDEN');
        const selfPath = join(ws, 'scripts', 'full-accept-robot.mjs');
        const wSelf = receiptMod.runWitnessedTargetProcess({
          workspaceDir: ws,
          commandArgs: [process.execPath, 'scripts/full-accept-robot.mjs'],
          selfScriptAbs: selfPath,
        });
        assert.equal(wSelf.ok, false);
        assert.equal(wSelf.error, 'WITNESS_SELF_SCRIPT_FORBIDDEN');

        const rOk = blockerMod.recoverCorruptStudioState({
          workspaceDir: ws,
          confirmOwner: '老板授权无故障最终恢复验证',
          verifyCmd: process.execPath,
          verifyArgs: ['scripts/full-accept-robot.mjs'],
        });
        assert.equal(rOk.ok, true, JSON.stringify(rOk));
        assert.equal(rOk.evidenceTrustScope, 'target_process_observed');
        assert.equal(receiptMod.readCircuitBreakerStatus(ws).tripped, false);
        assert.equal(existsSync(receiptPath), true);
      },
    );
  } finally {
    try {
      rmSync(sb, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    } catch {}
  }
});

test('CR-12 (Re-audit Finding 06): 锁冲突下 kill 与 edit 显式报错+签名补偿队列+未落盘期间 Fail-Closed+解锁后幂等回放不重复计数', () => {
  const sb = mkdtempSync(join(tmpdir(), 'cr12-f06-'));
  const stateDir = join(sb, '_state');
  const keyFile = join(sb, '.studio-seal.key');
  try {
    withEnv(
      {
        STUDIO_GATE_STATE_DIR: stateDir,
        STUDIO_GATE_SEAL_KEY_FILE: keyFile,
        STUDIO_GATE_SEAL_KEY: undefined,
        STUDIO_LOCK_WAIT_MS: '40',
      },
      () => {
        const ws = makeCliRobotProject(sb, 'pending-events');
        const sp = blockerMod.getGateStatePath(ws);
        const initSt = blockerMod.loadGateState(sp, ws);
        initSt.activeVerifyTaskIds = { 'task-v1': { startedAt: Date.now(), cmd: 'npm run verify:accept' } };
        initSt.runtimeVerifyPassedAt = Date.now() - 1000;
        assert.equal(blockerMod.saveGateState(sp, initSt).ok, true);

        const lock = blockerMod.lockState(sp);
        assert.equal(lock.ok, true);
        let killRet;
        let editRet;
        try {
          killRet = postToolMod.evaluatePostToolGate({
            cwd: ws,
            workspacePaths: [ws],
            conversationId: 'conv-f06',
            toolCall: { id: 'call-kill-1', name: 'manage_task', args: { Action: 'kill', TaskId: 'task-v1' } },
          });
          assert.equal(killRet.statePersistFailed, true, '锁忙时 kill 必须显式报告 statePersistFailed');
          assert.equal(killRet.queuedPendingEvent, true, '锁忙时 kill 必须写入签名待补偿事件队列');

          editRet = postToolMod.evaluatePostToolGate({
            cwd: ws,
            workspacePaths: [ws],
            conversationId: 'conv-f06',
            toolCall: { id: 'call-edit-1', name: 'edit_file', args: { Path: join(ws, 'src', 'app.mjs') } },
          });
          assert.equal(editRet.statePersistFailed, true, '锁忙时 edit 必须显式报告 statePersistFailed');
          assert.equal(editRet.queuedPendingEvent, true);

          const overlaySt = blockerMod.loadGateState(sp, ws);
          assert.equal(overlaySt.hasUnflushedPendingEvents, true);
          assert.equal(Boolean(overlaySt.activeVerifyTaskIds?.['task-v1']), false);
          assert.ok(overlaySt.codeMutatedAt > 0);
          assert.equal(overlaySt.sessionActivityByConvId?.['conv-f06']?.writeToolCount, 1);

          const stopLocked = stopMod.evaluateStopGate({ cwd: ws, workspacePaths: [ws], conversationId: 'conv-f06' });
          assert.equal(stopLocked.decision, 'continue', '存在未落盘待补偿事件且锁忙时 Stop 必须 Fail-Closed 拦截');
          assert.match(String(stopLocked.reason || ''), /STATE_LOCK_BUSY_PENDING_EVENTS/);
        } finally {
          lock.release();
        }

        const drainedSt = blockerMod.loadGateState(sp, ws);
        assert.equal(drainedSt.hasUnflushedPendingEvents, false);
        assert.ok(drainedSt.codeMutatedAt > 0);
        assert.equal(
          drainedSt.sessionActivityByConvId?.['conv-f06']?.writeToolCount,
          1,
          '解锁回放后 writeToolCount 必须精确为 1',
        );

        const reapplied = blockerMod.applyPendingEventToState(drainedSt, {
          eventId: editRet.eventId,
          kind: 'product_mutation',
          at: Date.now(),
          convId: 'conv-f06',
          prodFiles: ['src/app.mjs'],
          writeToolDelta: 1,
        });
        assert.equal(reapplied, false, '重复 eventId 回放必须被幂等忽略');
        assert.equal(drainedSt.sessionActivityByConvId?.['conv-f06']?.writeToolCount, 1);
      },
    );
  } finally {
    try {
      rmSync(sb, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    } catch {}
  }
});

test('CR-13 (Re-audit Item 6): 远端策略统一、禁 docs-only/app_id=-1、tag ruleset 详查与 commit CI / releaseEligibility 分离', () => {
  const repoOk = { ok: true, httpStatus: 200, data: { default_branch: 'main', permissions: { admin: false } } };
  const fullProtResp = {
    ok: true,
    httpStatus: 200,
    data: {
      required_status_checks: {
        checks: [
          { context: 'verify (20)', app_id: 15368 },
          { context: 'verify (24)', app_id: 15368 },
        ],
      },
      enforce_admins: { enabled: true },
      allow_force_pushes: { enabled: false },
    },
  };
  const policy = remoteMod.resolveEffectiveRemoteTrustPolicy(KIT_ROOT);
  assert.deepEqual(policy.requiredChecks, ['verify (20)', 'verify (24)'], '会话与预检统一策略必须自动推导出双矩阵检查');
  assert.deepEqual(policy.allowedAppIds, [15368], '自动推导策略必须默认限定 GitHub Actions app_id=15368');

  const docsOnlyProbe = remoteMod.evaluateGitHubProtectionProbe({
    branch: 'main',
    repoResp: repoOk,
    protectionResp: {
      ok: true,
      data: {
        required_status_checks: { checks: [{ context: 'docs-only', app_id: -1 }] },
        enforce_admins: { enabled: true },
        allow_force_pushes: { enabled: false },
      },
    },
  });
  assert.equal(docsOnlyProbe.ok, false);
  assert.ok(docsOnlyProbe.issues.some((i) => i.code === 'REQUIRED_STATUS_CHECK_APP_MISMATCH'));
  assert.ok(docsOnlyProbe.issues.some((i) => i.code === 'REQUIRED_STATUS_CHECK_INSUFFICIENT_DOCS_ONLY'));

  const pfBadTag = preflightMod.evaluateReleasePreflight({
    repoInfo: { owner: 'org', repo: 'demo' },
    branch: 'main',
    expectedBranch: 'main',
    requiredChecks: policy.requiredChecks,
    allowedAppIds: policy.allowedAppIds,
    repoPermResp: repoOk,
    protectionResp: fullProtResp,
    tagRulesetResp: {
      ok: true,
      httpStatus: 200,
      data: [
        {
          id: 99,
          name: 'other-tags',
          target: 'tag',
          enforcement: 'active',
          conditions: { ref_name: { include: ['refs/tags/other*'], exclude: [] } },
          rules: [{ type: 'deletion' }],
        },
      ],
    },
  });
  assert.equal(pfBadTag.ok, false);
  assert.equal(pfBadTag.passed, false);
  assert.equal(pfBadTag.tagProtection, 'insufficient');
  assert.equal(pfBadTag.releaseEligibility.releasable, false);

  const validTagRuleset = {
    ok: true,
    httpStatus: 200,
    data: [
      {
        id: 1,
        name: 'protect-v-tags',
        target: 'tag',
        enforcement: 'active',
        conditions: { ref_name: { include: ['refs/tags/v*'], exclude: [] } },
        rules: [{ type: 'deletion' }, { type: 'non_fast_forward' }],
      },
    ],
  };
  const pfMissingShaCi = preflightMod.evaluateReleasePreflight({
    repoInfo: { owner: 'org', repo: 'demo' },
    branch: 'main',
    expectedBranch: 'main',
    requiredChecks: policy.requiredChecks,
    allowedAppIds: policy.allowedAppIds,
    repoPermResp: repoOk,
    protectionResp: fullProtResp,
    tagRulesetResp: validTagRuleset,
    targetCommitSha: 'abcdef1234567890abcdef1234567890abcdef12',
    commitCheckRunsResp: {
      ok: true,
      httpStatus: 200,
      data: {
        check_runs: [
          {
            name: 'verify (20)',
            head_sha: 'abcdef1234567890abcdef1234567890abcdef12',
            status: 'completed',
            conclusion: 'success',
            app: { id: 15368 },
          },
        ],
      },
    },
  });
  assert.equal(pfMissingShaCi.protectionConfigCheck.ok, true, '保护配置自身应为 ok');
  assert.equal(pfMissingShaCi.commitCiCheck.ok, false, '目标 SHA 缺 verify (24) 时 commitCiCheck 必须失败');
  assert.equal(pfMissingShaCi.releaseEligibility.releasable, false, '缺目标提交 CI 时绝不得输出可发布');
  assert.equal(pfMissingShaCi.passed, false);

  const pfFullPass = preflightMod.evaluateReleasePreflight({
    repoInfo: { owner: 'org', repo: 'demo' },
    branch: 'main',
    expectedBranch: 'main',
    requiredChecks: policy.requiredChecks,
    allowedAppIds: policy.allowedAppIds,
    repoPermResp: repoOk,
    protectionResp: fullProtResp,
    tagRulesetResp: validTagRuleset,
    targetCommitSha: 'abcdef1234567890abcdef1234567890abcdef12',
    commitCheckRunsResp: {
      ok: true,
      httpStatus: 200,
      data: {
        check_runs: [
          {
            name: 'verify (20)',
            head_sha: 'abcdef1234567890abcdef1234567890abcdef12',
            status: 'completed',
            conclusion: 'success',
            app: { id: 15368 },
          },
          {
            name: 'verify (24)',
            head_sha: 'abcdef1234567890abcdef1234567890abcdef12',
            status: 'completed',
            conclusion: 'success',
            app: { id: 15368 },
          },
        ],
      },
    },
  });
  assert.equal(pfFullPass.protectionConfigCheck.ok, true);
  assert.equal(pfFullPass.commitCiCheck.ok, true);
  assert.equal(pfFullPass.releaseEligibility.releasable, true);
  assert.equal(pfFullPass.passed, true);
});
