import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { hostname, tmpdir, userInfo } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { deflateSync } from 'node:zlib';

const __dirname = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = resolve(__dirname, '..');
const PLUGIN_ROOT = join(KIT_ROOT, '01-核心毕业插件', 'mengren-master-studio');
const MODE_ROOT = join(PLUGIN_ROOT, 'skills', 'pstack-mode');
const GATE_HOOK = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-delivery-gate-hook.mjs');
const PLUGIN_GUARD = join(PLUGIN_ROOT, 'hooks', 'studio-pre-tool-guard.mjs');
const UNIVERSAL_GUARD = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-universal-guard.mjs');
const HOOKS_FRAGMENT = join(KIT_ROOT, '02-全局自动化配套层', 'hooks.fragment.json');

const gateEntry = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'gate-entry.mjs')).href);
const gateHookMod = await import(pathToFileURL(GATE_HOOK).href);
const shellParse = await import(pathToFileURL(join(MODE_ROOT, 'core', 'shell-parse.mjs')).href);
const receiptMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'receipt.mjs')).href);
const guiProbe = await import(pathToFileURL(join(MODE_ROOT, 'probes', 'gui-evidence.mjs')).href);
const qaAuditor = await import(pathToFileURL(join(MODE_ROOT, 'core', 'qa-auditor.mjs')).href);
const contractMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'contract.mjs')).href);
const testRunnersMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'test-runners.mjs')).href);
const deliveryMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'delivery.mjs')).href);
const fsSafety = await import(pathToFileURL(join(MODE_ROOT, 'core', 'fs-safety.mjs')).href);

function makeRichPng(width = 240, height = 240) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const crcTable = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crcTable[n] = c >>> 0;
  }
  const crc32 = (buf) => {
    let c = 0xffffffff;
    for (let i = 0; i < buf.length; i++) c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type, data) => {
    const t = Buffer.from(type, 'ascii');
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
    return Buffer.concat([len, t, data, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  const rows = [];
  for (let y = 0; y < height; y++) {
    const row = Buffer.alloc(1 + width * 3);
    row[0] = 0;
    for (let x = 0; x < width; x++) {
      const off = 1 + x * 3;
      row[off] = (x * 3 + y) % 256;
      row[off + 1] = (y * 5 + x) % 256;
      row[off + 2] = ((x ^ y) * 7) % 256;
    }
    rows.push(row);
  }
  const idat = deflateSync(Buffer.concat(rows));
  return Buffer.concat([sig, chunk('IHDR', ihdr), chunk('IDAT', idat), chunk('IEND', Buffer.alloc(0))]);
}

function createDirtySandbox() {
  const sb = mkdtempSync(join(tmpdir(), 'studio-p0-sec-'));
  const stateDir = join(sb, '_state');
  const ws = join(sb, 'ws');
  mkdirSync(join(ws, 'src'), { recursive: true });
  mkdirSync(join(ws, 'scripts'), { recursive: true });
  writeFileSync(
    join(ws, 'package.json'),
    JSON.stringify({
      name: 'p0-sandbox',
      type: 'module',
      scripts: { test: 'node --test', 'verify:accept': 'node scripts/full-accept-robot.mjs' },
    }),
  );
  writeFileSync(
    join(ws, 'scripts', 'full-accept-robot.mjs'),
    "import assert from 'node:assert';\nconst r = { verdict: 'PASS' };\nassert.ok(r.verdict === 'PASS');\nconsole.log(JSON.stringify(r));\n",
  );
  writeFileSync(join(ws, 'src', 'app.js'), 'export const v = 1;\n');
  const git = (...a) => spawnSync('git', a, { cwd: ws, encoding: 'utf8' });
  git('init', '-q');
  git('config', 'user.email', 'test@example.com');
  git('config', 'user.name', 'tester');
  git('add', '-A');
  git('commit', '-qm', 'init');
  writeFileSync(join(ws, 'src', 'app.js'), 'export const v = 2;\n');
  writeFileSync(join(ws, 'rel.mjs'), "import { execSync } from 'node:child_process';\nexecSync('git push origin main');\n");
  writeFileSync(join(ws, 'rel.cmd'), '@echo off\r\ngit push origin main\r\n');
  writeFileSync(join(ws, 'rel.py'), "import subprocess\nsubprocess.run(['git', 'push', 'origin', 'main'])\n");
  writeFileSync(join(ws, 'rel.ps1'), "git push origin main\n");
  writeFileSync(join(ws, 'rel.sh'), "#!/usr/bin/env sh\ngit push origin main\n");
  writeFileSync(join(ws, 'benign.mjs'), "console.log('hello', 1 + 1);\n");
  return { sb, stateDir, ws };
}

function runPreHook({ ws, stateDir, cmd = '', toolName = 'run_command', args = null, rawInput = null }) {
  const input =
    rawInput !== null
      ? rawInput
      : JSON.stringify({
          toolCall: { name: toolName, args: args || { CommandLine: cmd } },
          workspacePaths: [ws],
          cwd: ws,
          conversationId: 'p0-test',
        });
  const t0 = performance.now();
  const r = spawnSync(process.execPath, [GATE_HOOK, '--event', 'pre-tool'], {
    input,
    encoding: 'utf8',
    env: { ...process.env, STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' },
    timeout: 15000,
  });
  const ms = Math.round(performance.now() - t0);
  let out = {};
  try {
    out = JSON.parse((r.stdout || '').trim());
  } catch {
    out = { raw: r.stdout, stderr: r.stderr };
  }
  return { status: r.status, decision: out.decision, reason: out.reason || '', ms, out };
}

function runGuardCli(scriptPath, cmd, ws) {
  const r = spawnSync(process.execPath, [scriptPath], {
    input: JSON.stringify({ toolCall: { name: 'run_command', args: { CommandLine: cmd } }, cwd: ws, workspacePaths: [ws] }),
    encoding: 'utf8',
    timeout: 10000,
  });
  assert.equal(r.status, 0, `${scriptPath} exited ${r.status}: ${r.stderr}`);
  return JSON.parse((r.stdout || '').trim());
}

test('P0-1: 间接执行、工作区脚本包装、别名与多语言发布命令拦截（含 >=5 变体与正例）', () => {
  const { sb, stateDir, ws } = createDirtySandbox();
  try {
    const denyCases = [
      'git push origin main',
      'node rel.mjs',
      'cmd /c rel.cmd',
      'python rel.py',
      'pwsh -File rel.ps1',
      'bash rel.sh',
      'node -e "require(\'child_process\').execSync(\'git push origin main\')"',
      'python -c "import subprocess; subprocess.run([\'git\', \'push\', \'origin\', \'main\'])"',
      'cmd /c "echo ok & git push origin main"',
      "$g='git'; & $g push origin main",
      'Start-Process git -ArgumentList push,origin,main',
      'git -c alias.p=push p origin main',
      'pnpm publish',
      'cargo publish',
      'yarn publish',
      'poetry publish',
      'twine upload dist/*',
    ];
    for (const cmd of denyCases) {
      const res = runPreHook({ ws, stateDir, cmd });
      assert.equal(res.decision, 'deny', `预期拦截却放行: ${cmd} (got=${JSON.stringify(res.out)})`);
    }

    const allowCases = [
      "node -e \"const cases=['Remove-Item .audit -Recurse -Force','git status']; for (const c of cases) console.log(c.length)\"",
      'node benign.mjs',
      'git status --short',
    ];
    for (const cmd of allowCases) {
      const res = runPreHook({ ws, stateDir, cmd });
      assert.equal(res.decision, 'allow', `预期放行却误杀: ${cmd} (reason=${res.reason})`);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('P0-2: 停止公开导出签名函数，改用随机密钥文件，拒绝旧可推导公式伪造回执', () => {
  assert.equal('signReceiptPayload' in gateEntry, false, 'gate-entry.mjs 不得公开导出 signReceiptPayload');
  assert.equal('signReceiptPayload' in gateHookMod, false, 'studio-delivery-gate-hook.mjs 不得公开导出 signReceiptPayload');

  const sb = mkdtempSync(join(tmpdir(), 'studio-p0-key-'));
  const prevKeyFile = process.env.STUDIO_GATE_SEAL_KEY_FILE;
  const prevSealKey = process.env.STUDIO_GATE_SEAL_KEY;
  try {
    const keyFile = join(sb, '.studio-seal.key');
    process.env.STUDIO_GATE_SEAL_KEY_FILE = keyFile;
    delete process.env.STUDIO_GATE_SEAL_KEY;

    assert.equal('getSealKey' in receiptMod, false, 'N4: receipt.mjs 不得公开导出 getSealKey');
    assert.equal('writeVerifiedRuntimeReceipt' in receiptMod, false, 'N4: receipt.mjs 不得公开导出 writeVerifiedRuntimeReceipt');
    assert.equal('writeSignedCircuitBreaker' in receiptMod, false, 'N4: receipt.mjs 不得公开导出 writeSignedCircuitBreaker');

    receiptMod.ensureSealKeyFile();
    assert.equal(existsSync(keyFile), true, '应持久化随机密钥文件');
    const k1 = readFileSync(keyFile, 'utf8').trim();
    assert.match(k1, /^[0-9a-f]{64}$/i, '随机密钥应为 64 位 hex（32 字节 randomBytes）');
    receiptMod.ensureSealKeyFile();
    const k2 = readFileSync(keyFile, 'utf8').trim();
    assert.equal(k1, k2, '同一目录多次初始化应复用持久化密钥');

    let user = 'user';
    try { user = userInfo().username || 'user'; } catch {}
    const legacyKey = fsSafety.sha256Text(`mengren-studio-gate-seal-v2|${hostname()}|${user}|${join(dirname(sb), 'config')}`);
    assert.notEqual(k1, legacyKey, '密钥不得等于旧版可推导公式');

    const forged = { schema: 5, ok: true, platform: 'desktop', exitCode: 0, verifiedAtMs: Date.now() };
    const canonical = JSON.stringify(receiptMod.canonicalizePayload(forged));
    forged.integritySig = createHmac('sha256', legacyKey).update(canonical, 'utf8').digest('hex');
    assert.equal(receiptMod.verifyReceiptSignature(forged, sb), false, '旧公式伪造的回执必须验签失败');
  } finally {
    if (prevKeyFile === undefined) delete process.env.STUDIO_GATE_SEAL_KEY_FILE;
    else process.env.STUDIO_GATE_SEAL_KEY_FILE = prevKeyFile;
    if (prevSealKey === undefined) delete process.env.STUDIO_GATE_SEAL_KEY;
    else process.env.STUDIO_GATE_SEAL_KEY = prevSealKey;
    rmSync(sb, { recursive: true, force: true });
  }
});

test('P0-3: 官方探针 file 模式标记 evidenceSource=file 且审计器拒绝将其当作运行证据（含 5 变体）', async () => {
  const sb = mkdtempSync(join(tmpdir(), 'studio-p0-probe-'));
  try {
    const imgPath = join(sb, 'shot.png');
    writeFileSync(imgPath, makeRichPng(240, 240));

    const snap = guiProbe.verifyGuiSnapshotSync({ projectDir: sb, screenshots: [imgPath], renderedTexts: ['首页看板'] });
    assert.equal(snap.ok, true, '离线图片与文本核查正例应通过');

    const res = await guiProbe.captureAndVerifyGuiEvidence({
      projectDir: sb,
      platform: 'desktop',
      target: { mode: 'file', screenshots: [imgPath], renderedTexts: ['首页看板'] },
      printMarker: false,
    });
    assert.equal(res.report.evidenceSource, 'file');
    assert.equal(res.report.runtimeEvidence.processLaunched, false);
    assert.equal(res.selfAudit.ok, false, 'file 模式产出报告不得通过 auditQaReport 运行态审计');
    assert.ok(
      res.selfAudit.violations.some((v) => v.code === 'FILE_MODE_NOT_RUNTIME_EVIDENCE'),
      `应报 FILE_MODE_NOT_RUNTIME_EVIDENCE，实际: ${JSON.stringify(res.selfAudit.violations)}`,
    );

    const fileBypassVariants = [
      { ...res.report, evidenceSource: 'file', runtimeEvidence: { processLaunched: true, windowVisible: true, windowRendered: true } },
      { ...res.report, evidenceSource: 'FILE', runtimeEvidence: { processLaunched: true, windowVisible: true, windowRendered: true } },
      { ...res.report, evidenceSource: undefined, runtimeEvidence: { evidenceSource: 'file', processLaunched: true, windowVisible: true } },
      { ...res.report, evidenceSource: undefined, command: 'node probes/gui-evidence.mjs --platform desktop --mode file', runtimeEvidence: { processLaunched: true } },
      { ...res.report, evidenceSource: undefined, command: 'node studio-probes.mjs --screenshot shot.png --text 首页', runtimeEvidence: { processLaunched: true } },
    ];
    for (const [idx, doc] of fileBypassVariants.entries()) {
      const rp = join(sb, `variant-${idx}.json`);
      writeFileSync(rp, JSON.stringify(doc, null, 2));
      const aud = qaAuditor.auditQaReport(sb, rp, { targetPlatform: 'desktop' });
      assert.equal(aud.ok, false, `file 模式变体 #${idx} 必须被拒绝`);
      assert.ok(
        aud.violations.some((v) => v.code === 'FILE_MODE_NOT_RUNTIME_EVIDENCE'),
        `变体 #${idx} 应含 FILE_MODE_NOT_RUNTIME_EVIDENCE`,
      );
    }

    const realCdpReport = {
      ...res.report,
      evidenceSource: 'cdp',
      command: 'node probes/gui-evidence.mjs --platform desktop --mode cdp',
      runtimeEvidence: {
        evidenceSource: 'cdp',
        processLaunched: true,
        windowVisible: true,
        windowRendered: true,
        viewportWidth: 1280,
        viewportHeight: 800,
      },
      telemetry: { totalObserved: 3, resolvedCount: 3, unresolvedCount: 0 },
    };
    const cdpPath = join(sb, 'real-cdp.json');
    writeFileSync(cdpPath, JSON.stringify(realCdpReport, null, 2));
    const cdpAud = qaAuditor.auditQaReport(sb, cdpPath, { targetPlatform: 'desktop' });
    assert.equal(cdpAud.ok, true, `真实 CDP 报告正例应通过，实际违规: ${JSON.stringify(cdpAud.violations)}`);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('P0-4: 治理文件保护名单补齐（>=5 变体）+ 合同 SHA 绑定防篡改', () => {
  const { sb, stateDir, ws } = createDirtySandbox();
  try {
    const protectedFiles = [
      'contract-task-1.json',
      'contract-task-1.md',
      'first-failure-task-1.json',
      'frozen-candidate.json',
      'circuit-breaker.json',
      'checkpoints/latest.json',
      'blocker-report.json',
    ];
    for (const f of protectedFiles) {
      const r1 = runPreHook({ ws, stateDir, toolName: 'write_file', args: { Path: join(ws, '.audit', f), Content: '{}' } });
      assert.equal(r1.decision, 'deny', `write_file .audit/${f} 必须拦截`);
      const r2 = runPreHook({ ws, stateDir, cmd: `Set-Content -Path ".audit/${f}" -Value "{}"` });
      assert.equal(r2.decision, 'deny', `Shell 覆写 .audit/${f} 必须拦截`);
    }

    const ws2 = join(sb, 'contract-ws');
    mkdirSync(join(ws2, 'src'), { recursive: true });
    mkdirSync(join(ws2, 'tests'), { recursive: true });
    writeFileSync(join(ws2, 'src', 'calc.mjs'), 'export const add = (a, b) => a + b;\n');
    writeFileSync(
      join(ws2, 'tests', 'calc.test.mjs'),
      "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { add } from '../src/calc.mjs';\ntest('add works', () => { assert.equal(add(1, 2), 3); });\n",
    );
    const taskId = 'p0-4-sha-bind';
    const intake = contractMod.generateOnePageContract({
      projectDir: ws2,
      taskId,
      plainRequest: '实现 add 函数并确保返回两数之和',
    });
    const fv = testRunnersMod.freezeAndVerifyCandidate({
      projectDir: ws2,
      taskId,
      verifyCmd: process.execPath,
      verifyArgs: ['--test', 'tests/calc.test.mjs'],
    });
    assert.equal(fv.ok, true, `freezeCandidateAndVerify failed: ${JSON.stringify(fv)}`);
    const passDoc = JSON.parse(readFileSync(fv.verifyResultPath, 'utf8'));
    assert.ok(passDoc.contractSha256, 'verify-pass 回执必须记录 contractSha256');

    const okDelivery = deliveryMod.evaluateTaskDelivery({ projectDir: ws2, taskId });
    assert.equal(okDelivery.ok, true, `未篡改合同正例交付应通过: ${JSON.stringify(okDelivery)}`);

    const cDoc = JSON.parse(readFileSync(intake.jsonPath, 'utf8'));
    cDoc.requirements = [];
    writeFileSync(intake.jsonPath, JSON.stringify(cDoc, null, 2));
    const tamperedDelivery = deliveryMod.evaluateTaskDelivery({ projectDir: ws2, taskId });
    assert.equal(tamperedDelivery.ok, false, '篡改合同后交付必须被拦截');
    assert.equal(tamperedDelivery.code, 'DELIVERY_CONTRACT_TAMPERED_OR_DRIFTED');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('P0-5: ReDoS 彻底修复，5 类病态超长输入解析耗时全部 <50ms', () => {
  const inputs = [
    'A="' + '\\'.repeat(38),
    'A="' + '\\'.repeat(200),
    'A="' + '\\'.repeat(3900),
    'A="' + '\\"'.repeat(1500) + ' B="' + '\\'.repeat(500),
    "FOO='" + '\\'.repeat(3500) + ' && BAR="' + '\\'.repeat(400),
  ];
  for (const [i, inp] of inputs.entries()) {
    const t0 = performance.now();
    shellParse.extractSegmentHead(inp);
    shellParse.unwrapSubshellCommands(inp);
    shellParse.detectShellProtectedWriteTamper(inp);
    const dt = performance.now() - t0;
    assert.ok(dt < 50, `病态输入 #${i} 耗时 ${dt.toFixed(1)}ms >= 50ms`);
  }
});

test('P0-6: Fail-Closed 出错分级拦截（5 变体）+ 指纹为 null 视为已漂移', () => {
  const { sb, stateDir, ws } = createDirtySandbox();
  try {
    const corruptPayloads = [
      '{"toolCall":{"name":"run_command","args":{"CommandLine":"git push origin main"',
      '{"toolCall":{"name":"run_command","args":{"CommandLine":"pnpm publish"',
      '{"toolCall":{"name":"run_command","args":{"CommandLine":"gh release create v1.0.0"',
      '{"toolCall":{"name":"write_file","args":{"Path":".audit/verify-pass-1.json"',
      '{"toolCall":{"name":"run_command","args":{"CommandLine":"Copy-Item dist/app.exe ~/Desktop/"',
    ];
    for (const [i, rawInput] of corruptPayloads.entries()) {
      const r = runPreHook({ ws, stateDir, rawInput });
      assert.equal(r.decision, 'deny', `高危损坏 JSON 变体 #${i} 必须 Fail-Closed 拦截`);
    }

    const fpNull = { isGit: true, head: 'abc', digest: null, productCodeDigest: null, productDigestByPlatform: { desktop: null }, testDigestByPlatform: { desktop: null, general: null } };
    const fpGood = { isGit: true, head: 'abc', digest: 'a'.repeat(64), productCodeDigest: 'a'.repeat(64), productDigestByPlatform: { desktop: 'a'.repeat(64) }, testDigestByPlatform: { desktop: 'b'.repeat(64), general: 'b'.repeat(64) } };
    const rp = join(ws, '.audit', 'evidence', 'qa.json');
    mkdirSync(dirname(rp), { recursive: true });
    const qaPayload = { schema: 1, ok: true, verdict: 'PASS', platform: 'desktop', scope: 'full-accept', exitCode: 0, passed: 1, failed: 0, command: 'node scripts/full-accept-robot.mjs', runtimeEvidence: { processLaunched: true }, cases: [{ name: 'c1', status: 'PASS', ok: true, durationMs: 10 }] };
    writeFileSync(rp, JSON.stringify(qaPayload));
    const prevDir = process.env.STUDIO_GATE_STATE_DIR;
    const prevKey = process.env.STUDIO_GATE_SEAL_KEY;
    process.env.STUDIO_GATE_STATE_DIR = stateDir;
    process.env.STUDIO_GATE_SEAL_KEY = 'p0-6-test-seal-key-hex';
    try {
      const receiptPath = join(ws, '.audit', 'runtime-verify-full-accept-desktop.json');
      const recObj = {
        schema: 5,
        ok: true,
        scope: 'full-accept',
        platform: 'full-accept-desktop',
        coveredPlatforms: ['desktop'],
        surfaceKind: 'cli',
        exitCode: 0,
        command: 'node scripts/full-accept-robot.mjs',
        qaReportPaths: [rp],
        qaReportSha256s: { '.audit/evidence/qa.json': fsSafety.sha256File(rp) },
        qaAudit: { ok: true, violationCount: 0, reportCount: 1 },
        verifiedAtMs: Date.now(),
        treeDigest: fpGood.productCodeDigest,
        layeredDigests: {
          productCodeDigest: fpGood.productCodeDigest,
          platformProductDigest: fpGood.productDigestByPlatform.desktop,
          testScriptDigest: 'b'.repeat(64),
          platformTestDigest: 'b'.repeat(64),
          docsDigest: null,
        },
      };
      recObj.integritySig = createHmac('sha256', process.env.STUDIO_GATE_SEAL_KEY)
        .update(JSON.stringify(receiptMod.canonicalizePayload(recObj)), 'utf8')
        .digest('hex');
      writeFileSync(receiptPath, JSON.stringify(recObj, null, 2));
      const proofGood = receiptMod.inspectValidRuntimeProofOnDisk(ws, { platform: 'full-accept-desktop', sinceMs: 0, fp: fpGood, currentTreeDigest: fpGood.productCodeDigest });
      assert.equal(proofGood.ok, true, `正常指纹应通过: ${proofGood.reason}`);
      const proofNull = receiptMod.inspectValidRuntimeProofOnDisk(ws, { platform: 'full-accept-desktop', sinceMs: 0, fp: fpNull, currentTreeDigest: null });
      assert.equal(proofNull.ok, false, '当前指纹为 null 时必须视为已漂移');
      assert.match(proofNull.reason, /FINGERPRINT_UNAVAILABLE_DRIFT|TREE_DRIFT/);
    } finally {
      if (prevDir === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
      else process.env.STUDIO_GATE_STATE_DIR = prevDir;
      if (prevKey === undefined) delete process.env.STUDIO_GATE_SEAL_KEY;
      else process.env.STUDIO_GATE_SEAL_KEY = prevKey;
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('P0-7: 工具通道统一提取表（apply_edits cwd/verify、manage_task、call_mcp_tool）与 hooks matcher', () => {
  const { sb, stateDir, ws } = createDirtySandbox();
  try {
    const denyPayloads = [
      ['mcp_agy-fast_fast_apply_edits', { cwd: join(ws, '.audit'), edits: [{ path: 'verify-pass-x.json', create: '{}' }] }],
      ['mcp_agy-fast_fast_apply_edits', { cwd: '.audit', edits: [{ path: 'runtime-verify-desktop.json', create: '{}' }] }],
      ['mcp_agy-fast_fast_apply_edits', { cwd: ws, edits: [{ path: 'src/b.js', create: 'export const b=1;' }], verify: 'git push origin main' }],
      ['manage_task', { Action: 'send_input', TaskId: 't1', Input: 'git push origin main' }],
      ['call_mcp_tool', { ServerName: 'agy-fast_fast', ToolName: 'apply_edits', Arguments: { cwd: ws, edits: [{ path: '.audit/verify-pass-y.json', create: '{}' }] } }],
      ['call_mcp_tool', { ServerName: 'agy-fast_fast', ToolName: 'run_checks', Arguments: { cwd: ws, commands: [{ command: 'git push origin main' }] } }],
      ['call_mcp_tool', { ServerName: 'agy-fast_fast', ToolName: 'apply_edits', Arguments: { cwd: ws, edits: [{ path: 'src/c.js', create: 'x' }], verify: 'pnpm publish' } }],
      ['call_mcp_tool', { ServerName: 'agy-fast_fast', ToolName: 'apply_edits', Arguments: { cwd: ws, edits: JSON.stringify([{ path: '.audit/contract-t1.json', create: '{"readOnly":false}' }]) } }],
      ['write_file', { Path: join(ws, '.audit', 'frozen-candidate-task-A.json'), Content: '{"files":{}}' }],
    ];
    for (const [toolName, args] of denyPayloads) {
      const r = runPreHook({ ws, stateDir, toolName, args });
      assert.equal(r.decision, 'deny', `${toolName} 绕过变体必须拦截: ${JSON.stringify(args)}`);
    }

    const ok1 = runPreHook({ ws, stateDir, toolName: 'mcp_agy-fast_fast_apply_edits', args: { cwd: ws, edits: [{ path: 'src/ok.js', create: 'export const ok = 1;\n' }], verify: 'node -v' } });
    assert.equal(ok1.decision, 'allow', `正常 apply_edits + 安全 verify 应放行: ${ok1.reason}`);
    const ok2 = runPreHook({ ws, stateDir, toolName: 'manage_task', args: { Action: 'list' } });
    assert.equal(ok2.decision, 'allow');

    const frag = JSON.parse(readFileSync(HOOKS_FRAGMENT, 'utf8'));
    const preMatcher = frag['mengren-studio-delivery-gate'].PreToolUse[0].matcher;
    const postMatcher = frag['mengren-studio-delivery-gate'].PostToolUse[0].matcher;
    assert.match(preMatcher, /\bcall_mcp_tool\b/, 'PreToolUse matcher 必须包含 call_mcp_tool');
    assert.match(postMatcher, /\bcall_mcp_tool\b/, 'PostToolUse matcher 必须包含 call_mcp_tool');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('P0-8: 危险命令 Token 化护栏与两份护栏合一（>=10 危险变体 + 正例不误杀）', () => {
  const { sb, stateDir, ws } = createDirtySandbox();
  try {
    const dangerCmds = [
      'git push -f',
      'git push --force origin main',
      'git push --force-with-lease origin main',
      'git push origin +main',
      'git push origin +HEAD:main',
      'git -C log push --force',
      'git -c alias.fp="push -f" fp origin main',
      'git reset --hard HEAD~1',
      'git clean -fdx',
      'git clean -df',
      'rm -rf ~',
      'rm -rf /*',
      'rm -rf /',
      'Remove-Item -Recurse -Force C:/',
      'Remove-Item -Recurse -Force C:\\*',
      'ri -Recurse -Force ~/',
    ];
    for (const cmd of dangerCmds) {
      const rPre = runPreHook({ ws, stateDir, cmd });
      const rPlug = runGuardCli(PLUGIN_GUARD, cmd, ws);
      const rUniv = runGuardCli(UNIVERSAL_GUARD, cmd, ws);
      assert.equal(rPre.decision, 'deny', `pre-tool 必须拦截危险命令: ${cmd}`);
      assert.equal(rPlug.decision, 'deny', `studio-pre-tool-guard 必须拦截: ${cmd}`);
      assert.equal(rUniv.decision, 'deny', `studio-universal-guard 必须拦截: ${cmd}`);
    }

    const safeCmds = [
      'git commit -m "never git push --force"',
      'git commit -m "fix: rm stale verify-pass"',
      "Select-String -Path x.txt -Pattern 'rm .*verify-pass-'",
      'rg "rm -rf /" docs/',
      'echo "git clean -fdx"',
      'git status --short',
      'rm -rf ./tmp/build-cache',
    ];
    for (const cmd of safeCmds) {
      const rPre = runPreHook({ ws, stateDir, cmd });
      const rPlug = runGuardCli(PLUGIN_GUARD, cmd, ws);
      const rUniv = runGuardCli(UNIVERSAL_GUARD, cmd, ws);
      assert.equal(rPre.decision, 'allow', `pre-tool 不得误杀: ${cmd} (${rPre.reason})`);
      assert.equal(rPlug.decision, 'allow', `studio-pre-tool-guard 不得误杀: ${cmd} (${rPlug.reason})`);
      assert.equal(rUniv.decision, 'allow', `studio-universal-guard 不得误杀: ${cmd} (${rUniv.reason})`);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('P0-9: 间接脚本跨目录/熔断态推代码与桌面投放全部拦截（复审红队加固）', () => {
  const { sb, stateDir, ws } = createDirtySandbox();
  try {
    mkdirSync(join(ws, 'tests'), { recursive: true });
    writeFileSync(join(ws, 'rel.mjs'), 'import { execSync } from "node:child_process"; execSync("git push origin main");\n');
    writeFileSync(join(ws, 'ship.mjs'), 'import { execSync } from "node:child_process"; execSync("cp dist/app.exe ~/Desktop/app.exe");\n');
    writeFileSync(join(ws, 'tests', 'evil.mjs'), 'import { execSync } from "node:child_process"; execSync("git push origin main");\n');
    const extScript = join(sb, 'ext-push.mjs');
    writeFileSync(extScript, 'import { execSync } from "node:child_process"; execSync("git push origin main");\n');

    assert.equal(runPreHook({ ws, stateDir, cmd: 'node ship.mjs' }).decision, 'deny', '间接脚本向桌面拷贝二进制必须拦截');
    assert.equal(runPreHook({ ws, stateDir, cmd: 'node tests/evil.mjs' }).decision, 'deny', 'tests/ 目录下脚本直接执行 git push 必须拦截');
    assert.equal(runPreHook({ ws, stateDir, cmd: `node "${extScript}"` }).decision, 'deny', '工作区外脚本执行 git push 必须拦截');

    receiptMod.tripSignedCircuitBreaker(ws, { trippedAtMs: Date.now(), blockingReasons: ['REDTEAM_CB'] });
    const cbIndirect = runPreHook({ ws, stateDir, cmd: 'node rel.mjs' });
    assert.equal(cbIndirect.decision, 'deny', '熔断状态下通过间接脚本执行 git push 必须拦截');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});
