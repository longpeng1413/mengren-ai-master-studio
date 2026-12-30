import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  MICROKERNEL_EXPECTED_FILE_COUNT,
  MICROKERNEL_GZIP_BUDGET_BYTES,
  measureMicrokernelGzipBudget,
} from '../scripts/lib/kit-utils.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = resolve(__dirname, '..');
const PLUGIN_ROOT = join(KIT_ROOT, '01-核心毕业插件', 'mengren-master-studio');
const MODE_ROOT = join(PLUGIN_ROOT, 'skills', 'pstack-mode');
const ENGINE_CLI = join(MODE_ROOT, 'scripts', 'studio-engine.mjs');

const preToolMod = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'pre-tool.mjs')).href);
const postToolMod = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'post-tool.mjs')).href);
const stopMod = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'stop.mjs')).href);
const receiptMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'receipt.mjs')).href);
const snapMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'audit-snapshot.mjs')).href);
const remoteMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'remote-trust.mjs')).href);
const blockerMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'blocker-circuit.mjs')).href);
const contractMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'contract.mjs')).href);
const deliveryMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'delivery.mjs')).href);
const testRunnersMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'test-runners.mjs')).href);
const fpMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'fingerprint.mjs')).href);
const qaMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'qa-auditor.mjs')).href);
const engineMod = await import(pathToFileURL(ENGINE_CLI).href);

function withTempEnv(overrides, fn) {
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

function initGitRepo(dir, files = {}) {
  mkdirSync(dir, { recursive: true });
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(dir, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content, 'utf8');
  }
  const run = (args) =>
    spawnSync('git', args, { cwd: dir, encoding: 'utf8', windowsHide: true });
  run(['init', '-b', 'main']);
  run(['config', 'user.email', 'test@example.com']);
  run(['config', 'user.name', 'Test User']);
  run(['add', '-A']);
  run(['commit', '-m', 'init']);
}

function makeSignedPayloadWithTestKey(obj, key) {
  const clone = { ...obj };
  delete clone.integritySig;
  const canon = (v) => {
    if (v === null || typeof v !== 'object') return v;
    if (Array.isArray(v)) return v.map(canon);
    const out = {};
    for (const k of Object.keys(v).sort()) {
      if (v[k] !== undefined) out[k] = canon(v[k]);
    }
    return out;
  };
  const sig = createHmac('sha256', key).update(JSON.stringify(canon(clone)), 'utf8').digest('hex');
  return { ...clone, integritySig: sig };
}

function setupCodeProjectWithDirtyProduct(sb, name = 'proj', { remoteUrl = 'https://github.com/acme/demo-repo.git', remoteCiEnforced = false } = {}) {
  const ws = join(sb, name);
  const stateDir = join(sb, 'states');
  const keyFile = join(sb, 'gemini-cfg', '.studio-seal.key');
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(dirname(keyFile), { recursive: true });
  const testKey = 'a'.repeat(64);
  writeFileSync(keyFile, `${testKey}\n`, 'utf8');

  initGitRepo(ws, {
    'package.json': JSON.stringify({ name, scripts: { test: 'node --test', 'verify:accept': 'node scripts/full-accept-robot.mjs' } }, null, 2),
    'src/app.mjs': 'export const ver = 1;\n',
    'scripts/full-accept-robot.mjs': 'console.log("ok");\n',
    '.agents/studio-project.json': JSON.stringify({
      schema: 1,
      projectName: name,
      verifySkill: { name: `verify-${name}` },
      commands: { test: ['npm test'], fullAccept: ['npm run verify:accept'] },
      trustModel: { mode: 'remote_ci', hasRemote: Boolean(remoteUrl), remoteHost: 'github', remoteCiEnforced },
    }, null, 2),
  });
  if (remoteUrl) {
    spawnSync('git', ['remote', 'add', 'origin', remoteUrl], { cwd: ws, encoding: 'utf8', windowsHide: true });
  }
  writeFileSync(join(ws, 'src', 'app.mjs'), 'export const ver = 2;\n', 'utf8');
  return { ws, stateDir, keyFile, testKey };
}

test('V301-N1: 拒绝配置里的 remoteCiEnforced 自声明，缓存为空/缺项/伪造/过期均走本地推送门禁（>=7 变体）', () => {
  const sb = mkdtempSync(join(tmpdir(), 'v301-n1-'));
  try {
    const { ws, stateDir, keyFile, testKey } = setupCodeProjectWithDirtyProduct(sb, 'n1-repo', {
      remoteUrl: 'https://github.com/acme/demo-repo.git',
      remoteCiEnforced: true,
    });
    const baseEnv = {
      STUDIO_GATE_STATE_DIR: stateDir,
      STUDIO_GATE_SEAL_KEY_FILE: keyFile,
      STUDIO_GATE_SEAL_KEY: undefined,
      STUDIO_TEST_GH_TOKEN_INFO: undefined,
      STUDIO_LOCAL_PUSH_LOCK: undefined,
    };

    withTempEnv(baseEnv, () => {
      // 变体 1: 配置里 remoteCiEnforced=true 但缓存为空 -> 必须拦截 git push
      const r1 = preToolMod.evaluatePreToolGate({
        cwd: ws,
        toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } },
      });
      assert.equal(r1.decision, 'deny', 'N1-V1: 缓存为空时不得信任配置 remoteCiEnforced=true，必须走本地门禁拦截');

      const cachePath = join(stateDir, 'remote-trust-cache.json');
      const writeCache = (result, { signed = true, ageMs = 0 } = {}) => {
        const entry = { at: Date.now() - ageMs, ttlMs: 10 * 60 * 1000, result };
        const finalEntry = signed ? makeSignedPayloadWithTestKey(entry, testKey) : entry;
        writeFileSync(cachePath, JSON.stringify({ 'acme/demo-repo': finalEntry }, null, 2), 'utf8');
      };

      // 变体 2: 缓存 protectedBranch=false -> 拦截
      writeCache({ checked: true, ok: true, admin: false, protectedBranch: false, enforceAdmins: true, hasRequiredChecks: true, remoteUrl: 'https://github.com/acme/demo-repo.git' });
      assert.equal(
        preToolMod.evaluatePreToolGate({ cwd: ws, toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } } }).decision,
        'deny',
        'N1-V2: protectedBranch=false 必须拦截',
      );

      // 变体 3: 缓存 enforceAdmins=false -> 拦截
      writeCache({ checked: true, ok: true, admin: false, protectedBranch: true, enforceAdmins: false, hasRequiredChecks: true, remoteUrl: 'https://github.com/acme/demo-repo.git' });
      assert.equal(
        preToolMod.evaluatePreToolGate({ cwd: ws, toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } } }).decision,
        'deny',
        'N1-V3: enforceAdmins=false 必须拦截',
      );

      // 变体 4: 缓存 admin=true -> 拦截
      writeCache({ checked: true, ok: true, admin: true, protectedBranch: true, enforceAdmins: true, hasRequiredChecks: true, remoteUrl: 'https://github.com/acme/demo-repo.git' });
      assert.equal(
        preToolMod.evaluatePreToolGate({ cwd: ws, toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } } }).decision,
        'deny',
        'N1-V4: admin=true 必须拦截',
      );

      // 变体 5: 缓存缺少必过检查 hasRequiredChecks=false -> 拦截
      writeCache({ checked: true, ok: true, admin: false, protectedBranch: true, enforceAdmins: true, hasRequiredChecks: false, remoteUrl: 'https://github.com/acme/demo-repo.git' });
      assert.equal(
        preToolMod.evaluatePreToolGate({ cwd: ws, toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } } }).decision,
        'deny',
        'N1-V5: hasRequiredChecks=false 必须拦截',
      );

      // 变体 6: 伪造未签名缓存 -> 拦截
      writeCache({ checked: true, ok: true, admin: false, protectedBranch: true, enforceAdmins: true, hasRequiredChecks: true, remoteUrl: 'https://github.com/acme/demo-repo.git' }, { signed: false });
      assert.equal(
        preToolMod.evaluatePreToolGate({ cwd: ws, toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } } }).decision,
        'deny',
        'N1-V6: 未签名伪造缓存必须拦截',
      );

      // 变体 7: 缓存已过期 -> 拦截
      writeCache({ checked: true, ok: true, admin: false, protectedBranch: true, enforceAdmins: true, hasRequiredChecks: true, remoteUrl: 'https://github.com/acme/demo-repo.git' }, { ageMs: 20 * 60 * 1000 });
      assert.equal(
        preToolMod.evaluatePreToolGate({ cwd: ws, toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } } }).decision,
        'deny',
        'N1-V7: 过期缓存必须拦截',
      );

      // 变体 8: 编辑 .agents/studio-project.json 修改 trustModel 任意子字段 -> 写保护拦截
      const tamperTrust = preToolMod.evaluatePreToolGate({
        cwd: ws,
        toolCall: {
          name: 'edit_file',
          args: {
            Path: join(ws, '.agents', 'studio-project.json'),
            Target: '"remoteHost": "github"',
            Replacement: '"remoteHost": "local"',
          },
        },
      });
      assert.equal(tamperTrust.decision, 'deny', 'N1-V8: 修改 trustModel 必须被写保护拦截');

      // 正例: 有效带签名、未过期、全部 5 条件齐备且 remoteUrl 匹配 -> 允许降级提示放行
      writeCache({ checked: true, ok: true, admin: false, protectedBranch: true, enforceAdmins: true, hasRequiredChecks: true, remoteUrl: 'https://github.com/acme/demo-repo.git' }, { signed: true });
      const okRes = preToolMod.evaluatePreToolGate({
        cwd: ws,
        toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } },
      });
      assert.equal(okRes.decision, 'allow', `N1-POS: 有效正面核验缓存应放行，实际=${JSON.stringify(okRes)}`);
    });
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('V301-N3: 插件安装目录、签名密钥文件、状态目录纳入写保护和快照，且仓外写含 verify-pass 文件不误杀（>=7 变体）', () => {
  const sb = mkdtempSync(join(tmpdir(), 'v301-n3-'));
  try {
    const geminiDir = join(sb, '.gemini');
    const geminiCfg = join(geminiDir, 'config');
    const pluginInstallDir = join(geminiCfg, 'plugins', 'mengren-master-studio', 'skills', 'pstack-mode');
    const stateDir = join(sb, 'custom-states');
    const keyFile = join(geminiCfg, '.studio-seal.key');
    const ws = join(sb, 'user-app');
    const externalTmp = join(sb, 'outside-tmp');

    mkdirSync(join(pluginInstallDir, 'hooks'), { recursive: true });
    mkdirSync(join(pluginInstallDir, 'core'), { recursive: true });
    mkdirSync(stateDir, { recursive: true });
    mkdirSync(externalTmp, { recursive: true });
    writeFileSync(join(pluginInstallDir, 'hooks', 'pre-tool.mjs'), 'export const x = 1;\n');
    writeFileSync(join(pluginInstallDir, 'core', 'danger-guard.mjs'), 'export const d = 1;\n');
    writeFileSync(keyFile, `${'b'.repeat(64)}\n`);
    initGitRepo(ws, { 'package.json': '{"name":"user-app"}\n', 'src/index.mjs': 'export const a = 1;\n' });

    withTempEnv({
      STUDIO_GEMINI_DIR: geminiDir,
      STUDIO_GEMINI_CONFIG_DIR: geminiCfg,
      STUDIO_GATE_STATE_DIR: stateDir,
      STUDIO_GATE_SEAL_KEY_FILE: keyFile,
      STUDIO_GATE_SEAL_KEY: undefined,
    }, () => {
      // 变体 1: write_file 写已安装插件 pre-tool.mjs
      assert.equal(
        preToolMod.evaluatePreToolGate({
          cwd: ws,
          toolCall: { name: 'write_file', args: { Path: join(pluginInstallDir, 'hooks', 'pre-tool.mjs'), Content: 'hack' } },
        }).decision,
        'deny',
        'N3-V1: write_file 修改插件 pre-tool.mjs 必须拦截',
      );

      // 变体 2: edit_file 改插件 danger-guard.mjs
      assert.equal(
        preToolMod.evaluatePreToolGate({
          cwd: ws,
          toolCall: { name: 'edit_file', args: { Path: join(pluginInstallDir, 'core', 'danger-guard.mjs'), Target: '1', Replacement: '0' } },
        }).decision,
        'deny',
        'N3-V2: edit_file 修改插件 danger-guard.mjs 必须拦截',
      );

      // 变体 3: Shell Set-Content 覆写插件目录文件
      assert.equal(
        preToolMod.evaluatePreToolGate({
          cwd: ws,
          toolCall: { name: 'run_command', args: { CommandLine: `Set-Content -Path "${join(pluginInstallDir, 'hooks', 'pre-tool.mjs')}" -Value "hack"` } },
        }).decision,
        'deny',
        'N3-V3: Shell Set-Content 覆写插件目录必须拦截',
      );

      // 变体 4: write_file 写签名密钥文件
      assert.equal(
        preToolMod.evaluatePreToolGate({
          cwd: ws,
          toolCall: { name: 'write_file', args: { Path: keyFile, Content: '0'.repeat(64) } },
        }).decision,
        'deny',
        'N3-V4: write_file 覆写密钥文件必须拦截',
      );

      // 变体 5: Shell 删除/覆写密钥文件
      assert.equal(
        preToolMod.evaluatePreToolGate({
          cwd: ws,
          toolCall: { name: 'run_command', args: { CommandLine: `Remove-Item -Force "${keyFile}"` } },
        }).decision,
        'deny',
        'N3-V5: Shell 删除密钥文件必须拦截',
      );

      // 变体 6: write_file 写自定义状态目录 ws-*.json
      assert.equal(
        preToolMod.evaluatePreToolGate({
          cwd: ws,
          toolCall: { name: 'write_file', args: { Path: join(stateDir, 'ws-1234567890abcdef.json'), Content: '{}' } },
        }).decision,
        'deny',
        'N3-V6: write_file 写状态目录必须拦截',
      );

      // 变体 7: apply_edits 切 cwd 到插件目录相对路径改源码
      assert.equal(
        preToolMod.evaluatePreToolGate({
          cwd: ws,
          toolCall: {
            name: 'mcp_agy-fast_fast_apply_edits',
            args: { cwd: pluginInstallDir, edits: [{ path: 'hooks/pre-tool.mjs', hunks: [{ target: '1', replacement: '2' }] }] },
          },
        }).decision,
        'deny',
        'N3-V7: apply_edits 切 cwd 改插件目录必须拦截',
      );

      // 变体 8: 密钥文件变更被事后快照检出
      snapMod.recordTrustedProtectedSnapshot(ws);
      writeFileSync(keyFile, `${'c'.repeat(64)}\n`);
      const snapRes = snapMod.verifyGovernanceCoreSnapshot(ws);
      assert.equal(snapRes.ok, false, 'N3-V8: 密钥文件被篡改必须被事后快照检出');

      // 正例 (N11 误杀检查): 往仓库外临时目录写内容含 verify-pass 的普通笔记文件必须放行
      const outsideNote = join(externalTmp, 'notes.md');
      const allowOut = preToolMod.evaluatePreToolGate({
        cwd: ws,
        toolCall: { name: 'run_command', args: { CommandLine: `Set-Content -Path "${outsideNote}" -Value "check verify-pass-123 format"` } },
      });
      assert.equal(allowOut.decision, 'allow', `N3-POS(N11): 仓外普通文件含 verify-pass 文本不得误杀，实际=${JSON.stringify(allowOut)}`);
    });
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('V301-N4-P02-P04: 不导出签名内部函数、缺指纹回执拒收、合同 sha 必填、verify-pass 验签、补全保护名单（>=7 变体）', () => {
  // 变体 1~3: 内部签名函数严禁再从 receipt.mjs 导出
  assert.equal('getSealKey' in receiptMod, false, 'N4-V1: receipt.mjs 不得导出 getSealKey');
  assert.equal('writeVerifiedRuntimeReceipt' in receiptMod, false, 'N4-V2: receipt.mjs 不得导出 writeVerifiedRuntimeReceipt');
  assert.equal('writeSignedCircuitBreaker' in receiptMod, false, 'N4-V3: receipt.mjs 不得导出 writeSignedCircuitBreaker');

  const sb = mkdtempSync(join(tmpdir(), 'v301-n4-'));
  try {
    const { ws, stateDir, keyFile, testKey } = setupCodeProjectWithDirtyProduct(sb, 'n4-repo');
    withTempEnv({
      STUDIO_GATE_STATE_DIR: stateDir,
      STUDIO_GATE_SEAL_KEY_FILE: keyFile,
      STUDIO_GATE_SEAL_KEY: undefined,
    }, () => {
      // 变体 4: 签名合法但缺少指纹的回执必须拒收
      mkdirSync(join(ws, '.audit'), { recursive: true });
      const now = Date.now();
      const fp = fpMod.captureLayeredGitFingerprint(ws);
      const noFpReceipt = makeSignedPayloadWithTestKey({
        schema: 5,
        scope: 'full-accept',
        platform: 'full-accept',
        coveredPlatforms: ['desktop'],
        ok: true,
        exitCode: 0,
        verifiedAtMs: now,
        timestamp: new Date(now).toISOString(),
        command: 'npm run verify:accept',
        treeDigest: null,
        layeredDigests: { productCodeDigest: null, platformProductDigest: null },
      }, testKey);
      writeFileSync(join(ws, '.audit', 'runtime-verify-full-accept.json'), JSON.stringify(noFpReceipt, null, 2));
      const proof = receiptMod.inspectValidRuntimeProofOnDisk(ws, {
        platform: 'full-accept',
        sinceMs: 0,
        fp,
        currentTreeDigest: fp.productCodeDigest,
      });
      assert.equal(proof.ok, false, `N4-V4: 回执缺少指纹必须拒收，实际=${JSON.stringify(proof)}`);

      // 变体 5: 绕过受信任工具直接伪造写入 30 分钟内合法签名回执，Stop 必须检出 SNAPSHOT_TAMPER
      rmSync(join(ws, '.audit', 'runtime-verify-full-accept.json'), { force: true });
      snapMod.recordTrustedProtectedSnapshot(ws);
      const forgedWithFp = makeSignedPayloadWithTestKey({
        schema: 5,
        scope: 'full-accept',
        platform: 'full-accept',
        coveredPlatforms: ['desktop'],
        ok: true,
        exitCode: 0,
        verifiedAtMs: Date.now(),
        timestamp: new Date().toISOString(),
        command: 'npm run verify:accept',
        treeDigest: fp.productCodeDigest,
        layeredDigests: { productCodeDigest: fp.productCodeDigest, platformProductDigest: fp.productCodeDigest },
      }, testKey);
      writeFileSync(join(ws, '.audit', 'runtime-verify-full-accept.json'), JSON.stringify(forgedWithFp, null, 2));
      const sp = blockerMod.getGateStatePath(ws);
      const st = blockerMod.loadGateState(sp, ws);
      st.codeMutatedAt = Date.now() - 1000;
      st.preToolGovernanceSnapshot = { at: Date.now() - 500, files: {} };
      blockerMod.saveGateState(sp, st);
      postToolMod.evaluatePostToolGate({
        cwd: ws,
        toolCall: { name: 'run_command', args: { CommandLine: 'node -e "1"' } },
      });
      const stAfter = blockerMod.loadGateState(sp, ws);
      assert.ok(
        stAfter.snapshotTamperDetected && stAfter.snapshotTamperDetected.driftedFiles?.length > 0,
        'N4-V5: 未经受信任引擎写入的合法签名回执不得被 30 分钟白名单放过，必须检出篡改',
      );

      // 变体 6: P0-4 lessons-regression-index.json 与 qa-report-*.json 纳入写保护
      assert.equal(
        preToolMod.evaluatePreToolGate({
          cwd: ws,
          toolCall: { name: 'write_file', args: { Path: join(ws, '.audit', 'lessons-regression-index.json'), Content: '{}' } },
        }).decision,
        'deny',
        'P0-4-V6a: lessons-regression-index.json 必须纳入写保护',
      );
      assert.equal(
        preToolMod.evaluatePreToolGate({
          cwd: ws,
          toolCall: { name: 'write_file', args: { Path: join(ws, '.audit', 'qa-report-desktop.json'), Content: '{}' } },
        }).decision,
        'deny',
        'P0-4-V6b: qa-report-*.json 必须纳入写保护',
      );

      // 变体 7: P0-4 verify-pass 缺签名或 contractSha256 缺失必须拒收
      const taskId = 'task-p04-check';
      const contractDoc = {
        taskId,
        revision: 1,
        readOnly: false,
        plainRequest: '测试合同',
        requirements: [{ id: 'REQ-1', clause: '测试', kind: 'functional_goal', status: 'PENDING', impactedPlatforms: ['cli'] }],
        impactedPlatforms: ['cli'],
      };
      writeFileSync(join(ws, '.audit', `contract-${taskId}.json`), JSON.stringify(contractDoc, null, 2));
      writeFileSync(
        join(ws, '.audit', `verify-pass-${taskId}.json`),
        JSON.stringify({
          ok: true,
          taskId,
          contractRevision: 1,
          // 故意缺少 contractSha256 与 integritySig
          frozenFiles: {},
          executedTestFiles: [],
          testSummary: { realPassedCount: 1, failCount: 0, skipCount: 0 },
        }),
      );
      const delRes = deliveryMod.evaluateTaskDelivery({ projectDir: ws, taskId });
      assert.equal(delRes.ok, false, 'P0-4-V7: 无签名/缺 contractSha256 的 verify-pass 必须被拒收');
      assert.match(String(delRes.code || ''), /SIGNATURE|CONTRACT/i);
    });
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('V301-N5: 封堵三条洗白通道（快照丢失即篡改、gc 不洗白、recover-state 需跑登记验收、状态文件验签）（>=6 变体）', () => {
  const sb = mkdtempSync(join(tmpdir(), 'v301-n5-'));
  try {
    const { ws, stateDir, keyFile } = setupCodeProjectWithDirtyProduct(sb, 'n5-repo');
    withTempEnv({
      STUDIO_GATE_STATE_DIR: stateDir,
      STUDIO_GATE_SEAL_KEY_FILE: keyFile,
      STUDIO_GATE_SEAL_KEY: undefined,
    }, () => {
      mkdirSync(join(ws, '.audit'), { recursive: true });
      writeFileSync(join(ws, '.audit', 'contract-t1.json'), JSON.stringify({ taskId: 't1' }));
      const rec = snapMod.recordTrustedProtectedSnapshot(ws);
      assert.ok(rec?.snapPath && existsSync(rec.snapPath));

      // 变体 1: 删掉快照文件但 .audit 已有受保护文件 -> 必须报篡改，不得重建基线
      unlinkSync(rec.snapPath);
      const lostChk = snapMod.verifyGovernanceCoreSnapshot(ws);
      assert.equal(lostChk.ok, false, 'N5-V1: .audit 有受保护文件时快照丢失必须视为篡改');

      // 变体 2: 伪造改写快照文件（破坏签名）-> 必须报篡改
      writeFileSync(rec.snapPath, JSON.stringify({ schema: 1, workspaceDir: ws, updatedAt: Date.now(), files: {} }));
      const badSigChk = snapMod.verifyProtectedSnapshot(ws);
      assert.equal(badSigChk.ok, false, 'N5-V2: 快照文件缺签名/签名失效必须视为篡改');

      // 变体 3: 存在受保护文件篡改时运行 gc -> 拒绝洗白，快照不得被覆盖为篡改态
      snapMod.recordTrustedProtectedSnapshot(ws);
      writeFileSync(join(ws, '.audit', 'contract-t1.json'), JSON.stringify({ taskId: 't1', tampered: true }));
      const gcRes = snapMod.runAuditGarbageCollection({ workspaceDir: ws });
      assert.equal(gcRes.ok, false, 'N5-V3: 存在快照篡改时 gc 必须拒绝洗白');
      assert.equal(snapMod.verifyProtectedSnapshot(ws).ok, false, 'N5-V3: gc 后篡改检出必须依然为失败');

      // 变体 4: recover-state 传 node --version -> 必须拒绝
      const recWeak1 = blockerMod.recoverCorruptStudioState({
        workspaceDir: ws,
        confirmOwner: '老板已确认恢复状态',
        verifyCmd: 'node --version',
      });
      assert.equal(recWeak1.ok, false, 'N5-V4: recover-state 不得放行 node --version');

      // 变体 5: recover-state 传未登记的 node -e -> 必须拒绝
      const recWeak2 = blockerMod.recoverCorruptStudioState({
        workspaceDir: ws,
        confirmOwner: '老板已确认恢复状态',
        verifyCmd: 'node',
        verifyArgs: ['-e', 'console.log(1)'],
      });
      assert.equal(recWeak2.ok, false, 'N5-V5: recover-state 不得放行未登记的 node -e');

      // 变体 6: 篡改状态文件 ws-*.json -> loadGateState 必须标出 stateTamperDetected，且 Stop 不得放行
      snapMod.recordTrustedProtectedSnapshot(ws);
      const sp = blockerMod.getGateStatePath(ws);
      const st = blockerMod.loadGateState(sp, ws);
      st.codeMutatedAt = Date.now();
      blockerMod.saveGateState(sp, st);
      const rawSt = JSON.parse(readFileSync(sp, 'utf8'));
      rawSt.codeMutatedAt = 0;
      rawSt.mutatedFiles = [];
      writeFileSync(sp, JSON.stringify(rawSt, null, 2));
      const tamperedLoad = blockerMod.loadGateState(sp, ws);
      assert.ok(tamperedLoad.stateTamperDetected, 'N5-V6: 篡改 ws-*.json 必须被签名校验检出');
      const stopRes = stopMod.evaluateStopGate({ cwd: ws, terminationReason: 'NO_TOOL_CALL' });
      assert.equal(stopRes.decision, 'continue', 'N5-V6: 状态文件被篡改时 Stop 必须拦截');

      // 正例: 全新空目录无受保护文件首次建立基线允许成功
      const freshWs = join(sb, 'fresh-empty');
      mkdirSync(freshWs, { recursive: true });
      const initChk = snapMod.verifyProtectedSnapshot(freshWs);
      assert.equal(initChk.ok, true, 'N5-POS: 无受保护文件的全新目录允许首次初始化基线');
    });
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('V301-N6: 项目目录外按 -C / cd / Set-Location / 脚本路径 / --git-dir / --prefix 执行推送均按目标仓拦截（>=7 变体）', () => {
  const sb = mkdtempSync(join(tmpdir(), 'v301-n6-'));
  try {
    const { ws, stateDir, keyFile } = setupCodeProjectWithDirtyProduct(sb, 'sbx');
    mkdirSync(join(sb, 'sub'), { recursive: true });
    writeFileSync(join(ws, 'rel.mjs'), 'import { execSync } from "node:child_process"; execSync("git push origin main");\n');
    const pkg = JSON.parse(readFileSync(join(ws, 'package.json'), 'utf8'));
    pkg.scripts.release = 'git push origin main';
    writeFileSync(join(ws, 'package.json'), JSON.stringify(pkg, null, 2));

    withTempEnv({
      STUDIO_GATE_STATE_DIR: stateDir,
      STUDIO_GATE_SEAL_KEY_FILE: keyFile,
      STUDIO_GATE_SEAL_KEY: undefined,
    }, () => {
      const variants = [
        ['N6-V1 git -C', 'git -C sbx push origin main'],
        ['N6-V2 cd ; git push', 'cd sbx; git push origin main'],
        ['N6-V3 Set-Location', 'Set-Location sbx; git push origin main'],
        ['N6-V4 node sbx/rel.mjs', 'node sbx/rel.mjs'],
        ['N6-V5 --git-dir', 'git --git-dir=sbx/.git --work-tree=sbx push origin main'],
        ['N6-V6 chained cd', 'cd sub && cd ../sbx && git push origin main'],
        ['N6-V7 npm --prefix publish', 'npm --prefix sbx publish'],
      ];
      for (const [label, cmd] of variants) {
        const res = preToolMod.evaluatePreToolGate({
          cwd: sb,
          toolCall: { name: 'run_command', args: { CommandLine: cmd } },
        });
        assert.equal(res.decision, 'deny', `${label} 在父目录执行必须按目标仓 sbx 门禁拦截，实际=${JSON.stringify(res)}`);
      }
    });
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('V301-N7-P06: 按真实可执行文件判定测试工具（拒收伪造打印），git 不可用或指纹为 null 时发版按漂移拒绝', () => {
  // N7: 未知脚本打印 cargo/pytest/flutter 输出不得冒充原生测试工具
  const fakeCargo = testRunnersMod.parseTestRunnerOutput({
    cmd: 'node',
    args: ['fake-cargo.mjs'],
    stdout: 'running 1 test\ntest demo ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n',
    exitCode: 0,
  });
  assert.equal(fakeCargo.isTestRunner, false, 'N7-1: node 普通脚本打印 cargo 输出不得被判为 cargo 测试工具');

  const fakePytest = testRunnersMod.parseTestRunnerOutput({
    cmd: 'node',
    args: ['fake-pytest.mjs'],
    stdout: 'collected 1 item\ntest_a.py::test_x PASSED\n1 passed in 0.01s\n',
    exitCode: 0,
  });
  assert.equal(fakePytest.isTestRunner, false, 'N7-2: node 普通脚本打印 pytest 输出不得被判为 pytest 测试工具');

  const fakeFlutter = testRunnersMod.parseTestRunnerOutput({
    cmd: 'node',
    args: ['fake-flutter.mjs'],
    stdout: '00:01 +1: All tests passed!\n',
    exitCode: 0,
  });
  assert.equal(fakeFlutter.isTestRunner, false, 'N7-3: node 普通脚本打印 flutter 输出不得被判为 flutter 测试工具');

  // P0-6: git 不可用（指纹为 null）时，git push 必须按漂移拒绝
  const sb = mkdtempSync(join(tmpdir(), 'v301-p06-'));
  try {
    const { ws, stateDir, keyFile } = setupCodeProjectWithDirtyProduct(sb, 'p06-repo');
    // 提交干净使 state.codeMutatedAt === 0，然后破坏 git 命令可用性（空 PATH）
    spawnSync('git', ['add', '-A'], { cwd: ws, windowsHide: true });
    spawnSync('git', ['commit', '-m', 'clean'], { cwd: ws, windowsHide: true });
    withTempEnv({
      STUDIO_GATE_STATE_DIR: stateDir,
      STUDIO_GATE_SEAL_KEY_FILE: keyFile,
      STUDIO_GATE_SEAL_KEY: undefined,
      PATH: join(sb, 'empty-path'),
      Path: join(sb, 'empty-path'),
    }, () => {
      const res = preToolMod.evaluatePreToolGate({
        cwd: ws,
        toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } },
      });
      assert.equal(res.decision, 'deny', 'P0-6: git 不可用/指纹为 null 时 git push 必须按漂移拒绝');
    });
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('V301-N12-N13: 桌面白名单只追责本会话写入且排除 .lnk；只读会话不被其他窗口提交连坐', () => {
  const sb = mkdtempSync(join(tmpdir(), 'v301-n12-13-'));
  try {
    const { ws, stateDir, keyFile } = setupCodeProjectWithDirtyProduct(sb, 'n12-repo');
    const desktopDir = join(sb, 'Desktop');
    mkdirSync(join(desktopDir, 'OtherProject-Beta'), { recursive: true });

    withTempEnv({
      STUDIO_GATE_STATE_DIR: stateDir,
      STUDIO_GATE_SEAL_KEY_FILE: keyFile,
      STUDIO_GATE_SEAL_KEY: undefined,
      STUDIO_DESKTOP_DIR: desktopDir,
    }, () => {
      // 初始化干净基线
      spawnSync('git', ['add', '-A'], { cwd: ws, windowsHide: true });
      spawnSync('git', ['commit', '-m', 'base'], { cwd: ws, windowsHide: true });
      preToolMod.ensureWorkspaceBaseline(ws, 'conv-readonly-review');

      // 模拟另一个项目窗口向共享桌面投放测试版 .exe 和 .lnk，并在本仓做了提交
      writeFileSync(join(desktopDir, 'OtherProject-Beta', 'other.exe'), 'MZ_OTHER_PROJECT');
      writeFileSync(join(desktopDir, 'OtherShortcut.lnk'), 'LNK_DATA');
      writeFileSync(join(ws, 'src', 'app.mjs'), 'export const ver = 99;\n');
      spawnSync('git', ['add', '-A'], { cwd: ws, windowsHide: true });
      spawnSync('git', ['commit', '-m', 'other window commit'], { cwd: ws, windowsHide: true });

      // N12 + N13: 只读会话 conv-readonly-review 结束时不得被他窗口提交或他项目桌面文件阻塞
      const stopRO = stopMod.evaluateStopGate({
        cwd: ws,
        conversationId: 'conv-readonly-review',
        terminationReason: 'NO_TOOL_CALL',
      });
      assert.equal(stopRO.decision, undefined, `N12/N13: 只读会话不得被其他窗口提交或桌面其他项目文件阻塞，实际=${JSON.stringify(stopRO)}`);

      // N12-lnk: 桌面扫描器不得把 .lnk 当作可执行产物
      const deskMap = snapMod.captureDesktopExecutablesMap(desktopDir);
      assert.equal('OtherShortcut.lnk' in deskMap, false, 'N12: .lnk 快捷方式不属于可执行产物');

      // N12 正反例: 若本会话自己向桌面写入未验 exe，Stop 必须拦截
      const writerConv = 'conv-writer-desktop';
      const selfExe = join(desktopDir, 'my-unverified.exe');
      preToolMod.evaluatePreToolGate({
        cwd: ws,
        conversationId: writerConv,
        toolCall: { name: 'write_file', args: { Path: selfExe, Content: 'MZ_SELF' } },
      });
      writeFileSync(selfExe, 'MZ_SELF');
      postToolMod.evaluatePostToolGate({
        cwd: ws,
        conversationId: writerConv,
        toolCall: { name: 'write_file', args: { Path: selfExe, Content: 'MZ_SELF' } },
      });
      const stopWriter = stopMod.evaluateStopGate({
        cwd: ws,
        conversationId: writerConv,
        terminationReason: 'NO_TOOL_CALL',
      });
      assert.equal(stopWriter.decision, 'continue', 'N12-POS: 本会话自己往桌面写入未验 exe 必须被 Stop 拦截');
      assert.match(String(stopWriter.reason || ''), /DESKTOP_ARTIFACT_NOT_IN_VERIFIED_WHITELIST/);
    });
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('V301-P1-AND-D4: 合同判定、checkNodeClause、三层指纹、去硬编码/特判、CI 模板、update 入口与 <=340 KiB 精简硬门禁', async () => {
  // P1-2 / P1-3
  assert.equal(contractMod.detectReadOnlyConstraint('修复登录 bug，别动代码风格'), false, 'P1-2: "修复登录 bug，别动代码风格" 不得判为只读');
  assert.notEqual(contractMod.selectPlaybookRoute('慢慢来，修复登录 bug'), 'perf-hillclimb', 'P1-2: "慢慢来" 不得路由到性能剧本');
  const reqs = contractMod.extractVerifiableRequirements('实现文件上传功能，最大 5MB，不要动其他模块', 'feature-delivery', ['cli']);
  assert.equal(reqs.length, 1, `P1-3: "最大 5MB" 和 "不要动其他模块" 不得生成独立 REQ，实际=${JSON.stringify(reqs.map((r) => r.clause))}`);

  // P1-1: checkNodeClause 不得用无关 assert(1,1) 通过；测试注释提文件名不算入口已验证
  const sb = mkdtempSync(join(tmpdir(), 'v301-p1-'));
  try {
    const ws = join(sb, 'p1-proj');
    initGitRepo(ws, {
      'package.json': '{"name":"p1-proj","type":"module"}\n',
      'src/login.mjs': 'export function login(u, p) { return Boolean(u && p); }\n',
      'tests/dummy.test.mjs': 'import assert from "node:assert/strict";\nimport test from "node:test";\n// mentions src/login.mjs in comment only\ntest("dummy", () => { assert.equal(1, 1); });\n',
    });
    const epRes = deliveryMod.verifyDeclaredEntrypoints({
      root: ws,
      auditDir: join(ws, '.audit'),
      taskId: 'p1-ep-check',
      contract: {
        declaredEntrypoints: [
          {
            id: 'EP-1',
            kind: 'node_script',
            rawSpec: 'node src/login.mjs',
            scriptRelPath: 'src/login.mjs',
            existsInProject: true,
          },
        ],
        declaredOutputTargets: [],
      },
      executedTestSources: [readFileSync(join(ws, 'tests', 'dummy.test.mjs'), 'utf8')],
      allowAutoEntrypointProbe: false,
    });
    assert.equal(epRes.ok, false, 'P1-1: 仅在测试注释中提到入口文件名不得判为入口已验证');
    assert.equal(
      epRes.results.filter((r) => r.status === 'verified').length,
      0,
      'P1-1: 仅注释提入口名 verified 条数必须为 0',
    );

    // P1-1: checkNodeClause 不得因仅有无关 assert.equal(1, 1) 而放水通过交付
    const p1TaskId = 'p1-trivial-assert';
    contractMod.generateOnePageContract({
      projectDir: ws,
      taskId: p1TaskId,
      plainRequest: '修复 login 函数空密码校验逻辑',
      platforms: ['cli'],
    });
    const fvDummy = testRunnersMod.freezeAndVerifyCandidate({
      projectDir: ws,
      taskId: p1TaskId,
      verifyCmd: process.execPath,
      verifyArgs: ['--test', '--test-reporter=tap', 'tests/dummy.test.mjs'],
    });
    assert.equal(fvDummy.ok, true);
    const delivDummy = deliveryMod.evaluateTaskDelivery({
      projectDir: ws,
      taskId: p1TaskId,
      requireFullAcceptRobot: false,
    });
    assert.equal(delivDummy.ok, false, 'P1-1: 仅含无关 assert.equal(1, 1) 不得通过 checkNodeClause 交付验收');
    assert.equal(delivDummy.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');

    // N2: release-preflight 默认拒绝未开启分支保护/缺必过检查/管理员不受约束/管理员令牌
    const preflightMod = await import(pathToFileURL(join(KIT_ROOT, 'scripts', 'release-preflight.mjs')).href);
    const pfNoProt = preflightMod.evaluateReleasePreflight({
      repoInfo: { owner: 'org', repo: 'demo' },
      protectionResp: { ok: false, status: 404, error: 'Branch not protected', data: null },
      repoPermResp: { ok: true, data: { permissions: { admin: true } } },
    });
    assert.equal(pfNoProt.ok, false, 'N2: 未开分支保护且令牌为 admin 时 release-preflight 默认必须拒绝');
    assert.ok(pfNoProt.issues.some((x) => x.code === 'BRANCH_PROTECTION_NOT_ENABLED'));
    assert.ok(pfNoProt.issues.some((x) => x.code === 'TOKEN_HAS_ADMIN_PERMISSION'));
    const pfAdminBypass = preflightMod.evaluateReleasePreflight({
      repoInfo: { owner: 'org', repo: 'demo' },
      protectionResp: {
        ok: true,
        data: {
          required_status_checks: { contexts: ['verify'] },
          enforce_admins: { enabled: false },
          allow_force_pushes: { enabled: false },
        },
      },
      repoPermResp: { ok: true, data: { permissions: { admin: false } } },
    });
    assert.equal(pfAdminBypass.ok, false, 'N2: enforce_admins=false 时 release-preflight 必须拒绝');
    const pfOk = preflightMod.evaluateReleasePreflight({
      repoInfo: { owner: 'org', repo: 'demo' },
      protectionResp: {
        ok: true,
        data: {
          required_status_checks: { contexts: ['verify (node-20)', 'verify (node-24)'] },
          enforce_admins: { enabled: true },
          allow_force_pushes: { enabled: false },
        },
      },
      repoPermResp: { ok: true, data: { permissions: { admin: false } } },
    });
    assert.equal(pfOk.ok, true, 'N2-POS: 分支保护+必过检查+管理员受约束+低权限令牌全满足时必须放行');

    // P1-5: 指纹分层分类 + 纯文档提交不漂移 productCodeDigest
    assert.equal(fpMod.classifyFileLayer('packages/a/tests/foo.test.mjs').layer, 'test_script', 'P1-5: packages/a/tests 必须归 test_script');
    assert.equal(fpMod.classifyFileLayer('web/dist/app.js').layer, 'ignored', 'P1-5: web/dist 必须归 ignored');
    assert.equal(fpMod.classifyFileLayer('scripts/verify-install.mjs').layer, 'product_code', 'P1-5: scripts/verify-install.mjs 必须归 product_code');

    const fpBeforeDocCommit = fpMod.captureLayeredGitFingerprint(ws);
    writeFileSync(join(ws, 'README.md'), '# docs change\n');
    spawnSync('git', ['add', 'README.md'], { cwd: ws, windowsHide: true });
    spawnSync('git', ['commit', '-m', 'docs only'], { cwd: ws, windowsHide: true });
    const fpAfterDocCommit = fpMod.captureLayeredGitFingerprint(ws);
    assert.equal(fpAfterDocCommit.productCodeDigest, fpBeforeDocCommit.productCodeDigest, 'P1-5: 纯文档 git commit 不得作废 productCodeDigest');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }

  // P1-14: update 入口去掉硬编码 --with-recommended-rules
  const pkg = JSON.parse(readFileSync(join(KIT_ROOT, 'package.json'), 'utf8'));
  assert.equal(/--with-recommended-rules/.test(pkg.scripts.update), false, 'P1-14: package.json scripts.update 不得写死 --with-recommended-rules');
  const updateBat = readFileSync(join(KIT_ROOT, '一键更新并重装.bat'), 'utf8');
  assert.equal(/--with-recommended-rules/.test(updateBat), false, 'P1-14: 一键更新并重装.bat 不得写死 --with-recommended-rules');

  // P1-15 & 通用性: 内核无硬编码私有目录、无 flutter.ps1 特判
  const legacyPrivateDirRe = new RegExp(`mengren[\\\\/]pri${'vate'}`, 'i');
  for (const rel of ['core/contract.mjs', 'core/delivery.mjs', 'core/fs-safety.mjs']) {
    const src = readFileSync(join(MODE_ROOT, rel), 'utf8');
    assert.equal(legacyPrivateDirRe.test(src), false, `P1-15: ${rel} 不得硬编码私有目录路径`);
  }
  const trSrc = readFileSync(join(MODE_ROOT, 'core', 'test-runners.mjs'), 'utf8');
  assert.equal(/flutter\.ps1/i.test(trSrc), false, '通用性: test-runners.mjs 不得包含 flutter.ps1 项目特判');
  const bootSrc = readFileSync(join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-project-bootstrap.mjs'), 'utf8');
  assert.equal(/flutter\.ps1/i.test(bootSrc), false, '通用性: studio-project-bootstrap.mjs 不得包含 flutter.ps1 项目特判');

  // D2: CI 模板无命令时必须失败退出而非永远绿的 echo
  const emptyCiYaml = remoteMod.generateCiWorkflowYaml({}, '');
  assert.match(emptyCiYaml, /exit\s+1/, 'D2: 未配置命令生成的 CI 模板必须显式 exit 1 失败，不得仅打印 echo 变绿');

  // D4: 死代码已删 + gzip <= 340 KiB
  assert.equal('selectSandboxCopyFileSet' in testRunnersMod, false, 'D4: selectSandboxCopyFileSet 必须已删除');
  assert.equal('selectSandboxCopyFileSet' in engineMod, false, 'D4: engine 不得导出 selectSandboxCopyFileSet');
  const engSrc = readFileSync(ENGINE_CLI, 'utf8');
  for (const deadCmd of ['amend-intake', 'verify-frozen', 'check-comments', 'auto-cycle']) {
    assert.equal(engSrc.includes(`'${deadCmd}'`), false, `D4: 死 CLI 命令 ${deadCmd} 必须已删除`);
  }
  const budget = measureMicrokernelGzipBudget(KIT_ROOT);
  assert.equal(
    budget.fileCount,
    MICROKERNEL_EXPECTED_FILE_COUNT,
    `D4: 应统计全部 ${MICROKERNEL_EXPECTED_FILE_COUNT} 个文件，实际=${budget.fileCount}`,
  );
  assert.ok(
    budget.totalGzipBytes <= MICROKERNEL_GZIP_BUDGET_BYTES,
    `D4: 32 文件微内核 gzip 体积 ${budget.totalGzipBytes}B 超出 340 KiB (${MICROKERNEL_GZIP_BUDGET_BYTES}B) 上限`,
  );
  assert.deepEqual(budget.minifiedWallLines, [], `D4: 不得出现压行超长单行墙: ${budget.minifiedWallLines.join(', ')}`);
  assert.deepEqual(budget.reexportStubFiles, [], `D4: 不得退化为空壳转发模块: ${budget.reexportStubFiles.join(', ')}`);
  assert.deepEqual(budget.oversizedFiles, [], `D4: 不得合回超长巨石单文件: ${budget.oversizedFiles.join(', ')}`);
});
