import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  COLLAB_LOG_HEADER,
  DECISIONS_TSV_HEADER,
  appendCollabLog,
  appendDecisionTsv,
  canWriteAuditLedgers,
  captureWorkspaceGitFingerprint,
  evaluatePostToolGate,
  evaluateStopGate,
  formatCollabBody,
  formatCollabMessageBlock,
  formatRoleDisplay,
  runVerifiedRuntimeCommand,
  sanitizeTsvCell,
  scrubCollabText,
} from '../02-全局自动化配套层/tools/studio-delivery-gate-hook.mjs';
import {
  bootstrapProject,
  upgradeProject,
  verifyProjectSetup,
} from '../02-全局自动化配套层/tools/studio-project-bootstrap.mjs';
import { PLUGIN_DIR_NAME } from '../scripts/lib/kit-utils.mjs';

const THIS_DIR = resolve(fileURLToPath(new URL('.', import.meta.url)));
const KIT_ROOT = resolve(THIS_DIR, '..');
const LOG_DECISION_SCRIPT = join(
  KIT_ROOT,
  PLUGIN_DIR_NAME,
  'mengren-master-studio',
  'skills',
  'pstack-audit-log',
  'scripts',
  'log-decision.mjs',
);

function makeSandbox(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

function initBareGitProject(dir, withBootstrap = true) {
  writeFileSync(
    join(dir, 'package.json'),
    JSON.stringify({ name: 'demo-app', version: '1.0.0', scripts: { test: 'node -e "process.exit(0)"', 'verify:smoke': 'node -e "process.exit(0)"' } }, null, 2) + '\n',
    'utf8',
  );
  mkdirSync(join(dir, 'src'), { recursive: true });
  writeFileSync(join(dir, 'src', 'index.js'), 'export const v = 1;\n', 'utf8');
  if (withBootstrap) {
    mkdirSync(join(dir, '.agents'), { recursive: true });
    writeFileSync(
      join(dir, '.agents', 'studio-project.json'),
      JSON.stringify({
        schema: 1,
        projectName: 'demo-app',
        commands: { verify: ['npm run verify:smoke'], test: ['npm test'] },
      }, null, 2) + '\n',
      'utf8',
    );
  }
  spawnSync('git', ['init', '-q'], { cwd: dir });
  spawnSync('git', ['config', 'user.email', 'ci@example.com'], { cwd: dir });
  spawnSync('git', ['config', 'user.name', 'CI'], { cwd: dir });
  spawnSync('git', ['add', '-A'], { cwd: dir });
  spawnSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
}

function withGateEnv(stateDir, extraEnv, fn) {
  const keys = ['STUDIO_GATE_STATE_DIR', 'STUDIO_HOOK_DISABLE_LOG', 'STUDIO_DISABLE_COLLAB_LOG', ...Object.keys(extraEnv || {})];
  const prev = {};
  for (const k of keys) prev[k] = process.env[k];
  process.env.STUDIO_GATE_STATE_DIR = stateDir;
  process.env.STUDIO_HOOK_DISABLE_LOG = '1';
  delete process.env.STUDIO_DISABLE_COLLAB_LOG;
  for (const [k, v] of Object.entries(extraEnv || {})) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    return fn();
  } finally {
    for (const k of keys) {
      if (prev[k] === undefined) delete process.env[k];
      else process.env[k] = prev[k];
    }
  }
}

test('1. PostToolUse captures subagent, send_message, swarm, studio-engine, verify, and Stop block/circuit-breaker', () => {
  const root = makeSandbox('collab-capture-');
  const stateDir = makeSandbox('collab-state-');
  try {
    initBareGitProject(root, true);
    withGateEnv(stateDir, {}, () => {
      evaluatePostToolGate({
        workspacePaths: [root],
        toolCall: { name: 'invoke_subagent', args: { SubagentType: 'pstack-architect', Task: '设计账本模块接口' } },
      });
      evaluatePostToolGate({
        workspacePaths: [root],
        toolCall: { name: 'send_message', args: { Recipient: 'pstack-builder', Message: '驳回在前端新增多余开关，风险太高' } },
      });
      evaluatePostToolGate({
        cwd: root,
        tool_name: 'SendMessage',
        tool_input: { recipient: 'pstack-mode', message: '确认收悉并按后台幂等处理' },
      });
      evaluatePostToolGate({
        workspacePaths: [root],
        toolCall: { name: 'swarm', args: { name: 'multi-slice-qa', task: '并行巡检 3 个模块' } },
      });
      evaluatePostToolGate({
        workspacePaths: [root],
        toolCall: { name: 'run_command', args: { CommandLine: 'node studio-engine.mjs intake --project . "升级账本"' } },
      });
      evaluatePostToolGate({
        workspacePaths: [root],
        toolCall: { name: 'run_command', args: { CommandLine: 'npm run verify:smoke' } },
      });
      evaluatePostToolGate({
        workspacePaths: [root],
        toolCall: { name: 'run_command', args: { CommandLine: 'npm test' } },
      });
      evaluatePostToolGate({
        workspacePaths: [root],
        toolCall: { name: 'edit_file', args: { path: 'src/index.js' } },
      });
      const stop1 = evaluateStopGate({ workspacePaths: [root], fullyIdle: true });
      assert.equal(stop1.decision, 'continue');
      const stop2 = evaluateStopGate({ workspacePaths: [root], fullyIdle: true });
      assert.equal(stop2.decision, 'continue');
      const stop3 = evaluateStopGate({ workspacePaths: [root], fullyIdle: true });
      assert.equal(stop3.decision, 'continue');
      const stop4 = evaluateStopGate({ workspacePaths: [root], fullyIdle: true });
      assert.equal(stop4.decision, undefined);
    });

    const collab = readFileSync(join(root, '.audit', 'agent_collab_log.md'), 'utf8');
    const decisions = readFileSync(join(root, '.audit', 'decisions.tsv'), 'utf8');
    assert.ok(!collab.includes('\r'), 'agent_collab_log.md must be pure LF');
    assert.ok(!decisions.includes('\r'), 'decisions.tsv must be pure LF');

    assert.ok(collab.startsWith(COLLAB_LOG_HEADER));
    assert.match(collab, /### \[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\] 👔 研发总管 \(pstack-mode\) → 🏗️ 首席架构师 \(pstack-architect\) · 📋 派单/);
    assert.match(collab, /> 设计账本模块接口/);
    assert.match(collab, /⚠️ 含分歧\/风险/);
    assert.match(collab, /- 📌 \*\*结论\*\*：已标分歧\/风险/);
    assert.match(collab, /> 确认收悉并按后台幂等处理/);
    assert.match(collab, /🐝 并发编排/);
    assert.match(collab, /> \*\*multi-slice-qa\*\*/);
    assert.match(collab, /治理引擎 intake（建单立合同）/);
    assert.match(collab, /> \*\*项目验证\*\*\n> npm run verify:smoke/);
    assert.match(collab, /🛑 终审拦截 \(1\/3\)/);
    assert.match(collab, /🔥 触发熔断 \(#1\)/);
    assert.match(collab, /- 📌 \*\*结论\*\*：CIRCUIT_BREAKER_TRIPPED/);

    const tsvLines = decisions.trim().split('\n');
    assert.equal(tsvLines[0], DECISIONS_TSV_HEADER.trim());
    assert.ok(tsvLines.some((l) => l.includes('pstack-architect') && l.includes('设计账本模块接口') && l.includes('invoke_subagent')));
    assert.ok(tsvLines.some((l) => l.includes('swarm') && l.includes('multi-slice-qa')));
    assert.ok(tsvLines.some((l) => l.includes('studio-engine.mjs') && l.includes('intake')));
    assert.ok(tsvLines.some((l) => l.includes('npm run verify:smoke')));
    assert.ok(tsvLines.some((l) => l.includes('npm test') && l.includes('PASS')));
    assert.ok(tsvLines.some((l) => l.includes('stop-gate') && l.includes('BLOCKED_1')));
    assert.ok(tsvLines.some((l) => l.includes('stop-gate') && l.includes('CIRCUIT_BREAKER_TRIPPED')));
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(stateDir, { recursive: true, force: true });
  }
});

test('2. read_file, batch_search, plain edit_file, and read-only shell produce zero ledger noise', () => {
  const root = makeSandbox('collab-noise-');
  const stateDir = makeSandbox('collab-noise-state-');
  try {
    initBareGitProject(root, true);
    withGateEnv(stateDir, {}, () => {
      evaluatePostToolGate({ workspacePaths: [root], toolCall: { name: 'read_file', args: { Path: join(root, 'src/index.js') } } });
      evaluatePostToolGate({ workspacePaths: [root], toolCall: { name: 'mcp_agy-fast_fast_batch_search', args: { queries: [] } } });
      evaluatePostToolGate({ workspacePaths: [root], toolCall: { name: 'edit_file', args: { path: 'src/index.js' } } });
      evaluatePostToolGate({ workspacePaths: [root], toolCall: { name: 'write_file', args: { path: 'src/extra.js' } } });
      evaluatePostToolGate({ workspacePaths: [root], toolCall: { name: 'run_command', args: { CommandLine: 'git status --short' } } });
      evaluatePostToolGate({ workspacePaths: [root], toolCall: { name: 'run_command', args: { CommandLine: 'ls -la' } } });
      evaluatePostToolGate({ workspacePaths: [root], toolCall: { name: 'run_command', args: { CommandLine: 'echo "npm test"' } } });
    });

    assert.equal(existsSync(join(root, '.audit', 'agent_collab_log.md')), false);
    assert.equal(existsSync(join(root, '.audit', 'decisions.tsv')), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(stateDir, { recursive: true, force: true });
  }
});

test('3. scrubCollabText and sanitizeTsvCell redact secrets, user paths, pipes, and TSV formula injection', () => {
  const fakeOpenAi = ['sk', 'proj', '1234567890abcdef'].join('-');
  const fakeGhPat = ['ghp', '1234567890abcdef1234'].join('_');
  const fakeGhOauth = ['gho', 'abcdef1234567890'].join('_');
  const fakeGcpKey = ['AIza', 'SyA1234567890abcdef12345'].join('');
  const fakeWinPath = ['C:', 'Users', 'alice', 'work', 'app'].join('\\');
  const sample = [
    'api_key=mySecretKey99',
    'leaseToken: tok_998877',
    'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef',
    `openai=${fakeOpenAi}`,
    `gh=${fakeGhPat}`,
    `gho=${fakeGhOauth}`,
    `gcp=${fakeGcpKey}`,
    '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----',
    `win=${fakeWinPath}`,
    'mac=/Users/bob/proj',
    'lin=/home/carol/src',
    'colA|colB',
  ].join(' ');

  const scrubbed = scrubCollabText(sample, 1000);
  for (const leak of ['mySecretKey99', 'tok_998877', 'eyJhbGciOi', fakeOpenAi.slice(0, 12), fakeGhPat.slice(0, 8), fakeGhOauth.slice(0, 10), fakeGcpKey.slice(0, 10), 'MIIEvQIBADAN', 'alice', 'bob', 'carol']) {
    assert.equal(scrubbed.includes(leak), false, `should redact ${leak}, got: ${scrubbed}`);
  }
  assert.ok(scrubbed.includes('[REDACTED_PEM]'));
  assert.ok(scrubbed.includes('Bearer ***'));
  assert.ok(scrubbed.includes('<USER_HOME>'));
  assert.equal(scrubbed.includes('|'), false, 'pipe must be converted to fullwidth');
  assert.ok(scrubbed.includes('colA｜colB'));

  assert.equal(sanitizeTsvCell('=SUM(A1:A2)'), "'=SUM(A1:A2)");
  assert.equal(sanitizeTsvCell('+cmd|\' /C calc\'!A0'), "'+cmd|' /C calc'!A0");
  assert.equal(sanitizeTsvCell('-1+2'), "'-1+2");
  assert.equal(sanitizeTsvCell('@HYPERLINK("x")'), "'@HYPERLINK(\"x\")");
  assert.equal(sanitizeTsvCell('a\tb\nc\r\nd'), 'a b c d');
  assert.equal(sanitizeTsvCell('password=superSecret!').includes('superSecret!'), false);
});

test('4. writing .audit ledgers in a bare git repo without .gitignore keeps git fingerprint digest constant', () => {
  const root = makeSandbox('collab-git-fp-');
  try {
    initBareGitProject(root, true);
    assert.equal(existsSync(join(root, '.gitignore')), false);

    const before = captureWorkspaceGitFingerprint(root);
    assert.equal(before.isGit, true);
    assert.ok(before.digest);
    assert.deepEqual(before.codeChangedFiles, []);

    assert.equal(appendCollabLog(root, { from: 'pstack-mode', to: 'pstack-builder', action: '派单测试', conclusion: 'OK' }), true);
    assert.equal(appendDecisionTsv(root, { agent: 'pstack-builder', task: 'fp-check', decision: 'verify digest', verificationCmd: 'npm test', result: 'PASS' }), true);

    assert.equal(existsSync(join(root, '.audit', 'agent_collab_log.md')), true);
    assert.equal(existsSync(join(root, '.audit', 'decisions.tsv')), true);

    const after = captureWorkspaceGitFingerprint(root);
    assert.equal(after.digest, before.digest, 'git fingerprint digest must not drift when .audit ledgers are written');
    assert.deepEqual(after.codeChangedFiles, [], '.audit ledgers must never appear in codeChangedFiles');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('5. log-decision.mjs invocations and --run-verified commands do not double-write via PostToolUse', () => {
  const root = makeSandbox('collab-dedup-');
  const stateDir = makeSandbox('collab-dedup-state-');
  try {
    initBareGitProject(root, true);
    withGateEnv(stateDir, {}, () => {
      evaluatePostToolGate({
        workspacePaths: [root],
        toolCall: {
          name: 'run_command',
          args: {
            CommandLine: `node "${LOG_DECISION_SCRIPT}" --mode decision --project "${root}" --agent pstack-builder --task dedup --decision test --result PASS`,
          },
        },
      });
      evaluatePostToolGate({
        workspacePaths: [root],
        toolCall: {
          name: 'run_command',
          args: {
            CommandLine: `node studio-delivery-gate-hook.mjs --run-verified --platform desktop --project "${root}" -- npm run verify:smoke`,
          },
        },
      });
    });

    assert.equal(existsSync(join(root, '.audit', 'agent_collab_log.md')), false);
    assert.equal(existsSync(join(root, '.audit', 'decisions.tsv')), false);

    // 内联 node -e 必须被前置拦截（无论 process.execPath 是否含 Windows 空格路径），不写决策账本
    const inlineBlocked = withGateEnv(stateDir, {}, () =>
      runVerifiedRuntimeCommand({
        projectDir: root,
        platform: 'desktop',
        commandArgs: [process.execPath, '-e', 'process.exit(1)'],
      }),
    );
    assert.equal(inlineBlocked.ok, false);
    assert.equal(inlineBlocked.exitCode, 2);
    assert.equal(inlineBlocked.error, 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY');
    assert.equal(existsSync(join(root, '.audit', 'decisions.tsv')), false);

    // 真实脚本文件（非内联 -e）才会真正执行并向 decisions.tsv 写入恰好 1 行失败决策记录
    mkdirSync(join(root, 'scripts'), { recursive: true });
    const failScript = join(root, 'scripts', 'verify-fail.mjs');
    writeFileSync(failScript, 'process.exit(1);\n', 'utf8');
    const runRes = withGateEnv(stateDir, {}, () =>
      runVerifiedRuntimeCommand({
        projectDir: root,
        platform: 'desktop',
        commandArgs: [process.execPath, failScript],
      }),
    );
    assert.equal(runRes.ok, false);
    const tsvLines = readFileSync(join(root, '.audit', 'decisions.tsv'), 'utf8').trim().split('\n');
    assert.equal(tsvLines.length, 2, 'runVerifiedRuntimeCommand should append exactly one decision row');
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(stateDir, { recursive: true, force: true });
  }
});

test('6. zero pollution on uninitialized repos, non-code dirs, private paths, and STUDIO_DISABLE_COLLAB_LOG=1', () => {
  const uninitRepo = makeSandbox('collab-uninit-');
  const nonCodeDir = makeSandbox('collab-noncode-');
  const initializedRepo = makeSandbox('collab-disabled-');
  const disabledStateDir = makeSandbox('collab-dis-st-');
  try {
    initBareGitProject(uninitRepo, false);
    assert.equal(canWriteAuditLedgers(uninitRepo), false);
    assert.equal(appendCollabLog(uninitRepo, { action: 'should-skip' }), false);
    assert.equal(existsSync(join(uninitRepo, '.audit')), false);

    mkdirSync(join(nonCodeDir, '.audit'), { recursive: true });
    assert.equal(canWriteAuditLedgers(nonCodeDir), false);
    assert.equal(appendDecisionTsv(nonCodeDir, { decision: 'should-skip' }), false);
    assert.equal(existsSync(join(nonCodeDir, '.audit', 'decisions.tsv')), false);

    initBareGitProject(initializedRepo, true);
    withGateEnv(disabledStateDir, { STUDIO_DISABLE_COLLAB_LOG: '1' }, () => {
      assert.equal(canWriteAuditLedgers(initializedRepo), false);
      assert.equal(appendCollabLog(initializedRepo, { action: 'disabled' }), false);
    });
    assert.equal(existsSync(join(initializedRepo, '.audit', 'agent_collab_log.md')), false);
  } finally {
    rmSync(uninitRepo, { recursive: true, force: true });
    rmSync(nonCodeDir, { recursive: true, force: true });
    rmSync(initializedRepo, { recursive: true, force: true });
    rmSync(disabledStateDir, { recursive: true, force: true });
  }
});

test('7. bootstrapProject and upgradeProject idempotently initialize ledgers, preserve custom content, and verifyProjectSetup warns non-blockingly', () => {
  const root = makeSandbox('collab-boot-');
  try {
    initBareGitProject(root, false);
    const first = bootstrapProject(root);
    assert.equal(first.ok, true);
    assert.ok(first.actions.includes('initialized:.audit/agent_collab_log.md'));
    assert.ok(first.actions.includes('initialized:.audit/decisions.tsv'));
    assert.equal(first.profile.auditLedgers.collabLog, '.audit/agent_collab_log.md');
    assert.equal(first.profile.auditLedgers.decisionsTsv, '.audit/decisions.tsv');

    const collabPath = join(root, '.audit', 'agent_collab_log.md');
    const decPath = join(root, '.audit', 'decisions.tsv');
    const customCollab = COLLAB_LOG_HEADER + '| 2026-01-01T00:00:00.000Z | pstack-mode | pstack-builder | 保留记录 | - | OK |\n';
    const customDec = DECISIONS_TSV_HEADER + '2026-01-01T00:00:00.000Z\tpstack-builder\tkeep\tpreserve-me\tnpm test\tPASS\n';
    writeFileSync(collabPath, customCollab, 'utf8');
    writeFileSync(decPath, customDec, 'utf8');

    const profilePath = join(root, '.agents', 'studio-project.json');
    const curProf = JSON.parse(readFileSync(profilePath, 'utf8'));
    curProf.auditLedgers.customLedger = '.audit/custom.tsv';
    writeFileSync(profilePath, JSON.stringify(curProf, null, 2) + '\n', 'utf8');

    const second = upgradeProject(root);
    assert.equal(second.ok, true);
    assert.ok(second.actions.includes('preserved:.audit/agent_collab_log.md'));
    assert.ok(second.actions.includes('preserved:.audit/decisions.tsv'));
    assert.equal(readFileSync(collabPath, 'utf8'), customCollab);
    assert.equal(readFileSync(decPath, 'utf8'), customDec);
    assert.equal(second.profile.auditLedgers.customLedger, '.audit/custom.tsv');
    assert.equal(second.profile.auditLedgers.collabLog, '.audit/agent_collab_log.md');
    assert.equal(second.profile.auditLedgers.decisionsTsv, '.audit/decisions.tsv');

    const okCheck = verifyProjectSetup(root);
    assert.equal(okCheck.ok, true);
    assert.equal(okCheck.warnings.includes('MISSING_COLLAB_LOG'), false);
    assert.equal(okCheck.warnings.includes('MISSING_DECISIONS_TSV'), false);

    rmSync(collabPath);
    rmSync(decPath);
    const warnCheck = verifyProjectSetup(root);
    assert.equal(warnCheck.ok, true, 'missing ledgers must be non-blocking warnings');
    assert.ok(warnCheck.warnings.includes('MISSING_COLLAB_LOG'));
    assert.ok(warnCheck.warnings.includes('MISSING_DECISIONS_TSV'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('8. log-decision.mjs supports legacy, decision, and collab modes with redaction and formula protection', () => {
  const root = makeSandbox('collab-cli-');
  const fakeWinPath = ['C:', 'Users', 'secretuser', 'repo'].join('\\');
  const fakeOpenAi = ['sk', 'proj', '1234567890abcdef'].join('-');
  try {
    const legacyPath = join(root, '.audit', 'overnight.tsv');
    const r1 = spawnSync(
      process.execPath,
      [
        LOG_DECISION_SCRIPT,
        '--file', legacyPath,
        '--phase', 'hardening',
        '--decision', '=HYPERLINK("evil") token=abc12345',
        '--why', `path ${fakeWinPath}`,
        '--evidence', 'tests/a.test.mjs',
        '--result', 'PASS',
      ],
      { encoding: 'utf8' },
    );
    assert.equal(r1.status, 0, r1.stderr);
    const legacyContent = readFileSync(legacyPath, 'utf8');
    assert.ok(!legacyContent.includes('\r'));
    assert.ok(legacyContent.startsWith('ts\tphase\tdecision\twhy\tevidence\tresult\n'));
    assert.ok(legacyContent.includes("'=HYPERLINK(\"evil\") token=***"));
    assert.ok(legacyContent.includes('<USER_HOME>\\repo'));
    assert.equal(legacyContent.includes('abc12345'), false);
    assert.equal(legacyContent.includes('secretuser'), false);

    const r2 = spawnSync(
      process.execPath,
      [
        LOG_DECISION_SCRIPT,
        '--mode', 'decision',
        '--project', root,
        '--agent', 'pstack-architect',
        '--task', 'cache-key',
        '--decision', `+1+1 ${fakeOpenAi}`,
        '--verify-cmd', 'npm test',
        '--result', 'PASS',
      ],
      { encoding: 'utf8' },
    );
    assert.equal(r2.status, 0, r2.stderr);
    const decContent = readFileSync(join(root, '.audit', 'decisions.tsv'), 'utf8');
    assert.ok(!decContent.includes('\r'));
    assert.ok(decContent.startsWith(DECISIONS_TSV_HEADER));
    assert.ok(decContent.includes("'+1+1 ***"));
    assert.equal(decContent.includes(fakeOpenAi), false);

    const r3 = spawnSync(
      process.execPath,
      [
        LOG_DECISION_SCRIPT,
        '--mode', 'collab',
        '--project', root,
        '--from', 'pstack-architect',
        '--to', 'pstack-builder',
        '--action', '评审 A|B 方案 Bearer topSecretToken999',
        '--diff', '是否落盘 /Users/devuser/app',
        '--conclusion', '统一落盘 .audit/',
      ],
      { encoding: 'utf8' },
    );
    assert.equal(r3.status, 0, r3.stderr);
    const collabContent = readFileSync(join(root, '.audit', 'agent_collab_log.md'), 'utf8');
    assert.ok(!collabContent.includes('\r'));
    assert.ok(collabContent.startsWith(COLLAB_LOG_HEADER));
    assert.ok(collabContent.includes('🏗️ 首席架构师 (pstack-architect) → 🛠️ 主力研发大师 (pstack-builder)'));
    assert.ok(collabContent.includes('> 评审 A|B 方案 Bearer ***'));
    assert.ok(collabContent.includes('- ⚠️ **分歧 / 风险**：是否落盘 <USER_HOME>/app'));
    assert.ok(collabContent.includes('- 📌 **结论**：统一落盘 .audit/'));
    assert.equal(collabContent.includes('topSecretToken999'), false);
    assert.equal(collabContent.includes('devuser'), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('9. invoke_subagent with uppercase Prompt/Role/TypeName captures full prompt text and never falls back to bare toolName', () => {
  const root = makeSandbox('collab-prompt-');
  const stateDir = makeSandbox('collab-prompt-state-');
  try {
    initBareGitProject(root, true);
    withGateEnv(stateDir, {}, () => {
      evaluatePostToolGate({
        workspacePaths: [root],
        conversationId: '11111111-2222-3333-4444-555555555555',
        toolCall: {
          name: 'invoke_subagent',
          args: {
            TypeName: 'pstack-builder',
            Role: '主力研发执行',
            Prompt: '请完成 v1.7.1 群聊对话体改造\n并确保零 CRLF 回归',
          },
        },
        result: '{"conversationId":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}',
      });
    });

    const collab = readFileSync(join(root, '.audit', 'agent_collab_log.md'), 'utf8');
    const decisions = readFileSync(join(root, '.audit', 'decisions.tsv'), 'utf8');
    assert.ok(!collab.includes('\r'));
    assert.ok(collab.includes('👔 研发总管 (pstack-mode) → 🛠️ 主力研发大师 (pstack-builder) · 📋 派单'));
    assert.ok(collab.includes('> **主力研发执行**\n> 请完成 v1.7.1 群聊对话体改造\n> 并确保零 CRLF 回归'));
    assert.equal(collab.includes('派单: invoke_subagent'), false);
    assert.ok(decisions.includes('pstack-builder\t主力研发执行\t'));
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(stateDir, { recursive: true, force: true });
  }
});

test('10. send_message maps parent/child/unknown UUIDs cleanly and avoids duplicating divergence body', () => {
  const root = makeSandbox('collab-uuid-');
  const stateDir = makeSandbox('collab-uuid-state-');
  const parentUuid = '11111111-1111-4111-8111-111111111111';
  const builderUuid = '22222222-2222-4222-8222-222222222222';
  const qaUuid = '33333333-3333-4333-8333-333333333333';
  const unknownUuid = '9abcdef0-4444-4444-8444-444444444444';
  try {
    initBareGitProject(root, true);
    withGateEnv(stateDir, {}, () => {
      evaluatePostToolGate({
        workspacePaths: [root],
        conversationId: parentUuid,
        toolCall: {
          name: 'invoke_subagent',
          args: { TypeName: 'pstack-builder', Prompt: '实现模块 A' },
        },
        result: `Created the following subagent: {"conversationId":"${builderUuid}"}`,
      });
      evaluatePostToolGate({
        workspacePaths: [root],
        conversationId: parentUuid,
        toolCall: {
          name: 'invoke_subagent',
          args: { TypeName: 'pstack-qa-monkey', Prompt: '真机巡检模块 A' },
        },
        result: `Created the following subagent: {"conversationId":"${qaUuid}"}`,
      });
      evaluatePostToolGate({
        workspacePaths: [root],
        conversationId: builderUuid,
        toolCall: {
          name: 'send_message',
          args: { Recipient: parentUuid, Message: '发现阻塞风险：构建脚本未校验单目录唯一性' },
        },
      });
      evaluatePostToolGate({
        workspacePaths: [root],
        conversationId: qaUuid,
        toolCall: {
          name: 'send_message',
          args: { Recipient: builderUuid, Message: '已复核修复补丁，无异常' },
        },
      });
      evaluatePostToolGate({
        workspacePaths: [root],
        conversationId: parentUuid,
        toolCall: {
          name: 'send_message',
          args: { Recipient: unknownUuid, Message: '请同步最新状态' },
        },
      });
    });

    const collab = readFileSync(join(root, '.audit', 'agent_collab_log.md'), 'utf8');
    assert.ok(collab.includes('🛠️ 主力研发大师 (pstack-builder) → 👔 研发总管（主会话） (pstack-mode) · ⚠️ 含分歧/风险'));
    assert.ok(collab.includes('🐒 真机混乱猴子 (pstack-qa-monkey) → 🛠️ 主力研发大师 (pstack-builder) · 💬 消息'));
    assert.ok(collab.includes('👔 研发总管 (pstack-mode) → 🤖 协作子智能体 (9abcdef0) · 💬 消息'));
    assert.equal(collab.includes(parentUuid), false);
    assert.equal(collab.includes(builderUuid), false);
    assert.equal(collab.includes(unknownUuid), false);

    const riskPhrase = '发现阻塞风险：构建脚本未校验单目录唯一性';
    assert.equal(collab.split(riskPhrase).length - 1, 1, 'divergence body must appear only once, not duplicated in diff');
    assert.equal(collab.includes('- ⚠️ **分歧 / 风险**：发现阻塞风险'), false);
    assert.equal(formatRoleDisplay(unknownUuid), '🤖 协作子智能体 (9abcdef0)');
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(stateDir, { recursive: true, force: true });
  }
});

test('11. formatCollabBody redacts multiline secrets, escapes triple backticks, and appends cleanly after legacy v1 table', () => {
  const root = makeSandbox('collab-v1-compat-');
  try {
    initBareGitProject(root, true);
    const fakeKey = ['sk', 'live', '9876543210abcdef'].join('-');
    const raw = `第一行 token=abc999\r\n\r\n\r\n\`\`\`js\r\nconst k = "${fakeKey}";\r\n\`\`\`\r\n路径 /Users/tester/app`;
    const body = formatCollabBody(raw, 500);
    assert.equal(body.includes('\r'), false);
    assert.equal(body.includes('```'), false);
    assert.ok(body.includes("'''js"));
    assert.ok(body.includes('token=***'));
    assert.ok(body.includes('<USER_HOME>/app'));
    assert.equal(body.includes('abc999'), false);
    assert.equal(body.includes(fakeKey), false);
    assert.equal(body.includes('\n>\n>\n'), false, '3+ consecutive newlines must collapse to single blank quote line');
    assert.ok(body.split('\n').every((l) => l === '>' || l.startsWith('> ')));

    const truncated = formatCollabBody('a'.repeat(50), 20);
    assert.ok(truncated.endsWith('…'));

    const legacyTable =
      '| 时间 | 发起岗 | 接收岗 | 动作 / 议题 | 分歧 / 风险点 | 结论 |\n' +
      '| :--- | :--- | :--- | :--- | :--- | :--- |\n' +
      '| 2026-01-01T00:00:00.000Z | pstack-mode | pstack-builder | 旧版记录 | - | OK |';
    mkdirSync(join(root, '.audit'), { recursive: true });
    const collabPath = join(root, '.audit', 'agent_collab_log.md');
    writeFileSync(collabPath, legacyTable, 'utf8');

    const ok = appendCollabLog(root, {
      timestamp: '2026-12-23T16:47:23.000Z',
      from: 'pstack-architect',
      to: 'pstack-builder',
      badge: '📋 派单',
      title: 'v2 追加兼容测试',
      message: '确保紧跟旧表行时不串行',
      conclusion: 'OK',
    });
    assert.equal(ok, true);
    const combined = readFileSync(collabPath, 'utf8');
    assert.ok(
      combined.includes('| 2026-01-01T00:00:00.000Z | pstack-mode | pstack-builder | 旧版记录 | - | OK |\n\n### [2026-12-23 16:47:23]'),
      'v2 block must have a blank line separating it from legacy v1 table row',
    );
    const blockPreview = formatCollabMessageBlock({ timestamp: '2026-12-23T16:47:23.000Z', action: '兼容旧参数' });
    assert.ok(blockPreview.includes('> 兼容旧参数'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('12. log-decision.mjs --mode collab supports --message standalone and --action + --message with pure LF', () => {
  const root = makeSandbox('collab-cli-msg-');
  try {
    const r1 = spawnSync(
      process.execPath,
      [
        LOG_DECISION_SCRIPT,
        '--mode', 'collab',
        '--project', root,
        '--from', 'pstack-builder',
        '--to', 'pstack-mode',
        '--message', '独立消息体\n包含代码 ```sh\necho ok\n``` 与 Bearer secretTok12345',
        '--conclusion', '已汇报',
      ],
      { encoding: 'utf8' },
    );
    assert.equal(r1.status, 0, r1.stderr);

    const r2 = spawnSync(
      process.execPath,
      [
        LOG_DECISION_SCRIPT,
        '--mode', 'collab',
        '--project', root,
        '--from', 'pstack-architect',
        '--to', 'pstack-builder',
        '--action', '接口定稿',
        '--message', '首行说明\n次行约束',
        '--diff', '边界字段命名',
        '--conclusion', '定稿通过',
      ],
      { encoding: 'utf8' },
    );
    assert.equal(r2.status, 0, r2.stderr);

    const content = readFileSync(join(root, '.audit', 'agent_collab_log.md'), 'utf8');
    assert.equal(content.includes('\r'), false, 'output must remain pure LF');
    assert.ok(content.startsWith(COLLAB_LOG_HEADER));
    assert.ok(content.includes('🛠️ 主力研发大师 (pstack-builder) → 👔 研发总管 (pstack-mode) · 💬 协作'));
    assert.ok(content.includes("> 独立消息体\n> 包含代码 '''sh\n> echo ok\n> ''' 与 Bearer ***"));
    assert.equal(content.includes('secretTok12345'), false);
    assert.equal(content.includes('```'), false);
    assert.ok(content.includes('🏗️ 首席架构师 (pstack-architect) → 🛠️ 主力研发大师 (pstack-builder) · ⚠️ 分歧/风险'));
    assert.ok(content.includes('> **接口定稿**\n> 首行说明\n> 次行约束'));
    assert.ok(content.includes('- ⚠️ **分歧 / 风险**：边界字段命名'));
    assert.ok(content.includes('- 📌 **结论**：定稿通过'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
