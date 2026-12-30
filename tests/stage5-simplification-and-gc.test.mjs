import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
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

const fpMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'fingerprint.mjs')).href);
const contractMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'contract.mjs')).href);
const testRunnersMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'test-runners.mjs')).href);
const lessonsMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'lessons.mjs')).href);
const fsSafetyMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'fs-safety.mjs')).href);
const scriptLintMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'script-lint.mjs')).href);
const shellParseMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'shell-parse.mjs')).href);
const gateEntryMod = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'gate-entry.mjs')).href);
const engineMod = await import(pathToFileURL(ENGINE_CLI).href);
const postToolMod = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'post-tool.mjs')).href);
const stopMod = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'stop.mjs')).href);

test('S5-1: 死代码已删除、D4 字节预算与零压行墙达标、常驻规则瘦身 >=50%、机器人 C1~C8 拆分且正文去绝对化', async () => {
  assert.equal('DEFAULT_SENSITIVE_PATTERNS' in fsSafetyMod, false, '死代码 DEFAULT_SENSITIVE_PATTERNS 应已删除');
  assert.equal('scanSingleScriptForFakeGreen' in scriptLintMod, false, '死代码 scanSingleScriptForFakeGreen 应已删除');
  assert.equal('extractSubshells' in shellParseMod, false, '冗余别名 extractSubshells 应已删除');
  assert.equal('hasShellFileWriteOp' in shellParseMod, false, '死代码 hasShellFileWriteOp 应已从 shell-parse 删除');
  assert.equal('hasShellFileWriteOp' in gateEntryMod, false, '死代码 hasShellFileWriteOp 应已从 gate-entry 删除');
  for (const deadReExport of [
    'appendManualLessonCard',
    'buildBossDeliveryReport',
    'detectPlatformsFromPath',
    'detectReadOnlyConstraint',
    'extractDeclaredEntrypoints',
    'extractDeclaredOutputTargets',
    'hasRealAndroidDeviceEvidence',
    'isImageFilePath',
    'loadProjectProfile',
    'readTaskInteractionMetrics',
    'recoverCorruptStudioState',
    'resolveProjectRobotReadiness',
    'runAuditGarbageCollection',
    'RUNTIME_PROBE_CMD_RE',
    'sanitizeForExternalReport',
    'scrubText',
    'sha256File',
    'sha256Text',
    'STATIC_OR_UNIT_CMD_RE',
    'verifyDeclaredEntrypoints',
  ]) {
    assert.equal(deadReExport in engineMod, false, `未用再导出 ${deadReExport} 应已从 studio-engine.mjs 清理`);
  }

  const robotMod = await import(pathToFileURL(join(KIT_ROOT, 'scripts', 'full-accept-robot.mjs')).href);
  assert.equal(Object.keys(robotMod.CASE_RUNNERS || {}).length, 8, 'full-accept-robot 必须拆分为 C1~C8 共 8 个独立 case 函数');
  for (const fnName of [
    'runCaseC1SourcePluginIntegrity',
    'runCaseC2DocsManualSingleSource',
    'runCaseC3IsolatedInstallVerifyRollback',
    'runCaseC4DeliveryGateRedteamProbe',
    'runCaseC5EngineAntiFakeGreenProbe',
    'runCaseC6AuditProjectsUpgradeProbe',
    'runCaseC7CollabLedgerAndBootstrapProbe',
    'runCaseC8AutonomyProbesAndBloatGuard',
  ]) {
    assert.equal(typeof robotMod[fnName], 'function', `缺少拆分后的 case 函数 ${fnName}`);
  }
  const robotSrc = readFileSync(join(KIT_ROOT, 'scripts', 'full-accept-robot.mjs'), 'utf8');
  const mainFnMatch = robotSrc.match(/export function runFullAcceptRobot\([\s\S]*?\n\}/);
  assert.ok(mainFnMatch && mainFnMatch[0].split('\n').length <= 160, 'runFullAcceptRobot 应为精简调度函数（<=160 行）');

  const budget = measureMicrokernelGzipBudget(KIT_ROOT);
  assert.equal(
    budget.fileCount,
    MICROKERNEL_EXPECTED_FILE_COUNT,
    `统一口径应统计全部 ${MICROKERNEL_EXPECTED_FILE_COUNT} 个微内核与全局入口文件，实际=${budget.fileCount}`,
  );
  assert.ok(
    budget.totalGzipBytes <= MICROKERNEL_GZIP_BUDGET_BYTES,
    `32 文件微内核 gzip 体积 ${budget.totalGzipBytes}B 超出 340 KiB (${MICROKERNEL_GZIP_BUDGET_BYTES}B) 预算上限`,
  );
  assert.deepEqual(budget.minifiedWallLines, [], `存在压行超长单行墙: ${budget.minifiedWallLines.join(', ')}`);
  assert.deepEqual(budget.reexportStubFiles, [], `不得退化为空壳转发模块: ${budget.reexportStubFiles.join(', ')}`);
  assert.deepEqual(budget.oversizedFiles, [], `不得重新合回超长巨石单文件: ${budget.oversizedFiles.join(', ')}`);
  assert.deepEqual(budget.missingEntries, [], `缺失受管微内核入口: ${budget.missingEntries.join(', ')}`);
  assert.deepEqual(budget.uncountedModeFiles, [], `存在未纳入计量的隐藏模块: ${budget.uncountedModeFiles.join(', ')}`);
  assert.deepEqual(
    budget.uncountedDependencies,
    [],
    `存在未纳入计量的相对依赖模块: ${budget.uncountedDependencies.join(', ')}`,
  );
  assert.deepEqual(budget.manifestDrift, [], `微内核文件与权威清单存在漂移: ${budget.manifestDrift.join(', ')}`);
  assert.equal(budget.ok, true, '微内核预算与守卫综合检查必须为真');

  const g1Sb = mkdtempSync(join(tmpdir(), 's5-g1-guard-'));
  try {
    const modeSub = join('01-核心毕业插件', 'mengren-master-studio', 'skills', 'pstack-mode');
    const toolsSub = join('02-全局自动化配套层', 'tools');
    const manifestSub = join('05-校验清单与安全声明', 'approved-plugin-files-sha256.json');
    const cloneBudgetFixture = (name) => {
      const d = join(g1Sb, name);
      cpSync(join(KIT_ROOT, modeSub), join(d, modeSub), { recursive: true });
      cpSync(join(KIT_ROOT, toolsSub), join(d, toolsSub), { recursive: true });
      mkdirSync(dirname(join(d, manifestSub)), { recursive: true });
      cpSync(join(KIT_ROOT, manifestSub), join(d, manifestSub));
      return d;
    };

    const nestedDir = cloneBudgetFixture('nested');
    mkdirSync(join(nestedDir, modeSub, 'core', 'sub'), { recursive: true });
    writeFileSync(join(nestedDir, modeSub, 'core', 'sub', 'extra.mjs'), 'export const a = 3;\n'.repeat(4010), 'utf8');
    const nestedRes = measureMicrokernelGzipBudget(nestedDir);
    assert.equal(nestedRes.ok, false, 'G1: 递归子目录超长模块必须拒收');
    assert.equal(nestedRes.fileCount, MICROKERNEL_EXPECTED_FILE_COUNT + 1, 'G1: 递归子目录 .mjs 必须纳入文件计数');
    assert.ok(
      nestedRes.oversizedFiles.some((x) => x.includes('core/sub/extra.mjs')),
      'G1: 递归子目录超 4000 行必须被 oversizedFiles 拦截',
    );
    assert.ok(
      nestedRes.manifestDrift.some((x) => x.includes('core/sub/extra.mjs')),
      'G1: 清单缺失递归模块必须被 manifestDrift 拦截',
    );

    for (const [label, src] of [
      ['named-single', "export { compute } from './example.mjs';\n"],
      ['named-multi', "// comment\nexport {\n  alpha,\n  beta as gamma,\n} from './example.mjs';\n"],
      ['star', "export * from './example.mjs';\n"],
      ['import-export-shell', "import { a, b } from './example.mjs';\nexport { a, b };\n"],
    ]) {
      const stubDir = cloneBudgetFixture(`stub-${label}`);
      writeFileSync(join(stubDir, modeSub, 'core', 'lessons.mjs'), src, 'utf8');
      const stubRes = measureMicrokernelGzipBudget(stubDir);
      assert.equal(stubRes.ok, false, `G1(${label}): 纯转发空壳必须拒收`);
      assert.ok(
        stubRes.reexportStubFiles.includes('core/lessons.mjs'),
        `G1(${label}): 必须识别 core/lessons.mjs 为空壳转发`,
      );
    }

    const hiddenDir = cloneBudgetFixture('hidden');
    mkdirSync(join(hiddenDir, modeSub, 'lib'), { recursive: true });
    writeFileSync(join(hiddenDir, modeSub, 'lib', 'sneaky.mjs'), 'export const x = 1;\n', 'utf8');
    writeFileSync(
      join(hiddenDir, modeSub, 'core', 'lessons.mjs'),
      `${readFileSync(join(hiddenDir, modeSub, 'core', 'lessons.mjs'), 'utf8')}\nimport { x as _sneaky } from '../lib/sneaky.mjs';\nexport const _ref = _sneaky;\n`,
      'utf8',
    );
    const hiddenRes = measureMicrokernelGzipBudget(hiddenDir);
    assert.equal(hiddenRes.ok, false, 'G1: 藏在未计量目录的依赖模块必须拒收');
    assert.ok(hiddenRes.uncountedModeFiles.includes('lib/sneaky.mjs'), 'G1: 必须捕获未计量目录内 .mjs');
    assert.ok(
      hiddenRes.uncountedDependencies.some((x) => x.includes('sneaky.mjs')),
      'G1: 必须捕获相对引用指向未计量依赖',
    );

    const driftDir = cloneBudgetFixture('manifest-drift');
    const man = JSON.parse(readFileSync(join(driftDir, manifestSub), 'utf8'));
    delete man.files['skills/pstack-mode/core/lessons.mjs'];
    writeFileSync(join(driftDir, manifestSub), JSON.stringify(man, null, 2) + '\n', 'utf8');
    const driftRes = measureMicrokernelGzipBudget(driftDir);
    assert.equal(driftRes.ok, false, 'G1: 权威清单遗漏受管微内核文件必须拒收');
    assert.ok(
      driftRes.manifestDrift.includes('missing_in_manifest:core/lessons.mjs'),
      'G1: 必须准确报告 manifestDrift',
    );
  } finally {
    rmSync(g1Sb, { recursive: true, force: true });
  }

  const agentsMd = readFileSync(join(PLUGIN_ROOT, 'rules', 'AGENTS.md'), 'utf8');
  const lifecycleMd = readFileSync(join(KIT_ROOT, '02-全局自动化配套层', 'rules', 'studio-lifecycle-and-bootstrap.md'), 'utf8');
  assert.ok(agentsMd.length <= 1300, `常驻 AGENTS.md 应瘦身至 <=1300 字，当前=${agentsMd.length}`);
  assert.ok(lifecycleMd.length <= 1300, `常驻 studio-lifecycle-and-bootstrap.md 应瘦身至 <=1300 字，当前=${lifecycleMd.length}`);
  const forbiddenAbsRe = /(?:零绕过|永久不复发|永不复发|永不再犯|物理锁死|物理防绕过|物理强锁|物理封死|物理三联|AI\s*关不掉|焊死在底层|100%\s*(?:不可绕过|保留|覆盖|确定|保护|拦截|强拦)|架构物理消灭|缺机器人(?:发版)?锁死|彻底杜绝)/;
  assert.equal(forbiddenAbsRe.test(agentsMd), false, 'AGENTS.md 不得包含绝对化宣传用语');
  assert.equal(forbiddenAbsRe.test(lifecycleMd), false, 'studio-lifecycle-and-bootstrap.md 不得包含绝对化宣传用语');
  for (const docRel of [
    '00-先读我-快速开始与目录导览.md',
    'README.md',
    '一键检查环境.bat',
    '01-核心毕业插件/mengren-master-studio/README.md',
    '01-核心毕业插件/mengren-master-studio/agents/pstack-qa-monkey.md',
    '01-核心毕业插件/mengren-master-studio/skills/pstack-handoff/SKILL.md',
    '01-核心毕业插件/mengren-master-studio/skills/pstack-mode/SKILL.md',
    '01-核心毕业插件/mengren-master-studio/skills/pstack-verify-builder/SKILL.md',
    '01-核心毕业插件/mengren-master-studio/skills/pstack-correct/SKILL.md',
    '01-核心毕业插件/mengren-master-studio/skills/pstack-no-prose/SKILL.md',
    '04-安装指南与方法论传授手册/核心方法论与设计原理-分享讲义.md',
    '04-安装指南与方法论传授手册/跨电脑与跨AI工具部署教程.md',
    '04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html',
  ]) {
    const docTxt = readFileSync(join(KIT_ROOT, docRel), 'utf8');
    const hit = docTxt.match(forbiddenAbsRe);
    assert.equal(hit, null, `${docRel} 不得残留门禁绝对化宣传措辞: ${hit?.[0]}`);
  }
});

test('S5-2: P1-5 指纹分类（src/automation、src/build、src/dist 归产品码、规则/技能 .md 不跳过验证）+ P1-8 Stop 分类计数', () => {
  assert.equal(fpMod.classifyFileLayer('src/automation/pay.ts').layer, 'product_code', 'src/automation/pay.ts 不得误归测试脚本');
  assert.equal(fpMod.classifyFileLayer('src/qa/billing.ts').layer, 'product_code', 'src/qa/billing.ts 不得误归测试脚本');
  assert.equal(fpMod.classifyFileLayer('src/build/pay.ts').layer, 'product_code', 'src/build/pay.ts 不得被误判为构建缓存');
  assert.equal(fpMod.classifyFileLayer('src/dist/util.ts').layer, 'product_code', 'src/dist/util.ts 不得被误判为构建缓存');
  assert.equal(fpMod.classifyFileLayer('dist/bundle.js').layer, 'ignored', '根级 dist/ 仍归忽略层');
  assert.equal(fpMod.classifyFileLayer('tests/unit.test.mjs').layer, 'test_script', '根级 tests/ 仍归测试脚本');
  assert.equal(fpMod.classifyFileLayer('AGENTS.md').layer, 'product_code', 'AGENTS.md 规则文件必须归行为层');
  assert.equal(fpMod.classifyFileLayer('skills/pstack-mode/SKILL.md').layer, 'product_code', 'SKILL.md 必须归行为层');
  assert.equal(fpMod.classifyFileLayer('rules/AGENTS.md').layer, 'product_code', '仓本体 rules/*.md 必须归行为层');
  assert.equal(fpMod.classifyFileLayer('.agents/skills/verify-demo/SKILL.md').layer, 'test_script', 'A2: 项目治理目录 .agents/skills/*.md 必须归 test_script 层，升级不作废已绿产品回执');
  assert.equal(fpMod.classifyFileLayer('.Agents/skills/verify-demo/SKILL.md').layer, 'test_script', 'A2: Windows 大写 .Agents 目录同样必须归 test_script 层');
  assert.equal(fpMod.classifyFileLayer('.agents/rules/studio-governance.md').layer, 'test_script', 'A2: .agents/rules/*.md 必须归 test_script 层');
  assert.equal(fpMod.classifyFileLayer('.agents/studio-project.json').layer, 'test_script', 'A2: .agents/studio-project.json 必须归 test_script 层');
  assert.equal(fpMod.classifyFileLayer('README.md').layer, 'docs', '普通 README.md 仍归 docs');

  const fpSb = mkdtempSync(join(tmpdir(), 's5-agents-fp-'));
  try {
    mkdirSync(join(fpSb, '.agents', 'skills', 'verify-demo'), { recursive: true });
    mkdirSync(join(fpSb, '.agents', 'rules'), { recursive: true });
    mkdirSync(join(fpSb, 'skills', 'demo'), { recursive: true });
    writeFileSync(join(fpSb, 'AGENTS.md'), '# root rules v1\n');
    writeFileSync(join(fpSb, 'skills', 'demo', 'SKILL.md'), '# core skill v1\n');
    writeFileSync(join(fpSb, '.agents', 'rules', 'studio-governance.md'), '# gov v1\n');
    writeFileSync(join(fpSb, '.agents', 'skills', 'verify-demo', 'SKILL.md'), '# verify v1\n');
    const fp1 = fpMod.captureLayeredGitFingerprint(fpSb);
    writeFileSync(join(fpSb, '.agents', 'rules', 'studio-governance.md'), '# gov v2 upgraded\n');
    writeFileSync(join(fpSb, '.agents', 'skills', 'verify-demo', 'SKILL.md'), '# verify v2 upgraded\n');
    const fp2 = fpMod.captureLayeredGitFingerprint(fpSb);
    assert.equal(fp2.productCodeDigest, fp1.productCodeDigest, 'A2: 修改 .agents/** 绝不可漂移 productCodeDigest');
    assert.notEqual(fp2.testScriptDigest, fp1.testScriptDigest, 'A2: 修改 .agents/** 应反映在 testScriptDigest');
    writeFileSync(join(fpSb, 'skills', 'demo', 'SKILL.md'), '# core skill v2\n');
    const fp3 = fpMod.captureLayeredGitFingerprint(fpSb);
    assert.notEqual(fp3.productCodeDigest, fp2.productCodeDigest, 'A2: 修改仓本体 skills/*/SKILL.md 必须立即漂移 productCodeDigest');
  } finally {
    rmSync(fpSb, { recursive: true, force: true });
  }

  const sb = mkdtempSync(join(tmpdir(), 's5-stop-cat-'));
  try {
    const ws = join(sb, 'proj');
    const stateDir = join(sb, 'states');
    mkdirSync(join(ws, 'src'), { recursive: true });
    mkdirSync(stateDir, { recursive: true });
    writeFileSync(join(ws, 'package.json'), '{"name":"demo-stop"}\n');
    writeFileSync(join(ws, 'src', 'a.mjs'), 'export const a = 1;\n');

    const prevStateDir = process.env.STUDIO_GATE_STATE_DIR;
    process.env.STUDIO_GATE_STATE_DIR = stateDir;
    try {
      const stopSt = { stopBlockCount: 0, lastStopBlockFingerprint: null };
      const r1 = stopMod.evaluateNonIdleStop(
        { lastAssistantMessage: '已完成全部交付验收，耗时 101ms' },
        stopSt,
        ws,
        { productCodeDigest: 'abc' },
        null,
      );
      const r2 = stopMod.evaluateNonIdleStop(
        { lastAssistantMessage: '已完成全部交付验收，耗时 202ms' },
        stopSt,
        ws,
        { productCodeDigest: 'abc' },
        null,
      );
      assert.equal(r1.decision, 'continue');
      assert.equal(r2.decision, 'continue');
      assert.equal(stopSt.stopBlockCount, 2, '同类不同数字描述的 blocker 必须累加 stopBlockCount');
    } finally {
      if (prevStateDir === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
      else process.env.STUDIO_GATE_STATE_DIR = prevStateDir;
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S5-3: P1-16 studio-engine.mjs gc 清理过期任务产物、孤儿 receipt-reports 与超大日志并保活引用', async () => {
  const sb = mkdtempSync(join(tmpdir(), 's5-gc-'));
  try {
    const ws = join(sb, 'proj');
    const auditDir = join(ws, '.audit');
    mkdirSync(join(auditDir, 'receipt-reports'), { recursive: true });
    mkdirSync(join(auditDir, 'archive'), { recursive: true });
    mkdirSync(join(auditDir, 'rework'), { recursive: true });

    const oldTime = (Date.now() - 20 * 24 * 3600 * 1000) / 1000;
    for (let i = 1; i <= 12; i++) {
      const p = join(auditDir, `contract-old-${i}.json`);
      writeFileSync(p, JSON.stringify({ taskId: `old-${i}`, pad: 'a'.repeat(4096) }));
      const rb = join(auditDir, `requirement-bindings-old-${i}.json`);
      writeFileSync(rb, JSON.stringify({ taskId: `old-${i}`, bindings: [] }));
      if (i <= 10) {
        utimesSync(p, oldTime, oldTime);
        utimesSync(rb, oldTime, oldTime);
      }
    }
    mkdirSync(join(auditDir, 'evidence'), { recursive: true });
    const tmpEv = join(auditDir, 'evidence', 'tmp-partial-debug.json');
    writeFileSync(tmpEv, '{"tmp":true}\n');

    const activeRr = join(auditDir, 'receipt-reports', 'active-rep.json');
    const orphanRr = join(auditDir, 'receipt-reports', 'orphan-rep.json');
    writeFileSync(activeRr, '{"ok":true}\n');
    writeFileSync(orphanRr, '{"ok":true}\n');
    utimesSync(orphanRr, oldTime, oldTime);
    writeFileSync(
      join(auditDir, 'runtime-verify-desktop.json'),
      JSON.stringify({ ok: true, qaReportPaths: ['.audit/receipt-reports/active-rep.json'] }),
    );

    const bigLog = join(auditDir, 'decisions.tsv');
    const rows = ['timestamp\tagent\ttask\tdecision\tverification_cmd\tresult'];
    for (let i = 0; i < 6000; i++) {
      rows.push(`2026-01-01T00:00:00Z\tpstack-mode\ttask-${i}\t${'d'.repeat(60)}\tnpm test\tOK`);
    }
    writeFileSync(bigLog, rows.join('\n') + '\n');
    writeFileSync(join(auditDir, 'rework', 'tmp.log'), 'temp\n');

    const snapDir = join(sb, 'snap-states');
    mkdirSync(snapDir, { recursive: true });
    const staleTmpWs = join(tmpdir(), 'nonexistent-stale-sandbox-999999');
    const staleSnapFile = join(snapDir, 'snap-0123456789abcdef.json');
    writeFileSync(staleSnapFile, JSON.stringify({ schema: 1, workspaceDir: staleTmpWs, files: {} }), 'utf8');
    utimesSync(staleSnapFile, oldTime, oldTime);
    const liveSnapFile = join(snapDir, 'snap-fedcba9876543210.json');
    writeFileSync(liveSnapFile, JSON.stringify({ schema: 1, workspaceDir: ws, files: {} }), 'utf8');
    utimesSync(liveSnapFile, oldTime, oldTime);

    const gcEnv = { ...process.env, STUDIO_GATE_STATE_DIR: snapDir };
    const prevEnvSnapDir = process.env.STUDIO_GATE_STATE_DIR;
    process.env.STUDIO_GATE_STATE_DIR = snapDir;
    try {
      const snapMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'audit-snapshot.mjs')).href);
      snapMod.recordTrustedProtectedSnapshot(ws);
    } finally {
      if (prevEnvSnapDir === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
      else process.env.STUDIO_GATE_STATE_DIR = prevEnvSnapDir;
    }
    const dryRes = spawnSync(process.execPath, [ENGINE_CLI, 'gc', '--project', ws, '--dry-run', '--include-rework'], {
      encoding: 'utf8',
      windowsHide: true,
      env: gcEnv,
    });
    assert.equal(dryRes.status, 0, dryRes.stderr);
    const dryJson = JSON.parse(dryRes.stdout);
    assert.ok(dryJson.removedCount > 0);
    assert.equal(existsSync(orphanRr), true, 'dry-run 不得删除文件');
    assert.equal(existsSync(staleSnapFile), true, 'dry-run 不得删除过期沙箱快照');

    const runRes = spawnSync(process.execPath, [ENGINE_CLI, 'gc', '--project', ws, '--max-log-bytes', '32768', '--include-rework'], {
      encoding: 'utf8',
      windowsHide: true,
      env: gcEnv,
    });
    assert.equal(runRes.status, 0, runRes.stderr);
    const gcJson = JSON.parse(runRes.stdout);
    assert.equal(gcJson.ok, true);
    assert.ok(gcJson.reclaimedBytes > 0, 'gc 必须实际释放磁盘空间');
    assert.equal(existsSync(activeRr), true, '被有效回执引用的 receipt-report 必须保留');
    assert.equal(existsSync(orphanRr), false, '过期孤儿 receipt-report 必须被清理');
    assert.equal(existsSync(tmpEv), false, '临时 evidence 文件必须被清理');
    assert.equal(existsSync(join(auditDir, 'requirement-bindings-old-1.json')), false, '过期 requirement-bindings 必须被清理');
    assert.equal(existsSync(join(auditDir, 'rework')), false, '--include-rework 必须清理 rework 目录');
    assert.equal(existsSync(staleSnapFile), false, '已删除 tmpdir 沙箱的过期快照应被清理');
    assert.equal(existsSync(liveSnapFile), true, '仍然存在目录的快照不得被误删');
    assert.ok(readFileSync(bigLog, 'utf8').startsWith('timestamp\tagent\t'), '裁剪日志必须保留表头');
    assert.ok(gcJson.afterBytes < 1000 * 1024, `gc 后 .audit 体积必须 < 1MB，实际=${gcJson.afterBytes}`);
    assert.ok(gcJson.afterBytes < gcJson.beforeBytes);

    assert.equal(
      postToolMod.isStrictlyTrustedGovernanceCommand(`node "${ENGINE_CLI}" gc --project "${ws}" ; Get-ChildItem .audit`),
      true,
      'gc 串联严格只读查询不得误爆 SNAPSHOT_TAMPER',
    );
    assert.equal(
      postToolMod.isStrictlyTrustedGovernanceCommand(`node "${ENGINE_CLI}" gc --project "${ws}" ; git status --short`),
      true,
      'gc 串联 git status 只读查询不得误爆 SNAPSHOT_TAMPER',
    );
    for (const unsafeCombo of [
      `node "${ENGINE_CLI}" gc --project "${ws}" ; rm -rf .audit/runtime-verify-desktop.json`,
      `node "${ENGINE_CLI}" gc --project "${ws}" ; node -e "require('fs').unlinkSync('.audit/x')"`,
      `node "${ENGINE_CLI}" gc --project "${ws}" ; python -c "import os"`,
      `node "${ENGINE_CLI}" gc --project "${ws}" ; echo fake > .audit/verify-pass-1.json`,
      `node "${ENGINE_CLI}" gc --project "${ws}" ; git clean -fdx`,
    ]) {
      assert.equal(
        postToolMod.isStrictlyTrustedGovernanceCommand(unsafeCombo),
        false,
        `含写操作或任意代码执行的组合命令必须拒绝信任: ${unsafeCombo}`,
      );
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S5-4: P2 边界 Bug 回归（taskId 防路径穿越 + lease ttlMs/崩溃空锁恢复 + frozen 按 taskId 隔离 + lessons 质量过滤）', () => {
  const sb = mkdtempSync(join(tmpdir(), 's5-p2-'));
  try {
    const ws = join(sb, 'proj');
    const coord = join(sb, 'coord');
    mkdirSync(join(ws, 'src'), { recursive: true });
    mkdirSync(join(ws, 'tests'), { recursive: true });
    writeFileSync(join(ws, 'src', 'a.mjs'), 'export const x = 1;\n');
    writeFileSync(
      join(ws, 'tests', 'a.test.mjs'),
      "import test from 'node:test'; import assert from 'node:assert/strict'; import { x } from '../src/a.mjs'; test('x', () => assert.equal(x, 1));\n",
    );

    for (const badId of ['../escape', 'a/b', 'a\\b', '..']) {
      assert.throws(
        () => contractMod.generateOnePageContract({ projectDir: ws, taskId: badId, plainRequest: '实现 x' }),
        /INVALID_TASK_ID/,
        `非法 taskId (${badId}) 必须被拦截`,
      );
    }

    assert.throws(
      () => contractMod.acquireStudioLease({ coordDir: coord, resource: 'r1', owner: 'w1', ttlMs: Number.NaN }),
      /INVALID_LEASE_TTL/,
    );
    assert.throws(
      () => contractMod.acquireStudioLease({ coordDir: coord, resource: 'r1', owner: 'w1', ttlMs: -5 }),
      /INVALID_LEASE_TTL/,
    );

    const orphanLockDir = join(coord, 'locks', 'r-crash.lock');
    mkdirSync(orphanLockDir, { recursive: true });
    const oldSec = (Date.now() - 60_000) / 1000;
    utimesSync(orphanLockDir, oldSec, oldSec);
    const reclaimed = contractMod.acquireStudioLease({ coordDir: coord, resource: 'r-crash', owner: 'w2', ttlMs: 10_000 });
    assert.equal(reclaimed.acquired, true, '超时无 lease.json 的崩溃空锁必须可自动回收');
    assert.equal(reclaimed.takeoverReason, 'crash_empty_lock_recovery');

    contractMod.generateOnePageContract({ projectDir: ws, taskId: 'task-A', plainRequest: '验证 x 等于 1' });
    contractMod.generateOnePageContract({ projectDir: ws, taskId: 'task-B', plainRequest: '验证 x 等于 1' });
    const fvA = testRunnersMod.freezeAndVerifyCandidate({
      projectDir: ws,
      taskId: 'task-A',
      verifyCmd: process.execPath,
      verifyArgs: ['--test', 'tests/a.test.mjs'],
    });
    assert.equal(fvA.ok, true);
    assert.equal(existsSync(join(ws, '.audit', 'frozen-candidate-task-A.json')), true, '必须写入按 taskId 隔离的冻结文件');
    assert.equal(testRunnersMod.verifyFrozenCandidateUnchanged(ws, 'task-A').ok, true);

    const noiseLesson = lessonsMod.recordAutoLessonOnRecovery({
      workspaceDir: ws,
      platform: 'desktop',
      failureRecord: { symptom: 'random transient error' },
      mutatedFiles: ['.audit/tmp.json'],
    });
    assert.equal(noiseLesson.ok, false, '仅含 .audit 文件改动不得沉淀噪声经验卡');
    assert.equal(noiseLesson.reason, 'NO_BUSINESS_FILES_MUTATED');

    const missingFileLesson = lessonsMod.recordAutoLessonOnRecovery({
      workspaceDir: ws,
      platform: 'desktop',
      failureRecord: { symptom: 'real test fail' },
      mutatedFiles: ['deleted-dir/nonexistent.mjs'],
    });
    assert.equal(missingFileLesson.ok, false, '引用当前仓库不存在的文件时不得沉淀经验卡');
    assert.equal(missingFileLesson.reason, 'NO_EXISTING_REPO_FILES');

    const canceledLesson = lessonsMod.recordAutoLessonOnRecovery({
      workspaceDir: ws,
      platform: 'desktop',
      failureRecord: { symptom: 'context canceled' },
      mutatedFiles: ['src/a.mjs'],
    });
    assert.equal(canceledLesson.ok, false, 'context canceled 瞬时噪声不得沉淀经验卡');

    const goodLesson = lessonsMod.recordAutoLessonOnRecovery({
      workspaceDir: ws,
      platform: 'desktop',
      failureRecord: { symptom: 'AssertionError expected 1 got 2' },
      mutatedFiles: ['src/a.mjs'],
    });
    assert.equal(goodLesson.ok, true);
    const fmt = lessonsMod.formatLessonsForSessionStart(ws, 5);
    assert.doesNotMatch(fmt, /\[desktop\]\[desktop\]/, 'SessionStart 经验卡不得出现重复平台前缀');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S5-5: P1-14 安装器「装 → 更新 → 更新 → 回滚」回到原始环境 + update 尊重 core-only + uninstall 级联 multi', () => {
  const sb = mkdtempSync(join(tmpdir(), 's5-installer-'));
  const fakeHome = join(sb, 'home');
  const geminiCfg = join(fakeHome, '.gemini', 'config');
  const claudeDir = join(fakeHome, '.claude');
  mkdirSync(geminiCfg, { recursive: true });
  mkdirSync(claudeDir, { recursive: true });
  const origHooks = JSON.stringify({ 'user-custom-hook': { PreToolUse: [{ matcher: 'x', hooks: [] }] } }, null, 2) + '\n';
  writeFileSync(join(geminiCfg, 'hooks.json'), origHooks, 'utf8');
  writeFileSync(join(claudeDir, 'settings.json'), JSON.stringify({ theme: 'dark' }, null, 2) + '\n', 'utf8');

  try {
    const installScript = join(KIT_ROOT, 'scripts', 'install.mjs');
    const updateScript = join(KIT_ROOT, 'scripts', 'update.mjs');
    const uninstallScript = join(KIT_ROOT, 'scripts', 'uninstall.mjs');

    const r1 = spawnSync(process.execPath, [installScript, '--core-only', '--yes', '--skip-tests', '--target-home', fakeHome], {
      cwd: KIT_ROOT,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(r1.status, 0, `首次 core-only 安装失败: ${r1.stderr}`);
    assert.equal(existsSync(join(geminiCfg, 'rules', 'model-effort-advisor.md')), false, 'core-only 不得安装推荐规则');

    const r2 = spawnSync(process.execPath, [updateScript, '--skip-pull', '--skip-tests', '--target-home', fakeHome], {
      cwd: KIT_ROOT,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(r2.status, 0, `第 1 次 update 失败: ${r2.stderr}`);
    assert.equal(existsSync(join(geminiCfg, 'rules', 'model-effort-advisor.md')), false, 'update 无显式标志时必须尊重既有 core-only 选择');

    const r3 = spawnSync(process.execPath, [updateScript, '--skip-pull', '--with-recommended-rules', '--skip-tests', '--target-home', fakeHome], {
      cwd: KIT_ROOT,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(r3.status, 0, `第 2 次 update 失败: ${r3.stderr}`);
    assert.equal(existsSync(join(geminiCfg, 'rules', 'model-effort-advisor.md')), true);

    const r4 = spawnSync(process.execPath, [uninstallScript, '--restore-backup', '--target-home', fakeHome], {
      cwd: KIT_ROOT,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(r4.status, 0, `回滚失败: ${r4.stderr}`);
    assert.equal(readFileSync(join(geminiCfg, 'hooks.json'), 'utf8'), origHooks, '装→更新→更新→回滚必须精确恢复首次安装前 hooks.json');
    assert.equal(existsSync(join(geminiCfg, 'plugins', 'mengren-master-studio')), false, '回滚后首次安装前不存在的插件目录必须移除');
    assert.equal(existsSync(join(geminiCfg, 'rules', 'model-effort-advisor.md')), false, '回滚后必须移除新装的推荐规则');

    const r5 = spawnSync(process.execPath, [installScript, '--core-only', '--yes', '--sync-multi-ai', '--skip-tests', '--target-home', fakeHome], {
      cwd: KIT_ROOT,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(r5.status, 0, `带 multi-ai 安装失败: ${r5.stderr}`);
    assert.equal(existsSync(join(claudeDir, 'tools', 'studio-delivery-gate-hook.mjs')), true);
    assert.equal(existsSync(join(claudeDir, '.studio-pre-multi-backup', 'settings.json')), true, 'install-universal 必须自动备份宿主配置');

    const installedState = JSON.parse(readFileSync(join(fakeHome, '.gemini', 'antigravity', 'studio-portable-install.json'), 'utf8'));
    assert.equal(installedState.pluginShortId, installedState.studioVersion, '安装状态必须同步写入 pluginShortId 与 studioVersion');
    const bootGlobalRes = spawnSync(
      process.execPath,
      ['-e', `import('${pathToFileURL(join(geminiCfg, 'tools', 'studio-project-bootstrap.mjs')).href}').then(m => console.log(m.resolveCurrentStudioBaselineId()))`],
      { encoding: 'utf8', windowsHide: true },
    );
    assert.equal(bootGlobalRes.status, 0, bootGlobalRes.stderr);
    assert.equal(bootGlobalRes.stdout.trim(), installedState.studioVersion, '全局 bootstrap 必须读到最新安装基线而非旧硬编码');

    const rRollbackMulti = spawnSync(process.execPath, [uninstallScript, '--restore-backup', '--target-home', fakeHome], {
      cwd: KIT_ROOT,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(rRollbackMulti.status, 0, `回滚失败: ${rRollbackMulti.stderr}`);
    assert.equal(existsSync(join(claudeDir, 'tools', 'studio-delivery-gate-hook.mjs')), false, 'restore-backup 回滚也必须级联清理 Claude 多平台钩子');

    const r5b = spawnSync(process.execPath, [installScript, '--core-only', '--yes', '--sync-multi-ai', '--skip-tests', '--target-home', fakeHome], {
      cwd: KIT_ROOT,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(r5b.status, 0, `二次带 multi-ai 安装失败: ${r5b.stderr}`);

    const r6 = spawnSync(process.execPath, [uninstallScript, '--target-home', fakeHome], {
      cwd: KIT_ROOT,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(r6.status, 0, `卸载失败: ${r6.stderr}`);
    assert.equal(existsSync(join(claudeDir, 'tools', 'studio-delivery-gate-hook.mjs')), false, 'uninstall 必须级联清理 Claude 多平台钩子');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S5-6: 单源版本号同步——仅改 package.json 一处后运行 rebaseline 全仓零漂移且不篡改 CHANGELOG', async () => {
  const { rebaseline } = await import(pathToFileURL(join(KIT_ROOT, 'scripts', 'rebaseline.mjs')).href);
  const sb = mkdtempSync(join(tmpdir(), 's5-single-version-'));
  try {
    const copyItems = [
      'package.json',
      'README.md',
      'CHANGELOG.md',
      '一键安装.bat',
      '一键同步全部AI软件.bat',
      '00-先读我-快速开始与目录导览.md',
      '01-核心毕业插件',
      '02-全局自动化配套层',
      '04-安装指南与方法论传授手册',
      '05-校验清单与安全声明',
      'docs',
      'exports',
      '.agents',
    ];
    for (const rel of copyItems) {
      const src = join(KIT_ROOT, rel);
      if (existsSync(src)) cpSync(src, join(sb, rel), { recursive: true });
    }

    const oldPkg = JSON.parse(readFileSync(join(sb, 'package.json'), 'utf8'));
    const oldVer = oldPkg.version;
    const oldManifest = JSON.parse(
      readFileSync(join(sb, '05-校验清单与安全声明', 'approved-plugin-files-sha256.json'), 'utf8'),
    );
    const oldShortId = String(oldManifest.shortId || String(oldManifest.pluginTreeSha256 || '').slice(0, 12));
    const seedSyntheticDotAgents = (targetRoot) => {
      const projJson = join(targetRoot, '.agents', 'studio-project.json');
      const govMd = join(targetRoot, '.agents', 'rules', 'studio-governance.md');
      const skillMd = join(targetRoot, '.agents', 'skills', 'verify-mengren-ai-master-studio', 'SKILL.md');
      if (!existsSync(projJson)) {
        mkdirSync(join(targetRoot, '.agents'), { recursive: true });
        writeFileSync(
          projJson,
          JSON.stringify({ schema: 1, studioVersion: oldShortId, projectName: 'mengren-ai-master-studio' }, null, 2) + '\n',
          'utf8',
        );
      }
      if (!existsSync(govMd)) {
        mkdirSync(join(targetRoot, '.agents', 'rules'), { recursive: true });
        writeFileSync(
          govMd,
          [
            '# mengren-ai-master-studio · 大师研发体系项目承接规则',
            '',
            `1. 继承全局 \`mengren-master-studio\`（v${oldVer}）全自动研发治理引擎。`,
            '',
            '<!-- STUDIO_MANAGED_SECTION:START -->',
            `## 受管标准治理条款（v${oldVer} / ${oldShortId}）`,
            `- v${oldVer} 三道硬底线 + 分层信任根。`,
            '<!-- STUDIO_MANAGED_SECTION:END -->',
            '',
          ].join('\n'),
          'utf8',
        );
      }
      if (!existsSync(skillMd)) {
        mkdirSync(join(targetRoot, '.agents', 'skills', 'verify-mengren-ai-master-studio'), { recursive: true });
        writeFileSync(
          skillMd,
          [
            '# mengren-ai-master-studio · 项目专属验证技能',
            '',
            '<!-- STUDIO_MANAGED_SECTION:START -->',
            `### 全功能检测机器人三层架构与标准 JSON 证据契约（v${oldVer} / ${oldShortId}）`,
            `### v${oldVer} 三道硬底线、分层信任根与反假绿 4.0`,
            '<!-- STUDIO_MANAGED_SECTION:END -->',
            '',
          ].join('\n'),
          'utf8',
        );
      }
    };
    seedSyntheticDotAgents(sb);
    const changelogBefore = readFileSync(join(sb, 'CHANGELOG.md'), 'utf8');

    oldPkg.version = '3.8.0';
    writeFileSync(join(sb, 'package.json'), JSON.stringify(oldPkg, null, 2) + '\n', 'utf8');
    const midSync = spawnSync(process.execPath, [join(KIT_ROOT, 'scripts', 'sync-version-and-counts.mjs'), '--root', sb], {
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(midSync.status, 0, midSync.stderr);

    oldPkg.version = '3.9.9';
    writeFileSync(join(sb, 'package.json'), JSON.stringify(oldPkg, null, 2) + '\n', 'utf8');

    const res = rebaseline({ kitRoot: sb, countTests: false, syncRefs: true });
    assert.equal(res.baseline.version, '3.9.9');
    const newShortId = res.baseline.shortId;

    assert.equal(readFileSync(join(sb, 'CHANGELOG.md'), 'utf8'), changelogBefore, '单源同步绝不得修改历史 CHANGELOG.md');
    assert.equal(
      JSON.parse(readFileSync(join(sb, '01-核心毕业插件', 'mengren-master-studio', 'plugin.json'), 'utf8')).version,
      '3.9.9',
    );
    assert.ok(
      readFileSync(join(sb, '01-核心毕业插件', 'mengren-master-studio', 'rules', 'AGENTS.md'), 'utf8').includes('v3.9.9'),
    );

    const checkFiles = [
      'package.json',
      '一键安装.bat',
      '00-先读我-快速开始与目录导览.md',
      'README.md',
      '02-全局自动化配套层/tools/studio-resolve-root.mjs',
      '02-全局自动化配套层/rules/studio-lifecycle-and-bootstrap.md',
      '04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html',
      '04-安装指南与方法论传授手册/核心方法论与设计原理-分享讲义.md',
      '04-安装指南与方法论传授手册/跨电脑与跨AI工具部署教程.md',
      '05-校验清单与安全声明/隐私脱敏与已知边界声明.md',
      'docs/index.html',
      'exports/deepseek-master-studio.md',
      'exports/kimi-master-studio.md',
      'exports/mengren-master-studio-web-prompt.md',
      '.agents/rules/studio-governance.md',
      '.agents/skills/verify-mengren-ai-master-studio/SKILL.md',
    ];
    for (const rel of checkFiles) {
      const txt = readFileSync(join(sb, rel), 'utf8');
      assert.ok(txt.includes('3.9.9'), `${rel} 应同步至新版本 3.9.9`);
      assert.equal(txt.includes(`v${oldVer}`), false, `${rel} 不得残留旧当前版本 v${oldVer}`);
      assert.equal(txt.includes('v3.8.0'), false, `${rel} 连改两次版本后不得残留中间版本 v3.8.0`);
    }
    const htmlA = readFileSync(join(sb, '04-安装指南与方法论传授手册', '一图看懂-AI大师独立接管体系实战手册.html'));
    const htmlB = readFileSync(join(sb, 'docs', 'index.html'));
    assert.equal(htmlA.equals(htmlB), true, 'docs/index.html 必须与离线 HTML 逐字节一致');
    assert.ok(htmlA.toString('utf8').includes(newShortId), '离线 HTML 必须自动刷新至新基线短指纹');
    assert.equal(
      JSON.parse(readFileSync(join(sb, '.agents', 'studio-project.json'), 'utf8')).studioVersion,
      newShortId,
      '.agents/studio-project.json studioVersion 必须同步至新基线',
    );
    for (const coreMd of [
      '01-核心毕业插件/mengren-master-studio/README.md',
      '01-核心毕业插件/mengren-master-studio/agents/pstack-qa-monkey.md',
      '01-核心毕业插件/mengren-master-studio/skills/pstack-handoff/SKILL.md',
      '01-核心毕业插件/mengren-master-studio/skills/pstack-mode/SKILL.md',
      '01-核心毕业插件/mengren-master-studio/skills/pstack-verify-builder/SKILL.md',
      '一键同步全部AI软件.bat',
    ]) {
      const t = readFileSync(join(sb, coreMd), 'utf8');
      assert.ok(t.includes('v3.9.9'), `${coreMd} 必须纳入单源版本同步至 v3.9.9`);
    }

    // 显式验证干净克隆机（无 .agents/ 拷贝）的合成 .agents/ 分支也能 100% 同步版本号与基线短指纹
    const cleanSb = join(sb, 'clean-clone-dot-agents');
    mkdirSync(cleanSb, { recursive: true });
    seedSyntheticDotAgents(cleanSb);
    const { syncOuterVersionAndCounts } = await import(
      pathToFileURL(join(KIT_ROOT, 'scripts', 'sync-version-and-counts.mjs')).href
    );
    syncOuterVersionAndCounts({
      kitRoot: cleanSb,
      version: '3.9.9',
      prevVersion: oldVer,
      shortId: newShortId,
      prevShortId: oldShortId,
      syncExports: false,
      syncDocs: false,
    });
    assert.equal(
      JSON.parse(readFileSync(join(cleanSb, '.agents', 'studio-project.json'), 'utf8')).studioVersion,
      newShortId,
      '干净克隆机合成 .agents/studio-project.json 必须同步至新基线',
    );
    for (const rel of ['.agents/rules/studio-governance.md', '.agents/skills/verify-mengren-ai-master-studio/SKILL.md']) {
      const t = readFileSync(join(cleanSb, rel), 'utf8');
      assert.ok(t.includes('3.9.9') && t.includes(newShortId), `干净克隆机合成 ${rel} 必须同步版本与基线`);
      assert.equal(t.includes(`v${oldVer}`), false, `干净克隆机合成 ${rel} 不得残留旧版本 v${oldVer}`);
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S5-7: Major-1 单进程 PreToolUse 防空壳绕过 + Nit-2 HIGH_RISK_RAW_RE 覆盖 rmdir/rd/del/sudo rm + Nit-3 gc keepRecentTasks=0', async () => {
  const sb = mkdtempSync(join(tmpdir(), 's5-major1-'));
  const fakeHome = join(sb, 'home');
  try {
    const installScript = join(KIT_ROOT, 'scripts', 'install.mjs');
    const verifyScript = join(KIT_ROOT, 'scripts', 'verify-install.mjs');
    const inst = spawnSync(process.execPath, [installScript, '--core-only', '--yes', '--skip-tests', '--target-home', fakeHome], {
      cwd: KIT_ROOT,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(inst.status, 0, inst.stderr);

    const hooksPath = join(fakeHome, '.gemini', 'config', 'hooks.json');
    const hooksObj = JSON.parse(readFileSync(hooksPath, 'utf8'));
    hooksObj['mengren-studio-delivery-gate'].PreToolUse = [
      { matcher: 'noop', hooks: [{ type: 'command', command: 'true' }] },
    ];
    writeFileSync(hooksPath, JSON.stringify(hooksObj, null, 2) + '\n', 'utf8');

    const { hasValidGlobalDeliveryPreToolUse } = await import(pathToFileURL(join(KIT_ROOT, 'scripts', 'lib', 'kit-utils.mjs')).href);
    assert.equal(
      hasValidGlobalDeliveryPreToolUse({
        'mengren-studio-delivery-gate': {
          PreToolUse: [{ matcher: 'run_command', hooks: [{ command: 'echo studio-delivery-gate-hook.mjs --event pre-tool' }] }],
        },
      }),
      false,
      'Major-1: 伪造 echo 命令包含脚本关键字时必须拒绝判定为有效 PreToolUse',
    );
    assert.equal(
      hasValidGlobalDeliveryPreToolUse({
        'mengren-studio-delivery-gate': {
          PreToolUse: [{ matcher: '^(run_command|edit_file)$', hooks: [{ command: 'node "./tools/studio-delivery-gate-hook.mjs" --event pre-tool' }] }],
        },
      }),
      true,
      'Major-1: 正则锚点 matcher ^(run_command|edit_file)$ 应正确识别覆盖 run_command',
    );

    const verFail = spawnSync(process.execPath, [verifyScript, '--skip-tests', '--target-home', fakeHome], {
      cwd: KIT_ROOT,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.notEqual(verFail.status, 0, `Major-1: 全局 PreToolUse 被篡改为空壳 {matcher:"noop", command:"true"} 时 verify-install 必须失败: ${verFail.stdout}`);

    const gateCli = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-delivery-gate-hook.mjs');
    for (const rawBad of [
      '{broken json rmdir /s /q C:\\',
      '{broken json rd /s /q D:\\',
      '{broken json del /f /q C:\\*',
      '{broken json sudo rm -rf /',
    ]) {
      const r = spawnSync(process.execPath, [gateCli, '--event', 'pre-tool'], {
        input: rawBad,
        encoding: 'utf8',
        env: { ...process.env, STUDIO_HOOK_DISABLE_LOG: '1' },
        windowsHide: true,
      });
      const out = JSON.parse((r.stdout || '{}').trim());
      assert.equal(out.decision, 'deny', `Nit-2: 畸形 JSON 含高危删除命令必须 Fail-Closed 拦截: ${rawBad}`);
    }

    const gcWs = join(sb, 'gc-zero');
    mkdirSync(join(gcWs, '.audit'), { recursive: true });
    for (let i = 1; i <= 3; i++) {
      const p = join(gcWs, '.audit', `contract-k${i}.json`);
      writeFileSync(p, JSON.stringify({ taskId: `k${i}` }));
      const t = (Date.now() - (4 - i) * 1000) / 1000;
      utimesSync(p, t, t);
    }
    const snapMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'audit-snapshot.mjs')).href);
    snapMod.recordTrustedProtectedSnapshot(gcWs);
    const gcRes = snapMod.runAuditGarbageCollection({ workspaceDir: gcWs, keepRecentTasks: 0, retentionDays: 365 });
    assert.equal(gcRes.removedCount, 2, `Nit-3: keepRecentTasks=0 应按 Math.max(1, 0)=1 仅留 1 个最新任务而非误退回 4，实际删除=${gcRes.removedCount}`);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});
