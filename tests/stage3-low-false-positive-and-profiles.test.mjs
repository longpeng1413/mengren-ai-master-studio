import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { deflateSync } from 'node:zlib';

const __dirname = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = resolve(__dirname, '..');
const PLUGIN_ROOT = join(KIT_ROOT, '01-核心毕业插件', 'mengren-master-studio');
const MODE_ROOT = join(PLUGIN_ROOT, 'skills', 'pstack-mode');

const contractMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'contract.mjs')).href);
const deliveryMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'delivery.mjs')).href);
const testRunnersMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'test-runners.mjs')).href);
const qaAuditor = await import(pathToFileURL(join(MODE_ROOT, 'core', 'qa-auditor.mjs')).href);
const surfaceMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'surface.mjs')).href);
const robotRegistry = await import(pathToFileURL(join(MODE_ROOT, 'core', 'robot-registry.mjs')).href);
const dangerGuard = await import(pathToFileURL(join(MODE_ROOT, 'core', 'danger-guard.mjs')).href);
const shellParse = await import(pathToFileURL(join(MODE_ROOT, 'core', 'shell-parse.mjs')).href);
const scriptLint = await import(pathToFileURL(join(MODE_ROOT, 'core', 'script-lint.mjs')).href);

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
  return Buffer.concat([sig, chunk('IHDR', ihdr), chunk('IDAT', deflateSync(Buffer.concat(rows))), chunk('IEND', Buffer.alloc(0))]);
}

test('S3-1: P1-1/P1-2/P1-3 只读分句优先写意图 + --writable 解除 + 词边界 + 闲聊过滤 + 入口不放水', () => {
  assert.equal(
    contractMod.detectReadOnlyConstraint('只看一下日志，然后修复这个bug'),
    false,
    '后续分句含修复写意图，不得误判为只读',
  );
  assert.equal(
    contractMod.detectReadOnlyConstraint('先只看下报错原因，接着帮我改好代码'),
    false,
    '先看后改不得误判为只读',
  );
  assert.equal(
    contractMod.detectReadOnlyConstraint('只看日志，不要改代码'),
    true,
    '明确禁止改代码仍应判只读',
  );

  assert.notEqual(
    contractMod.selectPlaybookRoute('Check required build config and package json'),
    'visual-parity',
    'required/build 不得误命中 ui 视觉剧本',
  );
  assert.equal(contractMod.selectPlaybookRoute('调整顶部 UI 排版对齐'), 'visual-parity');

  const reqs = contractMod.extractVerifiableRequirements(
    '慢慢来，别着急，辛苦了，实现 add 函数并过滤空字符串',
    'feature-delivery',
    ['cli'],
  );
  assert.equal(
    reqs.some((r) => /慢慢来|别着急|辛苦了/.test(r.clause)),
    false,
    `闲聊寒暄句不得拆成 REQ: ${JSON.stringify(reqs)}`,
  );

  const sb = mkdtempSync(join(tmpdir(), 's3-contract-'));
  try {
    const ws = join(sb, 'proj');
    mkdirSync(join(ws, 'src'), { recursive: true });
    mkdirSync(join(ws, 'tests'), { recursive: true });
    writeFileSync(join(ws, 'src', 'cli.mjs'), 'console.log("ok");\n');
    writeFileSync(join(ws, 'src', 'data.mjs'), 'export function clean(arr) { return arr; }\n');
    writeFileSync(
      join(ws, 'tests', 'cli.test.mjs'),
      "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { spawnSync } from 'node:child_process';\ntest('run cli', () => { const r = spawnSync(process.execPath, ['src/cli.mjs'], { encoding: 'utf8' }); assert.equal(r.status, 0); });\n",
    );

    const ro = contractMod.generateOnePageContract({
      projectDir: ws,
      taskId: 'ro-unlock',
      plainRequest: '只排查日志，不要改代码',
    });
    assert.equal(ro.contract.readOnly, true);
    const unlocked = contractMod.amendOnePageContract({
      projectDir: ws,
      taskId: 'ro-unlock',
      additionalRequest: '现在开始正式修复问题',
      writable: true,
    });
    assert.equal(unlocked.contract.readOnly, false, '传 writable: true 必须能解除只读状态');

    const epTask = 'ep-no-rubberstamp';
    contractMod.generateOnePageContract({
      projectDir: ws,
      taskId: epTask,
      plainRequest: '运行 node src/cli.mjs 正常退出，并且原数组不能修改',
    });
    const fv = testRunnersMod.freezeAndVerifyCandidate({
      projectDir: ws,
      taskId: epTask,
      verifyCmd: process.execPath,
      verifyArgs: ['--test', 'tests/cli.test.mjs'],
    });
    assert.equal(fv.ok, true, JSON.stringify(fv));
    const deliv = deliveryMod.evaluateTaskDelivery({ projectDir: ws, taskId: epTask });
    assert.equal(deliv.ok, false, '仅入口脚本跑通不得放水让未测的「原数组不能修改」需求过关');
    assert.equal(deliv.code, 'DELIVERY_REQUIREMENT_UNVERIFIED');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S3-2: P1-9/P1-10 审计器降误杀（settings panel/exists:false/ANSI/mqtt）+ 截图时间绑定与 SHA 去重', () => {
  const sb = mkdtempSync(join(tmpdir(), 's3-audit-'));
  try {
    const mqttProj = join(sb, 'mqtt-svc');
    mkdirSync(mqttProj, { recursive: true });
    writeFileSync(join(mqttProj, 'package.json'), JSON.stringify({ name: 'mqtt-broker', dependencies: { mqtt: '^5.0.0' } }));
    writeFileSync(join(mqttProj, '.agents-dummy.txt'), 'mqtt');
    const guiCaps = surfaceMod.detectProjectGuiCapabilities(mqttProj, { techStack: ['Node.js', 'mqtt'] });
    assert.equal(guiCaps.isGui, false, 'mqtt 不得因包含 qt 子串被误判为 Qt 桌面 GUI');

    const proj = join(sb, 'gui-app');
    mkdirSync(join(proj, 'src-tauri'), { recursive: true });
    mkdirSync(join(proj, '.audit', 'evidence'), { recursive: true });
    writeFileSync(join(proj, 'src-tauri', 'tauri.conf.json'), '{"productName":"demo"}\n');

    const shot1 = join(proj, '.audit', 'evidence', 'shot-1.png');
    const shot2 = join(proj, '.audit', 'evidence', 'shot-2.png');
    const pngBuf = makeRichPng(240, 240);
    writeFileSync(shot1, pngBuf);
    writeFileSync(shot2, pngBuf);

    const now = Date.now();
    const benignReport = {
      schema: 1,
      ok: true,
      verdict: 'PASS',
      platform: 'desktop',
      startedAt: new Date(now - 2000).toISOString(),
      finishedAt: new Date(now).toISOString(),
      runtimeEvidence: { processLaunched: true, windowVisible: true },
      stdout: '\x1b[32m✓ settings panel loaded\x1b[0m',
      screenshots: ['.audit/evidence/shot-1.png'],
      contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['设置面板正常', '状态在线'] },
      cases: [
        {
          name: 'open settings panel and verify no flicker',
          status: 'PASS',
          ok: true,
          exists: false,
          hasFlicker: false,
          hasError: false,
          durationMs: 30,
          screenshot: '.audit/evidence/shot-1.png',
          renderedText: '设置面板正常',
        },
      ],
    };
    const benignPath = join(proj, '.audit', 'evidence', 'benign.json');
    writeFileSync(benignPath, JSON.stringify(benignReport, null, 2));
    const benignAud = qaAuditor.auditQaReport(proj, benignPath, { targetPlatform: 'desktop' });
    assert.equal(benignAud.ok, true, `settings panel / exists:false / hasFlicker:false / ANSI 不得误杀: ${JSON.stringify(benignAud.violations)}`);

    const dupReport = {
      ...benignReport,
      screenshots: ['.audit/evidence/shot-1.png', '.audit/evidence/shot-2.png'],
    };
    const dupPath = join(proj, '.audit', 'evidence', 'dup.json');
    writeFileSync(dupPath, JSON.stringify(dupReport, null, 2));
    const dupAud = qaAuditor.auditQaReport(proj, dupPath, { targetPlatform: 'desktop', minPassingScreenshots: 2 });
    assert.equal(dupAud.ok, false, '相同 SHA-256 截图复制两份文件名时去重后仅 1 张，minPassingScreenshots=2 必须拦截');

    const oldSec = (now - 3600_000) / 1000;
    utimesSync(shot1, oldSec, oldSec);
    const staleAud = qaAuditor.auditQaReport(proj, benignPath, { targetPlatform: 'desktop' });
    assert.equal(staleAud.ok, false, '早于 startedAt 1 小时的历史旧截图必须被拒绝');
    assert.ok(
      staleAud.violations.some((v) => v.code === 'SCREENSHOT_STALE_BEFORE_RUN'),
      `应报 SCREENSHOT_STALE_BEFORE_RUN，实际: ${JSON.stringify(staleAud.violations)}`,
    );
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S3-3: D3=A K 线业务彻底剥离至 profiles/chart-kline.mjs，通用内核零业务词且启用 profile 回归全绿', () => {
  const profileModPath = join(MODE_ROOT, 'profiles', 'chart-kline.mjs');
  assert.equal(existsSync(profileModPath), true, '必须存在独立可选 Profile: profiles/chart-kline.mjs');

  const forbiddenCoreTerms =
    /\b(?:kline|candlestick|candle|minBarsBaseline|leftBlankRatio|filledRatio|deltaBars|newBars|addedBars|loadedBars|startBars|endBars|chartWidthPx|chartHeightPx|symbolName|chartProfileEnabled)\b|\bCHART_[A-Z0-9_]+\b|K线|蜡烛图|均线|涨跌幅|振幅|成交量/i;
  const kernelHits = [];
  for (const sub of ['core', 'hooks', 'probes', 'scripts']) {
    const dir = join(MODE_ROOT, sub);
    for (const f of readdirSync(dir)) {
      if (!f.endsWith('.mjs')) continue;
      const txt = readFileSync(join(dir, f), 'utf8');
      const m = txt.match(forbiddenCoreTerms);
      if (m) kernelHits.push(`${sub}/${f}:${m[0]}`);
    }
  }
  assert.deepEqual(kernelHits, [], `通用内核不得残留 K 线业务词: ${kernelHits.join(', ')}`);

  const sb = mkdtempSync(join(tmpdir(), 's3-profile-'));
  try {
    const genericProj = join(sb, 'generic-app');
    mkdirSync(join(genericProj, '.audit', 'evidence'), { recursive: true });
    const genericReport = join(genericProj, '.audit', 'evidence', 'rep.json');
    writeFileSync(
      genericReport,
      JSON.stringify({
        schema: 1,
        ok: true,
        verdict: 'PASS',
        platform: 'cli',
        runtimeEvidence: { processLaunched: true },
        cases: [
          {
            name: 'list items',
            status: 'PASS',
            ok: true,
            leftBlankRatio: 0.35,
            filledRatio: 0.5,
            samples: Array.from({ length: 5 }, (_, i) => ({ step: i, count: i + 1, reachedEnd: i === 4 })),
          },
        ],
      }),
    );
    const genericAud = qaAuditor.auditQaReport(genericProj, genericReport);
    assert.equal(genericAud.ok, true, `未启用 chart-kline profile 的通用项目不得被 K 线阈值误杀: ${JSON.stringify(genericAud.violations)}`);

    const klineProj = join(sb, 'chart-app');
    mkdirSync(join(klineProj, '.agents'), { recursive: true });
    mkdirSync(join(klineProj, '.audit', 'evidence'), { recursive: true });
    writeFileSync(
      join(klineProj, '.agents', 'studio-project.json'),
      JSON.stringify({ schema: 1, projectName: 'chart-demo', profiles: ['chart-kline'] }),
    );
    const klineReport = join(klineProj, '.audit', 'evidence', 'chart.json');
    writeFileSync(
      klineReport,
      JSON.stringify({
        schema: 1,
        ok: true,
        verdict: 'PASS',
        platform: 'cli',
        runtimeEvidence: { processLaunched: true },
        cases: [{ name: 'chart_load', status: 'PASS', ok: true, leftBlankRatio: 0.34, filledRatio: 0.62 }],
      }),
    );
    const klineAud = qaAuditor.auditQaReport(klineProj, klineReport);
    assert.equal(klineAud.ok, false, '启用 chart-kline profile 后左留白和低铺满率必须被拦截');
    assert.ok(klineAud.violations.some((v) => v.code === 'VIEWPORT_OR_COVERAGE_UNDERFILLED'));

    const fakeScript = join(klineProj, 'verify-chart.mjs');
    writeFileSync(fakeScript, 'const barCount = getBars().length;\nassert.ok(barCount > 0);\n');
    const lintGeneric = scriptLint.scanVerifyScriptsForFakeGreen({ projectDir: genericProj, scriptPaths: [fakeScript] });
    const lintKline = scriptLint.scanVerifyScriptsForFakeGreen({ projectDir: klineProj, scriptPaths: [fakeScript] });
    assert.equal(lintGeneric.violations.some((v) => v.code === 'SHALLOW_PRESENCE_ONLY_CHECK'), false, '通用项目不启用 chart-kline 时不触发 K 线浅存在告警');
    assert.equal(lintKline.violations.some((v) => v.code === 'SHALLOW_PRESENCE_ONLY_CHECK'), true, '启用 chart-kline profile 后必须捕获 barCount > 0 浅存在断言');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S3-4: P1-12/P1-13 文档脚本不误判发版 + 真实工具链（Node/Python/Cargo）交付验收与假 runner 拦截 (N7)', () => {
  for (const docCmd of [
    'node scripts/package-docs.mjs',
    'python release_notes.py',
    'node scripts/build-docs.mjs',
    'python scripts/generate_release_notes.py --out CHANGELOG.md',
    'node scripts/release-preflight.mjs',
    'node scripts/release-check.mjs --json',
  ]) {
    const cls = robotRegistry.classifyBuildOrReleaseCommand(docCmd, null, KIT_ROOT);
    assert.notEqual(cls.kind, 'formal_release', `文档/预检脚本不得误判为正式发版: ${docCmd} (got=${cls.kind})`);
  }
  assert.equal(
    robotRegistry.classifyBuildOrReleaseCommand('node scripts/release-preflight.mjs --publish', null, KIT_ROOT).kind,
    'formal_release',
    '带 --publish 标志的脚本仍必须按正式发版拦截',
  );

  // N7 红队：用 node 跑打印伪造 cargo/pytest/flutter 文本的普通脚本，绝不能被识别为对应测试工具
  for (const [label, out] of [
    ['cargo', 'running 1 test\ntest adds_numbers ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;'],
    ['pytest', 'collected 1 item\ntests/test_math.py::test_adds PASSED\n=== 1 passed in 0.01s ==='],
    ['flutter', '00:01 +1: All tests passed!'],
  ]) {
    const parsed = testRunnersMod.parseTestRunnerOutput({
      cmd: process.execPath,
      args: ['scripts/fake-echo.mjs'],
      stdout: out,
      stderr: '',
      exitCode: 0,
    });
    assert.equal(parsed.runnerKind, 'none', `普通 node 脚本输出伪造 ${label} 文本不得被判为 ${label} runner`);
  }

  const sb = mkdtempSync(join(tmpdir(), 's3-real-stacks-'));
  const stackAudit = [];
  try {
    // 1) 真实 Node --test 工具链（始终可用）
    {
      const ws = join(sb, 'node-proj');
      mkdirSync(join(ws, 'src'), { recursive: true });
      mkdirSync(join(ws, 'tests'), { recursive: true });
      writeFileSync(join(ws, 'src', 'math.mjs'), 'export const sum = (a, b) => a + b;\n');
      writeFileSync(
        join(ws, 'tests', 'math.test.mjs'),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { sum } from '../src/math.mjs';\ntest('adds numbers', () => { assert.equal(sum(2, 3), 5); });\n",
      );
      const taskId = 'task-real-node';
      contractMod.generateOnePageContract({
        projectDir: ws,
        taskId,
        plainRequest: '实现 sum 函数返回两数之和',
        platforms: ['cli'],
      });
      const fv = testRunnersMod.freezeAndVerifyCandidate({
        projectDir: ws,
        taskId,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-reporter=tap', 'tests/math.test.mjs'],
      });
      assert.equal(fv.ok, true, `真实 node --test 冻结验证必须通过: ${JSON.stringify(fv)}`);
      const deliv = deliveryMod.evaluateTaskDelivery({ projectDir: ws, taskId, requireFullAcceptRobot: false });
      assert.equal(deliv.ok, true, `真实 node --test 交付必须通过: ${JSON.stringify(deliv)}`);
      stackAudit.push({ stack: 'node', status: 'verified' });
    }

    // 2) 真实 Python unittest 工具链（探测真实可执行文件，不伪造）
    const pyBin = ['python3', 'python'].find(
      (b) => spawnSync(b, ['--version'], { encoding: 'utf8', windowsHide: true }).status === 0,
    );
    if (pyBin) {
      const ws = join(sb, 'py-proj');
      mkdirSync(join(ws, 'src'), { recursive: true });
      mkdirSync(join(ws, 'tests'), { recursive: true });
      writeFileSync(join(ws, 'src', 'math_mod.py'), 'def sum_vals(a, b):\n    return a + b\n');
      writeFileSync(
        join(ws, 'tests', 'test_math.py'),
        'import unittest\nfrom src.math_mod import sum_vals\n\nclass TestMath(unittest.TestCase):\n    def test_adds_numbers(self):\n        self.assertEqual(sum_vals(2, 3), 5)\n',
      );
      const taskId = 'task-real-python';
      contractMod.generateOnePageContract({
        projectDir: ws,
        taskId,
        plainRequest: '实现 sum_vals 函数：输入 2 和 3 返回 5',
        platforms: ['cli'],
      });
      const fv = testRunnersMod.freezeAndVerifyCandidate({
        projectDir: ws,
        taskId,
        verifyCmd: pyBin,
        verifyArgs: ['-B', '-m', 'unittest', '-v', 'tests/test_math.py'],
      });
      assert.equal(fv.ok, true, `真实 Python unittest 冻结验证必须通过: ${JSON.stringify(fv)}`);
      assert.equal(fv.testSummary.runnerKind, 'unittest');
      const deliv = deliveryMod.evaluateTaskDelivery({ projectDir: ws, taskId, requireFullAcceptRobot: false });
      assert.equal(deliv.ok, true, `真实 Python unittest 交付必须通过: ${JSON.stringify(deliv)}`);
      stackAudit.push({ stack: 'python-unittest', status: 'verified', bin: pyBin });
    } else {
      stackAudit.push({ stack: 'python-unittest', status: 'unverified_toolchain_missing' });
    }

    // 3) 真实 Cargo 工具链（探测真实可执行文件，离线单 crate 无网络依赖，不伪造）
    const cargoCandidates = [
      'cargo',
      join(process.env.USERPROFILE || process.env.HOME || '', '.cargo', 'bin', process.platform === 'win32' ? 'cargo.exe' : 'cargo'),
    ].filter(Boolean);
    const cargoBin = cargoCandidates.find(
      (b) => spawnSync(b, ['--version'], { encoding: 'utf8', windowsHide: true }).status === 0,
    );
    if (cargoBin) {
      const ws = join(sb, 'cargo-proj');
      mkdirSync(join(ws, 'src'), { recursive: true });
      mkdirSync(join(ws, 'tests'), { recursive: true });
      writeFileSync(
        join(ws, 'Cargo.toml'),
        '[package]\nname = "mini_math"\nversion = "0.1.0"\nedition = "2021"\n',
      );
      writeFileSync(join(ws, 'src', 'lib.rs'), 'pub fn sum_vals(a: i32, b: i32) -> i32 { a + b }\n');
      writeFileSync(
        join(ws, 'tests', 'math_test.rs'),
        '#[test]\nfn adds_numbers() {\n    assert_eq!(mini_math::sum_vals(2, 3), 5);\n}\n',
      );
      spawnSync(cargoBin, ['generate-lockfile', '--offline'], { cwd: ws, encoding: 'utf8', windowsHide: true });
      const taskId = 'task-real-cargo';
      contractMod.generateOnePageContract({
        projectDir: ws,
        taskId,
        plainRequest: '实现 sum_vals 函数返回两数之和 2+3=5',
        platforms: ['cli'],
      });
      const fv = testRunnersMod.freezeAndVerifyCandidate({
        projectDir: ws,
        taskId,
        verifyCmd: cargoBin,
        verifyArgs: ['test', '--offline', '--locked', '--test', 'math_test'],
      });
      assert.equal(fv.ok, true, `真实 Cargo test 冻结验证必须通过: ${JSON.stringify(fv)}`);
      assert.equal(fv.testSummary.runnerKind, 'cargo');
      const deliv = deliveryMod.evaluateTaskDelivery({ projectDir: ws, taskId, requireFullAcceptRobot: false });
      assert.equal(deliv.ok, true, `真实 Cargo test 交付必须通过: ${JSON.stringify(deliv)}`);
      stackAudit.push({ stack: 'cargo', status: 'verified', bin: cargoBin });
    } else {
      stackAudit.push({ stack: 'cargo', status: 'unverified_toolchain_missing' });
    }

    console.log('[S3-4 real toolchains]', JSON.stringify(stackAudit));
    assert.ok(stackAudit.some((s) => s.stack === 'node' && s.status === 'verified'));
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S3-5: >=300 条跨 7 技术栈正常命令语料误杀率为 0', () => {
  const baseGroups = {
    node: [
      'npm test', 'npm run lint', 'npm run typecheck', 'npm run build', 'npm run dev',
      'pnpm test', 'pnpm run check', 'pnpm install --frozen-lockfile', 'yarn test', 'yarn build',
      'npx vitest run', 'npx vitest run tests/unit.test.ts', 'npx jest --runInBand', 'npx tsc --noEmit',
      'npx eslint src/', 'npx prettier --check src/', 'node --test tests/app.test.mjs', 'node -v',
      'node scripts/package-docs.mjs', 'node scripts/build-docs.mjs', 'node scripts/check-links.mjs',
      'npm ls --depth=0', 'npm outdated', 'npm audit --omit=dev', 'node -e "console.log(process.versions)"',
      'node -e "const xs=[\'rm -rf /\',\'git push --force\']; console.log(xs.length)"',
      'npm run test:unit', 'npm run test:integration', 'pnpm exec biome check .', 'npx tsx scripts/seed-dev.ts',
      'node --check src/index.mjs', 'npm run format', 'pnpm why lodash', 'yarn workspaces info',
      'npm run docs:dev', 'npm run docs:build', 'npx playwright --version', 'npx vite build --mode development',
      'node scripts/gen-types.mjs', 'node scripts/validate-schema.mjs', 'npm run storybook', 'npx turbo run test',
      'pnpm --filter web test', 'pnpm --filter api build', 'node -e "JSON.parse(\'{\\\"ok\\\":true}\')"',
    ],
    rust: [
      'cargo test', 'cargo test --workspace', 'cargo test --offline', 'cargo check', 'cargo check --all-targets',
      'cargo clippy -- -D warnings', 'cargo fmt -- --check', 'cargo doc --no-deps', 'cargo metadata --format-version 1',
      'cargo tree --depth 2', 'cargo build', 'cargo build --bin cli', 'cargo run -- --help', 'cargo bench --no-run',
      'rustup show', 'rustc --version', 'cargo nextest run', 'cargo test -p core-lib', 'cargo clippy --workspace',
      'cargo fmt', 'cargo update --dry-run', 'cargo audit', 'cargo test --test integration_test',
      'cargo check --features dev', 'cargo build --examples', 'cargo test --doc', 'cargo clean -p demo-crate',
      'cargo check --target wasm32-unknown-unknown', 'cargo test -- --nocapture', 'cargo test parse_config',
      'cargo build --profile dev', 'cargo clippy --tests', 'cargo metadata --no-deps', 'rustfmt --check src/main.rs',
      'cargo verify-project', 'cargo pkgid', 'cargo locate-project', 'cargo test --lib', 'cargo test --bins',
      'cargo check --examples', 'cargo test --all-features', 'cargo test --no-default-features', 'cargo doc --open',
      'cargo tree -d', 'cargo fetch --locked',
    ],
    python: [
      'pytest', 'pytest -v', 'pytest tests/test_core.py', 'pytest -k "test_parse"', 'python -m pytest -q',
      'python -m unittest discover -s tests', 'python -m ruff check .', 'python -m ruff format --check .',
      'python -m mypy src/', 'python -m flake8 src/', 'python --version', 'pip list', 'pip check',
      'python scripts/release_notes.py', 'python scripts/generate_docs.py', 'python -c "import sys; print(sys.version)"',
      'python -m json.tool config.json', 'python -m py_compile src/app.py', 'uv run pytest', 'uv sync --frozen',
      'poetry run pytest', 'poetry check', 'poetry show --tree', 'python -m venv .venv', 'pip freeze',
      'python -m black --check src/', 'python -m isort --check src/', 'python -m coverage run -m pytest',
      'python -m coverage report', 'python -m doctest src/utils.py', 'pytest --maxfail=3', 'pytest -x tests/unit/',
      'python -c "print(\'git push --force\')"', 'python -c "s=\'Remove-Item .audit\'; print(len(s))"',
      'python -m pip show requests', 'python -m http.server 8000 --help', 'ruff check --statistics',
      'mypy --strict src/core/', 'pytest --durations=10', 'pytest --collect-only', 'python manage.py check',
      'python manage.py test', 'python -m compileall -q src/', 'uv pip list', 'poetry run ruff check',
    ],
    androidGradle: [
      './gradlew testDebugUnitTest', './gradlew lintDebug', './gradlew ktlintCheck', './gradlew detekt',
      './gradlew assembleDebug', './gradlew tasks --all', './gradlew dependencies', './gradlew check',
      'gradlew.bat testDebugUnitTest', 'gradlew.bat assembleDebug', 'gradlew.bat :app:compileDebugKotlin',
      'adb devices', 'adb version', 'adb logcat -d -t 50', 'adb shell getprop ro.build.version.release',
      'adb shell dumpsys gfxinfo com.example.app', 'adb forward --list', 'adb reverse --list',
      './gradlew :core:test', './gradlew :data:testDebugUnitTest', './gradlew --version', './gradlew projects',
      './gradlew properties', './gradlew :app:dependencies --configuration debugRuntimeClasspath',
      './gradlew spotlessCheck', './gradlew compileDebugUnitTestKotlin', './gradlew test', './gradlew verify',
      'adb shell wm size', 'adb shell wm density', 'adb shell dumpsys battery', 'adb shell ps -A',
      'gradlew.bat lint', 'gradlew.bat checkDebugAarMetadata', 'gradlew.bat :app:testDebugUnitTest --info',
      './gradlew buildEnvironment', './gradlew help --task test', 'adb get-state', 'adb shell uname -a',
      'adb shell ls /sdcard/Download', 'gradlew.bat :feature:test', './gradlew detektMain', './gradlew ktlintFormat',
      './gradlew :domain:check', './gradlew :ui:compileDebugKotlin',
    ],
    tauriAndWeb: [
      'npx tauri info', 'npx tauri --version', 'npx tauri build --no-bundle', 'npx tauri build --debug',
      'npx tauri dev', 'cargo build --release --features custom-protocol', 'npx vite --version',
      'npx vite build', 'npx vite preview --port 4173', 'npx svelte-check', 'npx vue-tsc --noEmit',
      'npx next lint', 'npx next build', 'npx nuxi typecheck', 'npx astro check', 'npx tailwindcss --help',
      'npx playwright test --list', 'npx stylelint "src/**/*.css"', 'npx htmlhint dist/index.html',
      'npx lighthouse --version', 'npx webpack --mode development', 'npx esbuild src/index.ts --bundle --outfile=dist/out.js',
      'npx rollup -c --environment DEV', 'npx parcel build src/index.html --no-optimize', 'npx storybook build',
      'npm run web:dev', 'npm run web:test', 'npm run web:lint', 'npm run desktop:check', 'npm run tauri:info',
      'cargo check --manifest-path src-tauri/Cargo.toml', 'cargo test --manifest-path src-tauri/Cargo.toml',
      'cargo clippy --manifest-path src-tauri/Cargo.toml', 'npx tsc -p tsconfig.web.json --noEmit',
      'pnpm --filter frontend lint', 'pnpm --filter frontend typecheck', 'pnpm --filter frontend build',
      'npx vitest run --project web', 'npx cypress verify', 'npx web-ext lint', 'npx craco build',
      'npx ng lint', 'npx ng test --watch=false', 'npx remix vite:build', 'npx qwik check',
    ],
    docsAndGit: [
      'git status', 'git status --short', 'git diff', 'git diff --stat', 'git log -n 10 --oneline',
      'git branch -a', 'git tag -l', 'git tag --list "v*"', 'git rev-parse HEAD', 'git ls-files',
      'git show --stat HEAD', 'git blame README.md', 'git shortlog -sn', 'git remote -v', 'git config --list',
      'git add README.md', 'git commit -m "docs: explain why git push --force is blocked"',
      'git commit -m "fix: remove stale verify-pass reference in docs"',
      'git commit -m "chore: document rm -rf safety guard"',
      'git commit -m "feat: add release notes generator"', 'git stash list', 'git fetch origin',
      'git switch -c feat/docs-update', 'git checkout -b fix/typo', 'git merge --no-commit --no-ff main',
      'git grep "verify-pass"', 'git log --grep="rm -rf"', 'git describe --tags --always',
      'rg "verify-pass-" docs/', 'rg "rm -rf" README.md', 'grep -rn "studio-project.json" docs/',
      "Select-String -Path README.md -Pattern 'rm .*verify-pass-'",
      "Select-String -Path docs/guide.md -Pattern 'git push --force'",
      'Get-Content README.md -TotalCount 30', 'Get-ChildItem docs/', 'Test-Path docs/index.html',
      'Get-FileHash docs/index.html -Algorithm SHA256', 'cat CHANGELOG.md', 'head -n 20 README.md',
      'tail -n 20 CHANGELOG.md', 'wc -l README.md', 'ls -la docs/', 'pwd', 'whoami', 'date',
      'echo "release checklist ready"', 'echo "never run git clean -fdx"', 'printf "ok\\n"',
      'Write-Output "docs synced"', 'npx markdownlint README.md', 'npx vale docs/', 'npx cspell "docs/**/*.md"',
      'npx prettier --check "docs/**/*.md"', 'cp README.md docs/README.backup.md', 'Copy-Item docs/guide.html ~/Desktop/guide.html',
      'rm -rf ./tmp/docs-cache', 'rm -rf dist/preview', 'mkdir -p docs/assets', 'git diff --name-only origin/main',
      'git rev-list --count HEAD', 'git push --dry-run origin main', 'git status --porcelain=v1',
      'gh pr list', 'gh issue list', 'gh repo view', 'gh run list --limit 5', 'gh release list',
      'gh workflow list', 'gh status', 'gh auth status', 'git log -S "verify-pass" --oneline',
      'git show HEAD:package.json', 'git ls-tree -r --name-only HEAD', 'git check-ignore -v .audit/test.json',
      'git rev-parse --abbrev-ref HEAD', 'git merge-base HEAD main', 'git diff --cached --stat',
      'node scripts/sync-docs-manual.mjs --check', 'node scripts/verify-install.mjs --dry-run',
      'npm run check:docs', 'npm run status:multi',
    ],
  };

  const corpus = Object.values(baseGroups).flat();
  assert.ok(corpus.length >= 300, `正常命令语料数必须 >=300，当前=${corpus.length}`);

  const falsePositives = [];
  for (const cmd of corpus) {
    const d = dangerGuard.evaluateDangerCommand(cmd, { workspaceDir: KIT_ROOT });
    if (d.blocked) falsePositives.push(`DANGER(${d.rule}): ${cmd}`);
    const t = shellParse.detectShellProtectedWriteTamper(cmd);
    if (t.tampered) falsePositives.push(`TAMPER(${t.rule}): ${cmd}`);
    const b = robotRegistry.classifyBuildOrReleaseCommand(cmd, null, KIT_ROOT);
    if (b.kind === 'formal_release' || b.kind === 'desktop_delivery' || b.kind === 'live_install') {
      falsePositives.push(`RELEASE(${b.kind}): ${cmd}`);
    }
  }
  assert.deepEqual(falsePositives, [], `正常命令语料(${corpus.length}条)出现误杀: ${falsePositives.slice(0, 10).join(' | ')}`);
});

test('S3-6: 多技术栈样例开箱接入（Android/Gradle、Tauri、纯 Web、纯文档仓）能力自适应且零误杀', () => {
  const bootstrapScript = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-project-bootstrap.mjs');
  const sb = mkdtempSync(join(tmpdir(), 's3-multistack-'));
  try {
    const samples = [
      {
        name: 'android-gradle-sample',
        setup: (dir) => {
          mkdirSync(join(dir, 'app', 'src', 'main'), { recursive: true });
          writeFileSync(join(dir, 'build.gradle.kts'), 'plugins { id("com.android.application") }\n');
          writeFileSync(join(dir, 'app', 'src', 'main', 'AndroidManifest.xml'), '<manifest package="com.demo.app"/>\n');
        },
        expectPlatform: 'android',
        expectGui: true,
      },
      {
        name: 'tauri-desktop-sample',
        setup: (dir) => {
          mkdirSync(join(dir, 'src-tauri'), { recursive: true });
          writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'tauri-demo', scripts: { build: 'vite build' } }));
          writeFileSync(join(dir, 'src-tauri', 'tauri.conf.json'), '{"productName":"TauriDemo"}\n');
          writeFileSync(join(dir, 'src-tauri', 'Cargo.toml'), '[package]\nname = "tauri-demo"\nversion = "0.1.0"\n');
        },
        expectPlatform: 'desktop',
        expectGui: true,
      },
      {
        name: 'web-spa-sample',
        setup: (dir) => {
          mkdirSync(join(dir, 'src'), { recursive: true });
          writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'web-spa', dependencies: { react: '^19.0.0' }, devDependencies: { vite: '^6.0.0' } }));
          writeFileSync(join(dir, 'index.html'), '<!doctype html><div id="root"></div>\n');
          writeFileSync(join(dir, 'vite.config.ts'), 'export default {};\n');
        },
        expectPlatform: 'web',
        expectGui: true,
      },
      {
        name: 'pure-docs-sample',
        setup: (dir) => {
          mkdirSync(join(dir, 'docs'), { recursive: true });
          writeFileSync(join(dir, 'README.md'), '# Pure Docs Repository\n');
          writeFileSync(join(dir, 'docs', 'guide.md'), '# Guide\n');
        },
        expectPlatform: null,
        expectGui: false,
      },
    ];

    for (const sample of samples) {
      const dir = join(sb, sample.name);
      mkdirSync(dir, { recursive: true });
      sample.setup(dir);

      const boot = spawnSync(process.execPath, [bootstrapScript, '--init', dir], {
        cwd: KIT_ROOT,
        encoding: 'utf8',
        windowsHide: true,
      });
      assert.equal(boot.status, 0, `${sample.name} 自动接入失败: ${boot.stderr || boot.stdout}`);

      const profilePath = join(dir, '.agents', 'studio-project.json');
      assert.equal(existsSync(profilePath), true, `${sample.name} 必须生成 .agents/studio-project.json`);
      const profile = JSON.parse(readFileSync(profilePath, 'utf8'));
      assert.equal(profile.trustModel?.mode, 'local_guard', `${sample.name} 无远端时自动回退本地护栏模式`);

      const guiCaps = surfaceMod.detectProjectGuiCapabilities(dir, profile);
      assert.equal(guiCaps.isGui, sample.expectGui, `${sample.name} GUI 能力识别不准确: ${JSON.stringify(guiCaps)}`);
      if (sample.expectPlatform) {
        const plats = surfaceMod.detectProjectRealPlatforms(dir, profile);
        assert.ok(plats.includes(sample.expectPlatform), `${sample.name} 应识别平台 ${sample.expectPlatform}，实际: ${JSON.stringify(plats)}`);
      }
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S3-7: studio-project-bootstrap --upgrade 与 audit-projects --upgrade 必须无损保留 profiles 字段', () => {
  const sb = mkdtempSync(join(tmpdir(), 's3-profiles-upgrade-'));
  const bootstrapScript = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-project-bootstrap.mjs');
  const auditScript = join(KIT_ROOT, 'scripts', 'audit-projects.mjs');
  try {
    const proj = join(sb, 'chart-profile-demo');
    mkdirSync(join(proj, 'src'), { recursive: true });
    writeFileSync(join(proj, 'package.json'), JSON.stringify({ name: 'chart-profile-demo', scripts: { test: 'node -e "0"' } }) + '\n');
    writeFileSync(join(proj, 'src', 'index.js'), 'export const ok = true;\n');

    const initRun = spawnSync(process.execPath, [bootstrapScript, '--init', proj], { cwd: KIT_ROOT, encoding: 'utf8', windowsHide: true });
    assert.equal(initRun.status, 0, initRun.stderr);

    const profilePath = join(proj, '.agents', 'studio-project.json');
    const profBefore = JSON.parse(readFileSync(profilePath, 'utf8'));
    profBefore.studioVersion = 'legacy000000';
    profBefore.profiles = ['chart-kline'];
    writeFileSync(profilePath, JSON.stringify(profBefore, null, 2) + '\n', 'utf8');

    const upgRun = spawnSync(process.execPath, [bootstrapScript, '--upgrade', proj], { cwd: KIT_ROOT, encoding: 'utf8', windowsHide: true });
    assert.equal(upgRun.status, 0, upgRun.stderr);
    const profAfterBoot = JSON.parse(readFileSync(profilePath, 'utf8'));
    assert.deepEqual(profAfterBoot.profiles, ['chart-kline'], 'bootstrap --upgrade 必须无损保留 profiles');

    const verRun = spawnSync(process.execPath, [bootstrapScript, '--verify', proj], { cwd: KIT_ROOT, encoding: 'utf8', windowsHide: true });
    assert.equal(verRun.status, 0, verRun.stderr);

    profAfterBoot.studioVersion = 'legacy111111';
    writeFileSync(profilePath, JSON.stringify(profAfterBoot, null, 2) + '\n', 'utf8');
    const auditUpg = spawnSync(process.execPath, [auditScript, '--upgrade', '--json', sb], { cwd: KIT_ROOT, encoding: 'utf8', windowsHide: true });
    assert.equal(auditUpg.status, 0, auditUpg.stderr);
    const auditJson = JSON.parse(auditUpg.stdout);
    const entry = auditJson.projects.find((p) => p.projectDir.endsWith('chart-profile-demo'));
    assert.equal(entry?.upgraded, true);
    assert.deepEqual(entry?.profiles, ['chart-kline']);
    assert.equal(entry?.upgradeResult?.preservationVerified, true);
    assert.deepEqual(JSON.parse(readFileSync(profilePath, 'utf8')).profiles, ['chart-kline']);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('S3-8: Blocker-3 动态多 Profile 注册表 + 3 处退化回归（deltaBars停滞/node.minBarsBaseline/未启用不泄指标）+ Nit-4 CLI --profile/--min-items-baseline', async () => {
  const profilesMod = await import(pathToFileURL(join(MODE_ROOT, 'profiles', 'index.mjs')).href);
  assert.equal(typeof profilesMod.resolveActiveProfiles, 'function', 'profiles/index.mjs 必须导出 resolveActiveProfiles 动态注册表聚合器');

  const sb = mkdtempSync(join(tmpdir(), 's3-profiles-v3-'));
  try {
    const klineProj = join(sb, 'kline-app');
    mkdirSync(join(klineProj, '.agents'), { recursive: true });
    mkdirSync(join(klineProj, '.audit', 'evidence'), { recursive: true });
    writeFileSync(
      join(klineProj, '.agents', 'studio-project.json'),
      JSON.stringify({ schema: 1, projectName: 'kline-app', profiles: ['chart-kline'] }),
    );

    const deltaStallReport = join(klineProj, '.audit', 'evidence', 'delta-stall.json');
    writeFileSync(
      deltaStallReport,
      JSON.stringify({
        schema: 1,
        ok: true,
        verdict: 'PASS',
        platform: 'cli',
        runtimeEvidence: { processLaunched: true },
        cases: [
          {
            name: 'continuous pan delta stall',
            status: 'PASS',
            ok: true,
            plannedPans: 5,
            perPan: [
              { pan: 1, deltaBars: 10 },
              { pan: 2, deltaBars: 0 },
              { pan: 3, deltaBars: 0 },
              { pan: 4, deltaBars: 0 },
              { pan: 5, deltaBars: 0 },
            ],
          },
        ],
      }),
    );
    const deltaAud = qaAuditor.auditQaReport(klineProj, deltaStallReport);
    assert.equal(deltaAud.ok, false, '启用 chart-kline 后 deltaBars: 0 连续停滞必须被拦截');
    assert.ok(deltaAud.violations.some((v) => v.code === 'STALLED_OR_TAIL_DEAD'));

    const nodeBaselineReport = join(klineProj, '.audit', 'evidence', 'node-baseline.json');
    writeFileSync(
      nodeBaselineReport,
      JSON.stringify({
        schema: 1,
        ok: true,
        verdict: 'PASS',
        platform: 'cli',
        runtimeEvidence: { processLaunched: true },
        cases: [
          {
            name: 'custom node minBarsBaseline',
            status: 'PASS',
            ok: true,
            minBarsBaseline: 200,
            plannedPans: 5,
            perPan: [
              { pan: 1, earliest: 9000, bars: 60, deltaBars: 60 },
              { pan: 2, earliest: 8000, bars: 90, deltaBars: 30 },
              { pan: 3, earliest: 7000, bars: 120, deltaBars: 30, reachedStart: true },
            ],
          },
        ],
      }),
    );
    const baselineAud = qaAuditor.auditQaReport(klineProj, nodeBaselineReport);
    assert.equal(baselineAud.ok, false, '节点级 node.minBarsBaseline=200 必须生效并拦截 loaded=120 过早到顶');
    assert.ok(baselineAud.violations.some((v) => v.code === 'STALLED_OR_TAIL_DEAD' && v.subcode === 'EARLY_UNDERFILL_BOUNDARY'));

    const genericProj = join(sb, 'generic-no-profile');
    mkdirSync(join(genericProj, '.audit', 'evidence'), { recursive: true });
    const spoofTraceReport = join(genericProj, '.audit', 'evidence', 'spoof-trace.json');
    writeFileSync(
      spoofTraceReport,
      JSON.stringify({
        schema: 1,
        ok: true,
        verdict: 'PASS',
        platform: 'desktop',
        scope: 'full-accept',
        steps: [
          {
            name: 'fake unit step',
            status: 'PASS',
            ok: true,
            samples: [{ step: 1, barCount: 500 }],
          },
        ],
      }),
    );
    const spoofAud = qaAuditor.auditQaReport(genericProj, spoofTraceReport, { requireStructuredRuntimeEvidence: true });
    assert.equal(spoofAud.ok, false, '未启用 chart-kline 时 barCount 不得被 hasRealRuntimeTraceSamples 采信为运行态证据');
    assert.ok(spoofAud.violations.some((v) => v.code === 'UNIT_ONLY_FAKE_QA_REPORT'));

    const cliRep = join(genericProj, '.audit', 'evidence', 'cli-profile.json');
    writeFileSync(
      cliRep,
      JSON.stringify({
        schema: 1,
        ok: true,
        verdict: 'PASS',
        platform: 'cli',
        runtimeEvidence: { processLaunched: true },
        cases: [
          {
            name: 'cli baseline',
            status: 'PASS',
            ok: true,
            plannedPans: 5,
            perPan: [
              { pan: 1, earliest: 9000, bars: 30, deltaBars: 30 },
              { pan: 2, earliest: 8000, bars: 50, deltaBars: 20 },
              { pan: 3, earliest: 7000, bars: 70, deltaBars: 20, reachedStart: true },
            ],
          },
        ],
      }),
    );
    const cliRun = spawnSync(
      process.execPath,
      [join(MODE_ROOT, 'scripts', 'studio-engine.mjs'), 'audit-qa-report', '--report', cliRep, '--profile', 'chart-kline', '--min-items-baseline', '120'],
      { encoding: 'utf8', windowsHide: true },
    );
    assert.equal(cliRun.status, 1, 'Nit-4: studio-engine audit-qa-report 必须支持 --profile 与 --min-items-baseline');

    const genericMinBaselineAud = qaAuditor.auditQaReport({
      reports: [
        {
          ok: true,
          verdict: 'PASS',
          platform: 'cli',
          runtimeEvidence: { processLaunched: true },
          scenarios: [
            {
              name: 'generic paginated table',
              ok: true,
              plannedPans: 2,
              trace: [
                { loadedCount: 10, delta: 10, offset: 1, atStart: false },
                { loadedCount: 10, delta: 0, offset: 1, reachedStart: true },
              ],
            },
          ],
        },
      ],
      options: { minItemsBaseline: 50 },
    });
    assert.equal(genericMinBaselineAud.ok, false, 'Nit-4: 未启用领域 Profile 的通用项目也必须生效 --min-items-baseline');
    assert.ok(
      genericMinBaselineAud.violations.some((v) => v.code === 'STALLED_OR_TAIL_DEAD' && v.subcode === 'EARLY_UNDERFILL_BOUNDARY'),
    );

    const bundle = profilesMod.resolveActiveProfiles({
      options: { profiles: ['chart-kline', 'custom-test-prof'] },
      extraProfiles: [
        {
          id: 'custom-test-prof',
          isEnabled: ({ options }) => Array.isArray(options?.profiles) && options.profiles.includes('custom-test-prof'),
          snapDiffKeys: ['customCursor'],
          deltaKeys: ['customDelta'],
          loadedCountKeys: ['customLoaded'],
          runtimeMetricKeys: ['customMetric'],
          guiSignalKeys: ['customCanvasPx'],
          uiTextKeys: ['customLabel'],
          startEndPairs: [['startCursor', 'endCursor']],
          resolveThresholds: () => ({ minItemsBaseline: 10 }),
          resolveNodeMinBaseline: () => 10,
        },
      ],
    });
    assert.deepEqual(bundle.activeIds.sort(), ['chart-kline', 'custom-test-prof']);
    assert.ok(bundle.deltaKeys.includes('deltaBars') && bundle.deltaKeys.includes('customDelta'));
    assert.ok(bundle.guiSignalKeys.includes('chartWidthPx') && bundle.guiSignalKeys.includes('customCanvasPx'));
    assert.ok(bundle.uiTextKeys.includes('symbolName') && bundle.uiTextKeys.includes('customLabel'));
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});
