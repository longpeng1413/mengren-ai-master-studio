import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = resolve(__dirname, '..');
const PLUGIN_ROOT = join(KIT_ROOT, '01-核心毕业插件', 'mengren-master-studio');
const MODE_ROOT = join(PLUGIN_ROOT, 'skills', 'pstack-mode');
const ENGINE_SCRIPT = join(MODE_ROOT, 'scripts', 'studio-engine.mjs');

const installMod = await import(pathToFileURL(join(KIT_ROOT, 'scripts', 'install.mjs')).href);
const bcMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'blocker-circuit.mjs')).href);
const asMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'audit-snapshot.mjs')).href);
const rcMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'receipt.mjs')).href);
const fpMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'fingerprint.mjs')).href);
const contractMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'contract.mjs')).href);
const qaMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'qa-auditor.mjs')).href);
const gateEntry = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'gate-entry.mjs')).href);

function writeFile(p, content) {
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, content, 'utf8');
}

function sha256File(p) {
  return createHash('sha256').update(readFileSync(p)).digest('hex');
}

function makeGitProject(sb, name, files = {}) {
  const root = join(sb, name);
  mkdirSync(root, { recursive: true });
  const all = {
    'package.json': '{"name":"demo-mp","type":"module"}\n',
    'src/app.mjs': 'export const run = () => 42;\n',
    ...files,
  };
  for (const [rel, body] of Object.entries(all)) writeFile(join(root, rel), body);
  execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: root, windowsHide: true });
  execFileSync('git', ['config', 'core.autocrlf', 'false'], { cwd: root, windowsHide: true });
  execFileSync('git', ['add', '-A'], { cwd: root, windowsHide: true });
  execFileSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'init'], {
    cwd: root,
    windowsHide: true,
  });
  return root;
}

function makeTwoPlatformRobotProject(sb, name) {
  const png1x1 = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAMgAAADICAIAAAAiOjnJAAAACXBIWXMAAAsTAAALEwEAmpwYAAAA' +
      'B3RJTUUH6QwUAAkAACb7rQAAAABJRU5ErkJggg==',
    'base64',
  );
  // Real non-degenerate 220x220 PNG generated dynamically via zlib raw deflate would be verbose;
  // use a simple server+cli style or pure valid 220x220 PNG via node:zlib below.
  void png1x1;
  return makeGitProject(sb, name, {
    'server/index.mjs': 'export const ok = true;\n',
    'src-tauri/tauri.conf.json': '{"productName":"DemoApp"}\n',
    'src/target-bin.mjs': 'console.log("TARGET_OK");\n',
    '.agents/studio-project.json': JSON.stringify(
      {
        commands: {
          fullAcceptByPlatform: {
            server: ['node scripts/verify-server-robot.mjs'],
            desktop: ['node scripts/verify-desktop-robot.mjs'],
          },
          fullAccept: ['node scripts/verify-all-robot.mjs'],
        },
      },
      null,
      2,
    ),
    'scripts/verify-server-robot.mjs': [
      "import { writeFileSync, mkdirSync } from 'node:fs';",
      "import { spawnSync } from 'node:child_process';",
      "import { join } from 'node:path';",
      "const root = process.cwd();",
      "spawnSync(process.execPath, ['src/target-bin.mjs'], { cwd: root, encoding: 'utf8' });",
      "mkdirSync(join(root, '.audit'), { recursive: true });",
      "const now = new Date().toISOString();",
      "const rp = join(root, '.audit', 'qa-server-report.json');",
      'writeFileSync(rp, JSON.stringify({ ok: true, scope: "full-accept", platform: "server", coveredPlatforms: ["server"], startedAt: now, finishedAt: now, passed: 1, total: 1, runtimeEvidence: { serviceHealthy: true, httpChecks: [{ url: "http://127.0.0.1:8080/health", status: 200 }] }, cases: [{ id: "srv-1", ok: true, status: "PASS", expected: 200, observed: 200 }] }, null, 2));',
      'console.log("STUDIO_QA_REPORT=" + rp);',
    ].join('\n'),
    'scripts/verify-desktop-robot.mjs': [
      "import { writeFileSync, mkdirSync } from 'node:fs';",
      "import { spawnSync } from 'node:child_process';",
      "import { deflateSync } from 'node:zlib';",
      "import { join } from 'node:path';",
      'function crc32(buf) { let c = 0xffffffff; for (const b of buf) { c ^= b; for (let i = 0; i < 8; i++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1)); } return (c ^ 0xffffffff) >>> 0; }',
      'function chunk(type, data) { const t = Buffer.from(type); const len = Buffer.alloc(4); len.writeUInt32BE(data.length, 0); const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0); return Buffer.concat([len, t, data, crc]); }',
      'function makePng(w, h) { const sig = Buffer.from([137,80,78,71,13,10,26,10]); const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w,0); ihdr.writeUInt32BE(h,4); ihdr[8]=8; ihdr[9]=2; const rows = []; for (let y=0; y<h; y++) { const row = Buffer.alloc(1 + w*3); row[0]=0; for (let x=0; x<w; x++) { row[1+x*3]=(x*3+y)%255; row[2+x*3]=(y*5+x)%255; row[3+x*3]=((x^y)*7)%255; } rows.push(row); } const idat = deflateSync(Buffer.concat(rows)); return Buffer.concat([sig, chunk("IHDR", ihdr), chunk("IDAT", idat), chunk("IEND", Buffer.alloc(0))]); }',
      "const root = process.cwd();",
      "spawnSync(process.execPath, ['src/target-bin.mjs'], { cwd: root, encoding: 'utf8' });",
      "mkdirSync(join(root, '.audit'), { recursive: true });",
      "const shot = join(root, '.audit', 'desktop-shot.png');",
      'writeFileSync(shot, makePng(240, 240));',
      "const now = new Date().toISOString();",
      "const rp = join(root, '.audit', 'qa-desktop-report.json');",
      'writeFileSync(rp, JSON.stringify({ ok: true, scope: "full-accept", platform: "desktop", coveredPlatforms: ["desktop"], startedAt: now, finishedAt: now, passed: 1, total: 1, screenshot: ".audit/desktop-shot.png", contentIntegrity: { ok: true, checkedCount: 2, garbledCount: 0, samples: ["Dashboard", "Settings"] }, runtimeEvidence: { processLaunched: true, windowVisible: true, windowTitle: "DemoApp", screenshotsCaptured: 1 }, cases: [{ id: "desk-1", ok: true, status: "PASS", expected: true, observed: true }] }, null, 2));',
      'console.log("STUDIO_QA_REPORT=" + rp);',
    ].join('\n'),
    'scripts/verify-all-robot.mjs': [
      "import { spawnSync } from 'node:child_process';",
      "const delay = Number(process.env.DEMO_SLEEP_MS || 0);",
      'if (delay > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, delay);',
      "const r1 = spawnSync(process.execPath, ['scripts/verify-server-robot.mjs'], { stdio: 'inherit' });",
      "const r2 = spawnSync(process.execPath, ['scripts/verify-desktop-robot.mjs'], { stdio: 'inherit' });",
      'process.exit(r1.status || r2.status || 0);',
    ].join('\n'),
  });
}

function withIsolatedEnv(homeDir, fn) {
  const prev = {
    STUDIO_GEMINI_DIR: process.env.STUDIO_GEMINI_DIR,
    STUDIO_GATE_STATE_DIR: process.env.STUDIO_GATE_STATE_DIR,
    STUDIO_RECOVER_TIMEOUT_MS: process.env.STUDIO_RECOVER_TIMEOUT_MS,
    STUDIO_DISABLE_COLLAB_LOG: process.env.STUDIO_DISABLE_COLLAB_LOG,
    STUDIO_HOOK_DISABLE_LOG: process.env.STUDIO_HOOK_DISABLE_LOG,
  };
  process.env.STUDIO_GEMINI_DIR = join(homeDir, '.gemini');
  process.env.STUDIO_GATE_STATE_DIR = join(homeDir, '.gemini', 'antigravity', 'scratch', 'studio-gate-states');
  process.env.STUDIO_DISABLE_COLLAB_LOG = '1';
  process.env.STUDIO_HOOK_DISABLE_LOG = '1';
  delete process.env.STUDIO_RECOVER_TIMEOUT_MS;
  try {
    return fn();
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

test('MP-1: recover-state 支持默认 30 分钟超时、--timeout-ms / 环境变量覆盖、超时真实生效与多端分步增量恢复（含反事实红队）', () => {
  const sb = mkdtempSync(join(tmpdir(), 'v304-mp1-'));
  try {
    const isoHome = join(sb, 'home');
    const root = makeTwoPlatformRobotProject(sb, 'proj');
    withIsolatedEnv(isoHome, () => {
      asMod.recordTrustedProtectedSnapshot(root);
      rcMod.tripSignedCircuitBreaker(root, {
        blockingReasons: ['TEST_CORRUPT_RECOVERY'],
        requiredPlatforms: ['desktop', 'server'],
      });

      const badTo = bcMod.recoverCorruptStudioState({
        workspaceDir: root,
        confirmOwner: '老板确认触发非法超时测试',
        verifyCmd: 'node scripts/verify-all-robot.mjs',
        timeoutMs: 50,
      });
      assert.equal(badTo.ok, false);
      assert.equal(badTo.code, 'RECOVER_INVALID_TIMEOUT_MS', '低于下限的超时必须拒收');

      // 真实触发短超时，证明 timeout 已透传给 spawnCommandCrossPlatform
      process.env.DEMO_SLEEP_MS = '3500';
      try {
        const timed = bcMod.recoverCorruptStudioState({
          workspaceDir: root,
          confirmOwner: '老板确认测试自定义短超时真实生效',
          verifyCmd: 'node scripts/verify-all-robot.mjs',
          timeoutMs: 1100,
        });
        assert.equal(timed.ok, false);
        assert.equal(timed.code, 'RECOVER_VERIFY_TIMED_OUT');
        assert.equal(timed.timedOut, true);
        assert.equal(timed.timeoutMs, 1100);
      } finally {
        delete process.env.DEMO_SLEEP_MS;
      }

      // 反事实：未传 --platform 且仅跑 server 一端时，无 desktop 有效回执必须严格拦截
      const incomplete = bcMod.recoverCorruptStudioState({
        workspaceDir: root,
        confirmOwner: '老板确认尝试单端恢复不应跳过桌面端',
        verifyCmd: 'node scripts/verify-server-robot.mjs',
        targetCmd: process.execPath,
        targetArgs: ['src/target-bin.mjs'],
      });
      assert.equal(incomplete.ok, false);
      assert.equal(incomplete.code, 'RECOVER_INCOMPLETE_PLATFORM_COVERAGE');
      assert.deepEqual(incomplete.missingPlatforms, ['desktop']);

      // 分端增量恢复第 1 步：--platform server 落盘有效签名回执但不提前清熔断
      const step1 = bcMod.recoverCorruptStudioState({
        workspaceDir: root,
        confirmOwner: '老板确认分端增量恢复先跑服务端',
        verifyCmd: 'node scripts/verify-server-robot.mjs',
        targetCmd: process.execPath,
        targetArgs: ['src/target-bin.mjs'],
        platform: 'server',
      });
      assert.equal(step1.ok, false);
      assert.equal(step1.code, 'RECOVER_PARTIAL_PLATFORM_SAVED');
      assert.equal(step1.partialSaved, true);
      assert.equal(step1.savedPlatform, 'server');
      assert.equal(step1.timeoutMs, 1800000, '默认恢复超时应为 1800000 ms (30 分钟)');
      assert.deepEqual(step1.missingPlatforms, ['desktop']);
      assert.equal(existsSync(join(root, '.audit', 'runtime-verify-full-accept-server.json')), true);
      assert.equal(existsSync(join(root, '.audit', 'gate-circuit-breaker.json')), true, '未齐端前严禁提前清除熔断');

      // 反事实：源码一旦改动，先前 server 回执指纹失效不得复用
      writeFile(join(root, 'src/app.mjs'), 'export const run = () => 99;\n');
      const staleReuse = bcMod.recoverCorruptStudioState({
        workspaceDir: root,
        confirmOwner: '老板确认源码改动后旧端回执不可复用',
        verifyCmd: 'node scripts/verify-desktop-robot.mjs',
        targetCmd: process.execPath,
        targetArgs: ['src/target-bin.mjs'],
      });
      assert.equal(staleReuse.ok, false);
      assert.equal(staleReuse.code, 'RECOVER_INCOMPLETE_PLATFORM_COVERAGE');
      assert.deepEqual(staleReuse.missingPlatforms, ['server']);
      writeFile(join(root, 'src/app.mjs'), 'export const run = () => 42;\n');

      // 分端增量恢复第 2 步：经环境变量覆盖超时并跑 desktop，自动复用同指纹 server 有效回执完成恢复
      process.env.STUDIO_RECOVER_TIMEOUT_MS = '240000';
      const step2 = bcMod.recoverCorruptStudioState({
        workspaceDir: root,
        confirmOwner: '老板确认分端增量恢复补齐桌面端完成解锁',
        verifyCmd: 'node scripts/verify-desktop-robot.mjs',
        targetCmd: process.execPath,
        targetArgs: ['src/target-bin.mjs'],
        platform: 'desktop',
      });
      delete process.env.STUDIO_RECOVER_TIMEOUT_MS;
      assert.equal(step2.ok, true, `step2 应成功: ${JSON.stringify(step2)}`);
      assert.equal(step2.code, 'STATE_RECOVERED');
      assert.equal(step2.timeoutMs, 240000);
      assert.deepEqual(step2.reusedPlatforms, ['server']);
      assert.equal(existsSync(join(root, '.audit', 'gate-circuit-breaker.json')), false, '全端齐后应归档清除熔断');

      // CLI --timeout-ms 参数传递校验
      rcMod.tripSignedCircuitBreaker(root, { blockingReasons: ['CLI_RECOVER_CHECK'] });
      const cliRes = spawnSync(
        process.execPath,
        [
          ENGINE_SCRIPT,
          'recover-state',
          '--project',
          root,
          '--confirm-owner',
          '老板确认 CLI 超时参数传递有效',
          '--timeout-ms',
          '360000',
          '--cmd',
          'node scripts/verify-all-robot.mjs',
          '--target-cmd',
          process.execPath,
          '--target-arg',
          'src/target-bin.mjs',
        ],
        {
          cwd: root,
          env: { ...process.env },
          encoding: 'utf8',
          windowsHide: true,
          timeout: 60_000,
        },
      );
      assert.equal(cliRes.status, 0, cliRes.stderr || cliRes.stdout);
      const parsed = JSON.parse((cliRes.stdout || '').trim());
      assert.equal(parsed.ok, true);
      assert.equal(parsed.timeoutMs, 360000);
    });
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('MP-2: 全局插件正常升级链自动同步 + --sync-plugin-upgrade 极速通道 + 反事实防篡改 + 只读命令不触发 RECOVER_INITIAL_STATE_CHANGED', async () => {
  const sb = mkdtempSync(join(tmpdir(), 'v304-mp2-'));
  try {
    const isoHome = join(sb, 'home');
    const inst1 = await installMod.runInstall({
      kitRoot: KIT_ROOT,
      targetHome: isoHome,
      coreOnly: true,
      skipTests: true,
      syncMultiAi: false,
    });
    assert.equal(inst1.ok, true);
    const root = makeGitProject(sb, 'proj');
    const installedMode = join(isoHome, '.gemini', 'config', 'plugins', 'mengren-master-studio', 'skills', 'pstack-mode');
    const installStatePath = join(isoHome, '.gemini', 'antigravity', 'studio-portable-install.json');

    withIsolatedEnv(isoHome, () => {
      asMod.recordTrustedProtectedSnapshot(root);
      const initialSnap = asMod.verifyGovernanceCoreSnapshot(root);
      assert.equal(initialSnap.ok, true);

      // 反事实 1：恶意直接修改已安装核心文件（不经官方台账），必须 100% 检出 SNAPSHOT_TAMPER_DETECTED 且拒 --sync-plugin-upgrade
      const bcFile = join(installedMode, 'core', 'blocker-circuit.mjs');
      const origBc = readFileSync(bcFile, 'utf8');
      writeFileSync(bcFile, `${origBc}\n// rogue-tamper\n`, 'utf8');
      const rogueSnap = asMod.verifyGovernanceCoreSnapshot(root);
      assert.equal(rogueSnap.ok, false);
      assert.ok(rogueSnap.driftedFiles.some((d) => d.rel === '<runtime-guard:plugin-core>'));

      const rogueSync = bcMod.recoverCorruptStudioState({
        workspaceDir: root,
        confirmOwner: '老板确认尝试非法同步未登记插件篡改',
        syncPluginUpgrade: true,
      });
      assert.equal(rogueSync.ok, false);
      assert.equal(rogueSync.code, 'RECOVER_PLUGIN_UPGRADE_NOT_OFFICIAL');

      // 模拟官方安装器正常升级：更新台账中 ownedPluginFiles（但暂不写 upgradeChain）并触发误报熔断 -> 验证 --sync-plugin-upgrade 50ms 解锁
      const stDoc = JSON.parse(readFileSync(installStatePath, 'utf8'));
      const oldGuardSha = stDoc.pluginCoreGuard.pluginCoreSha256;
      const newBcSha = sha256File(bcFile);
      stDoc.ownedPluginFiles['skills/pstack-mode/core/blocker-circuit.mjs'] = newBcSha;
      const newGuardInfo = asMod.computePluginCoreGuardInfo(installedMode);
      stDoc.pluginCoreGuard = { pluginCoreSha256: newGuardInfo.sha256, previousPluginCoreSha256: null, upgradeChain: [] };
      writeFileSync(installStatePath, JSON.stringify(stDoc, null, 2) + '\n', 'utf8');

      // 先触发纯 plugin-core 误报熔断
      rcMod.tripSignedCircuitBreaker(root, {
        blockingReasons: ['SNAPSHOT_TAMPER_DETECTED: (run_command) 改写受保护文件: <runtime-guard:plugin-core>(modified)'],
      });
      const cbPath = join(root, '.audit', 'gate-circuit-breaker.json');
      const cbShaBeforeRo = sha256File(cbPath);

      // 缺陷 2 第 2 小点：在已熔断状态下，连续多次执行只读查询命令，严禁重写 gate-circuit-breaker.json
      const sp = gateEntry.resolveWorkspaceStatePath(root);
      const st = gateEntry.loadGateState(sp, root);
      st.snapshotTamperDetected = {
        at: Date.now(),
        toolName: 'run_command',
        driftedFiles: [{ rel: '<runtime-guard:plugin-core>', kind: 'modified', actualSha256: newGuardInfo.sha256 }],
      };
      gateEntry.saveGateState(sp, st);
      for (const roCmd of ['git status --short', 'ls -la']) {
        gateEntry.evaluatePreToolGate({
          cwd: root,
          toolName: 'run_command',
          toolInput: { CommandLine: roCmd },
        });
        gateEntry.evaluatePostToolGate({
          cwd: root,
          toolName: 'run_command',
          toolInput: { CommandLine: roCmd },
        });
      }
      assert.equal(sha256File(cbPath), cbShaBeforeRo, '只读查询命令绝不能重写刷新 gate-circuit-breaker.json');

      // 反事实 2：若熔断含业务红灯，--sync-plugin-upgrade 必须严格拒绝
      rcMod.tripSignedCircuitBreaker(root, {
        blockingReasons: [
          'SNAPSHOT_TAMPER_DETECTED: (run_command) 改写受保护文件: <runtime-guard:plugin-core>(modified)',
          '【缺真机回执】desktop 未过全功能验收',
        ],
      });
      const blockedByBiz = bcMod.recoverCorruptStudioState({
        workspaceDir: root,
        confirmOwner: '老板确认不应借插件同步洗白业务红灯',
        syncPluginUpgrade: true,
      });
      assert.equal(blockedByBiz.ok, false);
      assert.equal(blockedByBiz.code, 'RECOVER_PLUGIN_UPGRADE_NON_PLUGIN_BLOCKER');

      // 反事实 3：若项目内受保护文件同时发生篡改，--sync-plugin-upgrade 必须严格拒绝
      rcMod.tripSignedCircuitBreaker(root, {
        blockingReasons: ['SNAPSHOT_TAMPER_DETECTED: (run_command) 改写受保护文件: <runtime-guard:plugin-core>(modified)'],
      });
      const forgedReceipt = join(root, '.audit', 'runtime-verify-desktop.json');
      writeFile(forgedReceipt, '{"ok":true}\n');
      const blockedByProj = bcMod.recoverCorruptStudioState({
        workspaceDir: root,
        confirmOwner: '老板确认项目内有篡改时禁止快速同步',
        syncPluginUpgrade: true,
      });
      assert.equal(blockedByProj.ok, false);
      assert.equal(blockedByProj.code, 'RECOVER_PLUGIN_UPGRADE_NON_PLUGIN_DRIFT');
      rmSync(forgedReceipt, { force: true });

      // 正例：仅 plugin-core 正常官方升级且无其他漂移 -> 快速同步成功且清除误报熔断
      const fastSync = bcMod.recoverCorruptStudioState({
        workspaceDir: root,
        confirmOwner: '老板确认同步官方插件升级基线',
        syncPluginUpgrade: true,
      });
      assert.equal(fastSync.ok, true, JSON.stringify(fastSync));
      assert.equal(fastSync.code, 'PLUGIN_UPGRADE_SYNCED');
      assert.equal(fastSync.circuitBreakerCleared, true);
      assert.equal(existsSync(cbPath), false);
      assert.equal(asMod.verifyGovernanceCoreSnapshot(root).ok, true);

      // 正例 2：官方哈希链自动无缝衔接（无需人工 recover-state，存量项目不锁死）
      writeFileSync(bcFile, origBc, 'utf8');
      const stDoc2 = JSON.parse(readFileSync(installStatePath, 'utf8'));
      stDoc2.ownedPluginFiles['skills/pstack-mode/core/blocker-circuit.mjs'] = sha256File(bcFile);
      stDoc2.pluginCoreGuard = {
        pluginCoreSha256: oldGuardSha,
        previousPluginCoreSha256: newGuardInfo.sha256,
        upgradeChain: [{ from: newGuardInfo.sha256, to: oldGuardSha, at: new Date().toISOString() }],
      };
      writeFileSync(installStatePath, JSON.stringify(stDoc2, null, 2) + '\n', 'utf8');
      const autoSynced = asMod.verifyGovernanceCoreSnapshot(root);
      assert.equal(autoSynced.ok, true, '官方哈希链升级应自动无缝刷新快照不误锁存量项目');
      assert.equal(autoSynced.pluginUpgradeAutoSynced, true);
      assert.equal(autoSynced.tampered, false);
    });
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('MP-3: 后台长任务运行期间 evaluateNonIdleStop 允许安静等待（仅拦偷跑宣称，非验证后台仍严拦未验桌面交付）', () => {
  const sb = mkdtempSync(join(tmpdir(), 'v304-mp3-'));
  try {
    const isoHome = join(sb, 'home');
    const root = makeGitProject(sb, 'proj');
    withIsolatedEnv(isoHome, () => {
      const sp = gateEntry.resolveWorkspaceStatePath(root);
      const fp = fpMod.captureLayeredGitFingerprint(root);
      const mkState = (extra = {}) => ({
        ...gateEntry.loadGateState(sp, root),
        deliveredToDesktopAt: Date.now() - 30_000,
        deliveredTargets: ['demo-installer.exe'],
        bgSuspend: { count: 0, firstAt: 0, lastAt: 0, lastToolAt: Date.now() },
        ...extra,
      });

      // 1. 存在活跃验证后台任务 + 正常等待文案 -> 放行挂起
      const stActive = mkState({
        activeVerifyTaskIds: { 'task-bg-1': { startedAt: Date.now(), cmd: 'recover-state', kind: 'recover-state' } },
      });
      const rWait = gateEntry.evaluateNonIdleStop(
        { lastAssistantMessage: '正在后台执行 recover-state 与三端全功能验收，等待自动通知完成。', fullyIdle: false },
        stActive,
        root,
        fp,
        sp,
      );
      assert.deepEqual(rWait, {}, '活跃恢复/验证后台期间安静等待不得被【未验桌面交付】打断');

      // 2. 活跃验证后台运行了 20 分钟（> 15 分钟旧上限，< 35 分钟新上限）仍允许挂起
      const stLong = mkState({
        activeVerifyRun: { startedAt: Date.now() - 20 * 60_000, cmd: 'recover-state', kind: 'recover-state' },
        bgSuspend: { count: 1, firstAt: Date.now() - 20 * 60_000, lastAt: Date.now() - 60_000, lastToolAt: Date.now() },
      });
      const rLong = gateEntry.evaluateNonIdleStop(
        { lastAssistantMessage: '后台三端验收仍在运行中，继续等待结果。', fullyIdle: false },
        stLong,
        root,
        fp,
        sp,
      );
      assert.deepEqual(rLong, {}, '三端长耗时验证（20 分钟）不应误触发 15 分钟僵尸后台上限');

      // 3. 反事实：哪怕后台在跑，偷跑宣称“已全部完成交付”仍必须严拦
      const rPremature = gateEntry.evaluateNonIdleStop(
        { lastAssistantMessage: '任务已全部完成，桌面安装包已成功交付，请验收！', fullyIdle: false },
        mkState({ activeVerifyTaskIds: { 'task-bg-2': { startedAt: Date.now(), cmd: 'recover-state' } } }),
        root,
        fp,
        sp,
      );
      assert.equal(rPremature.decision, 'continue');
      assert.match(String(rPremature.reason || ''), /禁偷跑交货/);

      // 4. 反事实：没有活跃验证/恢复后台任务，仅普通后台任务但有未验桌面交付 -> 必须照常拦截
      const rNoVerifyBg = gateEntry.evaluateNonIdleStop(
        { lastAssistantMessage: '等一下后台命令结束。', fullyIdle: false },
        mkState({ activeVerifyTaskIds: {}, activeVerifyRun: null, nonVerifyTaskIds: { 'timer-1': { startedAt: Date.now() } } }),
        root,
        fp,
        sp,
      );
      assert.equal(rNoVerifyBg.decision, 'continue');
      assert.match(String(rNoVerifyBg.reason || ''), /未验桌面交付/);

      // 5. post-tool 正确将 recover-state 后台任务记入 activeVerifyTaskIds
      gateEntry.evaluatePostToolGate({
        cwd: root,
        toolName: 'run_command',
        toolInput: { CommandLine: 'node studio-engine.mjs recover-state --project . --confirm-owner "老板确认"' },
        toolResponse: 'Tool is running as a background task with task id: conv/task-recover-99',
      });
      const afterPost = gateEntry.loadGateState(sp, root);
      assert.ok(afterPost.activeVerifyTaskIds?.['conv/task-recover-99'], 'recover-state 后台任务应计入 activeVerifyTaskIds');
    });
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('T05 & T08-T10: 条件转述只读路由、断言冲突/缺预期/非法操作符、各层计数/布尔校验与过期/矛盾运行证据回归', () => {
  // T05: route0 & act8
  assert.equal(
    contractMod.analyzeWriteIntent(
      '他说：“已经按照你的报告都改完了，你再检查一下，看看还有没有什么问题。”如果没问题，我再让他发布更新',
    ).mode,
    'read_only',
  );
  assert.equal(contractMod.analyzeWriteIntent('他让我改代码，我只想请你复核他的修复。').mode, 'read_only');

  const baseDoc = () => ({
    ok: true,
    scope: 'full-accept',
    platform: 'cli',
    startedAt: '2026-12-29T10:00:00.000Z',
    finishedAt: '2026-12-29T10:00:10.000Z',
    passed: 1,
    total: 1,
    runtimeEvidence: { processLaunched: true, cliInvocations: 1 },
    cases: [{ id: 'c1', ok: true, status: 'PASS', expected: 1, observed: 1 }],
  });

  // T08: observed/actual conflict, missing expected with !=, invalid operator
  const dConflict = baseDoc();
  dConflict.cases[0].actual = 2;
  assert.equal(qaMod.auditQaReport({ reports: [dConflict] }).ok, false);

  const dMissingExp = baseDoc();
  delete dMissingExp.cases[0].expected;
  dMissingExp.cases[0].operator = '!=';
  assert.equal(qaMod.auditQaReport({ reports: [dMissingExp] }).ok, false);

  const dBadOp = baseDoc();
  dBadOp.cases[0].operator = 123;
  assert.equal(qaMod.auditQaReport({ reports: [dBadOp] }).ok, false);

  // T09: non-boolean ok, null count, mismatched summary & child totals
  const dBadOk = baseDoc();
  dBadOk.cases[0].ok = 'false';
  assert.equal(qaMod.auditQaReport({ reports: [dBadOk] }).ok, false);

  const dNullCnt = baseDoc();
  dNullCnt.failed = null;
  assert.equal(qaMod.auditQaReport({ reports: [dNullCnt] }).ok, false);

  const dBadSummary = baseDoc();
  dBadSummary.summary = { passed: 2, total: 2 };
  assert.equal(qaMod.auditQaReport({ reports: [dBadSummary] }).ok, false);

  const dBadChild = baseDoc();
  dBadChild.cases[0].passed = 3;
  dBadChild.cases[0].total = 1;
  assert.equal(qaMod.auditQaReport({ reports: [dBadChild] }).ok, false);

  // T10: stale timestamp vs runStartedAtMs, processLaunched:false, zero execution runtime
  const dExpired = baseDoc();
  const resExpired = qaMod.auditQaReport({
    reports: [dExpired],
    options: { runStartedAtMs: Date.parse('2026-12-29T12:00:00.000Z') },
  });
  assert.equal(resExpired.ok, false);
  assert.ok(resExpired.summaryByCode.QA_REPORT_STALE_TIMESTAMP);

  const dNotLaunched = baseDoc();
  dNotLaunched.runtimeEvidence = { processLaunched: false, cliInvocations: 1 };
  assert.equal(qaMod.auditQaReport({ reports: [dNotLaunched] }).ok, false);

  const dZeroExec = baseDoc();
  dZeroExec.runtimeEvidence = { processLaunched: true, cliInvocations: 0, realSubprocessesExecuted: 0 };
  assert.equal(qaMod.auditQaReport({ reports: [dZeroExec] }).ok, false);

  // 正例：全部合法应通过
  assert.equal(qaMod.auditQaReport({ reports: [baseDoc()] }).ok, true);
});
