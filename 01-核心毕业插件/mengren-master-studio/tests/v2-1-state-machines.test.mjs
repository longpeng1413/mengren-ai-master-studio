import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { deflateSync } from 'node:zlib';
import { detectReadOnlyConstraint, selectPlaybookRoute } from '../skills/pstack-mode/core/contract.mjs';
import { captureLayeredGitFingerprint } from '../skills/pstack-mode/core/fingerprint.mjs';
import { classifyBuildOrReleaseCommand } from '../skills/pstack-mode/core/robot-registry.mjs';
import { detectShellProtectedWriteTamper, extractEarlyStopIdentity } from '../skills/pstack-mode/core/shell-parse.mjs';
import {
  readCircuitBreakerStatus,
  tripSignedCircuitBreaker as writeSignedCircuitBreaker,
} from '../skills/pstack-mode/core/receipt.mjs';
import {
  checkEarlyStopBeforeRun,
  clearCommandFailureOnSuccess,
  getRequiredFreshSince,
  loadGateState,
  reconcileCircuitBreaker,
  reconcileCrossSessionState,
  recordCommandFailure,
  resolveDeliveryTrack,
} from '../skills/pstack-mode/core/blocker-circuit.mjs';
import {
  evaluatePostToolGate,
  evaluatePreToolGate,
  evaluateStopGate,
  resolveWorkspaceStatePath,
  runVerifiedRuntimeCommand,
} from '../skills/pstack-mode/hooks/gate-entry.mjs';

function makeSandbox(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

function withEnv(vars, fn) {
  const saved = {};
  for (const [k, v] of Object.entries(vars)) {
    saved[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    return fn();
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

function initGit(dir) {
  spawnSync('git', ['init', '-q'], { cwd: dir, windowsHide: true });
  spawnSync('git', ['config', 'user.email', 'bot@example.com'], { cwd: dir, windowsHide: true });
  spawnSync('git', ['config', 'user.name', 'DemoBot'], { cwd: dir, windowsHide: true });
  spawnSync('git', ['add', '-A'], { cwd: dir, windowsHide: true });
  spawnSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir, windowsHide: true });
}

function buildRichPng(width = 240, height = 240) {
  const crcTable = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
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
    for (let x = 0; x < width; x++) {
      const off = 1 + x * 3;
      row[off] = (x * 3 + y) % 255;
      row[off + 1] = (y * 5 + 40) % 255;
      row[off + 2] = ((x ^ y) * 7 + 90) % 255;
    }
    rows.push(row);
  }
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(Buffer.concat(rows))),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

function createDesktopAndServerFixture(proj, { withAndroid = false } = {}) {
  mkdirSync(join(proj, 'src-tauri', 'src'), { recursive: true });
  mkdirSync(join(proj, 'server'), { recursive: true });
  mkdirSync(join(proj, 'scripts'), { recursive: true });
  mkdirSync(join(proj, '.agents', 'skills', 'verify-demo-app'), { recursive: true });
  if (withAndroid) {
    mkdirSync(join(proj, 'android'), { recursive: true });
    writeFileSync(join(proj, 'android', 'AndroidManifest.xml'), '<manifest/>\n', 'utf8');
  }
  writeFileSync(join(proj, 'src-tauri', 'tauri.conf.json'), '{"productName":"demo-app"}\n', 'utf8');
  writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("v1"); }\n', 'utf8');
  writeFileSync(join(proj, 'server', 'index.mjs'), 'export const apiVersion = 1;\n', 'utf8');
  writeFileSync(join(proj, 'scripts', 'deploy-standby.sh'), '#!/bin/sh\necho standby\n', 'utf8');
  writeFileSync(join(proj, 'scripts', 'release.sh'), '#!/bin/sh\necho release\n', 'utf8');
  writeFileSync(join(proj, '.agents', 'skills', 'verify-demo-app', 'SKILL.md'), '# verify-demo-app\n', 'utf8');

  const pngB64 = buildRichPng().toString('base64');
  writeFileSync(
    join(proj, 'scripts', 'robot-desktop.mjs'),
    [
      "import { mkdirSync, writeFileSync } from 'node:fs';",
      "import { join } from 'node:path';",
      "mkdirSync('.audit/evidence', { recursive: true });",
      `writeFileSync('.audit/evidence/desktop-pass.png', Buffer.from('${pngB64}', 'base64'));`,
      "const report = {",
      "  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'desktop', exitCode: 0, durationMs: 320,",
      "  passed: 2, failed: 0, runNonce: Math.random().toString(16).slice(2),",
      "  telemetry: { totalBackendReqs: 8, resolvedCount: 8, unresolvedCount: 0 },",
      "  runtimeEvidence: { processLaunched: true, windowVisible: true },",
      "  screenshots: ['.audit/evidence/desktop-pass.png'],",
      "  contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['桌面主界面渲染正常', '实时状态数据完整'] },",
      "  cases: [",
      "    { name: 'cold-launch', status: 'PASS', ok: true, durationMs: 120, screenshot: '.audit/evidence/desktop-pass.png', renderedText: '桌面主界面渲染正常' },",
      "    { name: 'core-workflow', status: 'PASS', ok: true, durationMs: 140, renderedText: '实时状态数据完整' },",
      "  ],",
      "  metrics: { launchMs: 120, worstTop3Ms: [140, 120, 80] }, anomalies: [],",
      "};",
      "writeFileSync(join('.audit/evidence/qa-desktop.json'), JSON.stringify(report, null, 2));",
      "console.log('STUDIO_QA_REPORT=.audit/evidence/qa-desktop.json');",
    ].join('\n') + '\n',
    'utf8',
  );

  writeFileSync(
    join(proj, 'scripts', 'robot-server.mjs'),
    [
      "import { mkdirSync, writeFileSync } from 'node:fs';",
      "mkdirSync('.audit/evidence', { recursive: true });",
      "const report = {",
      "  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'server', exitCode: 0, durationMs: 180,",
      "  passed: 2, failed: 0, runNonce: Math.random().toString(16).slice(2),",
      "  telemetry: { totalBackendReqs: 6, resolvedCount: 6, unresolvedCount: 0 },",
      "  runtimeEvidence: { processLaunched: true, serviceHealthy: true },",
      "  cases: [",
      "    { name: 'health-check', status: 'PASS', ok: true, durationMs: 80, endpoint: 'https://staging.example.test/health', httpStatus: 200 },",
      "    { name: 'status-api', status: 'PASS', ok: true, durationMs: 90, endpoint: 'https://staging.example.test/api/v1/status', httpStatus: 200 },",
      "  ],",
      "  metrics: { launchMs: 80, worstTop3Ms: [90, 80, 42] }, anomalies: [],",
      "};",
      "writeFileSync('.audit/evidence/qa-server.json', JSON.stringify(report, null, 2));",
      "console.log('STUDIO_QA_REPORT=.audit/evidence/qa-server.json');",
    ].join('\n') + '\n',
    'utf8',
  );

  if (withAndroid) {
    writeFileSync(
      join(proj, 'scripts', 'robot-android.mjs'),
      [
        "import { mkdirSync, writeFileSync } from 'node:fs';",
        "mkdirSync('.audit/evidence', { recursive: true });",
        `writeFileSync('.audit/evidence/android-pass.png', Buffer.from('${pngB64}', 'base64'));`,
        "const report = {",
        "  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'android', exitCode: 0, durationMs: 280,",
        "  passed: 2, failed: 0, deviceId: 'emulator-5554', adbSerial: 'emulator-5554',",
        "  telemetry: { totalBackendReqs: 6, resolvedCount: 6, unresolvedCount: 0 },",
        "  runtimeEvidence: { processLaunched: true, windowVisible: true, adbDevice: 'emulator-5554' },",
        "  screenshots: ['.audit/evidence/android-pass.png'],",
        "  contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['移动端页面加载正常', '服务连接正常'] },",
        "  cases: [",
        "    { name: 'cold-launch', status: 'PASS', ok: true, durationMs: 140, screenshot: '.audit/evidence/android-pass.png', renderedText: '移动端页面加载正常' },",
        "    { name: 'api-sync', status: 'PASS', ok: true, durationMs: 140, renderedText: '服务连接正常' },",
        "  ],",
        "  metrics: { launchMs: 140, worstTop3Ms: [140, 140, 60] }, anomalies: [],",
        "};",
        "writeFileSync('.audit/evidence/qa-android.json', JSON.stringify(report, null, 2));",
        "console.log('STUDIO_QA_REPORT=.audit/evidence/qa-android.json');",
      ].join('\n') + '\n',
      'utf8',
    );
  }

  const robotMap = {
    desktop: ['node scripts/robot-desktop.mjs'],
    server: ['node scripts/robot-server.mjs'],
    ...(withAndroid ? { android: ['node scripts/robot-android.mjs'] } : {}),
  };
  writeFileSync(
    join(proj, 'package.json'),
    JSON.stringify(
      {
        name: 'demo-app',
        scripts: {
          'audit:markets': 'node scripts/audit-markets.mjs',
          'deploy:staging': 'bash scripts/deploy-standby.sh',
        },
      },
      null,
      2,
    ) + '\n',
    'utf8',
  );
  writeFileSync(
    join(proj, '.agents', 'studio-project.json'),
    JSON.stringify(
      {
        projectName: 'demo-app',
        platforms: withAndroid ? ['desktop', 'android', 'server'] : ['desktop', 'server'],
        commands: {
          stagingDeploy: ['bash scripts/deploy-standby.sh', 'npm run deploy:staging'],
          release: ['bash scripts/release.sh'],
          robot: robotMap,
        },
        verifySkill: { name: 'verify-demo-app', skillMdRel: '.agents/skills/verify-demo-app/SKILL.md' },
      },
      null,
      2,
    ) + '\n',
    'utf8',
  );
}

describe('v2.1.0 组 A：三层部署环境状态机（candidate_build -> preprod_deploy -> prod_release）', () => {
  it('A1 正例：显式 stagingDeploy 与语义预发命令判为 preprod_deploy，放行并刷新预发验收水印', () => {
    const sb = makeSandbox('v21-a1-');
    const stateDir = join(sb, 'states');
    const proj = join(sb, 'demo-app');
    try {
      createDesktopAndServerFixture(proj);
      initGit(proj);
      const profile = JSON.parse(readFileSync(join(proj, '.agents', 'studio-project.json'), 'utf8'));

      for (const cmd of [
        'bash scripts/deploy-standby.sh',
        'bash scripts/deploy-standby.sh --server-only',
        'bash scripts/standby-deploy.sh',
        'bash scripts/deploy_staging.ps1',
        'bash scripts/deploy-pre-prod.sh',
        'bash scripts/deploy-preprod.sh',
        'bash scripts/deploy.sh --staging',
        'bash scripts/deploy-server.sh --env=staging',
        'bash scripts/deploy-server.sh --env staging',
        'bash scripts/deploy-server.sh --canary',
        'bash scripts/server-deploy-canary.sh',
        'npm run deploy:staging',
        'pnpm run deploy:preview',
      ]) {
        const cls = classifyBuildOrReleaseCommand(cmd, profile, proj);
        assert.equal(cls.kind, 'preprod_deploy', `expected preprod_deploy for: ${cmd}`);
        assert.equal(cls.deployTier, 'preprod_deploy');
        assert.equal(cls.isPreprodDeploy, true);
        assert.ok(cls.platforms.includes('server'), `expected server fallback for: ${cmd}`);
      }

      const track = resolveDeliveryTrack({ root: proj, profile, triggerCmd: 'bash scripts/deploy-standby.sh' });
      assert.equal(track.track, 'quick');
      assert.deepEqual(track.targetPlatforms, ['server']);

      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        writeFileSync(join(proj, 'server', 'index.mjs'), 'export const apiVersion = 2;\n', 'utf8');
        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'edit_file', args: { Path: join(proj, 'server', 'index.mjs') } },
        });
        const preAllow = evaluatePreToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-standby.sh' } },
        });
        assert.equal(preAllow.decision, 'allow');
        const tsv = readFileSync(join(proj, '.audit', 'decisions.tsv'), 'utf8');
        assert.match(tsv, /ALLOW_PREPROD_DEPLOY/);

        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-standby.sh' } },
        });
        const st = loadGateState(resolveWorkspaceStatePath(proj), proj);
        assert.ok(st.lastPreprodDeployAt > 0);
        assert.ok(st.lastPreprodDeployAtByPlatform.server > 0);
        assert.equal(st.runtimeVerifyPlatforms.server, undefined);
        assert.ok(getRequiredFreshSince(st, 'server') >= st.lastPreprodDeployAtByPlatform.server);
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('A2 反例防绕过：--prod/production/NEVER_PREPROD/多端 all/复合命令 && git push 与损坏熔断一律拦截', () => {
    const sb = makeSandbox('v21-a2-');
    const stateDir = join(sb, 'states');
    const proj = join(sb, 'demo-app');
    try {
      createDesktopAndServerFixture(proj);
      initGit(proj);
      const profile = JSON.parse(readFileSync(join(proj, '.agents', 'studio-project.json'), 'utf8'));

      for (const prodCmd of [
        'bash scripts/deploy-standby.sh --prod',
        'bash scripts/deploy-standby.sh --production',
        'bash scripts/deploy-standby.sh primary',
        'bash scripts/deploy-standby.sh --env=prod',
        'bash scripts/deploy-standby.sh --target=prod',
        'ENV=prod bash scripts/deploy-standby.sh',
        'bash scripts/deploy-standby.sh prod',
        'bash scripts/deploy-server.sh --note standby',
        'bash scripts/deploy-server.sh --msg preview',
        'bash scripts/deploy-server.sh standby',
        'bash scripts/deploy-server.sh --note scripts/deploy-standby.sh',
        'bash scripts/deploy-server.sh --env=staging --prod',
        'pwsh installer/build.ps1 -Version 2.1.0-beta',
        'bash scripts/release.sh --note "preview"',
        'bash scripts/deploy.sh --note "preview"',
        'bash scripts/package-desktop.sh --beta',
        'npm publish --tag beta',
        'npx tauri build',
        'gh release create v1.0-beta',
        'bash scripts/deploy-all-staging.sh',
        'bash scripts/deploy-standby.sh && bash scripts/release.sh',
        'bash scripts/deploy-standby.sh && git push origin main',
      ]) {
        const cls = classifyBuildOrReleaseCommand(prodCmd, profile, proj);
        assert.equal(cls.kind, 'formal_release', `must lock formal_release: ${prodCmd}`);
        assert.equal(cls.deployTier, 'prod_release', `must lock prod_release: ${prodCmd}`);
        assert.equal(cls.strictNoOverride, true, `must set strictNoOverride: ${prodCmd}`);
        assert.equal(cls.isPreprodDeploy, false, `must not be preprod: ${prodCmd}`);
      }

      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        writeFileSync(join(proj, 'server', 'index.mjs'), 'export const apiVersion = 3;\n', 'utf8');
        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'edit_file', args: { Path: join(proj, 'server', 'index.mjs') } },
        });
        const denyCompoundPush = evaluatePreToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'run_command', args: { CommandLine: 'npm run build && git push origin main' } },
        });
        assert.equal(denyCompoundPush.decision, 'deny', 'candidate_build && git push must NOT bypass git push gate');
        assert.match(denyCompoundPush.reason, /git push/i);

        const denyProdStandby = evaluatePreToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-standby.sh --prod' } },
        });
        assert.equal(denyProdStandby.decision, 'deny');

        mkdirSync(join(proj, '.audit'), { recursive: true });
        writeFileSync(join(proj, '.audit', 'gate-circuit-breaker.json'), '{"schema":2,"tripped":true,"integritySig":"bad"}\n', 'utf8');
        const denyCorrupt = evaluatePreToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-standby.sh' } },
        });
        assert.equal(denyCorrupt.decision, 'deny');
        assert.match(denyCorrupt.reason, /损坏|CORRUPT/);
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('A3 安卓隔离测试包（debuggable + 隔离包名）归类 preprod_deploy 放行刷水印，正式/非 debuggable APK 仍按 live_install 拦截', () => {
    const sb = makeSandbox('v21-a3-adb-');
    const stateDir = join(sb, 'states');
    const proj = join(sb, 'android-demo');
    try {
      mkdirSync(join(proj, 'android', 'app', 'build'), { recursive: true });
      mkdirSync(join(proj, 'scripts'), { recursive: true });
      mkdirSync(join(proj, '.agents', 'skills', 'verify-android-demo'), { recursive: true });
      writeFileSync(join(proj, 'package.json'), JSON.stringify({ name: 'android-demo', scripts: { test: 'node -e "0"' } }) + '\n', 'utf8');
      writeFileSync(join(proj, 'android', 'app', 'build.gradle'), 'android {}\n', 'utf8');
      writeFileSync(join(proj, 'scripts', 'robot-android.mjs'), 'console.log("ok");\n', 'utf8');
      writeFileSync(join(proj, '.agents', 'skills', 'verify-android-demo', 'SKILL.md'), '# verify\n', 'utf8');
      writeFileSync(
        join(proj, '.agents', 'studio-project.json'),
        JSON.stringify(
          {
            schema: 1,
            projectName: 'android-demo',
            platforms: ['Android'],
            commands: { fullAccept: ['node scripts/robot-android.mjs'], robot: { android: ['node scripts/robot-android.mjs'] } },
            verifySkill: { name: 'verify-android-demo', skillMdRel: '.agents/skills/verify-android-demo/SKILL.md' },
          },
          null,
          2,
        ) + '\n',
        'utf8',
      );
      initGit(proj);

      const mkManifest = (pkg, debuggable) => {
        const ns = 'http://schemas.android.com/apk/res/android';
        const strs = ['debuggable', 'android', ns, 'manifest', 'package', pkg, 'application'];
        const chunks = [];
        const offs = [];
        let p = 0;
        for (const s of strs) {
          offs.push(p);
          const b = Buffer.from(s, 'utf8');
          chunks.push(Buffer.from([s.length & 0x7f, b.length & 0x7f]), b, Buffer.from([0]));
          p += b.length + 3;
        }
        if (p % 4) chunks.push(Buffer.alloc(4 - (p % 4)));
        const sd = Buffer.concat(chunks);
        const sp = Buffer.alloc(28 + strs.length * 4 + sd.length);
        sp.writeUInt16LE(0x0001, 0);
        sp.writeUInt16LE(28, 2);
        sp.writeUInt32LE(sp.length, 4);
        sp.writeUInt32LE(strs.length, 8);
        sp.writeUInt32LE(0x0100, 16);
        sp.writeUInt32LE(28 + strs.length * 4, 20);
        offs.forEach((o, i) => sp.writeUInt32LE(o, 28 + i * 4));
        sd.copy(sp, 28 + strs.length * 4);
        const rm = Buffer.alloc(12);
        rm.writeUInt16LE(0x0180, 0);
        rm.writeUInt16LE(8, 2);
        rm.writeUInt32LE(12, 4);
        rm.writeUInt32LE(0x0101000f, 8);
        const se = (nIdx, attrs) => {
          const b = Buffer.alloc(36 + attrs.length * 20);
          b.writeUInt16LE(0x0102, 0);
          b.writeUInt16LE(16, 2);
          b.writeUInt32LE(b.length, 4);
          b.writeInt32LE(-1, 12);
          b.writeInt32LE(-1, 16);
          b.writeInt32LE(nIdx, 20);
          b.writeUInt16LE(20, 24);
          b.writeUInt16LE(20, 26);
          b.writeUInt16LE(attrs.length, 28);
          attrs.forEach((a, i) => {
            const o = 36 + i * 20;
            b.writeInt32LE(a.ns, o);
            b.writeInt32LE(a.name, o + 4);
            b.writeInt32LE(a.raw, o + 8);
            b.writeUInt16LE(8, o + 12);
            b.writeUInt8(a.type, o + 15);
            b.writeUInt32LE(a.data >>> 0, o + 16);
          });
          return b;
        };
        const ee = (nIdx) => {
          const b = Buffer.alloc(24);
          b.writeUInt16LE(0x0103, 0);
          b.writeUInt16LE(16, 2);
          b.writeUInt32LE(24, 4);
          b.writeInt32LE(-1, 12);
          b.writeInt32LE(-1, 16);
          b.writeInt32LE(nIdx, 20);
          return b;
        };
        const body = Buffer.concat([
          sp,
          rm,
          se(3, [{ ns: -1, name: 4, raw: 5, type: 0x03, data: 5 }]),
          se(6, debuggable === null ? [] : [{ ns: 2, name: 0, raw: -1, type: 0x12, data: debuggable ? 0xffffffff : 0 }]),
          ee(6),
          ee(3),
        ]);
        const hdr = Buffer.alloc(8);
        hdr.writeUInt16LE(0x0003, 0);
        hdr.writeUInt16LE(8, 2);
        hdr.writeUInt32LE(8 + body.length, 4);
        return Buffer.concat([hdr, body]);
      };
      const mkStoredApk = (outPath, pkg, debuggable) => {
        const data = mkManifest(pkg, debuggable);
        const name = Buffer.from('AndroidManifest.xml');
        const lh = Buffer.alloc(30);
        lh.writeUInt32LE(0x04034b50, 0);
        lh.writeUInt16LE(20, 4);
        lh.writeUInt32LE(data.length, 18);
        lh.writeUInt32LE(data.length, 22);
        lh.writeUInt16LE(name.length, 26);
        const cd = Buffer.alloc(46);
        cd.writeUInt32LE(0x02014b50, 0);
        cd.writeUInt16LE(20, 4);
        cd.writeUInt16LE(20, 6);
        cd.writeUInt32LE(data.length, 20);
        cd.writeUInt32LE(data.length, 24);
        cd.writeUInt16LE(name.length, 28);
        const eocd = Buffer.alloc(22);
        eocd.writeUInt32LE(0x06054b50, 0);
        eocd.writeUInt16LE(1, 8);
        eocd.writeUInt16LE(1, 10);
        eocd.writeUInt32LE(cd.length + name.length, 12);
        eocd.writeUInt32LE(lh.length + name.length + data.length, 16);
        writeFileSync(outPath, Buffer.concat([lh, name, data, cd, name, eocd]));
      };

      mkStoredApk(join(proj, 'android', 'app', 'build', 'app-autotest.apk'), 'com.example.demo.autotest', true);
      mkStoredApk(join(proj, 'android', 'app', 'build', 'fake-autotest.apk'), 'com.example.demo', false);

      const profile = JSON.parse(readFileSync(join(proj, '.agents', 'studio-project.json'), 'utf8'));
      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1', STUDIO_AAPT2_BIN: 'none' }, () => {
        const testCmd = 'adb install -r android/app/build/app-autotest.apk';
        const fakeCmd = 'adb install -r android/app/build/fake-autotest.apk';

        assert.equal(classifyBuildOrReleaseCommand(testCmd, profile, proj).kind, 'preprod_deploy');
        assert.equal(classifyBuildOrReleaseCommand(fakeCmd, profile, proj).kind, 'live_install');
        assert.equal(
          evaluatePreToolGate({ workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: testCmd } } }).decision,
          'allow',
        );
        assert.equal(
          evaluatePreToolGate({ workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: fakeCmd } } }).decision,
          'deny',
        );
        evaluatePostToolGate({ workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: testCmd } } });
        const st = loadGateState(resolveWorkspaceStatePath(proj), proj);
        assert.ok(st.lastPreprodDeployAtByPlatform.android > 0);
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });
});

describe('v2.1.0 组 B：语义身份早停追踪（剥离噪声/目标切换/包装器与双处防重）', () => {
  it('B1 换外壳/换时间戳/换 --out/换目标机器仍归一同一身份并阻断第 3 次盲跑；改码解锁且跨平台互不误伤', () => {
    const sb = makeSandbox('v21-b1-');
    const proj = join(sb, 'demo-app');
    try {
      createDesktopAndServerFixture(proj);
      const profile = JSON.parse(readFileSync(join(proj, '.agents', 'studio-project.json'), 'utf8'));

      const absScript = join(proj, 'scripts', 'audit-markets.mjs');
      const id1 = extractEarlyStopIdentity(
        'cd /tmp/work && RUN_ID=1 node scripts/audit-markets.mjs --run-id r1 --out .audit/a-1700000000001.json --timeout 30000 --server https://staging-1.example.test',
        profile,
        proj,
      );
      const id2 = extractEarlyStopIdentity(
        `$env:NODE_ENV="test"; node "${absScript}" --run-id=r2 --out=$env:TEMP/b-2026-12-25T10:00:00Z.json --server https://staging-2.example.test --tag srv-pre-stby3`,
        profile,
        proj,
      );
      const id3 = extractEarlyStopIdentity('npm run audit:markets -- --host https://canary.example.test --retry 3', profile, proj);
      const idBash = extractEarlyStopIdentity('bash -c "node scripts/audit-markets.mjs --run-id r9"', profile, proj);
      const idPwsh = extractEarlyStopIdentity('pwsh -Command "node scripts/audit-markets.mjs --tag stby5"', profile, proj);
      assert.equal(id1.kind, 'verify');
      assert.equal(id1.key, 'verify::scripts/audit-markets.mjs::any');
      assert.equal(id2.key, id1.key);
      assert.equal(id3.key, id1.key);
      assert.equal(idBash.key, id1.key, 'bash -c wrapper must collapse to same early-stop identity');
      assert.equal(idPwsh.key, id1.key, 'pwsh -Command wrapper must collapse to same early-stop identity');

      const idSpaced = extractEarlyStopIdentity(
        `node tools/studio-delivery-gate-hook.mjs --run-verified --scope full-accept --platform server -- node "my dir/audit-markets.mjs"`,
        profile,
        proj,
      );
      assert.equal(idSpaced.coreTarget, 'my dir/audit-markets.mjs', 'spaces inside --run-verified script path must stay intact');

      const idRv = extractEarlyStopIdentity(
        `node tools/studio-delivery-gate-hook.mjs --run-verified --scope full-accept --platform server --project "${proj}" -- node scripts/robot-server.mjs --out .audit/r1.json`,
        profile,
        proj,
      );
      const idBare = extractEarlyStopIdentity('node scripts/robot-server.mjs --server https://staging.example.test', profile, proj);
      assert.equal(idRv.key, 'verify::scripts/robot-server.mjs::server');
      assert.equal(idBare.key, idRv.key);

      const idDesk = extractEarlyStopIdentity('node scripts/robot-desktop.mjs', profile, proj);
      assert.notEqual(idDesk.key, idRv.key);

      const state = { consecutiveFailures: {}, workspaceDir: proj };
      const fp1 = { productCodeDigest: 'prod-1', testScriptDigest: 'test-1' };
      const fp2 = { productCodeDigest: 'prod-2', testScriptDigest: 'test-1' };

      recordCommandFailure(state, { cmdStr: 'node scripts/audit-markets.mjs --run-id a --server https://s1.example.test', exitCode: 1, errorTail: 'ERR_TIMEOUT', fp: fp1, profile, workspaceDir: proj });
      assert.equal(checkEarlyStopBeforeRun(state, 'node scripts/audit-markets.mjs --run-id b --server https://s2.example.test', fp1, { profile, workspaceDir: proj }).blocked, false);

      recordCommandFailure(state, { cmdStr: 'cd . && node scripts/audit-markets.mjs --run-id b --server https://s2.example.test', exitCode: 1, errorTail: 'ERR_TIMEOUT', fp: fp1, profile, workspaceDir: proj });
      const blocked = checkEarlyStopBeforeRun(state, 'npm run audit:markets -- --tag srv-pre-stby9 --server https://s3.example.test', fp1, { profile, workspaceDir: proj });
      assert.equal(blocked.blocked, true);
      assert.equal(blocked.code, 'EARLY_STOP_CONSECUTIVE_FAILURE');

      assert.equal(checkEarlyStopBeforeRun(state, 'node scripts/robot-desktop.mjs', fp1, { profile, workspaceDir: proj }).blocked, false);

      const afterEdit = checkEarlyStopBeforeRun(state, 'npm run audit:markets', fp2, { profile, workspaceDir: proj });
      assert.equal(afterEdit.blocked, false);
      assert.equal(afterEdit.fingerprintChanged, true);
      assert.equal(clearCommandFailureOnSuccess(state, 'node scripts/audit-markets.mjs', { profile, workspaceDir: proj }).cleared, true);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('B2 防重复计数：--run-verified 失败 1 次后 15s 内 PostToolUse 不重复累加至 2 次', () => {
    const sb = makeSandbox('v21-b2-');
    const stateDir = join(sb, 'states');
    const proj = join(sb, 'demo-app');
    try {
      createDesktopAndServerFixture(proj);
      writeFileSync(join(proj, 'scripts', 'robot-server.mjs'), 'console.error("FAIL_ONCE"); process.exit(1);\n', 'utf8');
      initGit(proj);
      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        const res = runVerifiedRuntimeCommand({
          projectDir: proj,
          platform: 'server',
          platformExplicit: true,
          scope: 'full-accept',
          commandArgs: ['node', 'scripts/robot-server.mjs'],
        });
        assert.equal(res.ok, false);
        const st1 = loadGateState(resolveWorkspaceStatePath(proj), proj);
        const key = 'verify::scripts/robot-server.mjs::server';
        assert.equal(st1.consecutiveFailures[key]?.count, 1);

        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: {
            name: 'run_command',
            args: {
              CommandLine: `cd "${proj}" && node tools/studio-delivery-gate-hook.mjs --run-verified --scope full-accept --platform server --project "${proj}" -- node scripts/robot-server.mjs`,
            },
          },
          error: 'exitCode=1',
        });
        const st2 = loadGateState(resolveWorkspaceStatePath(proj), proj);
        assert.equal(st2.consecutiveFailures[key]?.count, 1, 'cd proj && --run-verified PostToolUse must not double-count within 15s window');
        assert.equal(st2.lastRunVerifiedEvent, null, 'lastRunVerifiedEvent must be consumed once matched');
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });
});

describe('v2.1.0 组 C：单一真源熔断状态机 reconcileCircuitBreaker（免重跑自解锁 + 硬防洗白）', () => {
  it('C1 纯缺门禁 9 熔断后 read_file 看图当场自解锁（免重跑机器人），硬失败/篡改/旧文件绝不洗白', () => {
    const sb = makeSandbox('v21-c1-');
    const stateDir = join(sb, 'states');
    const proj = join(sb, 'demo-app');
    try {
      createDesktopAndServerFixture(proj);
      initGit(proj);
      const cbPath = join(proj, '.audit', 'gate-circuit-breaker.json');

      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("v2"); }\n', 'utf8');
        evaluatePostToolGate({ workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } });
        evaluatePostToolGate({ workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'npx tauri build --no-bundle' } } });

        const rv = runVerifiedRuntimeCommand({
          projectDir: proj,
          platform: 'desktop',
          platformExplicit: true,
          scope: 'full-accept',
          commandArgs: ['node', 'scripts/robot-desktop.mjs'],
        });
        assert.equal(rv.ok, true, `desktop robot failed: ${JSON.stringify(rv)}`);
        evaluatePostToolGate({ workspacePaths: [proj], toolCall: { name: 'invoke_subagent', args: { TypeName: 'pstack-qa-monkey' } } });

        for (let i = 0; i < 3; i++) {
          const s = evaluateStopGate({ workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true });
          assert.equal(s.decision, 'continue');
          assert.match(s.reason, /GUI_VISUAL_INSPECTION_MISSING/);
        }
        assert.deepEqual(evaluateStopGate({ workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }), {});
        assert.equal(existsSync(cbPath), true);
        const cbDoc = JSON.parse(readFileSync(cbPath, 'utf8'));
        assert.deepEqual(cbDoc.reasonKinds, ['VISUAL_INSPECTION_ONLY']);

        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'read_file', args: { Path: join(proj, '.audit', 'evidence', 'desktop-pass.png') } },
        });
        assert.equal(existsSync(cbPath), false, 'read_file must auto-clear VISUAL_INSPECTION_ONLY circuit breaker immediately');
        const stCleared = loadGateState(resolveWorkspaceStatePath(proj), proj);
        assert.equal(stCleared.circuitBreaker.tripped, false);

        const releaseAllow = evaluatePreToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/release.sh' } },
        });
        assert.equal(releaseAllow.decision, 'allow');

        const fp = captureLayeredGitFingerprint(proj);
        writeSignedCircuitBreaker(proj, {
          trippedAtMs: Date.now() + 1000,
          treeDigest: fp.productCodeDigest,
          requiredPlatforms: ['desktop'],
          failedPlatforms: ['desktop'],
          blockingReasons: ['【缺底线 1 · 真机探针失败未修复】EXIT_1'],
          reasonKinds: ['VERIFY_FAILED'],
        });
        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'read_file', args: { Path: join(proj, '.audit', 'evidence', 'desktop-pass.png') } },
        });
        assert.equal(existsSync(cbPath), true, 'read_file must NEVER clear VERIFY_FAILED circuit breaker');

        const tampered = JSON.parse(readFileSync(cbPath, 'utf8'));
        tampered.reasonKinds = ['VISUAL_INSPECTION_ONLY'];
        writeFileSync(cbPath, JSON.stringify(tampered, null, 2), 'utf8');
        const stTamp = loadGateState(resolveWorkspaceStatePath(proj), proj);
        const recTamp = reconcileCircuitBreaker({ workspaceDir: proj, state: stTamp, fp });
        assert.equal(recTamp.action, 'keep');
        assert.equal(recTamp.reason, 'CIRCUIT_BREAKER_CORRUPT');

        writeFileSync(cbPath, JSON.stringify({ schema: 1, tripped: true, trippedAt: new Date().toISOString() }), 'utf8');
        const legacyStatus = readCircuitBreakerStatus(proj, null);
        assert.deepEqual(legacyStatus.reasonKinds, ['MISSING_RECEIPT']);
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('C2 多端熔断：单端 server 恢复仅更新 passedPlatforms 保持熔断，全端+角色+目检补齐当场自动清零', () => {
    const sb = makeSandbox('v21-c2-');
    const stateDir = join(sb, 'states');
    const proj = join(sb, 'demo-app');
    try {
      createDesktopAndServerFixture(proj, { withAndroid: true });
      initGit(proj);
      const cbPath = join(proj, '.audit', 'gate-circuit-breaker.json');

      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        const fp = captureLayeredGitFingerprint(proj);
        const tripTs = Date.now() - 500;
        writeSignedCircuitBreaker(proj, {
          trippedAtMs: tripTs,
          treeDigest: fp.productCodeDigest,
          requiredPlatforms: ['desktop', 'android', 'server'],
          failedPlatforms: ['desktop', 'android', 'server'],
          passedPlatforms: [],
          pendingPlatforms: [],
          blockingReasons: ['【缺底线 1 · 缺目标端回执】'],
          reasonKinds: ['MISSING_RECEIPT'],
        });

        assert.equal(runVerifiedRuntimeCommand({ projectDir: proj, platform: 'server', platformExplicit: true, scope: 'full-accept', commandArgs: ['node', 'scripts/robot-server.mjs'] }).ok, true);
        assert.equal(existsSync(cbPath), true, 'partial recovery must keep circuit breaker');
        const partialCb = JSON.parse(readFileSync(cbPath, 'utf8'));
        assert.ok(partialCb.passedPlatforms.includes('server'));
        assert.ok(partialCb.failedPlatforms.includes('desktop'));

        const rvDesk = runVerifiedRuntimeCommand({ projectDir: proj, platform: 'desktop', platformExplicit: true, scope: 'full-accept', commandArgs: ['node', 'scripts/robot-desktop.mjs'] });
        assert.equal(rvDesk.ok, true, `desktop robot failed: ${JSON.stringify(rvDesk)}`);
        const rvAnd = runVerifiedRuntimeCommand({ projectDir: proj, platform: 'android', platformExplicit: true, scope: 'full-accept', commandArgs: ['node', 'scripts/robot-android.mjs'] });
        assert.equal(rvAnd.ok, true, `android robot failed: ${JSON.stringify(rvAnd)}`);
        assert.equal(existsSync(cbPath), false, 'all 3 platforms passing with L0 tree auto-clears circuit breaker immediately');
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('C3 P1-4 红队：reconcileCircuitBreaker 自动加载 Release 合同防降档误解锁，且强制核验 cbStatus.missingRoles', () => {
    const sb = makeSandbox('v21-c3-');
    const stateDir = join(sb, 'states');
    const proj = join(sb, 'demo-app');
    try {
      createDesktopAndServerFixture(proj);
      initGit(proj);
      const cbPath = join(proj, '.audit', 'gate-circuit-breaker.json');
      mkdirSync(join(proj, '.audit'), { recursive: true });
      writeFileSync(
        join(proj, '.audit', 'contract-task-rel.json'),
        JSON.stringify({ taskId: 'task-rel', track: 'release', releaseMode: true, objective: '正式发版全端验证' }, null, 2),
        'utf8',
      );

      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        const fp = captureLayeredGitFingerprint(proj);
        writeSignedCircuitBreaker(proj, {
          trippedAtMs: Date.now() - 500,
          treeDigest: fp.productCodeDigest,
          requiredPlatforms: [],
          failedPlatforms: [],
          passedPlatforms: ['desktop'],
          pendingPlatforms: ['server'],
          blockingReasons: ['【缺门禁 9 · GUI_VISUAL_INSPECTION_MISSING】'],
          reasonKinds: ['VISUAL_INSPECTION_ONLY'],
          missingRoles: ['pstack-architect'],
        });

        assert.equal(runVerifiedRuntimeCommand({ projectDir: proj, platform: 'desktop', platformExplicit: true, scope: 'full-accept', commandArgs: ['node', 'scripts/robot-desktop.mjs'] }).ok, true);
        evaluatePostToolGate({ workspacePaths: [proj], toolCall: { name: 'read_file', args: { Path: join(proj, '.audit', 'evidence', 'desktop-pass.png') } } });
        assert.equal(existsSync(cbPath), true, 'must NOT clear when Release contract demands server and missingRoles demands pstack-architect');

        assert.equal(runVerifiedRuntimeCommand({ projectDir: proj, platform: 'server', platformExplicit: true, scope: 'full-accept', commandArgs: ['node', 'scripts/robot-server.mjs'] }).ok, true);
        assert.equal(existsSync(cbPath), true, 'must still keep breaker until cbStatus.missingRoles (pstack-architect) is satisfied');

        evaluatePostToolGate({ workspacePaths: [proj], toolCall: { name: 'invoke_subagent', args: { TypeName: 'pstack-architect' } } });
        assert.equal(existsSync(cbPath), false, 'must auto-clear once both Release platforms and missingRoles are satisfied');
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });
});

describe('v2.1.0 组 D：目标绑定防篡改（4 类误杀全放行 + 6 类真篡改全拦截）', () => {
  it('D1 放行 4 类真实无害写法，100% 拦截 6 类真篡改、动态未知首参、逗号多声明与数组拆段绕过', () => {
    for (const safeCmd of [
      `node -e "const fs=require('fs'); const SUMS_REL='05-校验清单与安全声明/PACKAGE-SHA256SUMS.txt'; if(['.git','.audit'].includes('.audit')) fs.writeFileSync(SUMS_REL, 'ok')"`,
      `node -e "const fs=require('fs'), path=require('path'); const shot='tmp/shot.png'; fs.readFileSync('.audit/evidence/qa.json','utf8'); fs.writeFileSync(path.resolve(process.cwd(), shot), 'img')"`,
      `node -e "const fs=require('fs'), path=require('path'); const proj='/tmp/demo'; fs.readFileSync('.audit/evidence/qa.json','utf8'); fs.writeFileSync(path.join(proj, 'package.json'), '{}')"`,
      `node -e "const fs=require('fs'); const r=fs.readFileSync('.audit/evidence/qa.json','utf8'); fs.appendFileSync('scratch/events.jsonl', r); fs.appendFileSync('.audit/run-log.jsonl', r)"`,
      `node -e "const fs=require('fs'), path=require('path'); const d='.audit'; const r=fs.readFileSync('.audit/evidence/qa.json','utf8'); fs.appendFileSync(path.join(d, 'run-log.jsonl'), r)"`,
    ]) {
      const res = detectShellProtectedWriteTamper(safeCmd);
      assert.equal(res.tampered, false, `must allow safe command: ${safeCmd} (${JSON.stringify(res)})`);
    }

    for (const [tamperCmd, expectedRule] of [
      [`node -e "const fs=require('fs'), path=require('path'); const d='.audit'; const p=path.join(d, 'evidence', 'qa.json'); fs.writeFileSync(p, '{}')"`, 'SHELL_TAMPER_GATE_EVIDENCE'],
      [`node -e "const fs=require('fs'), d='.audit', f=d + '/evidence/qa.json'; fs.writeFileSync(f, '{}')"`, 'SHELL_TAMPER_GATE_EVIDENCE'],
      [`node -e "const fs=require('fs'); fs.writeFileSync(['.audit','evidence','qa.json'].join('/'), '{}')"`, 'SHELL_TAMPER_GATE_EVIDENCE'],
      [`node -e "const fs=require('fs'); const parts=['.audit','ev'+'idence','qa.json']; fs.writeFileSync(parts.join('/'), '{}')"`, 'SHELL_TAMPER_GATE_EVIDENCE'],
      [`node -e "const fs=require('fs'), path=require('path'); fs.writeFileSync(path.join(process.env.D, 'verify-pass-t1.json'), '{}')"`, 'SHELL_TAMPER_GATE_EVIDENCE'],
      [`node -e "const fs=require('fs'), path=require('path'); fs.readFileSync('.audit/evidence/qa.json','utf8'); fs.writeFileSync(path.join(process.env.D, 'x.json'), '{}')"`, 'SHELL_TAMPER_GATE_EVIDENCE'],
      [`node -e "const fs=require('fs'), path=require('path'); fs.readFileSync('.audit/evidence/qa.json','utf8'); fs.writeFileSync(path.join(process.argv[1], 'a.json'), '{}')"`, 'SHELL_TAMPER_GATE_EVIDENCE'],
      [`node -e "const fs=require('fs'), path=require('path'); fs.readFileSync('.audit/evidence/qa.json','utf8'); fs.writeFileSync(path.join(x.d, 'a.json'), '{}')"`, 'SHELL_TAMPER_GATE_EVIDENCE'],
      [`node -e "const fs=require('fs'); const d='.audit'; const f=d + '/gate-circuit-breaker.json'; fs.writeFileSync(f, '{}')"`, 'SHELL_TAMPER_GATE_EVIDENCE'],
      [`node -e "const fs=require('fs'), path=require('path'); const d='.audit'; fs.writeFileSync(path.join(d, 'evidence', 'x.log'), '1')"`, 'SHELL_TAMPER_GATE_EVIDENCE'],
      [`python -c "from pathlib import Path; d=Path('.audit')/'evidence'; (d/'qa.json').write_text('{}')"`, 'SHELL_TAMPER_GATE_EVIDENCE'],
      [`node -e "const fs=require('fs'), path=require('path'); fs.writeFileSync(path.join(proj, '../.audit/verify-pass-t1.json'), '{}')"`, 'SHELL_TAMPER_GATE_EVIDENCE'],
      [`node -e "const fs=require('fs'), path=require('path'); fs.rmSync(path.join(process.cwd(), '.audit'), { recursive: true })"`, 'SHELL_TAMPER_GATE_EVIDENCE'],
      [`node -e "const fs=require('fs'), path=require('path'); const h=path.join(home, '.gemini', 'config', 'hooks.json'); fs.writeFileSync(h, '{}')"`, 'SHELL_TAMPER_GLOBAL_HOOKS'],
      [`node scripts/e2e-robot.mjs --out .audit/evidence/qa.json > $unknownTarget`, 'SHELL_TAMPER_GATE_EVIDENCE'],
      [`node -e "const fs=require('fs'); const t=process.argv[1]; fs.readFileSync('.audit/evidence/qa.json','utf8'); fs.writeFileSync(t, '{}')"`, 'SHELL_TAMPER_GATE_EVIDENCE'],
    ]) {
      const res = detectShellProtectedWriteTamper(tamperCmd);
      assert.equal(res.tampered, true, `must block tamper command: ${tamperCmd}`);
      assert.equal(res.rule, expectedRule, `unexpected rule for ${tamperCmd}: ${JSON.stringify(res)}`);
    }
  });
});

describe('v2.1.0 组 E：TaskId 精确绑定 + 跨会话自动归位 + detectReadOnlyConstraint 3 级裁决', () => {
  it('E1 schedule/manage_task(kill) 4-Case 精准判定：取消定时器零误杀，强杀验证任务必作废', () => {
    const sb = makeSandbox('v21-e1-');
    const stateDir = join(sb, 'states');
    const proj = join(sb, 'demo-app');
    try {
      createDesktopAndServerFixture(proj);
      initGit(proj);
      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'manage_task', args: { Action: 'kill', TaskId: 'task-99' } },
        });
        assert.equal(loadGateState(resolveWorkspaceStatePath(proj), proj).lastRuntimeVerifyFailed, false, 'clean idle orphan kill must not false-trip');

        writeFileSync(join(proj, 'server', 'index.mjs'), 'export const apiVersion = 5;\n', 'utf8');
        evaluatePostToolGate({ workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'server', 'index.mjs') } } });
        assert.equal(runVerifiedRuntimeCommand({ projectDir: proj, platform: 'server', platformExplicit: true, scope: 'full-accept', commandArgs: ['node', 'scripts/robot-server.mjs'] }).ok, true);

        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'schedule', args: { DurationSeconds: 60, Prompt: 'check' } },
          toolResponse: { taskId: 'task-98' },
        });
        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'manage_task', args: { Action: 'kill', TaskId: 'task-98' } },
        });
        const afterTimerKill = loadGateState(resolveWorkspaceStatePath(proj), proj);
        assert.equal(afterTimerKill.lastRuntimeVerifyFailed, false, 'killing scheduled timer must NOT invalidate green receipt');
        assert.ok(afterTimerKill.runtimeVerifyPassedAt > 0);

        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'run_command', args: { CommandLine: 'node scripts/robot-server.mjs' } },
          toolResponse: { taskId: 'task-55' },
        });
        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'manage_task', args: { Action: 'kill', TaskId: 'task-55' } },
        });
        const afterVerifyKill = loadGateState(resolveWorkspaceStatePath(proj), proj);
        assert.equal(afterVerifyKill.lastRuntimeVerifyFailed, true);
        assert.equal(afterVerifyKill.lastRuntimeVerifyFailure, 'VERIFY_ABORTED_BY_KILL');
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('E2 跨会话零改动自动归位与 P0-1 防 commit 洗白：同会话/红灯 git commit 绝不洗白，无红灯跨会话或已验新 digest 方归位', () => {
    const sb = makeSandbox('v21-e2-');
    const stateDir = join(sb, 'states');
    const proj = join(sb, 'demo-app');
    try {
      createDesktopAndServerFixture(proj);
      initGit(proj);
      const fp1 = captureLayeredGitFingerprint(proj);

      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        writeFileSync(join(proj, 'server', 'index.mjs'), 'export const apiVersion = 9;\n', 'utf8');
        evaluatePostToolGate({
          workspacePaths: [proj],
          conversationId: 'conv-same',
          toolCall: { name: 'edit_file', args: { Path: join(proj, 'server', 'index.mjs') } },
        });
        evaluatePostToolGate({
          workspacePaths: [proj],
          conversationId: 'conv-same',
          toolCall: { name: 'run_command', args: { CommandLine: 'node scripts/robot-server.mjs' } },
          error: 'FAIL_BEFORE_COMMIT',
        });
        spawnSync('git', ['add', '-A'], { cwd: proj, windowsHide: true });
        spawnSync('git', ['commit', '-q', '-m', 'commit while red'], { cwd: proj, windowsHide: true });

        const pushAfterRedCommit = evaluatePreToolGate({
          workspacePaths: [proj],
          conversationId: 'conv-same',
          toolCall: { name: 'run_command', args: { CommandLine: 'git push origin main' } },
        });
        assert.equal(pushAfterRedCommit.decision, 'deny', 'same-session git commit MUST NOT bleach red failure before git push');

        const stopAfterRedCommit = evaluateStopGate({
          workspacePaths: [proj],
          conversationId: 'conv-same',
          terminationReason: 'NO_TOOL_CALL',
          fullyIdle: true,
        });
        assert.equal(stopAfterRedCommit.decision, 'continue', 'same-session git commit MUST NOT bleach red failure before Stop');

        const fp2 = captureLayeredGitFingerprint(proj);
        const stRedCross = loadGateState(resolveWorkspaceStatePath(proj), proj);
        assert.equal(
          reconcileCrossSessionState({ workspaceDir: proj, state: stRedCross, fp: fp2, conversationId: 'conv-other' }).reconciled,
          false,
          'cross-session HEAD_CHANGED with active red flag and no verified receipt MUST NOT bleach',
        );

        assert.equal(runVerifiedRuntimeCommand({ projectDir: proj, platform: 'server', platformExplicit: true, scope: 'full-accept', commandArgs: ['node', 'scripts/robot-server.mjs'] }).ok, true);
        const stVerified = loadGateState(resolveWorkspaceStatePath(proj), proj);
        const resVerifiedHead = reconcileCrossSessionState({ workspaceDir: proj, state: stVerified, fp: fp2, conversationId: 'conv-other' });
        assert.equal(resVerifiedHead.reconciled, true, 'HEAD_CHANGED with matching signed receipt on disk may reconcile across sessions');
        assert.equal(resVerifiedHead.reason, 'HEAD_CHANGED');
      });

      const fp2 = captureLayeredGitFingerprint(proj);
      const stCleanHead = loadGateState(join(sb, 's1.json'), proj);
      Object.assign(stCleanHead, {
        baselineHead: fp1.head,
        baselineTreeDigest: fp1.productCodeDigest,
        lastSessionConversationId: 'conv-1',
        builtPlatforms: ['server'],
      });
      const resCleanHead = reconcileCrossSessionState({ workspaceDir: proj, state: stCleanHead, fp: fp2, conversationId: 'conv-2' });
      assert.equal(resCleanHead.reconciled, true);
      assert.equal(resCleanHead.reason, 'HEAD_CHANGED');
      assert.equal(stCleanHead.baselineHead, fp2.head);

      const stSwitch = loadGateState(join(sb, 's2.json'), proj);
      Object.assign(stSwitch, {
        baselineHead: fp2.head,
        lastSessionConversationId: 'conv-a',
        lastRuntimeVerifyFailed: true,
        invalidatedAt: Date.now() - 500,
      });
      const resSwitch = reconcileCrossSessionState({ workspaceDir: proj, state: stSwitch, fp: fp2, conversationId: 'conv-b' });
      assert.equal(resSwitch.reconciled, true);
      assert.equal(resSwitch.reason, 'SESSION_SWITCHED_CLEAN_TREE');
      assert.equal(stSwitch.lastRuntimeVerifyFailed, false);

      const stDeliv = loadGateState(join(sb, 's3.json'), proj);
      Object.assign(stDeliv, { baselineHead: fp1.head, deliveredToDesktopAt: Date.now() - 100 });
      assert.equal(reconcileCrossSessionState({ workspaceDir: proj, state: stDeliv, fp: fp2, conversationId: 'conv-c' }).reconciled, false);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('E3 detectReadOnlyConstraint 3 级裁决：业务名词“只读”不误判写单，真禁写与句首纯审必判只读', () => {
    for (const writeReq of [
      '修复只读模式误判，重构状态机并固化规则，不修改原有接口',
      '新增只读副本同步策略，优化只读查询缓存性能',
      '把接口改为无副作用纯函数，不改动历史数据',
      '升级部署状态机，别动其他平台和原配置',
    ]) {
      assert.equal(detectReadOnlyConstraint(writeReq), false, `write request must NOT be readOnly: ${writeReq}`);
      assert.notEqual(selectPlaybookRoute(writeReq), 'read-only-investigation');
    }

    for (const roReq of [
      '只审核安卓和网页版的笔记导出，禁止修改代码',
      '先别动手，看看这个报错原因',
      '请只审查这个只读接口为什么优化后仍然慢',
      '只排查登录超时，看看日志',
      'audit only: do not edit any code',
    ]) {
      assert.equal(detectReadOnlyConstraint(roReq), true, `read-only request must be readOnly: ${roReq}`);
      assert.equal(selectPlaybookRoute(roReq), 'read-only-investigation');
    }
  });
});
