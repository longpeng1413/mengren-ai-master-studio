import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';
import { deflateSync } from 'node:zlib';
import {
  auditQaReport,
  formatLessonsForSessionStart,
  readRecentLessons,
  recordAutoLessonOnRecovery,
} from '../skills/pstack-mode/scripts/studio-engine.mjs';
import {
  captureLayeredGitFingerprint,
  classifyFileLayer,
} from '../skills/pstack-mode/core/fingerprint.mjs';
import {
  checkEarlyStopBeforeRun,
  classifyChangeTier,
  clearCommandFailureOnSuccess,
  evaluateStructuredBlockerPassThrough,
  loadGateState,
  recordCommandFailure,
  resolveDeliveryTrack,
  saveGateState,
  sweepOrphanProcesses,
  updateSessionHealthAndMaybeWriteHandoff,
  writeStructuredBlockerReport,
} from '../skills/pstack-mode/core/blocker-circuit.mjs';
import {
  inspectValidRuntimeProofOnDisk,
  writeVerifiedRuntimeReceipt,
} from '../skills/pstack-mode/core/receipt.mjs';
import {
  evaluatePostToolGate,
  evaluatePreToolGate,
  evaluateStopGate,
  resolveWorkspaceStatePath,
  runVerifiedRuntimeCommand,
} from '../skills/pstack-mode/hooks/gate-entry.mjs';
import {
  captureAndVerifyGuiEvidence,
  verifyGuiSnapshotSync,
} from '../skills/pstack-mode/probes/gui-evidence.mjs';

const PLUGIN_ROOT = resolve(import.meta.dirname, '..');
const ENGINE_CLI = join(PLUGIN_ROOT, 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs');
const BUILTIN_PROBE_CLI = join(PLUGIN_ROOT, 'skills', 'pstack-mode', 'probes', 'gui-evidence.mjs');
const KIT_ROOT = resolve(PLUGIN_ROOT, '..', '..');
const REPO_STUDIO_PROBES = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-probes.mjs');
const REPO_SESSION_HOOK = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-session-start-hook.mjs');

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

function runNodeCli(scriptPath, args, extraEnv = {}) {
  const env = { ...process.env, STUDIO_HOOK_DISABLE_LOG: '1', ...extraEnv };
  delete env.NODE_TEST_CONTEXT;
  const r = spawnSync(process.execPath, [scriptPath, ...args], {
    env,
    encoding: 'utf8',
    windowsHide: true,
    timeout: 30000,
  });
  let json = null;
  const raw = (r.stdout || '').trim() || (r.stderr || '').trim();
  try {
    json = JSON.parse(raw);
  } catch {}
  return { status: r.status, stdout: r.stdout || '', stderr: r.stderr || '', json };
}

function buildPngBuffer(w = 240, h = 240, solidRgb = null) {
  const crc32 = (buf) => {
    let c = 0xffffffff;
    for (let i = 0; i < buf.length; i++) {
      c ^= buf[i];
      for (let j = 0; j < 8; j++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
    }
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type, data) => {
    const t = Buffer.from(type, 'ascii');
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const body = Buffer.concat([t, data]);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(body), 0);
    return Buffer.concat([len, body, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  const raw = Buffer.alloc((w * 3 + 1) * h);
  for (let y = 0; y < h; y++) {
    const row = y * (w * 3 + 1);
    raw[row] = 0;
    for (let x = 0; x < w; x++) {
      const p = row + 1 + x * 3;
      if (solidRgb) {
        raw[p] = solidRgb[0];
        raw[p + 1] = solidRgb[1];
        raw[p + 2] = solidRgb[2];
      } else {
        const bx = (x >> 4) & 3;
        const by = (y >> 4) & 3;
        raw[p] = ((bx * 60 + x) ^ (y * 3)) & 255;
        raw[p + 1] = ((by * 60 + y) ^ (x * 5)) & 255;
        raw[p + 2] = (((bx + by) * 40 + x + y) ^ 0x5a) & 255;
      }
    }
  }
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    sig,
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw, { level: 1 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

const RICH_PNG_BUF = buildPngBuffer(240, 240);
const RICH_PNG_B64 = RICH_PNG_BUF.toString('base64');
const BLACK_PNG_BUF = buildPngBuffer(240, 240, [0, 0, 0]);
const WHITE_PNG_BUF = buildPngBuffer(240, 240, [255, 255, 255]);

function createMultiPlatformFixture(proj, name = 'demo-multi-suite') {
  mkdirSync(join(proj, 'src-tauri', 'src'), { recursive: true });
  mkdirSync(join(proj, 'android'), { recursive: true });
  mkdirSync(join(proj, 'server'), { recursive: true });
  mkdirSync(join(proj, 'src'), { recursive: true });
  mkdirSync(join(proj, 'tests'), { recursive: true });
  mkdirSync(join(proj, 'docs'), { recursive: true });
  mkdirSync(join(proj, 'scripts'), { recursive: true });
  mkdirSync(join(proj, '.agents', 'skills', `verify-${name}`), { recursive: true });

  writeFileSync(join(proj, 'README.md'), `# ${name}\n`, 'utf8');
  writeFileSync(join(proj, 'docs', 'guide.md'), '# Guide\n', 'utf8');
  writeFileSync(join(proj, 'src-tauri', 'tauri.conf.json'), `{"productName":"${name}"}\n`, 'utf8');
  writeFileSync(join(proj, 'src-tauri', 'src', 'main.rs'), 'fn main() { println!("v1"); }\n', 'utf8');
  writeFileSync(join(proj, 'android', 'AndroidManifest.xml'), '<manifest/>\n', 'utf8');
  writeFileSync(join(proj, 'android', 'MainActivity.kt'), 'class MainActivity {}\n', 'utf8');
  writeFileSync(join(proj, 'server', 'index.js'), 'export const apiVersion = 1;\n', 'utf8');
  writeFileSync(join(proj, 'src', 'shared-math.js'), 'export const add = (a, b) => a + b;\n', 'utf8');
  writeFileSync(join(proj, 'tests', 'desktop-ui.test.mjs'), 'export const ok = true;\n', 'utf8');
  writeFileSync(join(proj, 'scripts', 'robot-desktop.mjs'), makeGuiRobotSource('desktop', '.audit/evidence/qa-desktop.json'), 'utf8');
  writeFileSync(join(proj, 'scripts', 'robot-android.mjs'), makeGuiRobotSource('android', '.audit/evidence/qa-android.json'), 'utf8');
  writeFileSync(join(proj, 'scripts', 'robot-server.mjs'), makeServerRobotSource('.audit/evidence/qa-server.json'), 'utf8');
  writeFileSync(
    join(proj, 'package.json'),
    JSON.stringify(
      {
        name,
        type: 'module',
        scripts: {
          test: 'node -e "process.exit(0)"',
          'robot:desktop': 'node scripts/robot-desktop.mjs',
          'robot:android': 'node scripts/robot-android.mjs',
          'robot:server': 'node scripts/robot-server.mjs',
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
        schema: 1,
        projectName: name,
        studioVersion: 'v2.0.0',
        techStack: ['Tauri 2 (Rust + WebView2)', 'Android (Kotlin / Gradle)', 'Node.js'],
        platforms: ['Desktop', 'Android', 'Server'],
        commands: {
          test: ['npm test'],
          robot: {
            desktop: ['npm run robot:desktop'],
            android: ['npm run robot:android'],
            server: ['npm run robot:server'],
          },
          fullAcceptByPlatform: {
            desktop: ['npm run robot:desktop'],
            android: ['npm run robot:android'],
            server: ['npm run robot:server'],
          },
        },
        verifySkill: { name: `verify-${name}`, skillMdRel: `.agents/skills/verify-${name}/SKILL.md` },
      },
      null,
      2,
    ) + '\n',
    'utf8',
  );
  writeFileSync(join(proj, '.agents', 'skills', `verify-${name}`, 'SKILL.md'), `---\nname: verify-${name}\n---\n`, 'utf8');
}

function makeGuiRobotSource(platform, reportRel, extraCode = '') {
  const isAndroid = platform === 'android';
  return `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const outRel = ${JSON.stringify(reportRel)};
const shotRel = outRel.replace(/\\.json$/i, '.png');
const outAbs = resolve(process.cwd(), outRel);
mkdirSync(dirname(outAbs), { recursive: true });
writeFileSync(resolve(process.cwd(), shotRel), Buffer.from(${JSON.stringify(RICH_PNG_B64)}, 'base64'));
${extraCode}
const report = {
  schema: 1,
  ok: true,
  status: 'PASS',
  verdict: 'PASS',
  platform: ${JSON.stringify(platform)},
  exitCode: 0,
  passed: 2,
  failed: 0,
  durationMs: 180,
  telemetry: { totalBackendReqs: 6, resolvedCount: 6, unresolvedCount: 0 },
  runtimeEvidence: {
    processLaunched: true,
    windowVisible: true,
    windowRendered: true,
    ${isAndroid ? "adbDevice: 'emulator-5554', realDeviceVerified: true," : ''}
  },
  ${isAndroid ? "deviceId: 'emulator-5554', adbSerial: 'emulator-5554'," : ''}
  screenshots: [shotRel],
  contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['界面渲染正常', '核心数据已就绪'] },
  cases: [
    { name: 'launch', status: 'PASS', ok: true, durationMs: 90, screenshot: shotRel, renderedText: '界面渲染正常' },
    { name: 'interact', status: 'PASS', ok: true, durationMs: 90, renderedText: '核心数据已就绪' },
  ],
  metrics: { worstTop3Ms: [90, 90] },
  anomalies: [],
};
writeFileSync(outAbs, JSON.stringify(report, null, 2) + '\\n', 'utf8');
console.log('STUDIO_QA_REPORT=' + outRel);
`;
}

function makeServerRobotSource(reportRel) {
  return `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const outRel = ${JSON.stringify(reportRel)};
const outAbs = resolve(process.cwd(), outRel);
mkdirSync(dirname(outAbs), { recursive: true });
const report = {
  schema: 1,
  ok: true,
  status: 'PASS',
  verdict: 'PASS',
  platform: 'server',
  exitCode: 0,
  passed: 2,
  failed: 0,
  durationMs: 95,
  telemetry: { totalBackendReqs: 8, resolvedCount: 8, unresolvedCount: 0 },
  runtimeEvidence: { processLaunched: true, serviceHealthy: true },
  cases: [
    { name: 'healthz', status: 'PASS', ok: true, durationMs: 45 },
    { name: 'api-contract', status: 'PASS', ok: true, durationMs: 50 },
  ],
  metrics: { worstTop3Ms: [50, 45] },
  anomalies: [],
};
writeFileSync(outAbs, JSON.stringify(report, null, 2) + '\\n', 'utf8');
console.log('STUDIO_QA_REPORT=' + outRel);
`;
}

function encodeWsServerTextFrame(str) {
  const payload = Buffer.from(str, 'utf8');
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x81, len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

async function startMockCdpServer({ pngBase64 = RICH_PNG_B64, texts = ['实时行情界面', '状态正常'] } = {}) {
  const sockets = new Set();
  const server = createServer((req, res) => {
    if (req.url === '/json' || req.url === '/json/list') {
      const addr = server.address();
      const body = JSON.stringify([
        {
          id: 'page-1',
          type: 'page',
          title: 'Demo CDP Window',
          url: 'http://127.0.0.1/app',
          webSocketDebuggerUrl: `ws://127.0.0.1:${addr.port}/devtools/page/1`,
        },
      ]);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(body);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  server.on('upgrade', (req, socket) => {
    sockets.add(socket);
    socket.on('error', () => sockets.delete(socket));
    socket.on('close', () => sockets.delete(socket));
    const key = String(req.headers['sec-websocket-key'] || '');
    const accept = createHash('sha1')
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');
    socket.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept}`,
        '',
        '',
      ].join('\r\n'),
    );

    let buf = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0f;
        const masked = (buf[1] & 0x80) !== 0;
        let len = buf[1] & 0x7f;
        let offset = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          offset = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = Number(buf.readBigUInt64BE(2));
          offset = 10;
        }
        const maskLen = masked ? 4 : 0;
        if (buf.length < offset + maskLen + len) return;
        let payload = buf.subarray(offset + maskLen, offset + maskLen + len);
        if (masked) {
          const mask = buf.subarray(offset, offset + 4);
          const out = Buffer.alloc(len);
          for (let i = 0; i < len; i++) out[i] = payload[i] ^ mask[i & 3];
          payload = out;
        }
        buf = buf.subarray(offset + maskLen + len);
        if (opcode === 0x8) {
          socket.end();
          return;
        }
        if (opcode !== 0x1) continue;
        let msg = null;
        try {
          msg = JSON.parse(payload.toString('utf8'));
        } catch {
          continue;
        }
        if (!msg || typeof msg.id !== 'number') continue;
        let result = {};
        if (msg.method === 'Page.captureScreenshot') {
          result = { data: pngBase64 };
        } else if (msg.method === 'Runtime.evaluate') {
          result = {
            result: {
              type: 'object',
              value: {
                title: 'Demo CDP Window',
                url: 'http://127.0.0.1/app',
                viewportWidth: 1280,
                viewportHeight: 800,
                texts,
              },
            },
          };
        }
        socket.write(encodeWsServerTextFrame(JSON.stringify({ id: msg.id, result })));
      }
    });
  });

  await new Promise((res) => server.listen(0, '127.0.0.1', res));
  const addr = server.address();
  return {
    cdpUrl: `http://127.0.0.1:${addr.port}`,
    close: async () => {
      for (const s of sockets) s.destroy();
      await new Promise((res) => server.close(res));
    },
  };
}

describe('v2.0 板块 1：三层指纹精确隔离（产品源码 / 测试脚本 / 文档）', () => {
  it('1.1 改文档 0 影响：README 与 docs 改动仅漂移 docsDigest，不漂移产品与测试指纹', () => {
    const sb = makeSandbox('v2-fp-doc-');
    try {
      const proj = join(sb, 'proj');
      createMultiPlatformFixture(proj, 'demo-fp-doc');
      initGit(proj);
      const base = captureLayeredGitFingerprint(proj);
      assert.equal(classifyFileLayer('README.md').layer, 'docs');
      assert.equal(classifyFileLayer('docs/guide.md').layer, 'docs');

      writeFileSync(join(proj, 'README.md'), '# updated readme\n', 'utf8');
      writeFileSync(join(proj, 'docs', 'guide.md'), '# updated guide\n', 'utf8');
      const next = captureLayeredGitFingerprint(proj);

      assert.equal(next.productCodeDigest, base.productCodeDigest);
      assert.equal(next.testScriptDigest, base.testScriptDigest);
      assert.notEqual(next.docsDigest, base.docsDigest);
      assert.deepEqual(next.codeChangedFiles, []);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('1.2 改测试脚本不漂移 productCodeDigest 与他端已签发回执', () => {
    const sb = makeSandbox('v2-fp-test-');
    const stateDir = join(sb, 'states');
    try {
      const proj = join(sb, 'proj');
      createMultiPlatformFixture(proj, 'demo-fp-test');
      initGit(proj);
      const base = captureLayeredGitFingerprint(proj);

      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        const srv = runVerifiedRuntimeCommand({
          projectDir: proj,
          scope: 'full-accept',
          platform: 'server',
          platformExplicit: true,
          commandArgs: ['node', 'scripts/robot-server.mjs'],
        });
        assert.equal(srv.ok, true, srv.reason || '');

        writeFileSync(join(proj, 'tests', 'desktop-ui.test.mjs'), 'export const ok = 2;\n', 'utf8');
        const next = captureLayeredGitFingerprint(proj);
        assert.equal(next.productCodeDigest, base.productCodeDigest);
        assert.notEqual(next.testScriptDigest, base.testScriptDigest);
        assert.equal(next.testDigestByPlatform.server, base.testDigestByPlatform.server);
        assert.notEqual(next.testDigestByPlatform.desktop, base.testDigestByPlatform.desktop);

        const proof = inspectValidRuntimeProofOnDisk(proj, { platform: 'full-accept-server', fp: next });
        assert.equal(proof.ok, true, proof.reason || '');
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('1.3 改单端产品源码仅漂移本端 productDigestByPlatform，他端零漂移', () => {
    const sb = makeSandbox('v2-fp-plat-');
    try {
      const proj = join(sb, 'proj');
      createMultiPlatformFixture(proj, 'demo-fp-plat');
      initGit(proj);
      const base = captureLayeredGitFingerprint(proj);

      writeFileSync(join(proj, 'src-tauri', 'src', 'main.rs'), 'fn main() { println!("v2"); }\n', 'utf8');
      const afterDesk = captureLayeredGitFingerprint(proj);
      assert.notEqual(afterDesk.productDigestByPlatform.desktop, base.productDigestByPlatform.desktop);
      assert.equal(afterDesk.productDigestByPlatform.android, base.productDigestByPlatform.android);
      assert.equal(afterDesk.productDigestByPlatform.server, base.productDigestByPlatform.server);

      writeFileSync(join(proj, 'server', 'index.js'), 'export const apiVersion = 2;\n', 'utf8');
      const afterSrv = captureLayeredGitFingerprint(proj);
      assert.notEqual(afterSrv.productDigestByPlatform.server, base.productDigestByPlatform.server);
      assert.equal(afterSrv.productDigestByPlatform.android, base.productDigestByPlatform.android);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('1.4 改 sharedCore 公用源码联动漂移全部平台指纹', () => {
    const sb = makeSandbox('v2-fp-shared-');
    try {
      const proj = join(sb, 'proj');
      createMultiPlatformFixture(proj, 'demo-fp-shared');
      initGit(proj);
      const base = captureLayeredGitFingerprint(proj);

      writeFileSync(join(proj, 'src', 'shared-math.js'), 'export const add = (a, b) => a + b + 1;\n', 'utf8');
      const afterShared = captureLayeredGitFingerprint(proj);
      for (const p of ['desktop', 'android', 'web', 'server']) {
        assert.notEqual(afterShared.productDigestByPlatform[p], base.productDigestByPlatform[p], `sharedCore must drift ${p}`);
      }
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('1.5 非 git 目录回退文件系统三层指纹且同样隔离文档与产品码', () => {
    const sb = makeSandbox('v2-fp-nogit-');
    try {
      const proj = join(sb, 'proj');
      createMultiPlatformFixture(proj, 'demo-fp-nogit');
      const base = captureLayeredGitFingerprint(proj);
      assert.equal(base.isGit, false);
      assert.ok(typeof base.productCodeDigest === 'string' && base.productCodeDigest.length === 64);

      writeFileSync(join(proj, 'README.md'), '# nogit doc edit\n', 'utf8');
      const afterDoc = captureLayeredGitFingerprint(proj);
      assert.equal(afterDoc.productCodeDigest, base.productCodeDigest);
      assert.notEqual(afterDoc.docsDigest, base.docsDigest);

      writeFileSync(join(proj, 'server', 'index.js'), 'export const apiVersion = 9;\n', 'utf8');
      const afterProd = captureLayeredGitFingerprint(proj);
      assert.notEqual(afterProd.productCodeDigest, base.productCodeDigest);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });
});

describe('v2.0 板块 2：Quick vs Release 双轨 + 轻量分权', () => {
  it('2.1 日常单端快修默认 quick 轨（仅验 desktop，轻量分权仅要求 pstack-qa-monkey）', () => {
    const sb = makeSandbox('v2-track-quick-');
    try {
      const proj = join(sb, 'proj');
      createMultiPlatformFixture(proj, 'demo-quick');
      initGit(proj);
      writeFileSync(
        join(proj, 'src-tauri', 'src', 'main.rs'),
        Array.from({ length: 20 }, (_, i) => `fn s${i}() -> i32 { ${i} }`).join('\n') + '\n',
        'utf8',
      );
      const fp = captureLayeredGitFingerprint(proj);
      const state = { mutatedFiles: ['src-tauri/src/main.rs'], codeMutatedAt: Date.now(), changedProductPlatforms: ['desktop'] };

      const track = resolveDeliveryTrack({ root: proj, state, fp });
      assert.equal(track.track, 'quick');
      assert.deepEqual(track.targetPlatforms, ['desktop']);

      const tier = classifyChangeTier({ root: proj, state, fp, trackDecision: track });
      assert.equal(tier.tier, 'L2_QUICK_SINGLE_PLATFORM');
      assert.deepEqual(tier.requiredRoles, ['pstack-qa-monkey']);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('2.2 formal_release / git push / STUDIO_TRACK=release 自动切 release 轨并全端全编制', () => {
    const sb = makeSandbox('v2-track-release-');
    try {
      const proj = join(sb, 'proj');
      createMultiPlatformFixture(proj, 'demo-release');
      initGit(proj);
      writeFileSync(join(proj, 'src', 'shared-math.js'), 'export const add = (a, b) => a + b + 2;\n', 'utf8');
      const fp = captureLayeredGitFingerprint(proj);
      const state = { mutatedFiles: ['src/shared-math.js'], codeMutatedAt: Date.now() };

      const byReleaseCmd = resolveDeliveryTrack({ root: proj, state, fp, triggerCmd: 'bash scripts/release.sh' });
      assert.equal(byReleaseCmd.track, 'release');
      assert.ok(byReleaseCmd.targetPlatforms.includes('desktop'));
      assert.ok(byReleaseCmd.targetPlatforms.includes('android'));

      const byGitPush = resolveDeliveryTrack({ root: proj, state, fp, triggerCmd: 'git push origin main' });
      assert.equal(byGitPush.track, 'release');

      const byEnv = withEnv({ STUDIO_TRACK: 'release' }, () => resolveDeliveryTrack({ root: proj, state, fp }));
      assert.equal(byEnv.track, 'release');

      const tier = classifyChangeTier({ root: proj, state, fp, trackDecision: byEnv });
      assert.equal(tier.tier, 'L4_CROSS_MODULE');
      assert.deepEqual(tier.requiredRoles, ['pstack-architect', 'pstack-comment-sicko', 'pstack-qa-monkey']);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('2.3 纯单端服务端部署命令在 release 轨仅锁定 server 端，不连坐客户端', () => {
    const sb = makeSandbox('v2-track-server-');
    try {
      const proj = join(sb, 'proj');
      createMultiPlatformFixture(proj, 'demo-srv-release');
      initGit(proj);
      const fp = captureLayeredGitFingerprint(proj);
      const res = resolveDeliveryTrack({ root: proj, state: {}, fp, triggerCmd: 'bash scripts/deploy-server.sh' });
      assert.equal(res.track, 'release');
      assert.deepEqual(res.targetPlatforms, ['server']);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('2.4 Quick 轨尊重显式目标平台 --platform android，不强绑 desktop', () => {
    const sb = makeSandbox('v2-track-android-');
    try {
      const proj = join(sb, 'proj');
      createMultiPlatformFixture(proj, 'demo-quick-android');
      initGit(proj);
      const fp = captureLayeredGitFingerprint(proj);
      const res = resolveDeliveryTrack({ root: proj, state: {}, fp, triggerCmd: 'node scripts/robot-android.mjs --platform android' });
      assert.equal(res.track, 'quick');
      assert.deepEqual(res.targetPlatforms, ['android']);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });
});

describe('v2.0 板块 3：早停止损 + 合法阻塞防装病 + 僵尸巡检 + 极简断点', () => {
  it('3.1 连败 2 次早停拦截第 3 次盲跑，成功清零或改码自动解锁', () => {
    const state = { consecutiveFailures: {} };
    const fp1 = { productCodeDigest: 'p1', testScriptDigest: 't1' };
    const fp2 = { productCodeDigest: 'p2', testScriptDigest: 't1' };

    recordCommandFailure(state, { cmdStr: 'npm test', exitCode: 1, errorTail: 'boom', fp: fp1 });
    assert.equal(checkEarlyStopBeforeRun(state, 'npm test', fp1).blocked, false);

    recordCommandFailure(state, { cmdStr: 'npm test', exitCode: 1, errorTail: 'boom', fp: fp1 });
    const blocked = checkEarlyStopBeforeRun(state, 'npm test', fp1);
    assert.equal(blocked.blocked, true);
    assert.equal(blocked.code, 'EARLY_STOP_CONSECUTIVE_FAILURE');

    const unlockedByEdit = checkEarlyStopBeforeRun(state, 'npm test', fp2);
    assert.equal(unlockedByEdit.blocked, false);
    assert.equal(unlockedByEdit.fingerprintChanged, true);

    const cleared = clearCommandFailureOnSuccess(state, 'npm test');
    assert.equal(cleared.cleared, true);
    assert.equal(checkEarlyStopBeforeRun(state, 'npm test', fp1).blocked, false);
  });

  it('3.2 合法阻塞直通车：连撞 3 次阻塞上报 0 违规 0 熔断', () => {
    const sb = makeSandbox('v2-blocker-3x-');
    const stateDir = join(sb, 'states');
    try {
      const proj = join(sb, 'demo-ime-suite');
      createMultiPlatformFixture(proj, 'demo-ime-suite');
      initGit(proj);

      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        writeFileSync(join(proj, 'android', 'MainActivity.kt'), 'class MainActivity { val x = 1 }\n', 'utf8');
        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'edit_file', args: { Path: join(proj, 'android', 'MainActivity.kt') } },
        });
        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'run_command', args: { CommandLine: 'npm run robot:android' } },
          error: 'adb: error: no devices/emulators found (exitCode=1)',
        });

        writeStructuredBlockerReport(proj, {
          category: 'ENV_FAILURE',
          summary: 'Android 模拟器无法启动，无可用 adb 设备',
          evidence: 'adb: error: no devices/emulators found (exitCode=1)',
          options: ['选项 A: 启动本地模拟器或接入 USB 真机后重跑 Android 验收', '选项 B: 本轮先只交付桌面端 Quick 版本'],
        });

        for (let i = 0; i < 3; i++) {
          const out = evaluateStopGate({
            workspacePaths: [proj],
            terminationReason: 'NO_TOOL_CALL',
            fullyIdle: true,
            lastAssistantMessage: '[STUDIO_BLOCKER] 阻塞类别: ENV_FAILURE，请老板拍板',
          });
          assert.deepEqual(out, {});
        }
        assert.equal(existsSync(join(proj, '.audit', 'gate-circuit-breaker.json')), false);
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('3.3 合法阻塞 4 重防装病拦截（空口证据 / 无关联证据 / 单选项 / 宣称完工 / 未验桌面投放全拦截）', () => {
    const sb = makeSandbox('v2-blocker-guard-');
    try {
      const proj = join(sb, 'proj');
      mkdirSync(proj, { recursive: true });

      const r1 = evaluateStructuredBlockerPassThrough({
        workspaceDir: proj,
        state: { lastTestFailed: true },
        lastAssistantMessage: '[STUDIO_BLOCKER]\n阻塞类别: ENV_FAILURE\n报错证据: 报错\n选项 A: 重试环境初始化\n选项 B: 切换其他方案',
      });
      assert.equal(r1.allowed, false);
      assert.equal(r1.code, 'MISSING_REAL_FAILURE_EVIDENCE');

      const r2 = evaluateStructuredBlockerPassThrough({
        workspaceDir: proj,
        state: { lastTestFailed: false, lastRuntimeVerifyFailed: false, consecutiveFailures: {} },
        lastAssistantMessage: '[STUDIO_BLOCKER]\n阻塞类别: ENV_FAILURE\n报错证据: 今天天气很不错所以我暂时不想继续执行任何本地验证流程\n选项 A: 继续等明天再试\n选项 B: 直接跳过验收环节',
      });
      assert.equal(r2.allowed, false);
      assert.equal(r2.code, 'UNCORROBORATED_FAILURE_EVIDENCE');

      const r3 = evaluateStructuredBlockerPassThrough({
        workspaceDir: proj,
        state: {},
        lastAssistantMessage: '[STUDIO_BLOCKER]\n阻塞类别: HUMAN_DECISION_REQUIRED\n选项 A: 只能选这一条路',
      });
      assert.equal(r3.allowed, false);
      assert.equal(r3.code, 'INSUFFICIENT_OPTIONS');

      const r4 = evaluateStructuredBlockerPassThrough({
        workspaceDir: proj,
        state: {},
        lastAssistantMessage: '已完成全部修复，测试版已就绪，可以直接体验！',
      });
      assert.equal(r4.allowed, false);
      assert.equal(r4.code, 'PREMATURE_COMPLETION_CLAIM');

      const r5 = evaluateStructuredBlockerPassThrough({
        workspaceDir: proj,
        state: {},
        hasUnverifiedDesktopOrInstall: true,
        lastAssistantMessage: '[STUDIO_BLOCKER]\n阻塞类别: HUMAN_DECISION_REQUIRED\n选项 A: 方案一继续保留\n选项 B: 方案二回滚配置',
      });
      assert.equal(r5.allowed, false);
      assert.equal(r5.code, 'UNVERIFIED_DELIVERY_OR_INSTALL_PENDING');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('3.4 studio-engine.mjs report-blocker 与 sweep-zombies --dry-run CLI 实测', () => {
    const sb = makeSandbox('v2-cli-blocker-sweep-');
    try {
      const proj = join(sb, 'proj');
      mkdirSync(proj, { recursive: true });

      const badCat = runNodeCli(ENGINE_CLI, ['report-blocker', '--project', proj, '--category', 'FAKE_CAT', '--option', '方案一测试', '--option', '方案二测试']);
      assert.notEqual(badCat.status, 0);

      const okReport = runNodeCli(ENGINE_CLI, [
        'report-blocker',
        '--project', proj,
        '--category', 'HUMAN_DECISION_REQUIRED',
        '--summary', '需要拍板默认快捷键',
        '--evidence', '两套快捷键均存在历史用户习惯冲突',
        '--option', '选项 A: 保留默认 Shift 切换逻辑',
        '--option', '选项 B: 改为 Ctrl+Space 切换逻辑',
      ]);
      assert.equal(okReport.status, 0, okReport.stderr);
      assert.equal(okReport.json?.ok, true);
      assert.equal(existsSync(join(proj, '.audit', 'blocker-report.json')), true);

      const sweepCli = runNodeCli(ENGINE_CLI, ['sweep-zombies', '--project', proj, '--dry-run', '--threshold-ms', '1800000']);
      assert.equal(sweepCli.status, 0, sweepCli.stderr);
      assert.equal(sweepCli.json?.ok, true);
      assert.equal(sweepCli.json?.dryRun, true);
      assert.deepEqual(sweepCli.json?.killed, []);

      const disabled = withEnv({ STUDIO_ZOMBIE_SWEEP_DISABLE: '1' }, () => sweepOrphanProcesses({ workspaceDir: proj, dryRun: true }));
      assert.equal(disabled.skipped, true);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('3.6 防御纵深：report-blocker 前置拒绝短/伪造证据与单选项，手写伪造 blocker-report.json 仍被 Stop 二次拦截', () => {
    const sb = makeSandbox('v2-blocker-defense-depth-');
    const stateDir = join(sb, 'states');
    try {
      const proj = join(sb, 'demo-blocker-depth');
      createMultiPlatformFixture(proj, 'demo-blocker-depth');
      initGit(proj);

      for (const [cat, badEv] of [
        ['ENV_FAILURE', '短错'],
        ['ENV_FAILURE', '   err   '],
        ['ENV_FAILURE', 'failed'],
        ['CONSECUTIVE_FAILURE_ESCALATION', '不够十六字符'],
      ]) {
        const res = runNodeCli(ENGINE_CLI, [
          'report-blocker',
          '--project', proj,
          '--category', cat,
          '--summary', '测试前置校验拦截假证据',
          '--evidence', badEv,
          '--option', '选项 A: 先排查本地依赖环境',
          '--option', '选项 B: 切换离线夹具继续验证',
        ]);
        assert.notEqual(res.status, 0, `report-blocker must reject short/fake evidence (${cat}: ${badEv})`);
        assert.match(res.stderr, /BLOCKER_EVIDENCE_TOO_SHORT/);
        assert.equal(existsSync(join(proj, '.audit', 'blocker-report.json')), false);
      }

      const singleOpt = runNodeCli(ENGINE_CLI, [
        'report-blocker',
        '--project', proj,
        '--category', 'ENV_FAILURE',
        '--summary', '单选项拦截测试',
        '--evidence', 'ECONNREFUSED 127.0.0.1:19999 exitCode=1 connection refused',
        '--option', '选项 A: 只有一个备选方案',
      ]);
      assert.notEqual(singleOpt.status, 0);
      assert.match(singleOpt.stderr, /BLOCKER_REQUIRES_AT_LEAST_TWO_OPTIONS/);
      assert.equal(existsSync(join(proj, '.audit', 'blocker-report.json')), false);

      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn blocked_depth() -> i32 { 7 }\n', 'utf8');
        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } },
        });
        mkdirSync(join(proj, '.audit'), { recursive: true });
        writeFileSync(
          join(proj, '.audit', 'blocker-report.json'),
          JSON.stringify({
            schema: 1,
            category: 'ENV_FAILURE',
            summary: '手写绕过 CLI 伪造阻塞单',
            evidence: '失败',
            options: ['选项 A: 重试环境初始化', '选项 B: 切换其他方案'],
            createdAtMs: Date.now(),
            createdAt: new Date().toISOString(),
          }, null, 2) + '\n',
          'utf8',
        );

        const stopOut = evaluateStopGate({
          workspacePaths: [proj],
          terminationReason: 'NO_TOOL_CALL',
          fullyIdle: true,
          lastAssistantMessage: '[STUDIO_BLOCKER] 遇到阻塞请拍板',
        });
        assert.equal(stopOut.decision, 'continue', 'hand-forged blocker-report.json with short evidence must still be blocked by Stop hook');
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('3.5 上下文健康度超阈值自动写出 <=15 行 .audit/handoff-latest.md 且自动脱敏', () => {
    const sb = makeSandbox('v2-handoff-md-');
    try {
      const proj = join(sb, 'proj');
      mkdirSync(proj, { recursive: true });
      const state = {
        sessionHealth: { toolCalls: 24, imageReads: 0, transcriptBytes: 0, lastHandoffAt: 0, handoffCount: 0, warnedAt: 0 },
        mutatedFiles: ['src/app.js'],
        builtPlatforms: ['desktop'],
        consecutiveFailures: {},
        lastRuntimeVerifyFailure: 'token=SUPER_SECRET_TOKEN_999 failed',
      };
      const res = updateSessionHealthAndMaybeWriteHandoff({
        workspaceDir: proj,
        state,
        fp: { head: 'abc1234', codeChangedFiles: ['src/app.js'] },
        toolName: 'edit_file',
      });
      assert.equal(res.level, 'warn');
      assert.equal(res.shouldCompact, true);
      assert.equal(res.handoffWritten, true);
      const raw = readFileSync(join(proj, '.audit', 'handoff-latest.md'), 'utf8');
      const lines = raw.trim().split(/\r?\n/);
      assert.ok(lines.length <= 15, `handoff exceeded 15 lines: ${lines.length}`);
      assert.equal(raw.includes('SUPER_SECRET_TOKEN_999'), false, 'secret token must be redacted');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });
});

describe('v2.0 板块 4：标准 GUI 探针库（file / 退化图 / 乱码 / playwright / 真 CDP WS / CLI）', () => {
  it('4.1 mode=file 仅作离线图片/乱码预检，evidenceSource=file 被 auditQaReport 拒绝充当运行证据', async () => {
    const sb = makeSandbox('v2-probe-file-ok-');
    try {
      const proj = join(sb, 'proj');
      mkdirSync(join(proj, '.audit', 'evidence'), { recursive: true });
      const shot = join(proj, '.audit', 'evidence', 'desktop-clear.png');
      writeFileSync(shot, RICH_PNG_BUF);

      const res = await captureAndVerifyGuiEvidence({
        projectDir: proj,
        platform: 'desktop',
        target: { mode: 'file', screenshots: [shot], renderedTexts: ['界面看板已加载', '数据刷新正常'] },
      });
      assert.equal(res.verification.ok, true);
      assert.equal(res.report.evidenceSource, 'file');
      assert.equal(res.report.runtimeEvidence.processLaunched, false);
      assert.equal(res.selfAudit.ok, false);
      assert.ok(
        res.selfAudit.violations.some((v) => v.code === 'FILE_MODE_NOT_RUNTIME_EVIDENCE'),
        JSON.stringify(res.selfAudit.violations),
      );
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('4.2 黑屏与纯白退化 PNG 精准拦截 SCREENSHOT_DEGENERATE_BLANK_OR_SOLID', async () => {
    const sb = makeSandbox('v2-probe-blank-');
    try {
      const proj = join(sb, 'proj');
      mkdirSync(join(proj, '.audit', 'evidence'), { recursive: true });
      const blackShot = join(proj, '.audit', 'evidence', 'black.png');
      const whiteShot = join(proj, '.audit', 'evidence', 'white.png');
      writeFileSync(blackShot, BLACK_PNG_BUF);
      writeFileSync(whiteShot, WHITE_PNG_BUF);

      for (const shot of [blackShot, whiteShot]) {
        const res = await captureAndVerifyGuiEvidence({
          projectDir: proj,
          platform: 'desktop',
          target: { mode: 'file', screenshots: [shot], renderedTexts: ['界面正常'] },
        });
        assert.equal(res.ok, false);
        assert.equal(res.report.status, 'FAIL');
        assert.ok(
          res.verification.anomalies.some((a) => a.code === 'DEGENERATE_SOLID_OR_BLANK_IMAGE'),
          JSON.stringify(res.verification.anomalies),
        );
        const spoofPass = {
          ...res.report,
          ok: true,
          status: 'PASS',
          verdict: 'PASS',
          exitCode: 0,
          passed: 1,
          failed: 0,
          cases: [{ ...res.report.cases[0], status: 'PASS', ok: true }],
          anomalies: [],
        };
        const spoofAudit = auditQaReport({
          projectDir: proj,
          reports: [{ source: 'spoof-blank.json', data: spoofPass }],
          options: { targetPlatform: 'desktop' },
        });
        assert.equal(spoofAudit.ok, false);
        assert.ok(
          spoofAudit.violations.some((v) => v.code === 'SCREENSHOT_DEGENERATE_BLANK_OR_SOLID'),
          JSON.stringify(spoofAudit.violations),
        );
      }
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('4.3 UTF-8→GBK（含 0x80→€ 与替换符）乱码文本精准拦截 RENDERED_TEXT_GARBLED_OR_CORRUPTED', async () => {
    const sb = makeSandbox('v2-probe-mojibake-');
    try {
      const proj = join(sb, 'proj');
      mkdirSync(join(proj, '.audit', 'evidence'), { recursive: true });
      const shot = join(proj, '.audit', 'evidence', 'clear.png');
      writeFileSync(shot, RICH_PNG_BUF);

      const gbkGarbled = '榛勯噾琛屾儏€鑺傜偣寮傚父';
      const syncCheck = verifyGuiSnapshotSync({
        projectDir: proj,
        screenshots: [shot],
        renderedTexts: [gbkGarbled],
      });
      assert.equal(syncCheck.ok, false);
      assert.ok(syncCheck.anomalies.some((a) => a.code === 'RENDERED_TEXT_GARBLED_OR_CORRUPTED'));

      const fullRes = await captureAndVerifyGuiEvidence({
        projectDir: proj,
        platform: 'desktop',
        target: { mode: 'file', screenshots: [shot], renderedTexts: ['正常标题', '数据加载失败\uFFFD乱码'] },
      });
      assert.equal(fullRes.ok, false);
      assert.ok(fullRes.verification.anomalies.some((a) => a.code === 'RENDERED_TEXT_GARBLED_OR_CORRUPTED'));
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('4.4 mode=playwright mock page 端到端闭环通过 auditQaReport 0 违规', async () => {
    const sb = makeSandbox('v2-probe-pw-');
    try {
      const proj = join(sb, 'proj');
      mkdirSync(proj, { recursive: true });
      const mockPage = {
        async screenshot({ path }) {
          writeFileSync(path, RICH_PNG_BUF);
        },
        async evaluate() {
          return {
            title: 'Demo Web Panel',
            url: 'http://127.0.0.1:4173/',
            viewportWidth: 1280,
            viewportHeight: 720,
            texts: ['首页概览', '连接状态在线'],
          };
        },
      };

      const res = await captureAndVerifyGuiEvidence({
        projectDir: proj,
        platform: 'web',
        target: { mode: 'playwright', page: mockPage },
      });
      assert.equal(res.ok, true, JSON.stringify(res.selfAudit.violations));
      assert.equal(res.selfAudit.violationCount, 0);
      assert.equal(res.report.runtimeEvidence.windowTitle, 'Demo Web Panel');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('4.5 mode=cdp 本地真实 HTTP + RFC6455 WebSocket 模拟 CDP 服务端到端零依赖取证 0 违规', async () => {
    const sb = makeSandbox('v2-probe-cdp-');
    const cdpServer = await startMockCdpServer({
      pngBase64: RICH_PNG_B64,
      texts: ['桌面终端主窗口', '行情数据同步完成'],
    });
    try {
      const proj = join(sb, 'proj');
      mkdirSync(proj, { recursive: true });

      const res = await captureAndVerifyGuiEvidence({
        projectDir: proj,
        platform: 'desktop',
        target: { mode: 'cdp', cdpUrl: cdpServer.cdpUrl, waitMs: 10, timeoutMs: 8000 },
      });
      assert.equal(res.ok, true, JSON.stringify(res.selfAudit.violations));
      assert.equal(res.selfAudit.ok, true);
      assert.equal(res.selfAudit.violationCount, 0);
      assert.equal(existsSync(join(proj, '.audit', 'evidence', 'desktop-pass.png')), true);
      assert.ok(res.report.renderedTextSamples.includes('桌面终端主窗口'));
    } finally {
      await cdpServer.close();
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('4.6 CLI 真跑 studio-probes.mjs 与内置 gui-evidence.mjs：cdp 过审计 0 违规，file 模式被拒', async () => {
    const sb = makeSandbox('v2-probe-cli-');
    const cdpServer = await startMockCdpServer({
      pngBase64: RICH_PNG_B64,
      texts: ['界面元素完整清晰', '窗口状态正常'],
    });
    try {
      const proj = join(sb, 'proj');
      mkdirSync(join(proj, '.audit', 'evidence'), { recursive: true });
      const shot = join(proj, '.audit', 'evidence', 'cli-clear.png');
      writeFileSync(shot, RICH_PNG_BUF);

      const targets = [BUILTIN_PROBE_CLI];
      if (existsSync(REPO_STUDIO_PROBES)) targets.push(REPO_STUDIO_PROBES);

      const runNodeCliAsync = (scriptPath, cliArgs) =>
        new Promise((resolveRun) => {
          const child = spawn(process.execPath, [scriptPath, ...cliArgs], { windowsHide: true });
          let stdout = '';
          let stderr = '';
          child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
          child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
          child.on('close', (code) => resolveRun({ status: code ?? 1, stdout, stderr }));
        });

      for (let i = 0; i < targets.length; i++) {
        const outRel = `.audit/evidence/qa-cli-probe-cdp-${i}.json`;
        const shotOutRel = `.audit/evidence/cli-cdp-${i}.png`;
        const runCdp = await runNodeCliAsync(targets[i], [
          '--project', proj,
          '--platform', 'desktop',
          '--mode', 'cdp',
          '--cdp', cdpServer.cdpUrl,
          '--shot-out', shotOutRel,
          '--out', outRel,
        ]);
        assert.equal(runCdp.status, 0, `${targets[i]} cdp failed: ${runCdp.stdout}\n${runCdp.stderr}`);
        assert.match(runCdp.stdout, /STUDIO_QA_REPORT=/);

        const auditCdp = auditQaReport({ projectDir: proj, reportPaths: [join(proj, outRel)], options: { targetPlatform: 'desktop' } });
        assert.equal(auditCdp.ok, true, JSON.stringify(auditCdp.violations));
        assert.equal(auditCdp.violationCount, 0);

        const fileOutRel = `.audit/evidence/qa-cli-probe-file-${i}.json`;
        const runFile = await runNodeCliAsync(targets[i], [
          '--project', proj,
          '--platform', 'desktop',
          '--mode', 'file',
          '--screenshot', shot,
          '--text', '界面元素完整清晰',
          '--out', fileOutRel,
        ]);
        assert.notEqual(runFile.status, 0, `${targets[i]} file mode must not pass runtime self-audit`);
        const auditFile = auditQaReport({ projectDir: proj, reportPaths: [join(proj, fileOutRel)], options: { targetPlatform: 'desktop' } });
        assert.equal(auditFile.ok, false);
        assert.ok(auditFile.violations.some((v) => v.code === 'FILE_MODE_NOT_RUNTIME_EVIDENCE'));
      }
    } finally {
      await cdpServer.close();
      rmSync(sb, { recursive: true, force: true });
    }
  });
});

describe('v2.0 板块 5：零摩擦自动经验沉淀 .audit/lessons.jsonl + 开机注入', () => {
  it('5.1 --run-verified 红灯失败 -> 改码修复 -> 绿灯恢复自动沉淀 .audit/lessons.jsonl（0 变 1）', () => {
    const sb = makeSandbox('v2-lessons-auto-');
    const stateDir = join(sb, 'states');
    try {
      const proj = join(sb, 'proj');
      createMultiPlatformFixture(proj, 'demo-lessons');
      writeFileSync(
        join(proj, 'scripts', 'robot-server.mjs'),
        `import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const code = readFileSync(resolve(process.cwd(), 'server/index.js'), 'utf8');
if (code.includes('BROKEN_API')) { console.error('ERR_CONNECTION_REFUSED: broken api'); process.exit(1); }
const outRel = '.audit/evidence/qa-server.json';
mkdirSync(dirname(resolve(process.cwd(), outRel)), { recursive: true });
writeFileSync(resolve(process.cwd(), outRel), JSON.stringify({
  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'server', exitCode: 0, passed: 1, failed: 0, durationMs: 40,
  telemetry: { totalBackendReqs: 2, resolvedCount: 2, unresolvedCount: 0 },
  runtimeEvidence: { processLaunched: true, serviceHealthy: true },
  cases: [{ name: 'api', status: 'PASS', ok: true, durationMs: 40 }],
  metrics: { worstTop3Ms: [40] }, anomalies: [],
}, null, 2));
console.log('STUDIO_QA_REPORT=' + outRel);
`,
        'utf8',
      );
      writeFileSync(join(proj, 'server', 'index.js'), 'export const api = "BROKEN_API";\n', 'utf8');
      initGit(proj);

      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        assert.equal(existsSync(join(proj, '.audit', 'lessons.jsonl')), false);
        const failRun = runVerifiedRuntimeCommand({
          projectDir: proj,
          scope: 'full-accept',
          platform: 'server',
          platformExplicit: true,
          commandArgs: ['node', 'scripts/robot-server.mjs'],
        });
        assert.equal(failRun.ok, false);

        writeFileSync(join(proj, 'server', 'index.js'), 'export const api = "HEALTHY_API";\n', 'utf8');
        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'edit_file', args: { Path: join(proj, 'server', 'index.js') } },
        });

        const passRun = runVerifiedRuntimeCommand({
          projectDir: proj,
          scope: 'full-accept',
          platform: 'server',
          platformExplicit: true,
          commandArgs: ['node', 'scripts/robot-server.mjs'],
        });
        assert.equal(passRun.ok, true, passRun.reason || '');

        const jsonlPath = join(proj, '.audit', 'lessons.jsonl');
        assert.equal(existsSync(jsonlPath), true);
        const recent = readRecentLessons(proj, 10);
        assert.equal(recent.autoCount, 1);
        assert.equal(recent.lessons[0].source, 'auto-recovery');
        assert.equal(recent.lessons[0].platform, 'server');
        assert.ok(recent.lessons[0].rootFiles.includes('server/index.js'));
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('5.2 同类失败恢复自动按 id 去重并累加 hitCount=2', () => {
    const sb = makeSandbox('v2-lessons-dedup-');
    try {
      const proj = join(sb, 'proj');
      mkdirSync(proj, { recursive: true });

      const first = recordAutoLessonOnRecovery({
        workspaceDir: proj,
        platform: 'desktop',
        failureRecord: { symptom: 'SCREENSHOT_DEGENERATE_BLANK_OR_SOLID after 1200 ms', cmdStr: 'node scripts/robot-desktop.mjs' },
        mutatedFiles: ['src-tauri/src/main.rs'],
      });
      assert.equal(first.ok, true);
      assert.equal(first.deduplicated, false);
      assert.equal(first.card.hitCount, 1);

      const second = recordAutoLessonOnRecovery({
        workspaceDir: proj,
        platform: 'desktop',
        failureRecord: { symptom: 'SCREENSHOT_DEGENERATE_BLANK_OR_SOLID after 2400 ms', cmdStr: 'node scripts/robot-desktop.mjs' },
        mutatedFiles: ['src-tauri/src/main.rs'],
      });
      assert.equal(second.ok, true);
      assert.equal(second.deduplicated, true);
      assert.equal(second.card.id, first.card.id);
      assert.equal(second.card.hitCount, 2);
      assert.equal(second.totalCards, 1);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('5.3 SessionStart 与 studio-engine.mjs lessons --format session 自动注入 Top 10 避坑卡与 handoff', async () => {
    const sb = makeSandbox('v2-lessons-inject-');
    const stateDir = join(sb, 'states');
    try {
      const proj = join(sb, 'proj');
      createMultiPlatformFixture(proj, 'demo-lessons-inject');
      recordAutoLessonOnRecovery({
        workspaceDir: proj,
        platform: 'desktop',
        failureRecord: { symptom: 'RENDERED_TEXT_GARBLED_OR_CORRUPTED GBK mojibake' },
        mutatedFiles: ['src/shared-math.js'],
      });
      writeFileSync(join(proj, '.audit', 'handoff-latest.md'), '# Studio Session Handoff\n- nextAction: continue\n', 'utf8');

      const formatted = formatLessonsForSessionStart(proj, 10);
      assert.match(formatted, /\[历史避坑经验 1 条/);
      assert.ok(formatted.length <= 1100);

      const cliSession = runNodeCli(ENGINE_CLI, ['lessons', '--project', proj, '--format', 'session']);
      assert.equal(cliSession.status, 0, cliSession.stderr);
      assert.match(cliSession.stdout, /历史避坑经验 1 条/);

      if (existsSync(REPO_SESSION_HOOK)) {
        const mod = await import(pathToFileURL(REPO_SESSION_HOOK).href);
        const summary = withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => mod.summarizeWorkspace(proj));
        assert.match(summary, /历史经验数:\s*1/);
        assert.match(summary, /\[历史避坑经验 1 条/);
        assert.match(summary, /\[Session Handoff\]/);
      }
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });
});

describe('v2.0 板块 6：脱敏三项目历史故障模式红蓝回放（4 个零硬指标验证）', () => {
  it('6.1 demo-trading-suite 回放：0 放水（拦截后台盲测黑屏与乱码）+ 0 连坐（改桌面测试不作废服务端回执）', () => {
    const sb = makeSandbox('v2-replay-trading-');
    const stateDir = join(sb, 'states');
    try {
      const proj = join(sb, 'demo-trading-suite');
      createMultiPlatformFixture(proj, 'demo-trading-suite');
      writeFileSync(
        join(proj, 'scripts', 'robot-desktop-bad.mjs'),
        `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const outRel = '.audit/evidence/qa-bad-trading.json';
const shotRel = '.audit/evidence/qa-bad-trading.png';
mkdirSync(dirname(resolve(process.cwd(), outRel)), { recursive: true });
writeFileSync(resolve(process.cwd(), shotRel), Buffer.from(${JSON.stringify(BLACK_PNG_BUF.toString('base64'))}, 'base64'));
writeFileSync(resolve(process.cwd(), outRel), JSON.stringify({
  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'desktop', exitCode: 0, passed: 1, failed: 0,
  telemetry: { totalBackendReqs: 4, resolvedCount: 4, unresolvedCount: 0 },
  runtimeEvidence: { processLaunched: true, windowVisible: false, headless: true },
  screenshots: [shotRel],
  contentIntegrity: { checkedCount: 1, garbledCount: 0, samples: ['榛勯噾琛屾儏€寮傚父'] },
  cases: [{ name: 'blind', status: 'PASS', ok: true, durationMs: 20, screenshot: shotRel }],
  metrics: { worstTop3Ms: [20] }, anomalies: [],
}, null, 2));
console.log('STUDIO_QA_REPORT=' + outRel);
`,
        'utf8',
      );
      initGit(proj);

      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        const blindRes = runVerifiedRuntimeCommand({
          projectDir: proj,
          scope: 'platform',
          platform: 'desktop',
          platformExplicit: true,
          commandArgs: ['node', 'scripts/robot-desktop-bad.mjs'],
        });
        assert.equal(blindRes.ok, false, 'blind black-screen + mojibake must be rejected (0 fake-green)');

        const srvOk = runVerifiedRuntimeCommand({
          projectDir: proj,
          scope: 'full-accept',
          platform: 'server',
          platformExplicit: true,
          commandArgs: ['node', 'scripts/robot-server.mjs'],
        });
        assert.equal(srvOk.ok, true, srvOk.reason || '');

        const deskOk = runVerifiedRuntimeCommand({
          projectDir: proj,
          scope: 'full-accept',
          platform: 'desktop',
          platformExplicit: true,
          commandArgs: ['node', 'scripts/robot-desktop.mjs'],
        });
        assert.equal(deskOk.ok, true, deskOk.reason || '');

        writeFileSync(join(proj, 'tests', 'desktop-ui.test.mjs'), 'export const ok = "edited-test-only";\n', 'utf8');
        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'edit_file', args: { Path: join(proj, 'tests', 'desktop-ui.test.mjs') } },
        });
        const fp = captureLayeredGitFingerprint(proj);
        assert.equal(inspectValidRuntimeProofOnDisk(proj, { platform: 'full-accept-server', fp }).ok, true, 'editing desktop test must NOT invalidate server receipt (0 collateral)');
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('6.2 demo-ime-suite 回放：模拟器起不来连报 3 次合法阻塞 → 0 误熔断 + 0 违规停机', () => {
    const sb = makeSandbox('v2-replay-ime-');
    const stateDir = join(sb, 'states');
    try {
      const proj = join(sb, 'demo-ime-suite');
      createMultiPlatformFixture(proj, 'demo-ime-suite');
      initGit(proj);

      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        writeFileSync(join(proj, 'android', 'MainActivity.kt'), 'class MainActivity { fun ime() = true }\n', 'utf8');
        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'edit_file', args: { Path: join(proj, 'android', 'MainActivity.kt') } },
        });
        evaluatePostToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'run_command', args: { CommandLine: 'npm run robot:android' } },
          error: 'adb: error: no devices/emulators found; emulator timed out',
        });

        const msg = [
          '[STUDIO_BLOCKER]',
          '阻塞类别: ENV_FAILURE',
          '报错证据: adb: error: no devices/emulators found; emulator timed out (exitCode=1)',
          '选项 A: 请启动 Android 模拟器或连接真机后继续全量验证',
          '选项 B: 改走桌面端 Quick 验收并记录移动端延后清单',
        ].join('\n');

        for (let round = 1; round <= 3; round++) {
          const stopOut = evaluateStopGate({
            workspacePaths: [proj],
            terminationReason: 'NO_TOOL_CALL',
            fullyIdle: true,
            lastAssistantMessage: msg,
          });
          assert.deepEqual(stopOut, {}, `round ${round} must pass with 0 block`);
        }

        const sp = resolveWorkspaceStatePath(proj);
        const st = loadGateState(sp, proj);
        assert.equal(st.circuitBreaker.tripped, false);
        assert.equal(existsSync(join(proj, '.audit', 'gate-circuit-breaker.json')), false);
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('6.3 demo-studio-kit 回放：文档与测试联动变更 0 误杀 + 敏感凭证 0 泄露', () => {
    const sb = makeSandbox('v2-replay-kit-');
    const stateDir = join(sb, 'states');
    try {
      const proj = join(sb, 'demo-studio-kit');
      mkdirSync(join(proj, 'tests'), { recursive: true });
      mkdirSync(join(proj, 'docs'), { recursive: true });
      writeFileSync(join(proj, 'README.md'), '# demo-studio-kit\n', 'utf8');
      writeFileSync(join(proj, 'package.json'), JSON.stringify({ name: 'demo-studio-kit', scripts: { test: 'node -e "process.exit(0)"' } }) + '\n', 'utf8');
      writeFileSync(join(proj, 'tests', 'smoke.test.mjs'), 'export const s = 1;\n', 'utf8');
      initGit(proj);

      withEnv({ STUDIO_GATE_STATE_DIR: stateDir, STUDIO_HOOK_DISABLE_LOG: '1' }, () => {
        writeFileSync(join(proj, 'README.md'), '# demo-studio-kit v2\n', 'utf8');
        writeFileSync(join(proj, 'docs', 'manual.md'), '# manual\n', 'utf8');
        writeFileSync(join(proj, 'tests', 'smoke.test.mjs'), 'export const s = 2;\n', 'utf8');
        for (const p of ['README.md', 'docs/manual.md', 'tests/smoke.test.mjs']) {
          evaluatePostToolGate({
            workspacePaths: [proj],
            toolCall: { name: 'edit_file', args: { Path: join(proj, p) } },
          });
        }
        assert.deepEqual(
          evaluateStopGate({ workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }),
          {},
          'doc + test edits with zero product code changes must have 0 false blocks',
        );

        const preAllow = evaluatePreToolGate({
          workspacePaths: [proj],
          toolCall: { name: 'run_command', args: { CommandLine: 'npm test' } },
        });
        assert.equal(preAllow.decision, 'allow');

        writeStructuredBlockerReport(proj, {
          category: 'MISSING_AUTH_OR_CREDENTIAL',
          summary: '缺少凭据 api_key=DEMO_TOP_SECRET_9999',
          evidence: 'Authorization: Bearer DEMO_JWT_TOKEN_8888 returned 401',
          options: ['选项 A: 在本地环境配置凭据后重跑', '选项 B: 改用本地离线夹具验收'],
        });
        const blockerRaw = readFileSync(join(proj, '.audit', 'blocker-report.json'), 'utf8');
        assert.equal(blockerRaw.includes('DEMO_TOP_SECRET_9999'), false);
        assert.equal(blockerRaw.includes('DEMO_JWT_TOKEN_8888'), false);
      });
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });
});
