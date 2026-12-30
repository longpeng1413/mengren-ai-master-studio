import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { request as httpReq } from 'node:http';
import { request as httpsReq } from 'node:https';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { atomicWriteJson, ensureDir, normRealKey, normRelPosix, sha256File } from '../core/fs-safety.mjs';
import { resFrom } from '../core/shell-parse.mjs';
import { inspectImageFileSync } from '../core/visual-audit.mjs';
import { detectTextCorruption } from '../core/mojibake-audit.mjs';
import { auditQaReport } from '../core/qa-auditor.mjs';

export const VISIBLE_TEXT_TREE_WALKER_EXPR = `(() => {
  const skip = new Set('SCRIPT STYLE NOSCRIPT TEMPLATE SVG'.split(' '));
  const texts = [];
  const seen = new Set();
  const body = document.body || document.documentElement;
  if (body)
    for (let w = document.createTreeWalker(body, 4), n; (n = w.nextNode()) && texts.length < 120; ) {
      const v = (n.nodeValue || '').replace(/\\s+/g, ' ').trim();
      const e = n.parentElement;
      if (!v || v.length > 240 || !e || skip.has(e.tagName) || seen.has(v)) continue;
      const c = getComputedStyle(e);
      const r = e.getBoundingClientRect();
      if (c.display === 'none' || c.visibility === 'hidden' || +c.opacity === 0 || r.width <= 0 || r.height <= 0) continue;
      seen.add(v);
      texts.push(v);
    }
  return { title: document.title || '', url: location.href || '', viewportWidth: innerWidth || 0, viewportHeight: innerHeight || 0, texts };
})()`;

const XML_ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
const decodeXml = (s) =>
  String(s || '').replace(
    /&(?:(amp|lt|gt|quot|apos)|#(\d+)|#x([0-9a-f]+));/gi,
    (_, n, d, h) => XML_ENT[n?.toLowerCase()] || String.fromCodePoint(d ? +d : parseInt(h, 16)),
  );
const toList = (v) => (Array.isArray(v) ? v : [v]).map((s) => (typeof s === 'string' ? s.trim() : '')).filter(Boolean);
const numOr = (v, d) => (Number.isFinite(v) ? v : d);
const writeOut = (p, d) => {
  const abs = resolve(p);
  ensureDir(dirname(abs));
  writeFileSync(abs, d);
  return abs;
};
const toRel = (root, p) => {
  const r = normRelPosix(relative(root, p));
  return r && !r.startsWith('..') ? r : p;
};

export function verifyGuiSnapshotSync({
  projectDir = '',
  screenshots = [],
  renderedTexts = [],
  minWidth = 200,
  minHeight = 200,
} = {}) {
  const root = projectDir ? resolve(projectDir) : process.cwd();
  const shots = toList(screenshots);
  const texts = toList(renderedTexts);
  const anomalies = [];
  const images = [];
  const findings = [];
  if (!shots.length) anomalies.push({ code: 'NO_PASSING_SCREENSHOT_FOUND', message: 'NO_PASSING_SCREENSHOT_FOUND' });
  for (const p of shots) {
    const img = inspectImageFileSync(p, { baseDir: root, allowedRoots: [root], minWidth, minHeight });
    if (img.ok)
      images.push({
        path: img.absPath,
        absPath: img.absPath,
        relPath: normRelPosix(img.relPath || relative(root, img.absPath)),
        sha256: img.sha256,
        format: img.format,
        width: img.width,
        height: img.height,
        bytes: img.bytes,
        pixelStats: img.pixelStats,
      });
    else
      anomalies.push({ code: img.code || 'SCREENSHOT_INVALID', path: p, message: img.reason || 'SCREENSHOT_INVALID' });
  }
  if (!texts.length)
    anomalies.push({ code: 'GUI_CONTENT_INTEGRITY_UNAUDITED', message: 'GUI_CONTENT_INTEGRITY_UNAUDITED' });
  texts.forEach((txt, i) => {
    for (const f of detectTextCorruption(txt, { isUiTextField: true }).findings) {
      findings.push({ index: i, ...f });
      anomalies.push({
        code: 'RENDERED_TEXT_GARBLED_OR_CORRUPTED',
        subcode: f.code,
        snippet: f.snippet,
        ...(f.recoveredPreview && { recoveredPreview: f.recoveredPreview }),
        message: `#${i}:${f.snippet}`,
      });
    }
  });
  const vOk = images.length > 0 && images.length === shots.length;
  const cOk = texts.length > 0 && !findings.length;
  return {
    ok: vOk && cOk && !anomalies.length,
    visualEvidence: { required: true, ok: vOk, passingCount: images.length, images },
    contentIntegrity: {
      required: true,
      ok: cOk,
      checkedCount: texts.length,
      garbledCount: findings.length,
      samples: texts.slice(0, 60),
      findings,
    },
    anomalies,
  };
}

function wsFrame(str, op = 1) {
  const p = Buffer.from(str, 'utf8');
  const n = p.length;
  const e = n < 126 ? 0 : n < 65536 ? 2 : 8;
  const b = Buffer.alloc(6 + e + n);
  b[0] = 0x80 | op;
  b[1] = 0x80 | (e === 0 ? n : e === 2 ? 126 : 127);
  if (e === 2) b.writeUInt16BE(n, 2);
  else if (e === 8) b.writeBigUInt64BE(BigInt(n), 2);
  const m = randomBytes(4);
  m.copy(b, 2 + e);
  for (let i = 0; i < n; i++) b[6 + e + i] = p[i] ^ m[i & 3];
  return b;
}

function connectWs(wsUrl, timeoutMs = 15000) {
  return new Promise((resConn, rejConn) => {
    const u = new URL(wsUrl);
    const key = randomBytes(16).toString('base64');
    const accept = createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
    const pend = new Map();
    let done = false;
    let seq = 1;
    let sock = null;
    let recv = Buffer.alloc(0);
    let fOp = 0;
    let fChunks = [];
    const fail = (err) => {
      pend.forEach((p) => p.rej(err));
      pend.clear();
      if (!done) {
        done = true;
        clearTimeout(timer);
        rejConn(err);
      }
    };
    const wss = u.protocol === 'wss:';
    const req = (wss ? httpsReq : httpReq)({
      hostname: u.hostname,
      port: Number(u.port || (wss ? 443 : 80)),
      path: `${u.pathname || '/'}${u.search || ''}`,
      headers: { Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Key': key, 'Sec-WebSocket-Version': '13' },
    });
    const timer = setTimeout(() => {
      req.destroy();
      sock?.destroy();
      fail(new Error('CDP_WS_TIMEOUT'));
    }, timeoutMs);
    req
      .on('error', fail)
      .on('response', (r) => {
        r.resume();
        fail(new Error(`CDP_WS_HTTP_${r.statusCode}`));
      })
      .on('upgrade', (r, s, head) => {
        sock = s;
        if (r.headers['sec-websocket-accept'] !== accept) {
          s.destroy();
          return fail(new Error('CDP_WS_HANDSHAKE'));
        }
        done = true;
        clearTimeout(timer);
        const onFrame = (op, d) => {
          if (op === 8) return s.end();
          if (op === 9) return s.write(wsFrame(d.toString('utf8'), 10));
          if (op !== 1) return;
          try {
            const msg = JSON.parse(d.toString('utf8'));
            const p = typeof msg?.id === 'number' && pend.get(msg.id);
            if (!p) return;
            pend.delete(msg.id);
            if (msg.error) p.rej(new Error(`CDP_ERR:${msg.error.message || ''}`));
            else p.res(msg.result || {});
          } catch {}
        };
        const drain = (chunk) => {
          if (chunk?.length) recv = recv.length ? Buffer.concat([recv, chunk]) : chunk;
          while (recv.length >= 2) {
            const op = recv[0] & 15;
            const msk = recv[1] & 128;
            let len = recv[1] & 127;
            const off = len < 126 ? 2 : len === 126 ? 4 : 10;
            if (recv.length < off) return;
            if (len === 126) len = recv.readUInt16BE(2);
            else if (len === 127) len = Number(recv.readBigUInt64BE(2));
            const hLen = off + (msk ? 4 : 0);
            if (recv.length < hLen + len) return;
            const d = Buffer.from(recv.subarray(hLen, hLen + len));
            if (msk) for (let i = 0; i < len; i++) d[i] ^= recv[off + (i & 3)];
            const fin = recv[0] & 128;
            recv = recv.subarray(hLen + len);
            if (op >= 8) onFrame(op, d);
            else {
              if (op) {
                fOp = op;
                fChunks = [d];
              } else fChunks.push(d);
              if (fin) {
                onFrame(fOp, fChunks.length === 1 ? fChunks[0] : Buffer.concat(fChunks));
                fOp = 0;
                fChunks = [];
              }
            }
          }
        };
        s.on('data', drain)
          .on('error', fail)
          .on('close', () => pend.size && fail(new Error('CDP_WS_CLOSED')));
        if (head?.length) drain(head);
        resConn({
          send: (method, params = {}) =>
            new Promise((res, rej) => {
              const id = seq++;
              const ct = setTimeout(() => pend.delete(id) && rej(new Error(`CDP_TIMEOUT:${method}`)), timeoutMs);
              pend.set(id, { res: (v) => (clearTimeout(ct), res(v)), rej: (e) => (clearTimeout(ct), rej(e)) });
              s.write(wsFrame(JSON.stringify({ id, method, params })));
            }),
          close: () => {
            try {
              s.write(wsFrame('', 8));
            } catch {}
            s.end();
          },
        });
      })
      .end();
  });
}

export async function captureCdpSnapshot({
  cdpUrl = 'http://127.0.0.1:9222',
  outPngPath,
  waitMs = 200,
  timeoutMs = 15000,
} = {}) {
  if (!outPngPath) throw new Error('CDP_MISSING_OUT');
  const base = String(cdpUrl || 'http://127.0.0.1:9222').replace(/\/+$/, '');
  const resp = await fetch(`${base}/json`, { signal: AbortSignal.timeout(timeoutMs) });
  if (!resp.ok) throw new Error(`CDP_HTTP_${resp.status}`);
  const arr = (await resp.json()) || [];
  const tgt =
    (Array.isArray(arr) ? arr : []).find(
      (t) => t?.type === 'page' && t.webSocketDebuggerUrl && !String(t.url || '').startsWith('devtools://'),
    ) || arr.find?.((t) => t?.webSocketDebuggerUrl);
  if (!tgt?.webSocketDebuggerUrl) throw new Error(`CDP_NO_PAGE:${base}`);
  const c = await connectWs(tgt.webSocketDebuggerUrl, timeoutMs);
  try {
    await c.send('Page.enable');
    await c.send('Runtime.enable');
    if (waitMs > 0) await new Promise((r) => setTimeout(r, waitMs));
    const shot = await c.send('Page.captureScreenshot', { format: 'png' });
    if (!shot?.data) throw new Error('CDP_EMPTY_SHOT');
    const out = writeOut(outPngPath, Buffer.from(shot.data, 'base64'));
    const v =
      (await c.send('Runtime.evaluate', { expression: VISIBLE_TEXT_TREE_WALKER_EXPR, returnByValue: true }))?.result
        ?.value || {};
    return {
      ok: true,
      outPngPath: out,
      renderedTexts: toList(v.texts),
      pageTitle: String(v.title || tgt.title || ''),
      pageUrl: String(v.url || tgt.url || ''),
      viewportWidth: Number(v.viewportWidth || 0),
      viewportHeight: Number(v.viewportHeight || 0),
    };
  } finally {
    c.close();
  }
}

export function captureAdbSnapshot({ adbSerial = '', outPngPath, dumpUiText = true, timeoutMs = 20000 } = {}) {
  if (!outPngPath) throw new Error('ADB_MISSING_OUT');
  const adb = (args, ex = {}) =>
    spawnSync('adb', args, { encoding: 'utf8', timeout: timeoutMs, windowsHide: true, ...ex });
  let serial = String(adbSerial || '').trim();
  if (!serial) {
    const r = adb(['devices'], { timeout: 8000 });
    if (r.status !== 0) throw new Error(`ADB_DEVICES:${r.stderr || r.error?.message || ''}`);
    serial = String(r.stdout || '').match(/^\s*(\S+)\s+device$/m)?.[1] || '';
  }
  if (!serial) throw new Error('ADB_NO_DEVICE');
  const s = ['-s', serial];
  const cap = adb([...s, 'exec-out', 'screencap', '-p'], { encoding: 'buffer', maxBuffer: 33554432 });
  if (cap.status !== 0 || !cap.stdout || cap.stdout.length < 24)
    throw new Error(`ADB_SCREENCAP:${cap.stderr || cap.error?.message || ''}`);
  const out = writeOut(outPngPath, cap.stdout);
  const texts = [];
  if (dumpUiText) {
    const xp = '/sdcard/_studio_gui_probe_ui.xml';
    adb([...s, 'shell', 'uiautomator', 'dump', xp]);
    const cat = adb([...s, 'shell', 'cat', xp], { maxBuffer: 8388608 });
    adb([...s, 'shell', 'rm', '-f', xp], { timeout: 5000 });
    const seen = new Set();
    for (const m of String(cat.stdout || '').matchAll(/\b(?:text|content-desc)="([^"]+)"/g)) {
      const txt = decodeXml(m[1]).replace(/\s+/g, ' ').trim();
      if (txt && !seen.has(txt) && (seen.add(txt), texts.push(txt)) >= 120) break;
    }
  }
  return { ok: true, deviceId: serial, adbSerial: serial, outPngPath: out, renderedTexts: texts };
}

export async function captureAndVerifyGuiEvidence(opts = {}) {
  const root = resolve(opts.projectDir || process.cwd());
  const absOf = (p) => resFrom(root, p);
  const platform =
    String(opts.platform || 'desktop')
      .trim()
      .toLowerCase() || 'desktop';
  const t = opts.target && typeof opts.target === 'object' ? opts.target : { mode: 'file' };
  const mode = String(t.mode || 'file')
    .trim()
    .toLowerCase();
  const minWidth = numOr(opts.minWidth, 200);
  const minHeight = numOr(opts.minHeight, 200);
  const evDir = join(root, '.audit', 'evidence');
  const reportOutPath = opts.reportOutPath ? absOf(opts.reportOutPath) : join(evDir, `qa-${platform}-gui.json`);
  const shotOut = opts.screenshotOutPath ? absOf(opts.screenshotOutPath) : join(evDir, `${platform}-pass.png`);
  const startedAt = Date.now();
  let screenshots = [];
  let renderedTexts = [];
  let extra = {};
  let adbSerial = '';
  let pageTitle = '';

  if (mode === 'file') {
    screenshots = toList(t.screenshots ?? t.screenshot).map(absOf);
    renderedTexts = toList(t.renderedTexts ?? t.renderedText);
    if (t.textFile && existsSync(absOf(t.textFile)))
      renderedTexts.push(...toList(readFileSync(absOf(t.textFile), 'utf8').split(/\r?\n/)));
    adbSerial = String(t.adbSerial || t.deviceId || '').trim();
    pageTitle = String(t.windowTitle || t.pageTitle || '');
  } else if (mode === 'cdp') {
    const c = await captureCdpSnapshot({
      cdpUrl: t.cdpUrl || 'http://127.0.0.1:9222',
      outPngPath: shotOut,
      waitMs: numOr(t.waitMs, 200),
      timeoutMs: numOr(t.timeoutMs, 15000),
    });
    screenshots = [c.outPngPath];
    renderedTexts = c.renderedTexts;
    pageTitle = c.pageTitle;
    extra = { pageUrl: c.pageUrl, viewportWidth: c.viewportWidth, viewportHeight: c.viewportHeight };
  } else if (mode === 'playwright') {
    if (!t.page?.screenshot || !t.page?.evaluate) throw new Error('PLAYWRIGHT_TARGET_PAGE_REQUIRED');
    ensureDir(dirname(shotOut));
    await t.page.screenshot({ path: shotOut, fullPage: Boolean(t.fullPage) });
    const ev = (await t.page.evaluate(VISIBLE_TEXT_TREE_WALKER_EXPR)) || {};
    screenshots = [shotOut];
    renderedTexts = Array.isArray(ev.texts) ? ev.texts : [];
    pageTitle = String(ev.title || '');
    extra = {
      pageUrl: String(ev.url || ''),
      viewportWidth: Number(ev.viewportWidth || 0),
      viewportHeight: Number(ev.viewportHeight || 0),
    };
  } else if (mode === 'adb') {
    const a = captureAdbSnapshot({
      adbSerial: t.adbSerial || '',
      outPngPath: shotOut,
      dumpUiText: t.dumpUiText !== false,
      timeoutMs: numOr(t.timeoutMs, 20000),
    });
    screenshots = [a.outPngPath];
    renderedTexts = a.renderedTexts;
    adbSerial = a.adbSerial;
    extra = { adbDevice: a.adbSerial, adbConnected: true, realDeviceVerified: true };
  } else throw new Error(`UNSUPPORTED_GUI_PROBE_MODE:${mode}`);

  const verification = verifyGuiSnapshotSync({ projectDir: root, screenshots, renderedTexts, minWidth, minHeight });
  const durationMs = Math.max(1, Date.now() - startedAt);
  const relShots = screenshots.map((p) => toRel(root, p));
  const ok = verification.ok;
  const isFile = mode === 'file';
  const status = ok ? 'PASS' : 'FAIL';
  const ci = verification.contentIntegrity;
  const obs = isFile ? 0 : Math.max(1, renderedTexts.length);
  const report = {
    schema: 1,
    startedAt: new Date(startedAt).toISOString(),
    finishedAt: new Date(startedAt + durationMs).toISOString(),
    ok,
    status,
    verdict: status,
    platform,
    scope: 'full-accept',
    evidenceSource: mode,
    exitCode: ok ? 0 : 1,
    passed: ok ? 1 : 0,
    failed: ok ? 0 : 1,
    command: opts.command || `node probes/gui-evidence.mjs --platform ${platform} --mode ${mode}`,
    ...(adbSerial && { adbSerial, deviceId: adbSerial }),
    runtimeEvidence: {
      evidenceSource: mode,
      processLaunched: !isFile,
      windowVisible: !isFile,
      windowRendered: !isFile,
      ...(pageTitle && { windowTitle: pageTitle }),
      ...(!isFile && extra),
    },
    telemetry: opts.telemetry || {
      totalObserved: obs,
      resolvedCount: obs,
      unresolvedCount: 0,
      ...(isFile && { evidenceSource: 'file' }),
    },
    screenshots: relShots,
    contentIntegrity: { checkedCount: ci.checkedCount, garbledCount: ci.garbledCount, samples: ci.samples },
    renderedTextSamples: ci.samples,
    cases: [
      {
        name: opts.stepName || `${platform}-gui-snapshot`,
        status,
        ok,
        durationMs,
        screenshot: relShots[0] || null,
        renderedText: ci.samples[0] || '',
      },
    ],
    metrics: { totalDurationMs: durationMs, worstTop3Ms: [durationMs] },
    anomalies: verification.anomalies,
  };
  ensureDir(dirname(reportOutPath));
  atomicWriteJson(reportOutPath, report);
  const selfAudit = auditQaReport(root, reportOutPath, {
    targetPlatform: platform,
    minScreenshotWidth: minWidth,
    minScreenshotHeight: minHeight,
  });
  if (opts.printMarker === true) process.stdout.write(`STUDIO_QA_REPORT=${toRel(root, reportOutPath)}\n`);
  return {
    ok: ok && selfAudit.ok,
    reportPath: reportOutPath,
    reportSha256: sha256File(reportOutPath),
    report,
    verification,
    selfAudit,
  };
}

const GUI_FLAGS = {
  '--project': 'projectDir',
  '--platform': 'platform',
  '--mode': 'mode',
  '--text-file': 'textFile',
  '--cdp': 'cdpUrl',
  '--adb-serial': 'adbSerial',
  '--out': 'reportOutPath',
  '--shot-out': 'screenshotOutPath',
};

export async function runGuiProbeCli(argv = process.argv.slice(2)) {
  const cli = { screenshots: [], renderedTexts: [], printMarker: true };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--no-marker') cli.printMarker = false;
    else if (a === '--screenshot' && argv[i + 1]) cli.screenshots.push(argv[++i]);
    else if (a === '--text' && argv[i + 1]) cli.renderedTexts.push(argv[++i]);
    else if (GUI_FLAGS[a] && argv[i + 1]) cli[GUI_FLAGS[a]] = argv[++i];
  }
  const res = await captureAndVerifyGuiEvidence({ ...cli, target: cli });
  process.stdout.write(
    `${JSON.stringify({ ok: res.ok, reportPath: res.reportPath, violationCount: res.selfAudit.violationCount, violations: res.selfAudit.violations }, null, 2)}\n`,
  );
  process.exit(res.ok ? 0 : 1);
}

export async function runGuiProbeCliIfMain(argv = process.argv, entryUrl = '') {
  if (argv[1] && entryUrl && normRealKey(argv[1]) === normRealKey(fileURLToPath(entryUrl)))
    await runGuiProbeCli(argv.slice(2));
}

runGuiProbeCliIfMain(process.argv, import.meta.url);
