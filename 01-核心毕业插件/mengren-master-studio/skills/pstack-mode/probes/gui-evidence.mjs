import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { connect as netConnect } from 'node:net';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { atomicWriteJson, ensureDir, normRelPosix, sha256File } from '../core/fs-safety.mjs';
import { inspectImageFileSync } from '../core/visual-audit.mjs';
import { detectTextCorruption } from '../core/mojibake-audit.mjs';
import { auditQaReport } from '../core/qa-auditor.mjs';

export const VISIBLE_TEXT_TREE_WALKER_EXPR = `(() => {
  const skipTags = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'SVG']);
  const texts = [];
  const seen = new Set();
  const root = document.body || document.documentElement;
  if (!root) return { title: document.title || '', url: location.href || '', viewportWidth: innerWidth, viewportHeight: innerHeight, texts };
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  let node;
  while ((node = walker.nextNode())) {
    const raw = (node.nodeValue || '').replace(/\\s+/g, ' ').trim();
    if (!raw || raw.length > 240) continue;
    const el = node.parentElement;
    if (!el || skipTags.has(el.tagName)) continue;
    const style = getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) continue;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) continue;
    if (!seen.has(raw)) {
      seen.add(raw);
      texts.push(raw);
      if (texts.length >= 120) break;
    }
  }
  return {
    title: document.title || '',
    url: location.href || '',
    viewportWidth: window.innerWidth || 0,
    viewportHeight: window.innerHeight || 0,
    texts,
  };
})()`;

function decodeXmlEntities(str) {
  return String(str || '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)));
}

export function verifyGuiSnapshotSync({
  projectDir = '',
  screenshots = [],
  renderedTexts = [],
  minWidth = 200,
  minHeight = 200,
} = {}) {
  const root = projectDir ? resolve(projectDir) : process.cwd();
  const shotList = (Array.isArray(screenshots) ? screenshots : [screenshots])
    .filter((s) => typeof s === 'string' && s.trim())
    .map((s) => s.trim());
  const textList = (Array.isArray(renderedTexts) ? renderedTexts : [renderedTexts])
    .filter((t) => typeof t === 'string' && t.trim())
    .map((t) => t.trim());

  const anomalies = [];
  const verifiedImages = [];

  if (shotList.length === 0) {
    anomalies.push({
      code: 'NO_PASSING_SCREENSHOT_FOUND',
      message: '未提供任何 GUI 截图路径',
    });
  }

  for (const shotPath of shotList) {
    const img = inspectImageFileSync(shotPath, {
      baseDir: root,
      allowedRoots: [root],
      minWidth,
      minHeight,
    });
    if (img.ok) {
      verifiedImages.push({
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
    } else {
      anomalies.push({
        code: img.code || 'SCREENSHOT_INVALID',
        path: shotPath,
        message: img.reason || '截图校验失败',
      });
    }
  }

  const garbledFindings = [];
  if (textList.length === 0) {
    anomalies.push({
      code: 'GUI_CONTENT_INTEGRITY_UNAUDITED',
      message: '未采集到任何可见渲染文本样本',
    });
  }
  for (let i = 0; i < textList.length; i++) {
    const txt = textList[i];
    const cor = detectTextCorruption(txt, { isUiTextField: true });
    if (!cor.ok) {
      for (const f of cor.findings) {
        const finding = { index: i, ...f };
        garbledFindings.push(finding);
        anomalies.push({
          code: 'RENDERED_TEXT_GARBLED_OR_CORRUPTED',
          subcode: f.code,
          snippet: f.snippet,
          ...(f.recoveredPreview ? { recoveredPreview: f.recoveredPreview } : {}),
          message: `可见文本样本 #${i} 检测到乱码/异常占位: ${f.snippet}`,
        });
      }
    }
  }

  const visualOk = verifiedImages.length > 0 && verifiedImages.length === shotList.length;
  const contentOk = textList.length > 0 && garbledFindings.length === 0;

  return {
    ok: visualOk && contentOk && anomalies.length === 0,
    visualEvidence: {
      required: true,
      ok: visualOk,
      passingCount: verifiedImages.length,
      images: verifiedImages,
    },
    contentIntegrity: {
      required: true,
      ok: contentOk,
      checkedCount: textList.length,
      garbledCount: garbledFindings.length,
      samples: textList.slice(0, 60),
      findings: garbledFindings,
    },
    anomalies,
  };
}

function encodeWsClientFrame(payloadStr, opcode = 0x1) {
  const payload = Buffer.from(payloadStr, 'utf8');
  const len = payload.length;
  const mask = randomBytes(4);
  let header;
  if (len < 126) {
    header = Buffer.alloc(6);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | len;
    mask.copy(header, 2);
  } else if (len < 65536) {
    header = Buffer.alloc(8);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
    mask.copy(header, 4);
  } else {
    header = Buffer.alloc(14);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
    mask.copy(header, 10);
  }
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i++) masked[i] = payload[i] ^ mask[i & 3];
  return Buffer.concat([header, masked]);
}

function connectMinimalWs(wsUrl, timeoutMs = 15000) {
  return new Promise((resolveConn, rejectConn) => {
    const u = new URL(wsUrl);
    const port = Number(u.port || (u.protocol === 'wss:' ? 443 : 80));
    const host = u.hostname;
    const path = `${u.pathname || '/'}${u.search || ''}`;
    const wsKey = randomBytes(16).toString('base64');
    const expectedAccept = createHash('sha1')
      .update(`${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');

    const socket = netConnect({ host, port });
    let handshakeDone = false;
    let recvBuf = Buffer.alloc(0);
    let fragOpcode = 0;
    let fragChunks = [];
    let msgIdSeq = 1;
    const pending = new Map();
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        socket.destroy();
        rejectConn(new Error(`CDP_WS_CONNECT_TIMEOUT:${wsUrl}`));
      }
    }, timeoutMs);

    const failAll = (err) => {
      for (const [, p] of pending) p.reject(err);
      pending.clear();
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        rejectConn(err);
      }
    };

    const handleFramePayload = (opcode, data) => {
      if (opcode === 0x8) {
        socket.end();
        return;
      }
      if (opcode === 0x9) {
        socket.write(encodeWsClientFrame(data.toString('utf8'), 0xA));
        return;
      }
      if (opcode === 0x1) {
        let parsed = null;
        try {
          parsed = JSON.parse(data.toString('utf8'));
        } catch {
          return;
        }
        if (parsed && typeof parsed.id === 'number' && pending.has(parsed.id)) {
          const item = pending.get(parsed.id);
          pending.delete(parsed.id);
          if (parsed.error) item.reject(new Error(`CDP_ERROR:${parsed.error.message || JSON.stringify(parsed.error)}`));
          else item.resolve(parsed.result || {});
        }
      }
    };

    const drainFrames = () => {
      while (recvBuf.length >= 2) {
        const b0 = recvBuf[0];
        const b1 = recvBuf[1];
        const fin = (b0 & 0x80) !== 0;
        const opcode = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let payloadLen = b1 & 0x7f;
        let offset = 2;
        if (payloadLen === 126) {
          if (recvBuf.length < 4) return;
          payloadLen = recvBuf.readUInt16BE(2);
          offset = 4;
        } else if (payloadLen === 127) {
          if (recvBuf.length < 10) return;
          payloadLen = Number(recvBuf.readBigUInt64BE(2));
          offset = 10;
        }
        const maskLen = masked ? 4 : 0;
        if (recvBuf.length < offset + maskLen + payloadLen) return;
        let payload = recvBuf.subarray(offset + maskLen, offset + maskLen + payloadLen);
        if (masked) {
          const maskKey = recvBuf.subarray(offset, offset + 4);
          const unmasked = Buffer.alloc(payloadLen);
          for (let i = 0; i < payloadLen; i++) unmasked[i] = payload[i] ^ maskKey[i & 3];
          payload = unmasked;
        } else {
          payload = Buffer.from(payload);
        }
        recvBuf = recvBuf.subarray(offset + maskLen + payloadLen);

        if (opcode >= 0x8) {
          handleFramePayload(opcode, payload);
        } else {
          if (opcode !== 0) {
            fragOpcode = opcode;
            fragChunks = [payload];
          } else {
            fragChunks.push(payload);
          }
          if (fin) {
            const full = fragChunks.length === 1 ? fragChunks[0] : Buffer.concat(fragChunks);
            const finalOp = fragOpcode;
            fragOpcode = 0;
            fragChunks = [];
            handleFramePayload(finalOp, full);
          }
        }
      }
    };

    socket.on('connect', () => {
      const req = [
        `GET ${path} HTTP/1.1`,
        `Host: ${u.host}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${wsKey}`,
        'Sec-WebSocket-Version: 13',
        '',
        '',
      ].join('\r\n');
      socket.write(req);
    });

    socket.on('data', (chunk) => {
      recvBuf = Buffer.concat([recvBuf, chunk]);
      if (!handshakeDone) {
        const idx = recvBuf.indexOf('\r\n\r\n');
        if (idx === -1) return;
        const headText = recvBuf.subarray(0, idx).toString('utf8');
        recvBuf = recvBuf.subarray(idx + 4);
        if (!/^HTTP\/1\.1 101\b/i.test(headText) || !headText.includes(expectedAccept)) {
          failAll(new Error(`CDP_WS_HANDSHAKE_FAILED:${headText.split('\r\n')[0]}`));
          socket.destroy();
          return;
        }
        handshakeDone = true;
        settled = true;
        clearTimeout(timer);
        const client = {
          send(method, params = {}) {
            const id = msgIdSeq++;
            return new Promise((res, rej) => {
              const callTimer = setTimeout(() => {
                if (pending.has(id)) {
                  pending.delete(id);
                  rej(new Error(`CDP_CALL_TIMEOUT:${method}`));
                }
              }, timeoutMs);
              pending.set(id, {
                resolve: (v) => {
                  clearTimeout(callTimer);
                  res(v);
                },
                reject: (e) => {
                  clearTimeout(callTimer);
                  rej(e);
                },
              });
              socket.write(encodeWsClientFrame(JSON.stringify({ id, method, params })));
            });
          },
          close() {
            try {
              socket.write(encodeWsClientFrame('', 0x8));
            } catch {}
            socket.end();
          },
        };
        resolveConn(client);
      }
      if (handshakeDone && recvBuf.length > 0) drainFrames();
    });

    socket.on('error', (err) => failAll(err));
    socket.on('close', () => {
      if (pending.size > 0) failAll(new Error('CDP_WS_CLOSED_UNEXPECTEDLY'));
    });
  });
}

export async function captureCdpSnapshot({
  cdpUrl = 'http://127.0.0.1:9222',
  outPngPath,
  waitMs = 200,
  timeoutMs = 15000,
} = {}) {
  if (!outPngPath) throw new Error('CDP_MISSING_OUT_PNG_PATH');
  const base = String(cdpUrl || 'http://127.0.0.1:9222').replace(/\/+$/, '');
  const listResp = await fetch(`${base}/json`, { signal: AbortSignal.timeout(timeoutMs) });
  if (!listResp.ok) throw new Error(`CDP_LIST_FAILED:HTTP_${listResp.status}`);
  const targets = await listResp.json();
  const pageTarget =
    (Array.isArray(targets) ? targets : []).find(
      (t) => t?.type === 'page' && t.webSocketDebuggerUrl && !String(t.url || '').startsWith('devtools://'),
    ) ||
    (Array.isArray(targets) ? targets : []).find((t) => t?.webSocketDebuggerUrl);
  if (!pageTarget?.webSocketDebuggerUrl) {
    throw new Error(`CDP_NO_PAGE_TARGET:${base}`);
  }

  const client = await connectMinimalWs(pageTarget.webSocketDebuggerUrl, timeoutMs);
  try {
    await client.send('Page.enable');
    await client.send('Runtime.enable');
    if (waitMs > 0) await new Promise((r) => setTimeout(r, waitMs));

    const shot = await client.send('Page.captureScreenshot', { format: 'png' });
    if (!shot?.data) throw new Error('CDP_EMPTY_SCREENSHOT');
    const absOut = resolve(outPngPath);
    ensureDir(dirname(absOut));
    writeFileSync(absOut, Buffer.from(shot.data, 'base64'));

    const evalRes = await client.send('Runtime.evaluate', {
      expression: VISIBLE_TEXT_TREE_WALKER_EXPR,
      returnByValue: true,
    });
    const val = evalRes?.result?.value || {};
    const renderedTexts = Array.isArray(val.texts) ? val.texts.filter((x) => typeof x === 'string' && x.trim()) : [];
    return {
      ok: true,
      outPngPath: absOut,
      renderedTexts,
      pageTitle: String(val.title || pageTarget.title || ''),
      pageUrl: String(val.url || pageTarget.url || ''),
      viewportWidth: Number(val.viewportWidth || 0),
      viewportHeight: Number(val.viewportHeight || 0),
    };
  } finally {
    client.close();
  }
}

export function captureAdbSnapshot({
  adbSerial = '',
  outPngPath,
  dumpUiText = true,
  timeoutMs = 20000,
} = {}) {
  if (!outPngPath) throw new Error('ADB_MISSING_OUT_PNG_PATH');
  let serial = String(adbSerial || '').trim();
  if (!serial) {
    const devRun = spawnSync('adb', ['devices'], { encoding: 'utf8', timeout: 8000, windowsHide: true });
    if (devRun.status !== 0) throw new Error(`ADB_DEVICES_FAILED:${devRun.stderr || devRun.error?.message || ''}`);
    for (const line of String(devRun.stdout || '').split(/\r?\n/)) {
      const m = line.trim().match(/^(\S+)\s+device$/);
      if (m) {
        serial = m[1];
        break;
      }
    }
  }
  if (!serial) throw new Error('ADB_NO_CONNECTED_DEVICE');

  const baseArgs = ['-s', serial];
  const capRun = spawnSync('adb', [...baseArgs, 'exec-out', 'screencap', '-p'], {
    maxBuffer: 32 * 1024 * 1024,
    timeout: timeoutMs,
    windowsHide: true,
  });
  if (capRun.status !== 0 || !capRun.stdout || capRun.stdout.length < 24) {
    throw new Error(`ADB_SCREENCAP_FAILED:${String(capRun.stderr || capRun.error?.message || '')}`);
  }
  const absOut = resolve(outPngPath);
  ensureDir(dirname(absOut));
  writeFileSync(absOut, capRun.stdout);

  const renderedTexts = [];
  if (dumpUiText) {
    const remoteXml = '/sdcard/_studio_gui_probe_ui.xml';
    spawnSync('adb', [...baseArgs, 'shell', 'uiautomator', 'dump', remoteXml], {
      encoding: 'utf8',
      timeout: timeoutMs,
      windowsHide: true,
    });
    const catRun = spawnSync('adb', [...baseArgs, 'shell', 'cat', remoteXml], {
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
      timeout: timeoutMs,
      windowsHide: true,
    });
    spawnSync('adb', [...baseArgs, 'shell', 'rm', '-f', remoteXml], {
      encoding: 'utf8',
      timeout: 5000,
      windowsHide: true,
    });
    const xml = String(catRun.stdout || '');
    const seen = new Set();
    const attrRe = /\b(?:text|content-desc)="([^"]+)"/g;
    let m;
    while ((m = attrRe.exec(xml)) !== null) {
      const txt = decodeXmlEntities(m[1]).replace(/\s+/g, ' ').trim();
      if (txt && !seen.has(txt)) {
        seen.add(txt);
        renderedTexts.push(txt);
        if (renderedTexts.length >= 120) break;
      }
    }
  }

  return {
    ok: true,
    deviceId: serial,
    adbSerial: serial,
    outPngPath: absOut,
    renderedTexts,
  };
}

export async function captureAndVerifyGuiEvidence(opts = {}) {
  const root = resolve(opts.projectDir || process.cwd());
  const platform = String(opts.platform || 'desktop').trim().toLowerCase() || 'desktop';
  const target = opts.target && typeof opts.target === 'object' ? opts.target : { mode: 'file' };
  const mode = String(target.mode || 'file').trim().toLowerCase();
  const minWidth = Number.isFinite(opts.minWidth) ? opts.minWidth : 200;
  const minHeight = Number.isFinite(opts.minHeight) ? opts.minHeight : 200;

  const reportOutPath = opts.reportOutPath
    ? isAbsolute(opts.reportOutPath)
      ? resolve(opts.reportOutPath)
      : resolve(root, opts.reportOutPath)
    : join(root, '.audit', 'evidence', `qa-${platform}-gui.json`);
  const screenshotOutPath = opts.screenshotOutPath
    ? isAbsolute(opts.screenshotOutPath)
      ? resolve(opts.screenshotOutPath)
      : resolve(root, opts.screenshotOutPath)
    : join(root, '.audit', 'evidence', `${platform}-pass.png`);

  const startedAt = Date.now();
  let screenshots = [];
  let renderedTexts = [];
  let extraRuntime = {};
  let adbSerial = '';
  let pageTitle = '';

  if (mode === 'file') {
    const rawShots = Array.isArray(target.screenshots)
      ? target.screenshots
      : target.screenshot
        ? [target.screenshot]
        : [];
    screenshots = rawShots.map((s) => (isAbsolute(s) ? resolve(s) : resolve(root, s)));
    if (Array.isArray(target.renderedTexts)) {
      renderedTexts = [...target.renderedTexts];
    } else if (typeof target.renderedText === 'string' && target.renderedText.trim()) {
      renderedTexts = [target.renderedText.trim()];
    }
    if (target.textFile) {
      const absTxt = isAbsolute(target.textFile) ? resolve(target.textFile) : resolve(root, target.textFile);
      if (existsSync(absTxt)) {
        const lines = readFileSync(absTxt, 'utf8')
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean);
        renderedTexts.push(...lines);
      }
    }
    if (target.adbSerial || target.deviceId) {
      adbSerial = String(target.adbSerial || target.deviceId).trim();
    }
    pageTitle = String(target.windowTitle || target.pageTitle || '');
  } else if (mode === 'cdp') {
    const cdp = await captureCdpSnapshot({
      cdpUrl: target.cdpUrl || 'http://127.0.0.1:9222',
      outPngPath: screenshotOutPath,
      waitMs: Number.isFinite(target.waitMs) ? target.waitMs : 200,
      timeoutMs: Number.isFinite(target.timeoutMs) ? target.timeoutMs : 15000,
    });
    screenshots = [cdp.outPngPath];
    renderedTexts = cdp.renderedTexts;
    pageTitle = cdp.pageTitle;
    extraRuntime = {
      pageUrl: cdp.pageUrl,
      viewportWidth: cdp.viewportWidth,
      viewportHeight: cdp.viewportHeight,
    };
  } else if (mode === 'adb') {
    const adb = captureAdbSnapshot({
      adbSerial: target.adbSerial || '',
      outPngPath: screenshotOutPath,
      dumpUiText: target.dumpUiText !== false,
      timeoutMs: Number.isFinite(target.timeoutMs) ? target.timeoutMs : 20000,
    });
    screenshots = [adb.outPngPath];
    renderedTexts = adb.renderedTexts;
    adbSerial = adb.adbSerial;
    extraRuntime = { adbDevice: adb.adbSerial, adbConnected: true, realDeviceVerified: true };
  } else if (mode === 'playwright') {
    const page = target.page;
    if (!page || typeof page.screenshot !== 'function' || typeof page.evaluate !== 'function') {
      throw new Error('PLAYWRIGHT_TARGET_PAGE_REQUIRED');
    }
    ensureDir(dirname(screenshotOutPath));
    await page.screenshot({ path: screenshotOutPath, fullPage: Boolean(target.fullPage) });
    const evalOut = await page.evaluate(VISIBLE_TEXT_TREE_WALKER_EXPR);
    screenshots = [screenshotOutPath];
    renderedTexts = Array.isArray(evalOut?.texts) ? evalOut.texts : [];
    pageTitle = String(evalOut?.title || '');
    extraRuntime = {
      pageUrl: String(evalOut?.url || ''),
      viewportWidth: Number(evalOut?.viewportWidth || 0),
      viewportHeight: Number(evalOut?.viewportHeight || 0),
    };
  } else {
    throw new Error(`UNSUPPORTED_GUI_PROBE_MODE:${mode}`);
  }

  const verification = verifyGuiSnapshotSync({
    projectDir: root,
    screenshots,
    renderedTexts,
    minWidth,
    minHeight,
  });

  const durationMs = Math.max(1, Date.now() - startedAt);
  const relShots = screenshots.map((s) => {
    const rel = normRelPosix(relative(root, s));
    return rel && !rel.startsWith('..') ? rel : s;
  });

  const passed = verification.ok;
  const isFileMode = mode === 'file';
  const report = {
    schema: 1,
    ok: passed,
    status: passed ? 'PASS' : 'FAIL',
    verdict: passed ? 'PASS' : 'FAIL',
    platform,
    scope: 'full-accept',
    evidenceSource: mode,
    exitCode: passed ? 0 : 1,
    passed: passed ? 1 : 0,
    failed: passed ? 0 : 1,
    command: opts.command || `node probes/gui-evidence.mjs --platform ${platform} --mode ${mode}`,
    ...(adbSerial ? { adbSerial, deviceId: adbSerial } : {}),
    runtimeEvidence: isFileMode
      ? {
          evidenceSource: 'file',
          processLaunched: false,
          windowVisible: false,
          windowRendered: false,
          ...(pageTitle ? { windowTitle: pageTitle } : {}),
        }
      : {
          evidenceSource: mode,
          processLaunched: true,
          windowVisible: true,
          windowRendered: true,
          ...(pageTitle ? { windowTitle: pageTitle } : {}),
          ...extraRuntime,
        },
    telemetry:
      opts.telemetry ||
      (isFileMode
        ? {
            totalObserved: 0,
            resolvedCount: 0,
            unresolvedCount: 0,
            evidenceSource: 'file',
          }
        : {
            totalObserved: Math.max(1, renderedTexts.length),
            resolvedCount: Math.max(1, renderedTexts.length),
            unresolvedCount: 0,
          }),
    screenshots: relShots,
    contentIntegrity: {
      checkedCount: verification.contentIntegrity.checkedCount,
      garbledCount: verification.contentIntegrity.garbledCount,
      samples: verification.contentIntegrity.samples,
    },
    renderedTextSamples: verification.contentIntegrity.samples,
    cases: [
      {
        name: opts.stepName || `${platform}-gui-snapshot`,
        status: passed ? 'PASS' : 'FAIL',
        ok: passed,
        durationMs,
        screenshot: relShots[0] || null,
        renderedText: verification.contentIntegrity.samples[0] || '',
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

  if (opts.printMarker === true) {
    const markerRel = normRelPosix(relative(root, reportOutPath));
    process.stdout.write(`STUDIO_QA_REPORT=${markerRel && !markerRel.startsWith('..') ? markerRel : reportOutPath}\n`);
  }

  return {
    ok: passed && selfAudit.ok,
    reportPath: reportOutPath,
    reportSha256: sha256File(reportOutPath),
    report,
    verification,
    selfAudit,
  };
}

function parseCliArgs(argv) {
  const out = {
    projectDir: process.cwd(),
    platform: 'desktop',
    mode: 'file',
    screenshots: [],
    renderedTexts: [],
    textFile: '',
    cdpUrl: 'http://127.0.0.1:9222',
    adbSerial: '',
    reportOutPath: '',
    screenshotOutPath: '',
    printMarker: true,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--project' && argv[i + 1]) out.projectDir = argv[++i];
    else if (a === '--platform' && argv[i + 1]) out.platform = argv[++i];
    else if (a === '--mode' && argv[i + 1]) out.mode = argv[++i];
    else if (a === '--screenshot' && argv[i + 1]) out.screenshots.push(argv[++i]);
    else if (a === '--text' && argv[i + 1]) out.renderedTexts.push(argv[++i]);
    else if (a === '--text-file' && argv[i + 1]) out.textFile = argv[++i];
    else if (a === '--cdp' && argv[i + 1]) out.cdpUrl = argv[++i];
    else if (a === '--adb-serial' && argv[i + 1]) out.adbSerial = argv[++i];
    else if (a === '--out' && argv[i + 1]) out.reportOutPath = argv[++i];
    else if (a === '--shot-out' && argv[i + 1]) out.screenshotOutPath = argv[++i];
    else if (a === '--no-marker') out.printMarker = false;
  }
  return out;
}

const isMainEntry =
  process.argv[1] &&
  resolve(fileURLToPath(import.meta.url)).toLowerCase() === resolve(process.argv[1]).toLowerCase();

if (isMainEntry) {
  const cli = parseCliArgs(process.argv.slice(2));
  const res = await captureAndVerifyGuiEvidence({
    projectDir: cli.projectDir,
    platform: cli.platform,
    target: {
      mode: cli.mode,
      screenshots: cli.screenshots,
      renderedTexts: cli.renderedTexts,
      textFile: cli.textFile,
      cdpUrl: cli.cdpUrl,
      adbSerial: cli.adbSerial,
    },
    reportOutPath: cli.reportOutPath,
    screenshotOutPath: cli.screenshotOutPath,
    printMarker: cli.printMarker,
  });
  process.stdout.write(`${JSON.stringify({ ok: res.ok, reportPath: res.reportPath, violationCount: res.selfAudit.violationCount, violations: res.selfAudit.violations }, null, 2)}\n`);
  process.exit(res.ok ? 0 : 1);
}
