import { createHmac, randomBytes } from 'node:crypto';
import { copyFileSync, existsSync, lstatSync, readdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import {
  atomicWriteJson,
  ensureDir,
  isPlainObject,
  loadProjectProfile,
  normRelPosix,
  safeReadJson,
  sha256File,
  sha256Text,
} from './fs-safety.mjs';
import { detectProjectGuiPlatformsLite } from './surface.mjs';
import { classifyVerifyCommand, AD_HOC_LOCAL_PROBE_RE } from './robot-registry.mjs';
import { patchTrustedProtectedSnapshot } from './audit-snapshot.mjs';

const MAX_FUTURE_CLOCK_SKEW_MS = 60_000;
const SEAL_KEY_FILENAME = '.studio-seal.key';

function resolveGeminiConfigDir() {
  return process.env.STUDIO_GEMINI_CONFIG_DIR
    ? resolve(process.env.STUDIO_GEMINI_CONFIG_DIR)
    : join(homedir(), '.gemini', 'config');
}

export function resolveSealKeyPath() {
  if (process.env.STUDIO_GATE_SEAL_KEY_FILE) return resolve(process.env.STUDIO_GATE_SEAL_KEY_FILE);
  return join(resolveGeminiConfigDir(), SEAL_KEY_FILENAME);
}

export function ensureSealKeyFile(keyPath = resolveSealKeyPath()) {
  if (existsSync(keyPath)) {
    try {
      const existing = readFileSync(keyPath, 'utf8').trim();
      if (/^[0-9a-f]{64}$/i.test(existing) || existing.length >= 32) return existing;
    } catch {}
  }
  const fresh = randomBytes(32).toString('hex');
  try {
    ensureDir(dirname(keyPath));
    writeFileSync(keyPath, `${fresh}\n`, { encoding: 'utf8', mode: 0o600 });
  } catch {}
  return fresh;
}

function parseTimestampMs(val) {
  if (typeof val === 'number' && Number.isFinite(val) && val > 0) return val;
  if (typeof val === 'string' && val.trim()) {
    const asNum = Number(val);
    if (Number.isFinite(asNum) && asNum > 0) return asNum;
    const parsed = Date.parse(val);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  return 0;
}

export function normalizeEvidencePlatformToken(raw) {
  const s = String(raw || '').trim().toLowerCase().replace(/^full-accept-/, '');
  if (!s) return null;
  if (['desktop', 'windows', 'win32', 'win', 'macos', 'linux', 'tauri', 'electron'].includes(s)) return 'desktop';
  if (['android', 'mobile', 'apk', 'aab'].includes(s)) return 'android';
  if (['web', 'browser', 'h5'].includes(s)) return 'web';
  if (['server', 'backend', 'api'].includes(s)) return 'server';
  if (['ios', 'iphone', 'ipad'].includes(s)) return 'ios';
  return null;
}

export function getSealKey(rootDir = '') {
  if (process.env.STUDIO_GATE_SEAL_KEY) return String(process.env.STUDIO_GATE_SEAL_KEY);
  const baseKey = ensureSealKeyFile();
  if (rootDir && process.env.STUDIO_SEAL_PER_PROJECT === '1') {
    return sha256Text(`${baseKey}|${resolve(rootDir)}`);
  }
  return baseKey;
}

export function canonicalizePayload(val) {
  if (val === null || typeof val !== 'object') return val;
  if (Array.isArray(val)) return val.map(canonicalizePayload);
  const out = {};
  for (const key of Object.keys(val).sort()) {
    if (val[key] !== undefined) out[key] = canonicalizePayload(val[key]);
  }
  return out;
}

function computeReceiptSignature(obj, rootDir = '') {
  const clone = { ...(obj && typeof obj === 'object' ? obj : {}) };
  delete clone.integritySig;
  const canonical = JSON.stringify(canonicalizePayload(clone));
  return createHmac('sha256', getSealKey(rootDir)).update(canonical, 'utf8').digest('hex');
}

export function verifyReceiptSignature(obj, rootDir = '') {
  if (!obj || typeof obj !== 'object' || typeof obj.integritySig !== 'string' || !obj.integritySig) {
    return false;
  }
  return computeReceiptSignature(obj, rootDir) === obj.integritySig;
}

function normalizeVisualEvidencePayload(visualEvidence, root) {
  if (!isPlainObject(visualEvidence)) {
    return { required: false, ok: true, passingCount: 0, images: [] };
  }
  const rawImgs = Array.isArray(visualEvidence.images)
    ? visualEvidence.images
    : Array.isArray(visualEvidence.verifiedImages)
      ? visualEvidence.verifiedImages
      : [];
  const images = rawImgs
    .filter((it) => isPlainObject(it))
    .map((it) => {
      const rawPath = String(it.absPath || it.path || '').trim();
      const absPath = rawPath ? (isAbsolute(rawPath) ? resolve(rawPath) : resolve(root, rawPath)) : '';
      const relPath = it.relPath || (absPath && root ? normRelPosix(relative(root, absPath)) : rawPath);
      const sha = typeof it.sha256 === 'string' && it.sha256.trim()
        ? it.sha256.trim().toLowerCase()
        : absPath && existsSync(absPath)
          ? (sha256File(absPath) || '')
          : '';
      return {
        path: absPath || rawPath,
        absPath: absPath || rawPath,
        relPath,
        sha256: sha,
        ...(it.format ? { format: it.format } : {}),
        ...(Number.isFinite(it.width) ? { width: it.width } : {}),
        ...(Number.isFinite(it.height) ? { height: it.height } : {}),
        ...(Number.isFinite(it.bytes) ? { bytes: it.bytes } : {}),
      };
    });
  return {
    required: visualEvidence.required === true,
    ok: visualEvidence.ok !== false,
    passingCount: Number.isFinite(visualEvidence.passingCount) ? visualEvidence.passingCount : images.length,
    images,
  };
}

function buildLayeredDigests(fp, primaryPlat) {
  if (!isPlainObject(fp)) {
    return {
      productCodeDigest: null,
      platformProductDigest: null,
      testScriptDigest: null,
      platformTestDigest: null,
      docsDigest: null,
    };
  }
  const productCodeDigest = fp.productCodeDigest || fp.digest || null;
  const platKey = normalizeEvidencePlatformToken(primaryPlat);
  const platformProductDigest =
    (platKey && fp.productDigestByPlatform?.[platKey]) || productCodeDigest;
  const testScriptDigest = fp.testScriptDigest || null;
  const platformTestDigest =
    (platKey && fp.testDigestByPlatform?.[platKey]) || testScriptDigest;
  const docsDigest = fp.docsDigest || null;
  return {
    productCodeDigest,
    platformProductDigest,
    testScriptDigest,
    platformTestDigest,
    docsDigest,
  };
}

export function writeVerifiedRuntimeReceipt(opts = {}) {
  const root = resolve(opts.projectDir || opts.workspaceDir || process.cwd());
  const scope = String(opts.scope || 'platform').toLowerCase();
  const platform = String(opts.platform || opts.receiptKey || 'desktop').toLowerCase();
  const coveredPlatforms = Array.isArray(opts.coveredPlatforms)
    ? [...new Set(opts.coveredPlatforms.map((p) => String(p || '').toLowerCase()).filter(Boolean))]
    : [normalizeEvidencePlatformToken(platform) || platform];
  const primaryPlat = coveredPlatforms.length === 1 ? coveredPlatforms[0] : normalizeEvidencePlatformToken(platform);
  const verifiedAtMs = Number.isFinite(opts.verifiedAtMs) && opts.verifiedAtMs > 0 ? opts.verifiedAtMs : Date.now();
  const timestamp = opts.timestamp || opts.verifiedAt || new Date(verifiedAtMs).toISOString();

  const fp = isPlainObject(opts.fp) ? opts.fp : isPlainObject(opts.layeredFp) ? opts.layeredFp : null;
  const layeredDigests = isPlainObject(opts.layeredDigests)
    ? opts.layeredDigests
    : buildLayeredDigests(fp, primaryPlat);
  const treeDigest =
    opts.treeDigest ??
    layeredDigests.productCodeDigest ??
    fp?.productCodeDigest ??
    fp?.digest ??
    null;

  const rawQaReportPaths = Array.isArray(opts.qaReportPaths) ? [...opts.qaReportPaths] : [];
  const qaReportPaths = [];
  const originalQaReportPaths = [];
  const qaReportSha256s = isPlainObject(opts.qaReportSha256s) ? { ...opts.qaReportSha256s } : {};
  const receiptKey = String(opts.receiptKey || platform);
  const safeReceiptSlug = receiptKey.replace(/[^a-z0-9_-]+/gi, '_');
  const boundDir = join(root, '.audit', 'receipt-reports');

  for (let idx = 0; idx < rawQaReportPaths.length; idx++) {
    const rp = rawQaReportPaths[idx];
    const absRp = isAbsolute(rp) ? resolve(rp) : resolve(root, rp);
    originalQaReportPaths.push(rp);
    if (existsSync(absRp)) {
      const h = sha256File(absRp);
      let boundAbs = absRp;
      try {
        ensureDir(boundDir);
        const boundName = `${safeReceiptSlug}-${verifiedAtMs}-${idx}.json`;
        boundAbs = join(boundDir, boundName);
        copyFileSync(absRp, boundAbs);
      } catch {
        boundAbs = absRp;
      }
      const boundRel = normRelPosix(relative(root, boundAbs));
      const mapKey = boundRel && !boundRel.startsWith('..') ? boundRel : boundAbs;
      qaReportPaths.push(boundAbs);
      if (h) {
        qaReportSha256s[mapKey] = h;
        const origRel = normRelPosix(relative(root, absRp));
        const origKey = origRel && !origRel.startsWith('..') ? origRel : absRp;
        if (!qaReportSha256s[origKey]) qaReportSha256s[origKey] = h;
      }
    } else {
      qaReportPaths.push(rp);
    }
  }

  const visualEvidence = normalizeVisualEvidencePayload(opts.visualEvidence, root);
  const contentIntegrity = isPlainObject(opts.contentIntegrity)
    ? opts.contentIntegrity
    : { required: false, ok: true, auditedReportCount: 0, sampledTextCount: 0, garbledCount: 0 };

  const absArtifact = opts.artifactPath
    ? isAbsolute(opts.artifactPath)
      ? resolve(opts.artifactPath)
      : resolve(root, opts.artifactPath)
    : null;
  const artifactSha256 =
    opts.artifactSha256 || (absArtifact && existsSync(absArtifact) ? sha256File(absArtifact) : null);

  const auditDir = join(root, '.audit');
  ensureDir(auditDir);
  const receiptPath = opts.receiptPath ? resolve(opts.receiptPath) : join(auditDir, `runtime-verify-${receiptKey}.json`);
  const updatedSnapRels = [normRelPosix(relative(root, receiptPath))];
  for (const qrp of qaReportPaths) {
    const relQ = normRelPosix(relative(root, resolve(qrp)));
    if (relQ && !relQ.startsWith('..')) updatedSnapRels.push(relQ);
  }

  const receipt = {
    schema: 5,
    ok: opts.ok === true,
    scope,
    platform: receiptKey,
    coveredPlatforms,
    surfaceKind: opts.surfaceKind || 'cli',
    visualEvidence,
    contentIntegrity,
    visualInspection: isPlainObject(opts.visualInspection)
      ? opts.visualInspection
      : { declared: false, ok: false, inspectedSha256s: [] },
    projectDir: root,
    command: String(opts.command || '').slice(0, 400),
    scenarios: String(opts.scenarios || '').slice(0, 400),
    exitCode: Number.isFinite(opts.exitCode) ? opts.exitCode : opts.ok === true ? 0 : 1,
    abortedSignal: opts.abortedSignal || null,
    timedOut: Boolean(opts.timedOut),
    fatalOutputHit: Boolean(opts.fatalOutputHit),
    evidenceFailure: opts.evidenceFailure || null,
    qaReportPaths,
    originalQaReportPaths,
    qaReportSha256s,
    qaAudit: opts.qaAudit ?? null,
    androidRuntimeEvidenceOk: opts.androidRuntimeEvidenceOk ?? null,
    error: opts.error || null,
    durationMs: Number.isFinite(opts.durationMs) ? opts.durationMs : 0,
    verifiedAtMs,
    verifiedAt: timestamp,
    timestamp,
    treeDigest,
    layeredDigests,
    artifactPath: absArtifact,
    artifactSha256,
    stdoutTail: String(opts.stdoutTail || '').slice(-1000),
    stderrTail: String(opts.stderrTail || '').slice(-600),
  };
  receipt.integritySig = computeReceiptSignature(receipt, root);
  atomicWriteJson(receiptPath, receipt);
  if (opts.ok === true && receiptKey.startsWith('full-accept-')) {
    const legacyPath = join(auditDir, 'runtime-verify-full-accept.json');
    if (legacyPath !== receiptPath && existsSync(legacyPath)) {
      const legacyDoc = safeReadJson(legacyPath, null);
      const legacyTs = Number(legacyDoc?.verifiedAtMs || 0);
      const newPlat = receiptKey.replace(/^full-accept-/i, '').toLowerCase();
      const legacyPlats = Array.isArray(legacyDoc?.coveredPlatforms)
        ? legacyDoc.coveredPlatforms.map((p) => String(p || '').toLowerCase()).filter(Boolean)
        : [];
      const coversOtherValidPlatform =
        legacyDoc?.ok === true &&
        legacyPlats.some((p) => p !== newPlat);
      if (!coversOtherValidPlatform && (!legacyDoc || legacyTs < verifiedAtMs)) {
        try {
          const archDir = join(auditDir, 'archive');
          ensureDir(archDir);
          renameSync(legacyPath, join(archDir, `superseded-full-accept-${Date.now()}.json`));
          updatedSnapRels.push('.audit/runtime-verify-full-accept.json');
        } catch {}
      }
    }
  }
  try {
    patchTrustedProtectedSnapshot(root, updatedSnapRels);
  } catch {}
  return { ok: true, receiptPath, receipt };
}

function receiptCoversPlatform(doc, requestedPlatform) {
  if (requestedPlatform === 'full-accept') return doc.scope === 'full-accept';
  if (requestedPlatform.startsWith('full-accept-')) {
    const targetPlat = requestedPlatform.slice('full-accept-'.length);
    if (doc.scope !== 'full-accept') return false;
    if (doc.platform === requestedPlatform || doc.platform === targetPlat) return true;
    return Array.isArray(doc.coveredPlatforms) && doc.coveredPlatforms.includes(targetPlat);
  }
  if (requestedPlatform === 'runtime') return true;
  if (doc.platform === requestedPlatform) return true;
  if (Array.isArray(doc.coveredPlatforms)) return doc.coveredPlatforms.includes(requestedPlatform);
  return false;
}

function hasStructuredEvidenceMetrics(doc) {
  if (verifyReceiptSignature(doc)) return true;
  if (doc.exitCode !== 0) return false;
  if (typeof doc.durationMs === 'number' && doc.durationMs >= 0) return true;
  if (typeof doc.passed === 'number' && doc.passed > 0) return true;
  if (typeof doc.total === 'number' && doc.total > 0) return true;
  if (Array.isArray(doc.checks) && doc.checks.length > 0) return true;
  if (Array.isArray(doc.scenarios) && doc.scenarios.length > 0) return true;
  if (Array.isArray(doc.steps) && doc.steps.length > 0) return true;
  return false;
}

export function detectEvidenceFilePlatforms(fileName, doc, rawHead = '') {
  if (isPlainObject(doc)) {
    const structuredPlats = new Set();
    let hasExplicitWildcard = false;
    const rawTokens = [
      doc.platform,
      doc.targetPlatform,
      doc?.target?.platform,
      ...(Array.isArray(doc.coveredPlatforms) ? doc.coveredPlatforms : []),
      ...(Array.isArray(doc.platforms) ? doc.platforms : []),
    ];
    for (const tok of rawTokens) {
      const s = String(tok || '').trim().toLowerCase();
      if (!s) continue;
      if (s === 'all' || s === 'full-accept' || s === 'runtime' || s === 'general') {
        hasExplicitWildcard = true;
        continue;
      }
      const norm = normalizeEvidencePlatformToken(s);
      if (norm) structuredPlats.add(norm);
    }
    if (structuredPlats.size > 0) return [...structuredPlats];
    if (hasExplicitWildcard) return [];
  }

  const base = basename(String(fileName || ''));
  if (base) {
    const filePlats = new Set();
    const hasMobileHint = /(?:^|[^a-z0-9])(?:android|mobile|ios)(?=$|[^a-z0-9])/i.test(base);
    if (/(?:^|[^a-z0-9])(?:android|apk|aab|mobile|autotest)(?=$|[^a-z0-9])|手机/i.test(base)) filePlats.add('android');
    if (
      /(?:^|[^a-z0-9])(?:desktop|windows|win32|electron|webview2|ui-probe)(?=$|[^a-z0-9])|\.exe\b|桌面/i.test(base) ||
      (!hasMobileHint && /(?:^|[^a-z0-9])tauri(?=$|[^a-z0-9])/i.test(base))
    ) {
      filePlats.add('desktop');
    }
    if (/(?:^|[^a-z0-9])(?:server|backend|api-test|systemd)(?=$|[^a-z0-9])/i.test(base)) filePlats.add('server');
    if (/(?:^|[^a-z0-9])(?:web|playwright|cypress|browser)(?=$|[^a-z0-9])/i.test(base)) filePlats.add('web');
    if (/(?:^|[^a-z0-9])(?:ios|iphone|ipad|simulator)(?=$|[^a-z0-9])/i.test(base)) filePlats.add('ios');
    if (filePlats.size > 0) return [...filePlats];
  }

  const cleaned = String(rawHead || '')
    .slice(0, 2000)
    .replace(/https?:\/\/tauri\.localhost(?::\d+)?[^\s"'`<>)}\]]*/gi, '');
  const bodyPlats = new Set();
  const hasAndroidBody = /(?<![a-z0-9_])(?:android|apk|aab|adb|gradle|mobile|autotest)(?![a-z0-9_])|手机/i.test(cleaned);
  if (hasAndroidBody) bodyPlats.add('android');
  const hasStrongDesktopBody =
    /(?<![a-z0-9_])(?:desktop|windows|win32|electron|webview2|ui-probe|src-tauri)(?![a-z0-9_])|\.exe\b|桌面/i.test(cleaned);
  const hasTauriBody = /(?<![a-z0-9_])tauri(?![a-z0-9_])/i.test(cleaned);
  if (hasStrongDesktopBody || (hasTauriBody && !hasAndroidBody)) bodyPlats.add('desktop');
  if (/(?<![a-z0-9_])(?:web|playwright|cypress|browser)(?![a-z0-9_])|(?<![a-z0-9_])localhost:\d+/i.test(cleaned)) bodyPlats.add('web');
  if (/(?<![a-z0-9_])(?:server|backend|api-test|systemd)(?![a-z0-9_])/i.test(cleaned)) bodyPlats.add('server');
  if (/(?<![a-z0-9_])(?:ios|iphone|ipad|xcrun|xcodebuild|simulator)(?![a-z0-9_])/i.test(cleaned)) bodyPlats.add('ios');
  return [...bodyPlats];
}

function inspectEvidenceDocFailure(doc, displayName) {
  if (!isPlainObject(doc)) return null;
  if (doc.exitCode !== undefined && Number(doc.exitCode) !== 0) {
    return `证据文件 ${displayName} 记录 exitCode=${doc.exitCode}`;
  }
  if (doc.ok === false || doc.passed === false) {
    return `证据文件 ${displayName} 记录失败状态`;
  }
  if (typeof doc.failed === 'number' && doc.failed > 0) {
    return `证据文件 ${displayName} 记录 failed=${doc.failed}`;
  }
  return null;
}

export function checkRecentEvidenceFailure(root, sinceMs = 0, opts = {}) {
  const explicitPaths = Array.isArray(opts?.explicitOutputPaths) ? opts.explicitOutputPaths.filter(Boolean) : [];
  if (explicitPaths.length > 0) {
    for (const p of explicitPaths) {
      if (!existsSync(p)) continue;
      try {
        const st = statSync(p);
        if (!st.isFile() || st.size >= 2 * 1024 * 1024) continue;
        const doc = safeReadJson(p, null);
        const failure = inspectEvidenceDocFailure(doc, basename(p));
        if (failure) return failure;
      } catch {}
    }
    return null;
  }

  const evDir = join(root, '.audit', 'evidence');
  if (!existsSync(evDir)) return null;
  let names = [];
  try {
    names = readdirSync(evDir).filter((f) => f.endsWith('.json'));
  } catch {
    return null;
  }

  const targetPlatforms = new Set();
  for (const p of Array.isArray(opts?.coveredPlatforms) ? opts.coveredPlatforms : []) {
    const norm = normalizeEvidencePlatformToken(p);
    if (norm) targetPlatforms.add(norm);
  }
  if (opts?.platform) {
    const norm = normalizeEvidencePlatformToken(opts.platform);
    if (norm) targetPlatforms.add(norm);
  }

  const latestPassMap = {};
  if (isPlainObject(opts?.latestPassAtByPlatform)) {
    for (const [k, v] of Object.entries(opts.latestPassAtByPlatform)) {
      const ts = Number(v || 0);
      if (ts <= 0) continue;
      const norm = normalizeEvidencePlatformToken(k);
      const mapKey = norm || (String(k).toLowerCase() === 'runtime' ? 'runtime' : null);
      if (mapKey) latestPassMap[mapKey] = Math.max(latestPassMap[mapKey] || 0, ts);
    }
  }

  const entries = [];
  for (const f of names) {
    const full = join(evDir, f);
    try {
      const st = statSync(full);
      if (st.mtimeMs >= sinceMs - 2000 && st.size < 512 * 1024) {
        entries.push({ name: f, full, mtimeMs: st.mtimeMs, size: st.size });
      }
    } catch {}
  }
  entries.sort((a, b) => b.mtimeMs - a.mtimeMs);
  for (const item of entries.slice(0, 16)) {
    let raw = '';
    try {
      raw = readFileSync(item.full, 'utf8');
    } catch {
      continue;
    }
    let doc = null;
    try {
      doc = JSON.parse(raw.replace(/^\uFEFF/, ''));
    } catch {
      continue;
    }
    if (!isPlainObject(doc)) continue;

    const evPlats = detectEvidenceFilePlatforms(item.name, doc, raw);
    if (targetPlatforms.size > 0 && evPlats.length > 0 && !evPlats.some((p) => targetPlatforms.has(p))) continue;

    if (Object.keys(latestPassMap).length > 0) {
      if (evPlats.length > 0 && evPlats.every((p) => Number(latestPassMap[p] || 0) > item.mtimeMs)) continue;
      if (evPlats.length === 0 && targetPlatforms.size > 0 && [...targetPlatforms].every((p) => Number(latestPassMap[p] || 0) > item.mtimeMs)) {
        continue;
      }
      if (evPlats.length === 0 && targetPlatforms.size === 0 && Number(latestPassMap.runtime || 0) > item.mtimeMs) continue;
    }

    const failure = inspectEvidenceDocFailure(doc, item.name);
    if (failure) return failure;
  }
  return null;
}

function checkLayeredFingerprintMatch(doc, platform, currentTreeDigest, layeredFp) {
  const platKey = normalizeEvidencePlatformToken(platform);
  const receiptLayered = isPlainObject(doc.layeredDigests) ? doc.layeredDigests : null;
  const curFp = isPlainObject(layeredFp)
    ? layeredFp
    : isPlainObject(currentTreeDigest)
      ? currentTreeDigest
      : null;

  if (curFp && curFp.isGit !== false && !curFp.productCodeDigest && !curFp.digest) {
    return {
      ok: false,
      reason: 'FINGERPRINT_UNAVAILABLE_DRIFT:无法获取当前仓库指纹（git 异常或超时），按 Fail-Closed 视为已漂移',
    };
  }

  if (receiptLayered && curFp) {
    const curPlatProd = (platKey && curFp.productDigestByPlatform?.[platKey]) || curFp.productCodeDigest || curFp.digest || null;
    const recPlatProd = receiptLayered.platformProductDigest || receiptLayered.productCodeDigest || doc.treeDigest || null;
    if (!curPlatProd) {
      return {
        ok: false,
        reason: 'FINGERPRINT_UNAVAILABLE_DRIFT:当前平台产品源码指纹缺失，按 Fail-Closed 视为已漂移',
      };
    }
    if (recPlatProd && curPlatProd !== recPlatProd) {
      return { ok: false, reason: `RECEIPT_TREE_DRIFT:${basename(doc.platform || 'receipt')} 本端产品源码在验收后发生改动` };
    }

    if (platKey) {
      const curPlatTest = curFp.testDigestByPlatform?.[platKey] || null;
      const recPlatTest = receiptLayered.platformTestDigest || null;
      if (curPlatTest && recPlatTest && curPlatTest !== recPlatTest) {
        return { ok: false, reason: `RECEIPT_TEST_SCRIPT_DRIFT:${platKey} 专属测试/机器人脚本已改动，需重跑 ${platKey} 端验证` };
      }
    } else if (curFp.testScriptDigest && receiptLayered.testScriptDigest && curFp.testScriptDigest !== receiptLayered.testScriptDigest) {
      return { ok: false, reason: 'RECEIPT_TEST_SCRIPT_DRIFT:通用测试/机器人脚本已改动，需重跑验证' };
    }
    return { ok: true, layeredMatched: true };
  }

  const scalarDigest =
    typeof currentTreeDigest === 'string' && currentTreeDigest
      ? currentTreeDigest
      : curFp?.productCodeDigest || curFp?.digest || null;
  const docDigest = receiptLayered?.productCodeDigest || doc.treeDigest || null;
  if (curFp && !scalarDigest) {
    return {
      ok: false,
      reason: 'FINGERPRINT_UNAVAILABLE_DRIFT:当前源码指纹缺失，按 Fail-Closed 视为已漂移',
    };
  }
  if (scalarDigest && docDigest && docDigest !== scalarDigest) {
    return { ok: false, reason: 'RECEIPT_TREE_DRIFT:源码在真机验证后又发生了改动' };
  }
  return { ok: true, layeredMatched: false };
}

function normalizeInspectArgs(workspaceDir, arg2, arg3, arg4, arg5) {
  if (isPlainObject(arg2)) {
    return {
      root: resolve(workspaceDir),
      platform: String(arg2.platform || 'runtime'),
      sinceMs: Number(arg2.sinceMs || 0),
      currentTreeDigest: arg2.currentTreeDigest ?? null,
      layeredFp: arg2.fp || arg2.layeredFp || null,
      invalidatedAt: Number(arg2.invalidatedAt || 0),
      profile: isPlainObject(arg2.profile) ? arg2.profile : null,
    };
  }
  return {
    root: resolve(workspaceDir),
    platform: String(arg2 || 'runtime'),
    sinceMs: Number(arg3 || 0),
    currentTreeDigest: arg4 ?? null,
    layeredFp: isPlainObject(arg4) ? arg4 : null,
    invalidatedAt: Number(arg5 || 0),
    profile: null,
  };
}

export function inspectValidRuntimeProofOnDisk(workspaceDir, arg2 = {}, arg3 = 0, arg4 = null, arg5 = 0) {
  const { root, platform, sinceMs, currentTreeDigest, layeredFp, invalidatedAt, profile: optProfile } = normalizeInspectArgs(
    workspaceDir,
    arg2,
    arg3,
    arg4,
    arg5,
  );
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return { ok: false, reason: 'NO_AUDIT_DIR' };

  const profile = optProfile || loadProjectProfile(root);
  const projectGuiPlatforms = detectProjectGuiPlatformsLite(root, profile);
  const isServerRequest = platform === 'server' || platform === 'full-accept-server';
  const isExplicitGuiPlatformRequest =
    platform === 'android' ||
    platform === 'full-accept-android' ||
    platform === 'ios' ||
    platform === 'full-accept-ios' ||
    platform === 'web' ||
    platform === 'full-accept-web';
  const isDesktopGuiRequest =
    (platform === 'desktop' || platform === 'full-accept-desktop') &&
    projectGuiPlatforms.includes('desktop');
  const isGeneralGuiRequest =
    (platform === 'full-accept' || platform === 'runtime') &&
    projectGuiPlatforms.length > 0;
  const isPlatformGuiRequest =
    !isServerRequest && (isExplicitGuiPlatformRequest || isDesktopGuiRequest || isGeneralGuiRequest);

  const receiptCandidates = [];
  if (platform === 'full-accept') {
    receiptCandidates.push(join(auditDir, 'runtime-verify-full-accept.json'));
  } else if (platform.startsWith('full-accept-')) {
    receiptCandidates.push(join(auditDir, `runtime-verify-${platform}.json`));
    receiptCandidates.push(join(auditDir, 'runtime-verify-full-accept.json'));
  } else {
    receiptCandidates.push(join(auditDir, `runtime-verify-${platform}.json`));
    receiptCandidates.push(join(auditDir, `runtime-verify-full-accept-${platform}.json`));
    receiptCandidates.push(join(auditDir, 'runtime-verify-full-accept.json'));
    if (platform === 'runtime') {
      for (const p of ['desktop', 'android', 'web', 'server']) {
        receiptCandidates.push(
          join(auditDir, `runtime-verify-full-accept-${p}.json`),
          join(auditDir, `runtime-verify-${p}.json`),
        );
      }
    }
  }

  const loadedCandidates = [];
  for (const rp of [...new Set(receiptCandidates)]) {
    if (!existsSync(rp)) continue;
    const doc = safeReadJson(rp, null);
    if (!doc) continue;
    if (!verifyReceiptSignature(doc, root)) {
      return { ok: false, reason: `SIGNATURE_INVALID:${basename(rp)}（疑似手改伪造回执）` };
    }
    loadedCandidates.push({ rp, doc, verifiedAt: Number(doc.verifiedAtMs || 0) });
  }
  loadedCandidates.sort((a, b) => b.verifiedAt - a.verifiedAt);

  let lastRejectReason = null;
  for (const { rp, doc, verifiedAt } of loadedCandidates) {
    if (!receiptCoversPlatform(doc, platform)) {
      lastRejectReason = `PLATFORM_NOT_COVERED:${basename(rp)} 未覆盖 ${platform}`;
      continue;
    }
    if (doc.ok !== true || Number(doc.exitCode) !== 0) {
      return { ok: false, reason: `RECEIPT_FAILED:${basename(rp)}` };
    }
    if (verifiedAt > Date.now() + MAX_FUTURE_CLOCK_SKEW_MS) {
      return { ok: false, reason: `RECEIPT_FUTURE_TIMESTAMP:${basename(rp)} 时间戳异常超前当前时间` };
    }
    const cmdCls = classifyVerifyCommand(doc.command || '', [], root, profile);
    if (!cmdCls.ok) {
      return { ok: false, reason: `INVALID_UNIT_TEST_COMMAND:${basename(rp)} (${cmdCls.code})` };
    }
    if (
      Number(doc.schema || 0) < 4 ||
      doc.qaAudit?.ok !== true ||
      Number(doc.qaAudit?.violationCount ?? -1) !== 0 ||
      Number(doc.qaAudit?.reportCount || 0) <= 0 ||
      !Array.isArray(doc.qaReportPaths) ||
      doc.qaReportPaths.length === 0
    ) {
      return {
        ok: false,
        reason: `RECEIPT_UNAUDITED_OR_LEGACY:${basename(rp)} 缺少 schema>=4 与 0 违规结构化 QA 报告审计结果`,
      };
    }

    const isGuiProofRequired =
      doc.surfaceKind === 'gui' || doc.surfaceKind === 'mixed' || isPlatformGuiRequest;
    if (isGuiProofRequired) {
      if (Number(doc.schema || 0) < 5) {
        return {
          ok: false,
          reason: `GUI_RECEIPT_LEGACY_SCHEMA_FORBIDDEN:${basename(rp)}（GUI 端拒收旧版 schema<5 盲测回执，请重跑带真屏截图与零乱码审计的 --run-verified）`,
        };
      }
      if (
        doc.visualEvidence?.required !== true ||
        doc.visualEvidence?.ok !== true ||
        !Array.isArray(doc.visualEvidence?.images) ||
        doc.visualEvidence.images.length < 1
      ) {
        return {
          ok: false,
          reason: `GUI_VISUAL_EVIDENCE_MISSING:${basename(rp)} 缺少有效通过态真屏截图证据`,
        };
      }
      for (const img of doc.visualEvidence.images) {
        const rawImgPath = String(img?.absPath || img?.path || '').trim();
        const expectedImgSha = typeof img?.sha256 === 'string' ? img.sha256.trim().toLowerCase() : '';
        const absImg = rawImgPath
          ? isAbsolute(rawImgPath)
            ? resolve(rawImgPath)
            : resolve(root, rawImgPath)
          : '';
        if (!absImg || !existsSync(absImg) || !/^[0-9a-f]{64}$/.test(expectedImgSha)) {
          return {
            ok: false,
            reason: `GUI_SCREENSHOT_MISSING_OR_TAMPERED:${basename(absImg || 'unknown')} 通过态截图缺失或缺少有效哈希`,
          };
        }
        const actualImgSha = sha256File(absImg);
        if (!actualImgSha || actualImgSha.toLowerCase() !== expectedImgSha) {
          return {
            ok: false,
            reason: `GUI_SCREENSHOT_MISSING_OR_TAMPERED:${basename(absImg)} 截图文件已被篡改，与签发时哈希不一致`,
          };
        }
      }
      if (
        doc.contentIntegrity?.required !== true ||
        doc.contentIntegrity?.ok !== true ||
        Number(doc.contentIntegrity?.garbledCount ?? 1) !== 0
      ) {
        return {
          ok: false,
          reason: `GUI_CONTENT_INTEGRITY_MISSING:${basename(rp)} 缺少零乱码可见文本内容完整性审计证据`,
        };
      }
    }

    const shaMap = isPlainObject(doc.qaReportSha256s) ? doc.qaReportSha256s : null;
    if (!shaMap || Object.keys(shaMap).length === 0) {
      return {
        ok: false,
        reason: `QA_REPORT_SHA_MISSING:${basename(rp)} 缺少 QA 报告哈希锁定字段`,
      };
    }
    for (const rawReportPath of doc.qaReportPaths) {
      const absReport = isAbsolute(rawReportPath) ? resolve(rawReportPath) : resolve(root, rawReportPath);
      const relKey = normRelPosix(relative(root, absReport));
      const expectedSha = shaMap[relKey] || shaMap[rawReportPath] || shaMap[absReport];
      if (!expectedSha || !existsSync(absReport)) {
        return {
          ok: false,
          reason: `QA_REPORT_MISSING:${basename(absReport)} 已缺失或未登记哈希`,
        };
      }
      const actualReportSha = sha256File(absReport);
      if (!actualReportSha || actualReportSha !== expectedSha) {
        return {
          ok: false,
          reason: `QA_REPORT_SHA_MISMATCH:${basename(absReport)} 内容已被篡改，与签发时哈希不一致`,
        };
      }
    }

    const coversAndroid =
      platform === 'android' ||
      platform === 'full-accept-android' ||
      (Array.isArray(doc.coveredPlatforms) && doc.coveredPlatforms.includes('android'));
    if (coversAndroid && doc.androidRuntimeEvidenceOk !== true) {
      return {
        ok: false,
        reason: `ANDROID_RUNTIME_EVIDENCE_MISSING:${basename(rp)} 缺少真实 Android 设备运行证据`,
      };
    }
    if (invalidatedAt > 0 && verifiedAt <= invalidatedAt) {
      return { ok: false, reason: `RECEIPT_INVALIDATED_BY_ABORT:${basename(rp)} 已被验证强杀/中断水印作废` };
    }
    if (sinceMs > 0 && verifiedAt < sinceMs - 1500) {
      lastRejectReason = `RECEIPT_STALE:${basename(rp)} 早于最新改码或构建`;
      continue;
    }

    const fpCheck = checkLayeredFingerprintMatch(doc, platform, currentTreeDigest, layeredFp);
    if (!fpCheck.ok) {
      return { ok: false, reason: fpCheck.reason };
    }

    if (doc.artifactPath && doc.artifactSha256 && existsSync(doc.artifactPath)) {
      const actualSha = sha256File(doc.artifactPath);
      if (actualSha && actualSha !== doc.artifactSha256) {
        return { ok: false, reason: `ARTIFACT_SHA_DRIFT:${basename(doc.artifactPath)} 与实测产物不一致` };
      }
    }
    return { ok: true, source: 'signed_receipt', path: rp, doc };
  }

  if (platform === 'full-accept' || platform.startsWith('full-accept-')) {
    return { ok: false, reason: lastRejectReason || `NO_FRESH_FULL_ACCEPT_ROBOT_PROOF:${platform}` };
  }
  if (isPlatformGuiRequest) {
    return { ok: false, reason: lastRejectReason || `NO_FRESH_RUNTIME_PROOF:${platform}:GUI_SIGNED_RECEIPT_REQUIRED` };
  }

  const evDir = join(auditDir, 'evidence');
  if (existsSync(evDir)) {
    let names = [];
    try {
      names = readdirSync(evDir).filter((f) => f.endsWith('.json'));
    } catch {}
    const files = [];
    for (const f of names) {
      const full = join(evDir, f);
      try {
        const st = statSync(full);
        if (
          st.mtimeMs >= sinceMs - 1500 &&
          st.mtimeMs <= Date.now() + MAX_FUTURE_CLOCK_SKEW_MS &&
          (invalidatedAt <= 0 || st.mtimeMs > invalidatedAt) &&
          st.size < 512 * 1024
        ) {
          files.push({ name: f, full, mtimeMs: st.mtimeMs, size: st.size });
        }
      } catch {}
    }
    files.sort((a, b) => b.mtimeMs - a.mtimeMs);

    for (const item of files.slice(0, 12)) {
      if (AD_HOC_LOCAL_PROBE_RE.test(item.name) || /\bprobe-/i.test(item.name)) continue;
      const doc = safeReadJson(item.full, null);
      if (!isPlainObject(doc)) continue;
      if (doc.adHoc === true || doc.partial === true) continue;
      const rawJson = JSON.stringify(doc).slice(0, 4000);
      if (AD_HOC_LOCAL_PROBE_RE.test(rawJson) || /["'](?:\.audit[\\/])?probe-/i.test(rawJson)) continue;
      const explicitFail =
        (doc.exitCode !== undefined && Number(doc.exitCode) !== 0) ||
        doc.ok === false ||
        doc.passed === false ||
        (typeof doc.failed === 'number' && doc.failed > 0);
      if (explicitFail) continue;
      if (!hasStructuredEvidenceMetrics(doc)) continue;
      const detectedPlats = detectEvidenceFilePlatforms(item.name, doc, rawJson);
      if (platform === 'runtime' || detectedPlats.length === 0 || detectedPlats.includes(platform)) {
        return { ok: true, source: 'evidence_json', path: item.full, doc };
      }
    }
  }

  return { ok: false, reason: lastRejectReason || `NO_FRESH_RUNTIME_PROOF:${platform}` };
}

export function collectLatestPassAtByPlatform(root, sinceMs = 0, currentTreeDigest = null, invalidatedAt = 0) {
  const passMap = {};
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return passMap;
  let names = [];
  try {
    names = readdirSync(auditDir).filter((f) => /^runtime-verify-.+\.json$/i.test(f));
  } catch {
    return passMap;
  }
  for (const name of names) {
    const rp = join(auditDir, name);
    const doc = safeReadJson(rp, null);
    if (!doc || !verifyReceiptSignature(doc, root)) continue;
    if (doc.ok !== true || Number(doc.exitCode) !== 0) continue;
    if (!classifyVerifyCommand(doc.command || '', [], root, null).ok) continue;
    const verifiedAt = Number(doc.verifiedAtMs || 0);
    if (verifiedAt <= 0 || verifiedAt > Date.now() + MAX_FUTURE_CLOCK_SKEW_MS) continue;
    if (invalidatedAt > 0 && verifiedAt <= invalidatedAt) continue;
    if (sinceMs > 0 && verifiedAt < sinceMs - 1500) continue;
    const fpOk = checkLayeredFingerprintMatch(doc, doc.platform || 'runtime', currentTreeDigest, isPlainObject(currentTreeDigest) ? currentTreeDigest : null);
    if (!fpOk.ok) continue;
    if (doc.artifactPath && doc.artifactSha256 && existsSync(doc.artifactPath)) {
      const actualSha = sha256File(doc.artifactPath);
      if (actualSha && actualSha !== doc.artifactSha256) continue;
    }
    const platTokens = [doc.platform, ...(Array.isArray(doc.coveredPlatforms) ? doc.coveredPlatforms : [])];
    let recordedSpecific = false;
    for (const p of platTokens) {
      const norm = normalizeEvidencePlatformToken(p);
      if (norm) {
        passMap[norm] = Math.max(passMap[norm] || 0, verifiedAt);
        recordedSpecific = true;
      }
    }
    if (!recordedSpecific) passMap.runtime = Math.max(passMap.runtime || 0, verifiedAt);
  }
  return passMap;
}

export function deriveCircuitBreakerReasonKinds({ corrupt = false, blockingReasons = [], missingRoles = [] } = {}) {
  if (corrupt) return ['CIRCUIT_BREAKER_CORRUPT'];
  const reasons = Array.isArray(blockingReasons) ? blockingReasons.map((r) => String(r || '').trim()).filter(Boolean) : [];
  const roles = Array.isArray(missingRoles) ? missingRoles.map((r) => String(r || '').trim()).filter(Boolean) : [];
  const kinds = new Set();
  if (roles.length > 0) kinds.add('MISSING_ROLE');
  for (const r of reasons) {
    if (/SNAPSHOT_TAMPER_DETECTED|篡改受保护治理文件|事后快照比对检测到/i.test(r)) kinds.add('SNAPSHOT_TAMPER');
    else if (/GUI_VISUAL_INSPECTION_MISSING|缺门禁\s*9/i.test(r)) kinds.add('VISUAL_INSPECTION_MISSING');
    else if (/缺门禁\s*7|五岗物理分权|pstack-(?:architect|builder|comment-sicko|qa-monkey)/i.test(r)) kinds.add('MISSING_ROLE');
    else if (/红灯合同|verify-latest-/i.test(r)) kinds.add('CONTRACT_FAILED');
    else if (/MISSING_FULL_ACCEPT_ROBOT/i.test(r)) kinds.add('MISSING_ROBOT');
    else if (/熔断文件损坏|CORRUPT/i.test(r)) kinds.add('CIRCUIT_BREAKER_CORRUPT');
    else if (/真机探针失败|最新测试失败|VERIFY_ABORTED|EXIT_|FAILED/i.test(r)) kinds.add('VERIFY_FAILED');
    else kinds.add('MISSING_RECEIPT');
  }
  if (kinds.size === 0) return ['MISSING_RECEIPT'];
  if (kinds.size === 1 && kinds.has('VISUAL_INSPECTION_MISSING') && roles.length === 0) {
    return ['VISUAL_INSPECTION_ONLY'];
  }
  return [...kinds];
}

export function readSignedCircuitBreaker(workspaceDir, state = null) {
  const stateCb = isPlainObject(state?.circuitBreaker) ? state.circuitBreaker : null;
  const stateTripped = stateCb?.tripped === true;
  const stateTrippedAtMs = parseTimestampMs(stateCb?.trippedAtMs || stateCb?.trippedAt);
  const stateHasV2Fields =
    Array.isArray(stateCb?.requiredPlatforms) &&
    (stateCb.requiredPlatforms.length > 0 ||
      (Array.isArray(stateCb?.failedPlatforms) && stateCb.failedPlatforms.length > 0) ||
      (Array.isArray(stateCb?.passedPlatforms) && stateCb.passedPlatforms.length > 0) ||
      (Array.isArray(stateCb?.pendingPlatforms) && stateCb.pendingPlatforms.length > 0));

  const stateBlockingReasons = Array.isArray(stateCb?.blockingReasons) ? [...stateCb.blockingReasons] : [];
  const stateMissingRoles = Array.isArray(stateCb?.missingRoles) ? [...stateCb.missingRoles] : [];
  const stateReasonKinds =
    Array.isArray(stateCb?.reasonKinds) && stateCb.reasonKinds.length > 0
      ? [...new Set(stateCb.reasonKinds.map((x) => String(x || '').trim()).filter(Boolean))]
      : stateTripped
        ? deriveCircuitBreakerReasonKinds({ blockingReasons: stateBlockingReasons, missingRoles: stateMissingRoles })
        : [];

  const baseStatus = {
    tripped: stateTripped,
    corrupt: false,
    corruptReason: null,
    schema: stateTripped ? (stateHasV2Fields ? 2 : 1) : 0,
    trippedAtMs: stateTripped ? stateTrippedAtMs : 0,
    treeDigest: typeof stateCb?.treeDigest === 'string' && stateCb.treeDigest ? stateCb.treeDigest : null,
    requiredPlatforms: Array.isArray(stateCb?.requiredPlatforms) ? [...stateCb.requiredPlatforms] : [],
    failedPlatforms: Array.isArray(stateCb?.failedPlatforms) ? [...stateCb.failedPlatforms] : [],
    passedPlatforms: Array.isArray(stateCb?.passedPlatforms) ? [...stateCb.passedPlatforms] : [],
    pendingPlatforms: Array.isArray(stateCb?.pendingPlatforms) ? [...stateCb.pendingPlatforms] : [],
    blockingReasons: stateBlockingReasons,
    unresolvedBlockers: Array.isArray(stateCb?.unresolvedBlockers) ? [...stateCb.unresolvedBlockers] : [],
    reasonKinds: stateReasonKinds,
    missingRoles: stateMissingRoles,
  };

  const corruptRes = (corruptReason) => ({
    ...baseStatus,
    tripped: true,
    corrupt: true,
    corruptReason,
    schema: 0,
    reasonKinds: ['CIRCUIT_BREAKER_CORRUPT'],
  });

  if (!workspaceDir) return baseStatus;
  const root = resolve(workspaceDir);
  const auditDir = join(root, '.audit');
  let auditLst;
  try {
    auditLst = lstatSync(auditDir);
  } catch (err) {
    if (err && err.code === 'ENOENT') return baseStatus;
    return corruptRes('STAT_FAILED');
  }
  if (auditLst.isSymbolicLink() || !auditLst.isDirectory()) return corruptRes('SYMLINK_OR_NON_FILE');

  const cbPath = join(auditDir, 'gate-circuit-breaker.json');
  let lst;
  try {
    lst = lstatSync(cbPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return baseStatus;
    return corruptRes('STAT_FAILED');
  }
  if (lst.isSymbolicLink() || !lst.isFile()) return corruptRes('SYMLINK_OR_NON_FILE');
  let doc = null;
  try {
    const raw = readFileSync(cbPath, 'utf8').replace(/^\uFEFF/, '');
    doc = raw.trim() ? JSON.parse(raw) : null;
  } catch {
    return corruptRes('INVALID_JSON');
  }
  if (!isPlainObject(doc)) return corruptRes('INVALID_JSON');
  const docSchema = Number(doc.schema || 0);
  if (docSchema >= 2 && (typeof doc.integritySig !== 'string' || !doc.integritySig)) {
    return corruptRes('SIGNATURE_MISSING');
  }
  if (doc.integritySig !== undefined && !verifyReceiptSignature(doc, root)) {
    return corruptRes('SIGNATURE_INVALID');
  }
  if (doc.tripped !== true) return corruptRes('INVALID_TRIPPED_STATE');
  const diskTrippedAtMs =
    parseTimestampMs(doc.trippedAtMs) ||
    parseTimestampMs(doc.trippedAt) ||
    Math.floor(lst.mtimeMs || 0);
  const blockingReasons = Array.isArray(doc.blockingReasons) ? [...doc.blockingReasons] : baseStatus.blockingReasons;
  const missingRoles = Array.isArray(doc.missingRoles)
    ? [...new Set(doc.missingRoles.map((x) => String(x || '').trim()).filter(Boolean))]
    : baseStatus.missingRoles;
  const reasonKinds =
    Array.isArray(doc.reasonKinds) && doc.reasonKinds.length > 0
      ? [...new Set(doc.reasonKinds.map((x) => String(x || '').trim()).filter(Boolean))]
      : deriveCircuitBreakerReasonKinds({ blockingReasons, missingRoles });
  return {
    tripped: true,
    corrupt: false,
    corruptReason: null,
    schema: docSchema >= 2 ? 2 : 1,
    trippedAtMs: Math.max(diskTrippedAtMs, stateTripped ? stateTrippedAtMs : 0),
    treeDigest: typeof doc.treeDigest === 'string' && doc.treeDigest ? doc.treeDigest : baseStatus.treeDigest,
    requiredPlatforms: Array.isArray(doc.requiredPlatforms) ? [...doc.requiredPlatforms] : baseStatus.requiredPlatforms,
    failedPlatforms: Array.isArray(doc.failedPlatforms) ? [...doc.failedPlatforms] : baseStatus.failedPlatforms,
    passedPlatforms: Array.isArray(doc.passedPlatforms) ? [...doc.passedPlatforms] : baseStatus.passedPlatforms,
    pendingPlatforms: Array.isArray(doc.pendingPlatforms) ? [...doc.pendingPlatforms] : baseStatus.pendingPlatforms,
    blockingReasons,
    unresolvedBlockers: Array.isArray(doc.unresolvedBlockers) ? [...doc.unresolvedBlockers] : baseStatus.unresolvedBlockers,
    reasonKinds,
    missingRoles,
  };
}

export const readCircuitBreakerStatus = readSignedCircuitBreaker;

export function writeSignedCircuitBreaker(workspaceDir, cbDoc = {}) {
  const root = resolve(workspaceDir);
  const now = Number.isFinite(cbDoc.trippedAtMs) && cbDoc.trippedAtMs > 0 ? cbDoc.trippedAtMs : Date.now();
  const blockingReasons = Array.isArray(cbDoc.blockingReasons) ? cbDoc.blockingReasons.slice(0, 8) : [];
  const missingRoles = Array.isArray(cbDoc.missingRoles)
    ? [...new Set(cbDoc.missingRoles.map((x) => String(x || '').trim()).filter(Boolean))]
    : [];
  const reasonKinds =
    Array.isArray(cbDoc.reasonKinds) && cbDoc.reasonKinds.length > 0
      ? [...new Set(cbDoc.reasonKinds.map((x) => String(x || '').trim()).filter(Boolean))]
      : deriveCircuitBreakerReasonKinds({ blockingReasons, missingRoles });
  const payload = {
    schema: 2,
    ok: false,
    tripped: true,
    trippedAtMs: now,
    trippedAt: cbDoc.trippedAt || new Date(now).toISOString(),
    totalTrips: Number.isFinite(cbDoc.totalTrips) ? cbDoc.totalTrips : 1,
    treeDigest: cbDoc.treeDigest || null,
    requiredPlatforms: Array.isArray(cbDoc.requiredPlatforms) ? [...new Set(cbDoc.requiredPlatforms)] : [],
    failedPlatforms: Array.isArray(cbDoc.failedPlatforms) ? [...new Set(cbDoc.failedPlatforms)] : [],
    passedPlatforms: Array.isArray(cbDoc.passedPlatforms) ? [...new Set(cbDoc.passedPlatforms)] : [],
    pendingPlatforms: Array.isArray(cbDoc.pendingPlatforms) ? [...new Set(cbDoc.pendingPlatforms)] : [],
    blockingReasons,
    unresolvedBlockers: Array.isArray(cbDoc.unresolvedBlockers) ? cbDoc.unresolvedBlockers.slice(0, 8) : [],
    reasonKinds,
    missingRoles,
  };
  payload.integritySig = computeReceiptSignature(payload, root);
  const cbPath = join(root, '.audit', 'gate-circuit-breaker.json');
  ensureDir(join(root, '.audit'));
  atomicWriteJson(cbPath, payload);
  try {
    patchTrustedProtectedSnapshot(root, ['.audit/gate-circuit-breaker.json']);
  } catch {}
  return { ok: true, path: cbPath, doc: payload };
}

export function clearCircuitBreaker(workspaceDir) {
  if (!workspaceDir) return false;
  const root = resolve(workspaceDir);
  const cbPath = join(root, '.audit', 'gate-circuit-breaker.json');
  try {
    const lst = lstatSync(cbPath);
    if (lst.isSymbolicLink() || !lst.isFile()) return false;
    unlinkSync(cbPath);
    try {
      patchTrustedProtectedSnapshot(root, ['.audit/gate-circuit-breaker.json']);
    } catch {}
    return true;
  } catch (err) {
    if (err && err.code === 'ENOENT') return true;
    return false;
  }
}
