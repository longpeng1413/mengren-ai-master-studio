import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { appendFileSync, existsSync, lstatSync, readdirSync, readFileSync, statSync, unlinkSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  atomicWriteJson,
  computeReceiptSignature,
  ensureDir,
  isPlainObject,
  loadProjectProfile,
  normRelPosix,
  normalizePathKey,
  parseTimestampMs,
  safeReadJson,
  sha256File,
  sha256Text,
  signAndWriteJson,
  verifyReceiptSignature,
} from './fs-safety.mjs';
import { resFrom } from './shell-parse.mjs';
import { detectProjectGuiPlatformsLite } from './surface.mjs';
import { AD_HOC_LOCAL_PROBE_RE, classifyVerifyCommand } from './robot-registry.mjs';
import { inspectRootVerdict } from './qa-auditor.mjs';
import { patchTrustedProtectedSnapshot } from './audit-snapshot.mjs';

const MAX_FUTURE_CLOCK_SKEW_MS = 60_000;

export function normalizeEvidencePlatformToken(raw) {
  const s = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/^full-accept-/, '');
  if (!s) return null;
  if (/^(?:desktop|windows|win32|win|macos|linux|tauri|electron)$/.test(s)) return 'desktop';
  if (/^(?:android|mobile|apk|aab)$/.test(s)) return 'android';
  if (/^(?:web|browser|h5)$/.test(s)) return 'web';
  if (/^(?:server|backend|api)$/.test(s)) return 'server';
  return /^(?:ios|iphone|ipad)$/.test(s) ? 'ios' : null;
}

export function sealRuntimeReceiptFile(receiptPath, receiptDoc, rootDir = '') {
  const base = basename(String(receiptPath || ''));
  if (!/^runtime-verify-.+\.json$/i.test(base)) throw new Error('INVALID_RUNTIME_RECEIPT_PATH');
  if (!isPlainObject(receiptDoc) || !Number.isFinite(Number(receiptDoc.verifiedAtMs)))
    throw new Error('INVALID_RUNTIME_RECEIPT_PAYLOAD');
  return signAndWriteJson(receiptPath, receiptDoc, rootDir);
}

export function sealStagedReceiptFile(p, doc, rootDir = '') {
  if (!/^\.recover-staged-[A-Za-z0-9._-]+\.tmp$/i.test(basename(String(p || ''))))
    throw new Error('INVALID_STAGED_RECEIPT_PATH');
  if (!isPlainObject(doc) || !Number.isFinite(Number(doc.verifiedAtMs)))
    throw new Error('INVALID_RUNTIME_RECEIPT_PAYLOAD');
  return signAndWriteJson(p, doc, rootDir);
}

export function writeSignedPendingEventFile(p, ev, rootDir = '') {
  if (!/^[A-Za-z0-9._-]+\.json$/i.test(basename(String(p || ''))) || !isPlainObject(ev) || !ev.eventId)
    throw new Error('INVALID_PENDING_EVENT_FILE');
  return signAndWriteJson(p, ev, rootDir);
}

const WITNESS_NOOP_RE = /^(?:true|:|echo|printf|write-output|rem|exit)$/i;

const binName = (b) => basename(String(b || '').replace(/^["']|["']$/g, '')).replace(/\.(?:exe|cmd|bat)$/i, '');

function resolveCmdScriptKey(root, bin, args) {
  if (!/^(?:node|python3?|py|pwsh|powershell|bash|sh)$/i.test(binName(bin))) return '';
  const f = (args || []).find((a) => a && !String(a).startsWith('-'));
  if (!f) return '';
  const abs = isAbsolute(f) ? resolve(f) : resolve(root, f);
  return existsSync(abs) ? normalizePathKey(abs) : '';
}

export function createTargetWitnessSession(rootDir, selfScriptAbs = '') {
  const root = resolve(rootDir || process.cwd());
  const auditDir = join(root, '.audit');
  ensureDir(auditDir);
  const nonce = randomBytes(16).toString('hex');
  const witnessPath = join(auditDir, `.witness-${Date.now()}-${nonce.slice(0, 8)}.jsonl`);
  const cli = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'hooks', 'cli-dispatch.mjs');
  const selfNorm = selfScriptAbs ? normalizePathKey(selfScriptAbs) : '';
  return {
    nonce,
    witnessPath,
    selfScriptAbs: selfNorm,
    env: {
      ...process.env,
      STUDIO_EXEC_WITNESS_FILE: witnessPath,
      STUDIO_EXEC_WITNESS_NONCE: nonce,
      STUDIO_EXEC_WITNESS_ROOT: root,
      STUDIO_EXEC_WITNESS_CLI: cli,
      ...(selfNorm && { STUDIO_EXEC_WITNESS_SELF_SCRIPT: selfNorm }),
    },
  };
}

export function runWitnessedTargetProcess({
  workspaceDir = '',
  commandArgs = [],
  stdinText = '',
  witnessFile = '',
  witnessNonce = '',
  label = '',
  selfScriptAbs = '',
} = {}) {
  const env = process.env;
  const root = resolve(workspaceDir || env.STUDIO_EXEC_WITNESS_ROOT || process.cwd());
  const wFile = witnessFile || env.STUDIO_EXEC_WITNESS_FILE || '';
  const wNonce = witnessNonce || env.STUDIO_EXEC_WITNESS_NONCE || '';
  const selfNorm = selfScriptAbs || env.STUDIO_EXEC_WITNESS_SELF_SCRIPT || '';
  const err = (code) => ({ ok: false, exitCode: 2, error: code, stdout: '', stderr: '' });
  if (!Array.isArray(commandArgs) || !commandArgs.length) return err('WITNESS_MISSING_CMD');
  const [execBin, ...execArgs] = commandArgs.map(String);
  if (WITNESS_NOOP_RE.test(binName(execBin))) return err('WITNESS_NOOP_CMD_FORBIDDEN');
  const targetScriptKey = resolveCmdScriptKey(root, execBin, execArgs);
  if (selfNorm && targetScriptKey && targetScriptKey === normalizePathKey(selfNorm))
    return err('WITNESS_SELF_SCRIPT_FORBIDDEN');
  const startedAt = Date.now();
  const run = spawnSync(execBin, execArgs, {
    cwd: root,
    input: stdinText || undefined,
    encoding: 'utf8',
    windowsHide: true,
    timeout: 120_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  const finishedAt = Date.now();
  const [exitCode, stdout, stderr] = [
    typeof run.status === 'number' ? run.status : 1,
    String(run.stdout || ''),
    String(run.stderr || ''),
  ];
  const record = {
    schema: 1,
    nonce: wNonce,
    workspaceDir: root,
    label: String(label || '').slice(0, 80),
    command: execBin,
    args: execArgs.slice(0, 32),
    targetScriptKey,
    pid: Number(run.pid || 0),
    startedAt,
    finishedAt,
    durationMs: Math.max(0, finishedAt - startedAt),
    exitCode,
    stdinSha256: sha256Text(String(stdinText || '')),
    stdoutSha256: sha256Text(stdout),
    stdoutSample: stdout.slice(0, 400),
    stderrSample: stderr.slice(0, 200),
  };
  record.integritySig = computeReceiptSignature(record, root);
  if (wFile) {
    try {
      ensureDir(dirname(resolve(wFile)));
      appendFileSync(resolve(wFile), `${JSON.stringify(record)}\n`, 'utf8');
    } catch {}
  }
  return { ok: exitCode === 0 && !run.error, exitCode, stdout, stderr, record };
}

export function inspectTargetWitnessSession(
  rootDir,
  { witnessPath = '', nonce = '', startedAt = 0, selfScriptAbs = '' } = {},
) {
  const [root, selfNorm, valid] = [
    resolve(rootDir || process.cwd()),
    selfScriptAbs ? normalizePathKey(selfScriptAbs) : '',
    [],
  ];
  const rootKey = normalizePathKey(root);
  let invalid = 0;
  if (witnessPath && existsSync(witnessPath)) {
    try {
      for (const line of readFileSync(witnessPath, 'utf8').split(/\r?\n/)) {
        if (!line.trim()) continue;
        let r = null;
        try {
          r = JSON.parse(line);
        } catch {}
        if (
          isPlainObject(r) &&
          r.nonce === nonce &&
          normalizePathKey(r.workspaceDir || '') === rootKey &&
          Number(r.pid || 0) > 0 &&
          Number(r.startedAt || 0) >= startedAt - 1000 &&
          !WITNESS_NOOP_RE.test(binName(r.command)) &&
          !(selfNorm && r.targetScriptKey === selfNorm) &&
          verifyReceiptSignature(r, root)
        ) {
          const { label = '', command, args, pid, exitCode, durationMs, stdoutSha256, stdoutSample = '' } = r;
          valid.push({
            label,
            command,
            args: Array.isArray(args) ? args : [],
            pid,
            exitCode,
            durationMs,
            stdoutSha256,
            stdoutSample,
          });
        } else invalid++;
      }
    } catch {}
    try {
      unlinkSync(witnessPath);
    } catch {}
  }
  return {
    trustScope: valid.length ? 'target_process_observed' : 'script_self_reported',
    observedTargetCount: valid.length,
    invalidRecordCount: invalid,
    records: valid.slice(0, 40),
  };
}

export function buildSchema5Receipt({
  root,
  scope = 'full-accept',
  platform = 'full-accept',
  coveredPlatforms = ['desktop'],
  command = '',
  startedAt = Date.now(),
  finishedAt = startedAt,
  qaReportPaths = [],
  qaReportSha256s = {},
  qaRes = null,
  fp = null,
  platKey = '',
  witness = null,
  extra = {},
}) {
  const vSum = qaRes?.visualSummary || {};
  const vImgs = Array.isArray(vSum.images) ? vSum.images : [];
  const tsIso = new Date(startedAt).toISOString();
  const pd = fp?.productCodeDigest || fp?.digest || null;
  const relOrAbs = (ap, fallback) => {
    const r = ap ? normRelPosix(relative(root, ap)) : '';
    return r && !r.startsWith('..') ? r : fallback;
  };
  return {
    schema: 5,
    ok: true,
    scope,
    platform,
    coveredPlatforms,
    surfaceKind: qaRes?.surfaceSummary?.overallSurface || 'cli',
    visualEvidence: {
      required: vSum.required === true,
      ok: vSum.ok !== false,
      passingCount: Number.isFinite(vSum.passingCount) ? vSum.passingCount : vImgs.length,
      images: vImgs.filter(isPlainObject).map((it) => {
        const rp = String(it.absPath || it.path || '').trim();
        const ap = rp ? (isAbsolute(rp) ? resolve(rp) : resolve(root, rp)) : '';
        const o = {
          path: ap || rp,
          absPath: ap || rp,
          relPath: it.relPath || relOrAbs(ap, rp),
          sha256: it.sha256 ? String(it.sha256).trim().toLowerCase() : ap && existsSync(ap) ? sha256File(ap) || '' : '',
          ...(it.format && { format: it.format }),
        };
        for (const k of ['width', 'height', 'bytes']) if (Number.isFinite(it[k])) o[k] = it[k];
        return o;
      }),
    },
    contentIntegrity: qaRes?.contentIntegritySummary || {
      required: false,
      ok: true,
      auditedReportCount: 0,
      sampledTextCount: 0,
      garbledCount: 0,
    },
    visualInspection: qaRes?.visualInspectionSummary || { declared: false, ok: false, inspectedSha256s: [] },
    projectDir: root,
    command: String(command || '').slice(0, 400),
    exitCode: 0,
    qaReportPaths,
    qaReportSha256s,
    qaAudit: {
      ok: true,
      code: 'QA_REPORT_AUDIT_PASSED',
      reportCount: Number(qaRes?.reportCount || qaReportPaths.length),
      violationCount: 0,
      violations: [],
    },
    durationMs: Math.max(0, finishedAt - startedAt),
    verifiedAtMs: startedAt,
    verifiedAt: tsIso,
    timestamp: tsIso,
    treeDigest: pd,
    layeredDigests: {
      productCodeDigest: pd,
      platformProductDigest: (platKey && fp?.productDigestByPlatform?.[platKey]) || pd,
      testScriptDigest: fp?.testScriptDigest || null,
      platformTestDigest: (platKey && fp?.testDigestByPlatform?.[platKey]) || fp?.testScriptDigest || null,
      docsDigest: fp?.docsDigest || null,
    },
    evidenceTrustScope: witness?.trustScope || 'script_self_reported',
    targetProcessWitness: witness
      ? {
          observedTargetCount: Number(witness.observedTargetCount || 0),
          invalidRecordCount: Number(witness.invalidRecordCount || 0),
          records: Array.isArray(witness.records) ? witness.records : [],
        }
      : { observedTargetCount: 0, invalidRecordCount: 0, records: [] },
    ...extra,
  };
}

export function writeSignedGovernanceStateFile(statePath, stateDoc, rootDir = '') {
  const base = basename(String(statePath || ''));
  if (!/^ws-[0-9a-f]{16}\.json$/i.test(base) && !/^studio-gate-state-[^\\/]+\.json$/i.test(base))
    throw new Error('INVALID_STATE_PATH');
  return signAndWriteJson(statePath, stateDoc, rootDir);
}

export function writeSignedRemoteTrustCacheFile(cachePath, cacheMap) {
  if (basename(String(cachePath || '')).toLowerCase() !== 'remote-trust-cache.json')
    throw new Error('INVALID_REMOTE_TRUST_CACHE_PATH');
  const out = {};
  for (const [k, entry] of Object.entries(isPlainObject(cacheMap) ? cacheMap : {})) {
    if (!isPlainObject(entry)) continue;
    const signed = { ...entry };
    delete signed.integritySig;
    signed.integritySig = computeReceiptSignature(signed, '');
    out[k] = signed;
  }
  atomicWriteJson(cachePath, out);
  return cachePath;
}

export function writeSignedVerifyPassFile(passPath, passDoc, rootDir = '') {
  const base = basename(String(passPath || ''));
  if (!/^verify-pass-.+\.json$/i.test(base)) throw new Error('INVALID_VERIFY_PASS_PATH');
  signAndWriteJson(passPath, passDoc, rootDir);
  if (rootDir) {
    try {
      patchTrustedProtectedSnapshot(rootDir, [`.audit/${base}`]);
    } catch {}
  }
  return passPath;
}

function receiptCoversPlatform(doc, req) {
  if (req === 'full-accept') return doc.scope === 'full-accept';
  if (req.startsWith('full-accept-')) {
    const t = req.slice(12);
    return (
      doc.scope === 'full-accept' &&
      (doc.platform === req || doc.platform === t || Boolean(doc.coveredPlatforms?.includes(t)))
    );
  }
  return req === 'runtime' || doc.platform === req || Boolean(doc.coveredPlatforms?.includes(req));
}

const hasStructuredEvidenceMetrics = (doc) =>
  verifyReceiptSignature(doc) ||
  (doc.exitCode === 0 &&
    ((typeof doc.durationMs === 'number' && doc.durationMs >= 0) ||
      (typeof doc.passed === 'number' && doc.passed > 0) ||
      (typeof doc.total === 'number' && doc.total > 0) ||
      ['checks', 'scenarios', 'steps'].some((k) => Array.isArray(doc[k]) && doc[k].length > 0)));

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
      const s = String(tok || '')
        .trim()
        .toLowerCase();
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

  const scanPlats = (txt, isBody) => {
    const out = new Set();
    const b = isBody ? '(?<![a-z0-9_])' : '(?:^|[^a-z0-9])';
    const e = isBody ? '(?![a-z0-9_])' : '(?=$|[^a-z0-9])';
    const hasAnd = new RegExp(
      `${b}(?:android|apk|aab|${isBody ? 'adb|gradle|' : ''}mobile|autotest)${e}|手机`,
      'i',
    ).test(txt);
    const hasMob = isBody ? hasAnd : new RegExp(`${b}(?:android|mobile|ios)${e}`, 'i').test(txt);
    if (hasAnd) out.add('android');
    if (
      new RegExp(
        `${b}(?:desktop|windows|win32|electron|webview2|ui-probe${isBody ? '|src-tauri' : ''})${e}|\\.exe\\b|桌面`,
        'i',
      ).test(txt) ||
      (!hasMob && new RegExp(`${b}tauri${e}`, 'i').test(txt))
    )
      out.add('desktop');
    if (
      new RegExp(
        `${b}(?:web|playwright|cypress|browser)${e}${isBody ? '|(?<![a-z0-9_])localhost:\\d+' : ''}`,
        'i',
      ).test(txt)
    )
      out.add('web');
    if (new RegExp(`${b}(?:server|backend|api-test|systemd)${e}`, 'i').test(txt)) out.add('server');
    if (new RegExp(`${b}(?:ios|iphone|ipad|${isBody ? 'xcrun|xcodebuild|' : ''}simulator)${e}`, 'i').test(txt))
      out.add('ios');
    return [...out];
  };
  const base = basename(String(fileName || ''));
  if (base) {
    const fp = scanPlats(base, false);
    if (fp.length) return fp;
  }
  return scanPlats(
    String(rawHead || '')
      .slice(0, 2000)
      .replace(/https?:\/\/tauri\.localhost(?::\d+)?[^\s"'`<>)}\]]*/gi, ''),
    true,
  );
}

function inspectEvidenceDocFailure(doc, name) {
  if (!isPlainObject(doc)) return null;
  const rv = inspectRootVerdict(doc);
  if (rv.kind !== 'pass') return `证据文件 ${name} 记录非通过状态(${rv.kind}:${rv.reasons.join(',')})`;
  if (doc.failed !== undefined && doc.failed !== null) {
    if (typeof doc.failed !== 'number' || !Number.isInteger(doc.failed) || doc.failed < 0)
      return `证据文件 ${name} 记录非法 failed=${JSON.stringify(doc.failed)}`;
    if (doc.failed > 0) return `证据文件 ${name} 记录 failed=${doc.failed}`;
  }
  return null;
}

export function checkRecentEvidenceFailure(root, sinceMs = 0, opts = {}) {
  const explicitPaths = Array.isArray(opts?.explicitOutputPaths) ? opts.explicitOutputPaths.filter(Boolean) : [];
  if (explicitPaths.length) {
    for (const p of explicitPaths) {
      if (!existsSync(p)) continue;
      try {
        const st = statSync(p);
        if (!st.isFile() || st.size >= 2 * 1024 * 1024) continue;
        const f = inspectEvidenceDocFailure(safeReadJson(p, null), basename(p));
        if (f) return f;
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

  const targetPlatforms = new Set(
    [...(Array.isArray(opts?.coveredPlatforms) ? opts.coveredPlatforms : []), opts?.platform]
      .map(normalizeEvidencePlatformToken)
      .filter(Boolean),
  );
  const latestPassMap = {};
  if (isPlainObject(opts?.latestPassAtByPlatform)) {
    for (const [k, v] of Object.entries(opts.latestPassAtByPlatform)) {
      const ts = Number(v || 0);
      const mk =
        ts > 0 && (normalizeEvidencePlatformToken(k) || (String(k).toLowerCase() === 'runtime' ? 'runtime' : null));
      if (mk) latestPassMap[mk] = Math.max(latestPassMap[mk] || 0, ts);
    }
  }

  const entries = names
    .map((name) => {
      const full = join(evDir, name);
      try {
        const st = statSync(full);
        return st.mtimeMs >= sinceMs - 2000 && st.size < 512 * 1024 ? { name, full, mtimeMs: st.mtimeMs } : null;
      } catch {
        return null;
      }
    })
    .filter(Boolean)
    .sort((a, b) => b.mtimeMs - a.mtimeMs);

  const hasPass = Object.keys(latestPassMap).length > 0;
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
    if (targetPlatforms.size && evPlats.length && !evPlats.some((p) => targetPlatforms.has(p))) continue;
    if (hasPass) {
      const checkKeys = evPlats.length ? evPlats : targetPlatforms.size ? [...targetPlatforms] : ['runtime'];
      if (checkKeys.every((p) => Number(latestPassMap[p] || 0) > item.mtimeMs)) continue;
    }
    const f = inspectEvidenceDocFailure(doc, item.name);
    if (f) return f;
  }
  return null;
}

function checkLayeredFingerprintMatch(doc, platform, currentTreeDigest, layeredFp) {
  const platKey = normalizeEvidencePlatformToken(platform);
  const receiptLayered = isPlainObject(doc.layeredDigests) ? doc.layeredDigests : null;
  const curFp = isPlainObject(layeredFp) ? layeredFp : isPlainObject(currentTreeDigest) ? currentTreeDigest : null;
  const fail = (r) => ({ ok: false, reason: r });

  const docDigestAny =
    (receiptLayered && (receiptLayered.platformProductDigest || receiptLayered.productCodeDigest)) ||
    (typeof doc.treeDigest === 'string' && doc.treeDigest.trim() ? doc.treeDigest.trim() : null);
  if (!docDigestAny) return fail('RECEIPT_MISSING_FINGERPRINT:缺源码指纹');
  if (curFp && (curFp.ok === false || (curFp.isGit !== false && !curFp.productCodeDigest && !curFp.digest)))
    return fail('FINGERPRINT_UNAVAILABLE_DRIFT:仓库指纹不可用');

  if (receiptLayered && curFp) {
    const docPlatKey = normalizeEvidencePlatformToken(doc.platform);
    const usePlatScope = Boolean(platKey && docPlatKey === platKey);
    const curPlatProd =
      (usePlatScope && curFp.productDigestByPlatform?.[platKey]) || curFp.productCodeDigest || curFp.digest || null;
    const recPlatProd =
      (usePlatScope ? receiptLayered.platformProductDigest : null) ||
      receiptLayered.productCodeDigest ||
      doc.treeDigest ||
      null;
    if (!curPlatProd) return fail('FINGERPRINT_UNAVAILABLE_DRIFT:平台源码指纹缺失');
    if (!recPlatProd) return fail('RECEIPT_MISSING_FINGERPRINT:回执缺平台指纹');
    if (curPlatProd !== recPlatProd) return fail(`RECEIPT_TREE_DRIFT:${basename(doc.platform || 'receipt')} 源码已改`);

    if (usePlatScope) {
      const curPlatTest = curFp.testDigestByPlatform?.[platKey] || null;
      const recPlatTest = receiptLayered.platformTestDigest || null;
      if (curPlatTest && recPlatTest && curPlatTest !== recPlatTest)
        return fail(`RECEIPT_TEST_SCRIPT_DRIFT:${platKey} 测试脚本已改`);
    } else if (
      curFp.testScriptDigest &&
      receiptLayered.testScriptDigest &&
      curFp.testScriptDigest !== receiptLayered.testScriptDigest
    ) {
      return fail('RECEIPT_TEST_SCRIPT_DRIFT:测试脚本已改');
    }
    return { ok: true, layeredMatched: true };
  }

  const scalarDigest =
    typeof currentTreeDigest === 'string' && currentTreeDigest
      ? currentTreeDigest
      : curFp?.productCodeDigest || curFp?.digest || null;
  if (!scalarDigest && (curFp || currentTreeDigest === null || currentTreeDigest === ''))
    return fail('FINGERPRINT_UNAVAILABLE_DRIFT:源码指纹缺失');
  const scalarMatched = Boolean(
    scalarDigest &&
    (docDigestAny === scalarDigest ||
      doc.treeDigest === scalarDigest ||
      receiptLayered?.productCodeDigest === scalarDigest ||
      receiptLayered?.platformProductDigest === scalarDigest),
  );
  if (scalarDigest && !scalarMatched) return fail('RECEIPT_TREE_DRIFT:验后源码已改');
  return { ok: true, layeredMatched: false };
}

function normalizeInspectArgs(workspaceDir, arg2, arg3, arg4, arg5) {
  if (isPlainObject(arg2)) {
    const hasExplicitDigest = Object.prototype.hasOwnProperty.call(arg2, 'currentTreeDigest');
    return {
      root: resolve(workspaceDir),
      platform: String(arg2.platform || 'runtime'),
      sinceMs: Number(arg2.sinceMs || 0),
      currentTreeDigest: hasExplicitDigest ? arg2.currentTreeDigest : undefined,
      layeredFp: arg2.fp || arg2.layeredFp || null,
      invalidatedAt: Number(arg2.invalidatedAt || 0),
      profile: isPlainObject(arg2.profile) ? arg2.profile : null,
    };
  }
  return {
    root: resolve(workspaceDir),
    platform: String(arg2 || 'runtime'),
    sinceMs: Number(arg3 || 0),
    currentTreeDigest: arg4 !== undefined ? arg4 : undefined,
    layeredFp: isPlainObject(arg4) ? arg4 : null,
    invalidatedAt: Number(arg5 || 0),
    profile: null,
  };
}

export function inspectValidRuntimeProofOnDisk(workspaceDir, arg2 = {}, arg3 = 0, arg4 = null, arg5 = 0) {
  const {
    root,
    platform,
    sinceMs,
    currentTreeDigest,
    layeredFp,
    invalidatedAt,
    profile: optProfile,
  } = normalizeInspectArgs(workspaceDir, arg2, arg3, arg4, arg5);
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return { ok: false, reason: 'NO_AUDIT_DIR' };
  const profile = optProfile || loadProjectProfile(root);
  const guiPlats = detectProjectGuiPlatformsLite(root, profile);
  const isPlatformGui =
    platform !== 'server' &&
    platform !== 'full-accept-server' &&
    (/^(?:full-accept-)?(?:android|ios|web)$/.test(platform) ||
      (/^(?:full-accept-)?desktop$/.test(platform) && guiPlats.includes('desktop')) ||
      ((platform === 'full-accept' || platform === 'runtime') && guiPlats.length > 0));
  const cands =
    platform === 'full-accept'
      ? [join(auditDir, 'runtime-verify-full-accept.json')]
      : platform.startsWith('full-accept-')
        ? [join(auditDir, `runtime-verify-${platform}.json`), join(auditDir, 'runtime-verify-full-accept.json')]
        : [
            join(auditDir, `runtime-verify-${platform}.json`),
            join(auditDir, `runtime-verify-full-accept-${platform}.json`),
            join(auditDir, 'runtime-verify-full-accept.json'),
            ...(platform === 'runtime'
              ? 'desktop android web server'
                  .split(' ')
                  .flatMap((p) => [
                    join(auditDir, `runtime-verify-full-accept-${p}.json`),
                    join(auditDir, `runtime-verify-${p}.json`),
                  ])
              : []),
          ];
  const loaded = [];
  for (const rp of [...new Set(cands)]) {
    const doc = existsSync(rp) ? safeReadJson(rp, null) : null;
    if (!doc) continue;
    if (!verifyReceiptSignature(doc, root)) return { ok: false, reason: `SIGNATURE_INVALID:${basename(rp)}` };
    loaded.push({ rp, doc, verifiedAt: Number(doc.verifiedAtMs || 0) });
  }
  loaded.sort((a, b) => b.verifiedAt - a.verifiedAt);

  let lastRej = null;
  for (const { rp, doc, verifiedAt } of loaded) {
    const base = basename(rp);
    const rej = (c, d = '') => ({ ok: false, reason: `${c}:${base}${d}` });
    if (!receiptCoversPlatform(doc, platform)) {
      lastRej = `PLATFORM_NOT_COVERED:${base} 未覆盖 ${platform}`;
      continue;
    }
    if (doc.ok !== true || Number(doc.exitCode) !== 0) return rej('RECEIPT_FAILED');
    if (verifiedAt > Date.now() + MAX_FUTURE_CLOCK_SKEW_MS) return rej('RECEIPT_FUTURE_TIMESTAMP');
    const cmdCls = classifyVerifyCommand(doc.command || '', [], root, profile);
    if (!cmdCls.ok) return rej('INVALID_UNIT_TEST_COMMAND', ` (${cmdCls.code})`);
    if (
      Number(doc.schema || 0) < 4 ||
      doc.qaAudit?.ok !== true ||
      Number(doc.qaAudit?.violationCount ?? -1) !== 0 ||
      Number(doc.qaAudit?.reportCount || 0) <= 0 ||
      !doc.qaReportPaths?.length
    )
      return rej('RECEIPT_UNAUDITED_OR_LEGACY');
    if (doc.surfaceKind === 'gui' || doc.surfaceKind === 'mixed' || isPlatformGui) {
      if (Number(doc.schema || 0) < 5) return rej('GUI_RECEIPT_LEGACY_SCHEMA_FORBIDDEN');
      if (
        doc.visualEvidence?.required !== true ||
        doc.visualEvidence?.ok !== true ||
        !doc.visualEvidence?.images?.length
      )
        return rej('GUI_VISUAL_EVIDENCE_MISSING');
      for (const img of doc.visualEvidence.images) {
        const rawP = String(img?.absPath || img?.path || '').trim();
        const expSha = String(img?.sha256 || '')
          .trim()
          .toLowerCase();
        const absImg = rawP ? resFrom(root, rawP) : '';
        const actSha = absImg && existsSync(absImg) ? sha256File(absImg) : null;
        if (!actSha || !/^[0-9a-f]{64}$/.test(expSha) || actSha.toLowerCase() !== expSha)
          return { ok: false, reason: `GUI_SCREENSHOT_MISSING_OR_TAMPERED:${basename(absImg || 'unknown')}` };
      }
      if (
        doc.contentIntegrity?.required !== true ||
        doc.contentIntegrity?.ok !== true ||
        Number(doc.contentIntegrity?.garbledCount ?? 1) !== 0
      )
        return rej('GUI_CONTENT_INTEGRITY_MISSING');
    }
    const shaMap = isPlainObject(doc.qaReportSha256s) ? doc.qaReportSha256s : null;
    if (!shaMap || !Object.keys(shaMap).length) return rej('QA_REPORT_SHA_MISSING');
    for (const rawRp of doc.qaReportPaths) {
      const absR = resFrom(root, rawRp);
      const expSha = shaMap[normRelPosix(relative(root, absR))] || shaMap[rawRp] || shaMap[absR];
      if (!expSha || !existsSync(absR)) return { ok: false, reason: `QA_REPORT_MISSING:${basename(absR)}` };
      if (sha256File(absR) !== expSha) return { ok: false, reason: `QA_REPORT_SHA_MISMATCH:${basename(absR)}` };
    }
    if (
      (/^(?:full-accept-)?android$/.test(platform) || doc.coveredPlatforms?.includes('android')) &&
      doc.androidRuntimeEvidenceOk !== true
    )
      return rej('ANDROID_RUNTIME_EVIDENCE_MISSING');
    if (invalidatedAt > 0 && verifiedAt <= invalidatedAt) return rej('RECEIPT_INVALIDATED_BY_ABORT');
    if (sinceMs > 0 && verifiedAt < sinceMs - 1500) {
      lastRej = `RECEIPT_STALE:${base}`;
      continue;
    }
    const fpCheck = checkLayeredFingerprintMatch(doc, platform, currentTreeDigest, layeredFp);
    if (!fpCheck.ok) return { ok: false, reason: fpCheck.reason };
    if (doc.artifactPath && doc.artifactSha256 && existsSync(doc.artifactPath)) {
      const s = sha256File(doc.artifactPath);
      if (s && s !== doc.artifactSha256)
        return { ok: false, reason: `ARTIFACT_SHA_DRIFT:${basename(doc.artifactPath)}` };
    }
    return { ok: true, source: 'signed_receipt', path: rp, doc };
  }
  if (platform === 'full-accept' || platform.startsWith('full-accept-'))
    return { ok: false, reason: lastRej || `NO_FRESH_FULL_ACCEPT_ROBOT_PROOF:${platform}` };
  if (isPlatformGui)
    return { ok: false, reason: lastRej || `NO_FRESH_RUNTIME_PROOF:${platform}:GUI_SIGNED_RECEIPT_REQUIRED` };

  const evDir = join(auditDir, 'evidence');
  if (existsSync(evDir)) {
    const files = [];
    try {
      for (const f of readdirSync(evDir)) {
        if (!f.endsWith('.json')) continue;
        const full = join(evDir, f);
        try {
          const st = statSync(full);
          if (
            st.mtimeMs >= sinceMs - 1500 &&
            st.mtimeMs <= Date.now() + MAX_FUTURE_CLOCK_SKEW_MS &&
            (invalidatedAt <= 0 || st.mtimeMs > invalidatedAt) &&
            st.size < 512 * 1024
          )
            files.push({ name: f, full, mtimeMs: st.mtimeMs });
        } catch {}
      }
    } catch {}
    for (const it of files.sort((a, b) => b.mtimeMs - a.mtimeMs).slice(0, 12)) {
      if (AD_HOC_LOCAL_PROBE_RE.test(it.name) || /\bprobe-/i.test(it.name)) continue;
      const doc = safeReadJson(it.full, null);
      if (!isPlainObject(doc) || doc.adHoc === true || doc.partial === true) continue;
      const rawJson = JSON.stringify(doc).slice(0, 4000);
      if (
        AD_HOC_LOCAL_PROBE_RE.test(rawJson) ||
        /["'](?:\.audit[\\/])?probe-/i.test(rawJson) ||
        (doc.exitCode !== undefined && Number(doc.exitCode) !== 0) ||
        doc.ok === false ||
        doc.passed === false ||
        (typeof doc.failed === 'number' && doc.failed > 0) ||
        !hasStructuredEvidenceMetrics(doc)
      )
        continue;
      const plats = detectEvidenceFilePlatforms(it.name, doc, rawJson);
      if (platform === 'runtime' || !plats.length || plats.includes(platform))
        return { ok: true, source: 'evidence_json', path: it.full, doc };
    }
  }
  return { ok: false, reason: lastRej || `NO_FRESH_RUNTIME_PROOF:${platform}` };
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
    const fpOk = checkLayeredFingerprintMatch(
      doc,
      doc.platform || 'runtime',
      currentTreeDigest,
      isPlainObject(currentTreeDigest) ? currentTreeDigest : null,
    );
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
  const reasons = Array.isArray(blockingReasons)
    ? blockingReasons.map((r) => String(r || '').trim()).filter(Boolean)
    : [];
  const roles = Array.isArray(missingRoles) ? missingRoles.map((r) => String(r || '').trim()).filter(Boolean) : [];
  const kinds = new Set();
  if (roles.length > 0) kinds.add('MISSING_ROLE');
  for (const r of reasons) {
    if (/SNAPSHOT_TAMPER_DETECTED|篡改受保护治理文件|事后快照比对检测到/i.test(r)) kinds.add('SNAPSHOT_TAMPER');
    else if (/GUI_VISUAL_INSPECTION_MISSING|缺门禁\s*9/i.test(r)) kinds.add('VISUAL_INSPECTION_MISSING');
    else if (/缺门禁\s*7|五岗物理分权|pstack-(?:architect|builder|comment-sicko|qa-monkey)/i.test(r))
      kinds.add('MISSING_ROLE');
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

const uniqStr = (a) => (Array.isArray(a) ? [...new Set(a.map((x) => String(x || '').trim()).filter(Boolean))] : []);

const arrOr = (v, fb = []) => (Array.isArray(v) ? [...v] : fb);

const resolveKinds = (raw, blockingReasons, missingRoles) => {
  const u = uniqStr(raw);
  return u.length ? u : deriveCircuitBreakerReasonKinds({ blockingReasons, missingRoles });
};

export function readSignedCircuitBreaker(workspaceDir, state = null) {
  const sc = isPlainObject(state?.circuitBreaker) ? state.circuitBreaker : null;
  const stTripped = sc?.tripped === true;
  const stAt = parseTimestampMs(sc?.trippedAtMs || sc?.trippedAt);
  const pKeys = ['requiredPlatforms', 'failedPlatforms', 'passedPlatforms', 'pendingPlatforms'];
  const hasV2 = Array.isArray(sc?.requiredPlatforms) && pKeys.some((k) => Array.isArray(sc?.[k]) && sc[k].length);
  const stReasons = arrOr(sc?.blockingReasons);
  const stRoles = arrOr(sc?.missingRoles);
  const baseStatus = {
    tripped: stTripped,
    corrupt: false,
    corruptReason: null,
    schema: stTripped ? (hasV2 ? 2 : 1) : 0,
    trippedAtMs: stTripped ? stAt : 0,
    treeDigest: typeof sc?.treeDigest === 'string' && sc.treeDigest ? sc.treeDigest : null,
    ...Object.fromEntries(pKeys.map((k) => [k, arrOr(sc?.[k])])),
    blockingReasons: stReasons,
    unresolvedBlockers: arrOr(sc?.unresolvedBlockers),
    reasonKinds: stTripped ? resolveKinds(sc?.reasonKinds, stReasons, stRoles) : uniqStr(sc?.reasonKinds),
    missingRoles: stRoles,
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
  const statSafe = (p) => {
    try {
      return { lst: lstatSync(p) };
    } catch (err) {
      return { err };
    }
  };
  const aS = statSafe(auditDir);
  if (aS.err) return aS.err.code === 'ENOENT' ? baseStatus : corruptRes('STAT_FAILED');
  if (aS.lst.isSymbolicLink() || !aS.lst.isDirectory()) return corruptRes('SYMLINK_OR_NON_FILE');

  const cbPath = join(auditDir, 'gate-circuit-breaker.json');
  const fS = statSafe(cbPath);
  if (fS.err) return fS.err.code === 'ENOENT' ? baseStatus : corruptRes('STAT_FAILED');
  if (fS.lst.isSymbolicLink() || !fS.lst.isFile()) return corruptRes('SYMLINK_OR_NON_FILE');
  let doc = null;
  try {
    const raw = readFileSync(cbPath, 'utf8').replace(/^\uFEFF/, '');
    doc = raw.trim() ? JSON.parse(raw) : null;
  } catch {
    return corruptRes('INVALID_JSON');
  }
  if (!isPlainObject(doc)) return corruptRes('INVALID_JSON');
  const docSchema = Number(doc.schema || 0);
  if (docSchema >= 2 && (typeof doc.integritySig !== 'string' || !doc.integritySig))
    return corruptRes('SIGNATURE_MISSING');
  if (doc.integritySig !== undefined && !verifyReceiptSignature(doc, root)) return corruptRes('SIGNATURE_INVALID');
  if (doc.tripped !== true) return corruptRes('INVALID_TRIPPED_STATE');
  const diskAt =
    parseTimestampMs(doc.trippedAtMs) || parseTimestampMs(doc.trippedAt) || Math.floor(fS.lst.mtimeMs || 0);
  const blockingReasons = arrOr(doc.blockingReasons, baseStatus.blockingReasons);
  const missingRoles = Array.isArray(doc.missingRoles) ? uniqStr(doc.missingRoles) : baseStatus.missingRoles;
  return {
    tripped: true,
    corrupt: false,
    corruptReason: null,
    schema: docSchema >= 2 ? 2 : 1,
    trippedAtMs: Math.max(diskAt, stTripped ? stAt : 0),
    treeDigest: typeof doc.treeDigest === 'string' && doc.treeDigest ? doc.treeDigest : baseStatus.treeDigest,
    ...Object.fromEntries(pKeys.map((k) => [k, arrOr(doc[k], baseStatus[k])])),
    blockingReasons,
    unresolvedBlockers: arrOr(doc.unresolvedBlockers, baseStatus.unresolvedBlockers),
    reasonKinds: resolveKinds(doc.reasonKinds, blockingReasons, missingRoles),
    missingRoles,
  };
}

export const readCircuitBreakerStatus = readSignedCircuitBreaker;

export function tripSignedCircuitBreaker(workspaceDir, cbDoc = {}) {
  const root = resolve(workspaceDir);
  const now = Number.isFinite(cbDoc.trippedAtMs) && cbDoc.trippedAtMs > 0 ? cbDoc.trippedAtMs : Date.now();
  const blockingReasons = arrOr(cbDoc.blockingReasons).slice(0, 8);
  const missingRoles = uniqStr(cbDoc.missingRoles);
  const payload = {
    schema: 2,
    ok: false,
    tripped: true,
    trippedAtMs: now,
    trippedAt: cbDoc.trippedAt || new Date(now).toISOString(),
    totalTrips: Number.isFinite(cbDoc.totalTrips) ? cbDoc.totalTrips : 1,
    treeDigest: cbDoc.treeDigest || null,
    ...Object.fromEntries(
      ['requiredPlatforms', 'failedPlatforms', 'passedPlatforms', 'pendingPlatforms'].map((k) => [
        k,
        Array.isArray(cbDoc[k]) ? [...new Set(cbDoc[k])] : [],
      ]),
    ),
    blockingReasons,
    unresolvedBlockers: arrOr(cbDoc.unresolvedBlockers).slice(0, 8),
    reasonKinds: resolveKinds(cbDoc.reasonKinds, blockingReasons, missingRoles),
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

export {
  canonicalizePayload,
  computeSealKeyGuardDigest,
  ensureSealKeyFile,
  resolveSealKeyPath,
  verifyReceiptSignature,
} from './fs-safety.mjs';
export {
  patchTrustedProtectedSnapshot,
  recordTrustedProtectedSnapshot,
  removeApprovedEntriesFromSnapshot,
  runAuditGarbageCollection,
  writeSignedSnapshotFile,
} from './audit-snapshot.mjs';
