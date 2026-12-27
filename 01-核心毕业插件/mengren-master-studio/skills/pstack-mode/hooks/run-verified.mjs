import { spawnSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { copyFileSync, existsSync, lstatSync, readdirSync, readFileSync, renameSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  INTERNAL_AUDIT_LEDGER_FILE_RE,
  atomicWriteJson,
  ensureDir,
  isPlainObject,
  loadProjectProfile,
  normRelPosix,
  normalizePathKey,
  safeReadJson,
  sha256File,
  sha256Text,
} from '../core/fs-safety.mjs';
import {
  extractEarlyStopIdentity,
  extractSegmentHead,
  formatCommandArgsForClassify,
  tokenizeShellWords,
  unwrapSubshellCommands,
} from '../core/shell-parse.mjs';
import { captureLayeredGitFingerprint } from '../core/fingerprint.mjs';
import { detectProjectRealPlatforms } from '../core/surface.mjs';
import {
  AD_HOC_LOCAL_PROBE_RE,
  classifySuiteTargetPlatforms,
  classifyVerifyCommand,
  commandMatchesFullAcceptSuite,
  commandMatchesSuiteList,
  detectPlatformFromText,
  discoverFullAcceptSuitesByPlatform,
  normalizeCommandPathsForProject,
  validateRobotSuiteEntry,
} from '../core/robot-registry.mjs';
import {
  canonicalizePayload,
  checkRecentEvidenceFailure,
  detectEvidenceFilePlatforms,
  ensureSealKeyFile,
  normalizeEvidencePlatformToken,
  readCircuitBreakerStatus,
  resolveSealKeyPath,
} from '../core/receipt.mjs';
import { patchTrustedProtectedSnapshot } from '../core/audit-snapshot.mjs';
import {
  clearCommandFailureOnSuccess,
  loadGateState,
  reconcileCircuitBreaker,
  recordCommandFailure,
  saveGateState,
  sweepOrphanProcesses,
} from '../core/blocker-circuit.mjs';
import { auditQaReport, hasRealAndroidDeviceEvidence } from '../core/qa-auditor.mjs';
import { recordGateDecisionEvent } from '../core/collab-ledger.mjs';
import { recordAutoLessonOnRecovery } from '../core/lessons.mjs';
import {
  GEMINI_CONFIG_DIR,
  extractExplicitOutputPathsFromCommand,
  invalidateByKill,
  logGateEvent,
  resolveWorkspaceStatePath,
} from './post-tool.mjs';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const ENGINE_TAIL = join('mengren-master-studio', 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs');
const UNIT_KIND_RE =
  /^(?:unit(?:[-_]?test)?|cargo[-_ ]?test|vitest|jest|mocha|unittest|pytest[-_]?unit|static[-_]?check|lint)$/i;
const FATAL_OUT_RE =
  /(?:ERR_CONNECTION_REFUSED|localhost:\d{4,5}\s*(?:refused|failed)|BLACK_SCREEN|WHITE_SCREEN|UnhandledPromiseRejection|FATAL|\[FATAL\]|AssertionError|exitCode["']?\s*[:=]\s*[1-9])/i;
const ANDROID_NO_DEV_RE =
  /(?:no devices\/emulators found|error:\s*no devices|0 devices connected|device offline|no connected devices)/i;
const BAD_DEV_RE =
  /^(?:mock|fake|dummy|none|null|unknown|n\/a|na|placeholder|todo|tbd|0+|test[-_]?device|stub|simulator[-_]?stub)$/i;
const WIN_WRAP_RE = /^(?:npm|npx|pnpm|yarn|pnpx|corepack|gradlew)$/i;
const UNSAFE_WIN_RE = /["\r\n\0%!&|<>^]/;
const DEV_KEYS = 'deviceId adbSerial deviceSerial adbDevice serial device_id adb_serial'.split(' ');
const DEV_NEST = 'runtimeEvidence device android meta telemetry environment target'.split(' ');
let lastSweepAt = 0;

const unq = (s) =>
  String(s || '')
    .trim()
    .replace(/^["']|["']$/g, '');
const absOf = (root, p) => (isAbsolute(p) ? resolve(p) : resolve(root, p));

export function resolveStudioEngineScriptPath(root = '') {
  const env = String(process.env.STUDIO_ENGINE_SCRIPT || '').trim();
  if (env && existsSync(env)) return resolve(env);
  for (const c of [
    resolve(THIS_DIR, '..', 'scripts', 'studio-engine.mjs'),
    join(GEMINI_CONFIG_DIR, 'plugins', ENGINE_TAIL),
  ])
    if (existsSync(c)) return c;
  for (const start of [root, THIS_DIR].filter(Boolean)) {
    for (let d = 0, cur = resolve(start); d < 6; d++) {
      try {
        const dirs = readdirSync(cur, { withFileTypes: true })
          .filter((x) => x.isDirectory() && /^01-核心毕业插件(?:-[0-9a-f]{12})?$/i.test(x.name))
          .map((x) => x.name)
          .sort()
          .reverse();
        for (const name of dirs) {
          const c = join(cur, name, ENGINE_TAIL);
          if (existsSync(c)) return c;
        }
      } catch {}
      const par = dirname(cur);
      if (par === cur) break;
      cur = par;
    }
  }
  return null;
}

export function stripAuditedQaReportJsonFromStdout(stdout, auditedContents) {
  let out = String(stdout || '').replace(/\r\n/g, '\n');
  if (!out || !auditedContents?.length) return out;
  const snips = new Set();
  for (const raw of auditedContents) {
    const t = String(raw || '')
      .replace(/^\uFEFF/, '')
      .replace(/\r\n/g, '\n')
      .trim();
    if (t.startsWith('{') && t.endsWith('}'))
      try {
        const p = JSON.parse(t);
        if (isPlainObject(p)) [t, JSON.stringify(p, null, 2), JSON.stringify(p)].forEach((s) => snips.add(s));
      } catch {}
  }
  for (const s of [...snips].sort((a, b) => b.length - a.length)) if (s && out.includes(s)) out = out.split(s).join('');
  return out;
}

function snapAuditJsons(root, extra = []) {
  const snap = new Map();
  const add = (full) => {
    try {
      const st = existsSync(full) ? lstatSync(full) : null;
      if (st && !st.isSymbolicLink() && st.isFile() && st.size < 2097152)
        snap.set(normalizePathKey(full), { abs: full, mtimeMs: st.mtimeMs, size: st.size, sha: sha256File(full) });
    } catch {}
  };
  for (const dir of [join(root, '.audit'), join(root, '.audit', 'evidence')]) {
    try {
      if (existsSync(dir))
        for (const f of readdirSync(dir))
          if (f.endsWith('.json') && !INTERNAL_AUDIT_LEDGER_FILE_RE.test(f)) add(join(dir, f));
    } catch {}
  }
  for (const p of extra) {
    const c = unq(p);
    if (c && /\.json$/i.test(c)) add(absOf(root, c));
  }
  return snap;
}

function collectQaReports(root, before, startedAt, explicit, combinedOut, covered) {
  const expSet = new Set(
    explicit
      .map((p) => unq(p))
      .filter((c) => /\.json$/i.test(c))
      .map((c) => normalizePathKey(absOf(root, c))),
  );
  for (const m of combinedOut.matchAll(/STUDIO_QA_REPORT\s*=\s*(.+)$/gm)) {
    const c = unq(m[1]);
    if (c && /\.json$/i.test(c)) expSet.add(normalizePathKey(absOf(root, c)));
  }
  const after = snapAuditJsons(root, [
    ...explicit,
    ...[...combinedOut.matchAll(/STUDIO_QA_REPORT\s*=\s*(.+)$/gm)].map((m) => m[1]),
  ]);
  const tSet = new Set(covered.map(normalizeEvidencePlatformToken).filter(Boolean));
  const out = [];
  for (const [k, info] of after) {
    if (INTERNAL_AUDIT_LEDGER_FILE_RE.test(basename(info.abs)) || info.mtimeMs < startedAt - 1000) continue;
    const prev = before.get(k);
    if (prev && prev.mtimeMs === info.mtimeMs && prev.size === info.size && prev.sha === info.sha) continue;
    if (!expSet.has(k) && tSet.size) {
      let raw = '';
      try {
        raw = readFileSync(info.abs, 'utf8');
      } catch {}
      const ep = detectEvidenceFilePlatforms(basename(info.abs), safeReadJson(info.abs, null), raw);
      if (ep.length && !ep.some((p) => tSet.has(p))) continue;
    }
    out.push(info.abs);
  }
  return out;
}

function auditReports(root, reportPaths, profile, targetPlatform, startedAt) {
  const fail = (sub, rp, message, code = 'QA_REPORT_AUDIT_FAILED') => ({
    ok: false,
    code,
    ...(sub && { subcode: sub }),
    reportCount: reportPaths.length,
    violationCount: 1,
    violations: [{ code: sub || code, ...(rp && { source: rp }), message }],
    reportPaths,
  });
  if (!reportPaths.length) return fail(null, null, '缺 QA 报告', 'MISSING_STRUCTURED_QA_REPORT');
  const dec = new Set();
  for (const rp of reportPaths) {
    const doc = safeReadJson(rp, null);
    if (!isPlainObject(doc)) return fail('QA_REPORT_INVALID_JSON', rp, basename(rp));
    for (const f of 'kind type mode runner suiteType testKind verificationType'.split(' '))
      if (typeof doc[f] === 'string' && UNIT_KIND_RE.test(doc[f].trim()))
        return fail('UNIT_TEST_REPORT_REJECTED', rp, `${f}=${doc[f]}`);
    for (const f of 'command runnerCommand executedCommand'.split(' '))
      if (typeof doc[f] === 'string' && doc[f].trim()) {
        const cls = classifyVerifyCommand(doc[f].trim(), [], root, profile);
        if (!cls.ok) return fail('UNIT_TEST_REPORT_REJECTED', rp, cls.code);
      }
    if (
      !'cases steps scenarios checks'.split(' ').some((k) => Array.isArray(doc[k]) && doc[k].length) &&
      !(isPlainObject(doc.metrics) && Object.keys(doc.metrics).length) &&
      !(typeof doc.passed === 'number' && doc.passed > 0)
    )
      return fail('QA_REPORT_EMPTY_EVIDENCE', rp, basename(rp));
    if (isPlainObject(doc.visualInspection) && doc.visualInspection.ok !== false)
      for (const s of doc.visualInspection.inspectedSha256s || []) {
        const c = String(s || '')
          .trim()
          .toLowerCase();
        if (/^[0-9a-f]{64}$/.test(c)) dec.add(c);
      }
  }
  const res = auditQaReport({
    projectDir: root,
    reportPaths,
    options: { targetPlatform, ...(startedAt > 0 && { runStartedAtMs: startedAt }) },
  });
  const vShas = new Set(
    (res.visualSummary?.images || []).map((i) => String(i?.sha256 || '').toLowerCase()).filter(Boolean),
  );
  const matched = [...dec].filter((s) => vShas.has(s));
  const ok = res.ok === true && Number(res.violationCount ?? -1) === 0;
  return {
    ok,
    code: ok ? 'QA_REPORT_AUDIT_PASSED' : 'QA_REPORT_AUDIT_FAILED',
    engineCode: res.code,
    reportCount: Number(res.reportCount || reportPaths.length),
    violationCount: Number(res.violationCount || 0),
    violations: (res.violations || []).slice(0, 10),
    reportPaths,
    surfaceSummary: res.surfaceSummary,
    visualSummary: res.visualSummary,
    contentIntegritySummary: res.contentIntegritySummary,
    visualInspectionSummary: {
      ...(res.visualInspectionSummary || {}),
      declared: dec.size > 0,
      ok: matched.length > 0,
      inspectedSha256s: matched,
    },
  };
}

function checkAndroid(cmdStr, combinedOut, reportPaths) {
  for (const seg of unwrapSubshellCommands(cmdStr)) {
    const h = extractSegmentHead(seg);
    const ts = tokenizeShellWords(h.argsRest).map((t) => t.toLowerCase());
    if (
      (h.firstWord === 'adb' && ts.includes('instrument')) ||
      (/^gradle/.test(h.firstWord) && ts.some((t) => /^(?:[:a-z0-9_-]*:)?connected[a-z0-9_]*androidtest$/i.test(t))) ||
      (h.firstWord === 'flutter' && ts.includes('drive'))
    )
      return ANDROID_NO_DEV_RE.test(combinedOut) ? { ok: false, reason: 'Android 无设备' } : { ok: true };
  }
  const findDev = (n, d = 0) =>
    !n || typeof n !== 'object' || d > 3
      ? ''
      : Array.isArray(n)
        ? n
            .slice(0, 20)
            .map((x) => findDev(x, d + 1))
            .find(Boolean) || ''
        : DEV_KEYS.map((k) =>
            typeof n[k] === 'string' && n[k].trim() && !BAD_DEV_RE.test(n[k].trim()) ? n[k].trim() : '',
          ).find(Boolean) ||
          DEV_NEST.map((k) => (n[k] && typeof n[k] === 'object' ? findDev(n[k], d + 1) : '')).find(Boolean) ||
          '';
  for (const rp of reportPaths) {
    const doc = safeReadJson(rp, null);
    if (doc && (hasRealAndroidDeviceEvidence(doc) || findDev(doc))) return { ok: true };
  }
  return { ok: false, reason: '缺 Android 真机证据' };
}

export function runVerifiedRuntimeCommand({
  projectDir,
  platform = 'desktop',
  platformExplicit = false,
  scope = 'platform',
  artifactPath = '',
  scenarios = '',
  reportPaths = [],
  commandArgs = [],
}) {
  if (!projectDir || !commandArgs?.length) return { ok: false, error: 'RUN_VERIFIED_MISSING_ARGS' };
  const deny = (error, reason, extra = {}) => ({ ok: false, exitCode: 2, error, reason, ...extra });

  let [execBin, execArgs, useShell, winVerb] = [commandArgs[0], commandArgs.slice(1), false, false];
  const root = resolve(projectDir);
  if (process.platform === 'win32') {
    const bin = unq(execBin);
    if (/\.ps1$/i.test(bin))
      [execBin, execArgs] = ['powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', bin, ...execArgs]];
    else if (bin && (/\.(?:cmd|bat)$/i.test(bin) || WIN_WRAP_RE.test(bin))) {
      const target = /\.(?:cmd|bat)$/i.test(bin) ? bin : /^gradlew$/i.test(basename(bin)) ? `${bin}.bat` : `${bin}.cmd`;
      const bad = [target, ...execArgs].findIndex((t) => UNSAFE_WIN_RE.test(String(t ?? '')));
      if (bad !== -1) {
        const reason = `cmd 参数 #${bad} 含禁用元字符`;
        process.stderr.write(`[UNSAFE_WIN_CMD_ARG] ${reason}\n`);
        return deny('UNSAFE_WIN_CMD_ARG', reason);
      }
      const q = (a) => (String(a ?? '') === '' ? '""' : `"${String(a).replace(/(\\+)$/, '$1$1')}"`);
      // cmd.exe 裸命令加引号破坏 %~dp0
      const head = /^[A-Za-z0-9._-]+$/.test(target) ? target : q(target);
      [execBin, execArgs, winVerb] = [
        process.env.ComSpec || 'cmd.exe',
        ['/d', '/s', '/c', `"${[head, ...execArgs.map(q)].join(' ')}"`],
        true,
      ];
    } else if (commandArgs.length === 1) {
      if (existsSync(resolve(root, bin)) && statSync(resolve(root, bin)).isFile()) execBin = bin;
      else if (/\s/.test(bin)) useShell = true;
    }
  }

  const normScope = String(scope || 'platform').toLowerCase();
  const cmdStr = commandArgs.join(' ');
  const cmdQ = formatCommandArgsForClassify(commandArgs, root);
  const profile = loadProjectProfile(root);
  const cmdCls = classifyVerifyCommand(cmdQ, commandArgs, root, profile);
  if (!cmdCls.ok) return deny(cmdCls.code, cmdCls.reason, { subcode: cmdCls.subcode || null });

  const suiteInfo = discoverFullAcceptSuitesByPlatform(root, profile);
  const fullSuites = suiteInfo.all;
  const realPlats = detectProjectRealPlatforms(root, profile);
  const pkgScripts = safeReadJson(join(root, 'package.json'), null)?.scripts || {};
  const isProbe = AD_HOC_LOCAL_PROBE_RE.test(cmdStr);
  if (normScope === 'full-accept') {
    if (isProbe) return deny('LOCAL_PROBE_CANNOT_REPLACE_FULL_ROBOT', cmdStr);
    if (fullSuites.length && !commandMatchesFullAcceptSuite(cmdQ, fullSuites, pkgScripts, root))
      return deny('COMMAND_NOT_OFFICIAL_FULL_ACCEPT_SUITE', fullSuites.join('/'), { expectedSuites: fullSuites });
    const ec = validateRobotSuiteEntry(root, cmdQ, pkgScripts, profile);
    if (!ec.ok) return deny(ec.code || 'INVALID_ROBOT_ENTRY', ec.reason);
  } else if (
    isProbe &&
    (fullSuites.length ||
      (profile?.commands?.verify || []).some((c) => c && !/\b(?:lint|typecheck|doctor)\b/i.test(String(c))) ||
      (existsSync(join(root, 'scripts')) &&
        readdirSync(join(root, 'scripts')).some((f) =>
          /^(?:verify-[a-z0-9_-]+|ui-probe[a-z0-9_-]*)\.(?:mjs|js|ts|py|sh|ps1)$/i.test(f),
        )))
  )
    return deny('LOCAL_PROBE_REJECTED_OFFICIAL_VERIFY_EXISTS', cmdStr);

  const normPlat = String(platform || 'desktop').toLowerCase();
  let [receiptKey, coveredPlatforms] = [normPlat, [normPlat]];
  if (normScope === 'full-accept') {
    const pSet = new Set(classifySuiteTargetPlatforms(normalizeCommandPathsForProject(cmdQ, root)));
    const sepPlats = [];
    for (const p of 'desktop android web server'.split(' ')) {
      const list = suiteInfo.byPlatform?.[p];
      if (!list?.length) continue;
      sepPlats.push(p);
      if (commandMatchesSuiteList(cmdQ, list, pkgScripts, root)) pSet.add(p);
    }
    const cmdPlats = [...pSet];
    const mGen = suiteInfo.general.length > 0 && commandMatchesSuiteList(cmdQ, suiteInfo.general, pkgScripts, root);
    const otherSep = sepPlats.filter((p) => !cmdPlats.includes(p));
    const isAll = normPlat === 'all' || normPlat === 'full-accept';
    if (
      platformExplicit &&
      normPlat &&
      ((!isAll && ((cmdPlats.length && !cmdPlats.includes(normPlat)) || otherSep.includes(normPlat))) ||
        (isAll && cmdPlats.length && !mGen))
    )
      return deny('PLATFORM_SUITE_MISMATCH', normPlat, { requestedPlatform: normPlat, commandPlatforms: cmdPlats });
    const artPlats = artifactPath ? [...new Set(detectPlatformFromText(artifactPath))] : [];
    const badArt = artPlats.filter((p) => otherSep.includes(p) || (cmdPlats.length && !cmdPlats.includes(p)));
    if (badArt.length) return deny('PLATFORM_SUITE_MISMATCH', badArt.join('/'), { artifactPlatforms: artPlats });
    if (platformExplicit && !isAll && normPlat)
      [receiptKey, coveredPlatforms] = [`full-accept-${normPlat}`, [normPlat]];
    else if (!platformExplicit && !mGen && cmdPlats.length === 1)
      [receiptKey, coveredPlatforms] = [`full-accept-${cmdPlats[0]}`, [cmdPlats[0]]];
    else
      [receiptKey, coveredPlatforms] = [
        'full-accept',
        artPlats.length
          ? artPlats
          : cmdPlats.length
            ? cmdPlats
            : sepPlats.length
              ? realPlats.filter((p) => !sepPlats.includes(p))
              : realPlats.length
                ? realPlats
                : ['desktop'],
      ];
  }

  const statePath = resolveWorkspaceStatePath(root);
  if (process.env.STUDIO_ZOMBIE_SWEEP_DISABLE !== '1') {
    const now = Date.now();
    let skip = process.env.STUDIO_ZOMBIE_SWEEP_FORCE !== '1';
    if (skip) {
      skip = now - lastSweepAt < 300000 || now - Number(loadGateState(statePath, root).lastZombieSweepAt || 0) < 300000;
      if (!skip)
        try {
          skip = statSync(root).birthtimeMs > now - 1800000;
        } catch {}
    }
    if (!skip)
      try {
        sweepOrphanProcesses({ workspaceDir: root });
        lastSweepAt = now;
        saveGateState(statePath, Object.assign(loadGateState(statePath, root), { lastZombieSweepAt: now }));
      } catch {}
  }

  const fpBefore = captureLayeredGitFingerprint(root, profile);
  const expOut = extractExplicitOutputPathsFromCommand(root, commandArgs);
  const beforeSnap = snapAuditJsons(root, [...(reportPaths || []), ...expOut]);
  const startedAt = Date.now();
  const run = spawnSync(execBin, execArgs, {
    cwd: root,
    encoding: 'utf8',
    shell: useShell,
    windowsVerbatimArguments: winVerb,
    windowsHide: true,
    maxBuffer: 67108864,
    timeout: 900000,
  });
  const finishedAt = Date.now();
  const exitCode = typeof run.status === 'number' ? run.status : 1;
  const abortedSignal = run.signal || null;
  const timedOut = run.error?.code === 'ETIMEDOUT';
  const spawnErr = run.error && !timedOut ? run.error : null;
  const spawnLine = spawnErr ? `[SPAWN_ERROR] ${spawnErr.message || spawnErr}` : '';
  if (spawnLine) process.stderr.write(`${spawnLine}\n`);
  const rawOut = run.stdout || '';
  const rawErr = `${run.stderr || ''}${spawnLine ? (run.stderr ? '\n' : '') + spawnLine : ''}`;
  const evFail = checkRecentEvidenceFailure(root, startedAt, {
    platform: receiptKey,
    coveredPlatforms,
    explicitOutputPaths: expOut,
  });
  const rawQaPaths = collectQaReports(
    root,
    beforeSnap,
    startedAt,
    [...(reportPaths || []), ...expOut],
    `${rawOut}\n${rawErr}`,
    coveredPlatforms,
  );

  let passed = exitCode === 0 && !abortedSignal && !timedOut && !spawnErr && !evFail;
  let [qaAudit, androidOk, rejectError, rejectReason] = [
    null,
    null,
    spawnErr ? `SPAWN_ERROR_${spawnErr.code || 'UNKNOWN'}` : null,
    spawnLine || null,
  ];
  const fail = (err, rsn) => ([passed, rejectError, rejectReason] = [false, err, rsn]);
  const targetsAndroid =
    coveredPlatforms.includes('android') || normPlat === 'android' || receiptKey === 'full-accept-android';
  const serverOnly =
    (coveredPlatforms.length === 1 && coveredPlatforms[0] === 'server') ||
    (platformExplicit && normPlat === 'server') ||
    receiptKey === 'full-accept-server';
  const guiSet = 'android ios web desktop'.split(' ');
  const auditPlat = serverOnly
    ? 'server'
    : platformExplicit && guiSet.includes(normPlat)
      ? normPlat
      : coveredPlatforms.length === 1 && guiSet.includes(coveredPlatforms[0]) && realPlats.length
        ? coveredPlatforms[0]
        : '';

  if (passed) {
    qaAudit = auditReports(root, rawQaPaths, profile, auditPlat, startedAt);
    if (!qaAudit.ok)
      fail(
        targetsAndroid &&
          qaAudit.violations?.some((v) =>
            /^ANDROID_(?:REAL_DEVICE|RUNTIME)_EVIDENCE_MISSING$/.test(String(v.code || '')),
          )
          ? 'ANDROID_RUNTIME_EVIDENCE_MISSING'
          : qaAudit.code || 'QA_REPORT_AUDIT_FAILED',
        qaAudit.violations?.[0]?.message || 'QA 失败',
      );
  }
  const passContents =
    qaAudit?.ok && !qaAudit.violationCount
      ? rawQaPaths.flatMap((p) => {
          const d = safeReadJson(p, null);
          try {
            return d && d.ok !== false && d.passed !== false && !(d.failed > 0) ? [readFileSync(p, 'utf8')] : [];
          } catch {
            return [];
          }
        })
      : [];
  const fatalOutputHit =
    exitCode === 0 &&
    FATAL_OUT_RE.test(
      `${passContents.length ? stripAuditedQaReportJsonFromStdout(rawOut, passContents) : rawOut}\n${rawErr}`,
    );
  if (fatalOutputHit) {
    passed = false;
    if (!rejectError || rejectError === 'MISSING_STRUCTURED_QA_REPORT') {
      fail('FATAL_ERROR_IN_OUTPUT', 'FATAL_ERROR_IN_OUTPUT');
      process.stderr.write('[FATAL_ERROR_IN_OUTPUT]\n');
    }
  }
  if (targetsAndroid) {
    const ae = passed ? checkAndroid(cmdQ, `${rawOut}\n${rawErr}`, rawQaPaths) : { ok: false };
    androidOk = ae.ok;
    if (passed && !ae.ok) fail('ANDROID_RUNTIME_EVIDENCE_MISSING', ae.reason);
  }

  const fp = captureLayeredGitFingerprint(root, profile);
  const state = loadGateState(statePath, root);
  const cbStatus = readCircuitBreakerStatus(root, state);
  if (passed) {
    if (fpBefore?.ok === false || fp?.ok === false || !fpBefore?.productCodeDigest || !fp?.productCodeDigest)
      fail('TOCTOU_FINGERPRINT_UNAVAILABLE', '指纹缺失');
    else if (fpBefore.productCodeDigest !== fp.productCodeDigest)
      fail('TOCTOU_SOURCE_MUTATED_DURING_VERIFY', '源码变动');
    else if (Number(state.invalidatedAt || 0) > startedAt || Number(cbStatus.trippedAtMs || 0) > startedAt)
      fail('TOCTOU_INVALIDATED_DURING_VERIFY', '中止/熔断');
  }

  const ts = new Date(startedAt).toISOString();
  const platKey = normalizeEvidencePlatformToken(coveredPlatforms.length === 1 ? coveredPlatforms[0] : receiptKey);
  const prodDig = fp?.productCodeDigest || fp?.digest || null;
  const qaReportPaths = [];
  const originalQaReportPaths = [...rawQaPaths];
  const qaReportSha256s = {};
  const auditDir = join(root, '.audit');
  const boundDir = join(auditDir, 'receipt-reports');
  const relOrAbs = (abs) => {
    const r = normRelPosix(relative(root, abs));
    return r && !r.startsWith('..') ? r : abs;
  };
  for (let i = 0; i < rawQaPaths.length; i++) {
    const absRp = absOf(root, rawQaPaths[i]);
    if (existsSync(absRp)) {
      const h = sha256File(absRp);
      let boundAbs = absRp;
      try {
        ensureDir(boundDir);
        boundAbs = join(boundDir, `${receiptKey.replace(/[^a-z0-9_-]+/gi, '_')}-${startedAt}-${i}.json`);
        copyFileSync(absRp, boundAbs);
      } catch {
        boundAbs = absRp;
      }
      qaReportPaths.push(boundAbs);
      if (h) qaReportSha256s[relOrAbs(boundAbs)] = qaReportSha256s[relOrAbs(absRp)] = h;
    } else qaReportPaths.push(rawQaPaths[i]);
  }
  const vSum = qaAudit?.visualSummary;
  const vImgs = Array.isArray(vSum?.images) ? vSum.images : [];
  const absArt = artifactPath ? absOf(root, artifactPath) : null;
  ensureDir(auditDir);
  const receiptPath = join(auditDir, `runtime-verify-${receiptKey}.json`);
  const snapRels = [normRelPosix(relative(root, receiptPath))];
  for (const qrp of [...qaReportPaths, ...originalQaReportPaths]) {
    const rq = normRelPosix(relative(root, absOf(root, qrp)));
    if (rq && !rq.startsWith('..') && !isAbsolute(rq)) snapRels.push(rq);
  }
  const receipt = {
    schema: 5,
    ok: passed,
    scope: normScope,
    platform: receiptKey,
    coveredPlatforms,
    surfaceKind: qaAudit?.surfaceSummary?.overallSurface || (serverOnly ? 'server' : 'cli'),
    visualEvidence: {
      required: vSum?.required === true,
      ok: vSum?.ok !== false,
      passingCount: Number.isFinite(vSum?.passingCount) ? vSum.passingCount : vImgs.length,
      images: vImgs.filter(isPlainObject).map((it) => {
        const rp = String(it.absPath || it.path || '').trim();
        const ap = rp ? absOf(root, rp) : '';
        const o = {
          path: ap || rp,
          absPath: ap || rp,
          relPath: it.relPath || (ap ? normRelPosix(relative(root, ap)) : rp),
          sha256: it.sha256 ? String(it.sha256).trim().toLowerCase() : ap && existsSync(ap) ? sha256File(ap) || '' : '',
          ...(it.format && { format: it.format }),
        };
        for (const k of ['width', 'height', 'bytes']) if (Number.isFinite(it[k])) o[k] = it[k];
        return o;
      }),
    },
    contentIntegrity: qaAudit?.contentIntegritySummary || {
      required: false,
      ok: true,
      auditedReportCount: 0,
      sampledTextCount: 0,
      garbledCount: 0,
    },
    visualInspection: qaAudit?.visualInspectionSummary || { declared: false, ok: false, inspectedSha256s: [] },
    projectDir: root,
    command: cmdQ.slice(0, 400),
    scenarios: String(scenarios || '').slice(0, 400),
    exitCode,
    abortedSignal,
    timedOut,
    fatalOutputHit,
    evidenceFailure: evFail || null,
    qaReportPaths,
    originalQaReportPaths,
    qaReportSha256s,
    qaAudit,
    androidRuntimeEvidenceOk: androidOk,
    error: rejectError,
    durationMs: finishedAt - startedAt,
    verifiedAtMs: startedAt,
    verifiedAt: ts,
    timestamp: ts,
    treeDigest: prodDig,
    layeredDigests: {
      productCodeDigest: prodDig,
      platformProductDigest: (platKey && fp?.productDigestByPlatform?.[platKey]) || prodDig,
      testScriptDigest: fp?.testScriptDigest || null,
      platformTestDigest: (platKey && fp?.testDigestByPlatform?.[platKey]) || fp?.testScriptDigest || null,
      docsDigest: fp?.docsDigest || null,
    },
    artifactPath: absArt,
    artifactSha256: absArt && existsSync(absArt) ? sha256File(absArt) : null,
    stdoutTail: rawOut.slice(-1000),
    stderrTail: rawErr.slice(-600),
  };
  let sealKey = String(process.env.STUDIO_GATE_SEAL_KEY || '');
  if (!sealKey) {
    ensureSealKeyFile();
    sealKey = readFileSync(resolveSealKeyPath(), 'utf8').trim();
    if (process.env.STUDIO_SEAL_PER_PROJECT === '1') sealKey = sha256Text(`${sealKey}|${root}`);
  }
  receipt.integritySig = createHmac('sha256', sealKey)
    .update(JSON.stringify(canonicalizePayload(receipt)), 'utf8')
    .digest('hex');
  atomicWriteJson(receiptPath, receipt);
  if (passed && receiptKey.startsWith('full-accept-')) {
    const legP = join(auditDir, 'runtime-verify-full-accept.json');
    const ld = legP !== receiptPath && existsSync(legP) ? safeReadJson(legP, null) : undefined;
    const np = receiptKey.slice(12);
    if (
      ld !== undefined &&
      !(ld?.ok === true && (ld.coveredPlatforms || []).some((p) => p && String(p).toLowerCase() !== np)) &&
      (!ld || Number(ld.verifiedAtMs || 0) < startedAt)
    ) {
      try {
        const ad = join(auditDir, 'archive');
        ensureDir(ad);
        renameSync(legP, join(ad, `superseded-full-accept-${Date.now()}.json`));
        snapRels.push('.audit/runtime-verify-full-accept.json');
      } catch {}
    }
  }
  try {
    patchTrustedProtectedSnapshot(root, snapRels);
  } catch {}

  const esOpts = { profile, workspaceDir: root, platformHint: platformExplicit ? normPlat : '', scopeHint: normScope };
  state.activeVerifyRun = null;
  state.lastRunVerifiedEvent = {
    sig: extractEarlyStopIdentity(cmdQ, profile, root, esOpts).key,
    finishedAt,
    ok: passed,
  };
  let cbCleared = '';
  if (passed) {
    const cl = clearCommandFailureOnSuccess(state, cmdQ, esOpts);
    const prevFail =
      state.lastRuntimeVerifyFailed || cl.previousRecord
        ? cl.previousRecord?.lastErrorTail || state.lastRuntimeVerifyFailure || ''
        : '';
    Object.assign(state, {
      lastRuntimeVerifyFailed: false,
      lastRuntimeVerifyFailure: null,
      runtimeVerifyPassedAt: startedAt,
      anyTestPassedAt: startedAt,
      lastTestFailed: false,
      stopBlockCount: 0,
    });
    for (const k of [receiptKey, ...coveredPlatforms])
      state.runtimeVerifyPlatforms[k] = { at: startedAt, source: 'signed_receipt', path: receiptPath };
    if (state.snapshotTamperDetected?.driftedFiles?.length) {
      const rebuilt = `.audit/${basename(receiptPath)}`.toLowerCase();
      const rem = state.snapshotTamperDetected.driftedFiles.filter((d) => {
        const r = String(d?.rel || '')
          .replace(/\\/g, '/')
          .toLowerCase();
        return r !== rebuilt && !r.startsWith('.audit/receipt-reports/');
      });
      state.snapshotTamperDetected = rem.length
        ? { ...state.snapshotTamperDetected, driftedFiles: rem }
        : ((state.snapshotTamperClearedAt = Math.max(Date.now(), Number(state.snapshotTamperDetected.at || 0) + 1)),
          null);
    }
    if (prevFail && (state.mutatedFiles.length || (fp.codeChangedFiles || []).length))
      try {
        recordAutoLessonOnRecovery({
          workspaceDir: root,
          platform: coveredPlatforms[0] || normPlat,
          failureRecord: { symptom: prevFail, cmdStr: cmdQ },
          mutatedFiles: [...state.mutatedFiles, ...(fp.codeChangedFiles || [])],
        });
      } catch {}
    if (cbStatus.tripped && !cbStatus.corrupt) {
      const rec = reconcileCircuitBreaker({
        workspaceDir: root,
        state,
        fp,
        profile,
        host: 'antigravity',
        contract: null,
      });
      if (rec.writeError)
        logGateEvent({ event: 'circuit-breaker-io-error', workspaceDir: root, error: rec.writeError });
      if (rec.action === 'cleared') cbCleared = rec.mode || 'full_recovery';
    }
  } else {
    if (abortedSignal || timedOut) {
      invalidateByKill(state, finishedAt);
      state.lastRuntimeVerifyFailure = timedOut ? 'VERIFY_TIMED_OUT' : `VERIFY_ABORTED_${abortedSignal}`;
    } else {
      state.lastRuntimeVerifyFailed = true;
      state.lastRuntimeVerifyFailure =
        rejectError || evFail || (fatalOutputHit ? 'FATAL_ERROR_IN_OUTPUT' : `EXIT_${exitCode}`);
      for (const k of [receiptKey, ...coveredPlatforms]) delete state.runtimeVerifyPlatforms[k];
    }
    recordCommandFailure(state, {
      cmdStr: cmdQ,
      exitCode,
      errorTail: (abortedSignal || timedOut ? '' : rejectReason) || state.lastRuntimeVerifyFailure,
      fp,
      ...esOpts,
    });
  }
  saveGateState(statePath, state);
  const logE = (from, task, badge, title, decision, diff, result, conclusion) =>
    recordGateDecisionEvent(root, {
      from,
      agent: from,
      to: 'pstack-mode',
      task,
      badge,
      title,
      message: cmdStr,
      decision,
      diff,
      verificationCmd: cmdStr,
      result,
      conclusion,
    });
  logE(
    'pstack-qa-monkey',
    `run-verified:${receiptKey}`,
    passed ? '✅ 通过' : '❌ 拒签',
    receiptKey,
    passed ? 'PASS' : `拒签(${rejectError || `EXIT_${exitCode}`})`,
    passed ? '-' : String(rejectReason || rejectError || evFail || `exit=${exitCode}`),
    passed ? 'PASS' : `FAILED:${rejectError || exitCode}`,
    passed ? 'PASS' : 'FAILED',
  );
  if (cbCleared)
    logE(
      'studio-delivery-gate',
      `cb-auto-clear:${receiptKey}`,
      '🟢 熔断自动解除',
      cbCleared,
      cbCleared,
      '-',
      'CIRCUIT_BREAKER_CLEARED',
      'CLEARED',
    );
  return { ok: passed, error: rejectError || undefined, reason: rejectReason || undefined, receiptPath, receipt };
}
