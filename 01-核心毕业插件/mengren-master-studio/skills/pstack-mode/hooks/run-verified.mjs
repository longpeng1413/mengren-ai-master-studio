import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, readdirSync, readFileSync, renameSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditQaReport, hasRealAndroidDeviceEvidence } from '../core/qa-auditor.mjs';
import * as U from './hook-utils.mjs';
import { invalidateByKill } from './post-tool.mjs';

const { FS, SP, SF, FP, RR, AS, RC, CL, BC } = U.C;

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
const DEV_KEYS = FS.sp('deviceId adbSerial deviceSerial adbDevice serial device_id adb_serial');
const DEV_NEST = FS.sp('runtimeEvidence device android meta telemetry environment target');
const GUI_SET = FS.sp('android ios web desktop');
let lastSweepAt = 0;

export function resolveStudioEngineScriptPath(root = '') {
  const env = String(process.env.STUDIO_ENGINE_SCRIPT || '').trim();
  if (env && existsSync(env)) return resolve(env);
  for (const c of [
    resolve(THIS_DIR, '..', 'scripts', 'studio-engine.mjs'),
    join(U.GEMINI_CONFIG_DIR, 'plugins', ENGINE_TAIL),
  ])
    if (existsSync(c)) return c;
  for (const start of [root, THIS_DIR].filter(Boolean)) {
    for (let d = 0, cur = resolve(start); d < 6; d++) {
      try {
        for (const x of readdirSync(cur, { withFileTypes: true }).sort((a, b) => b.name.localeCompare(a.name))) {
          if (x.isDirectory() && /^01-核心毕业插件(?:-[0-9a-f]{12})?$/i.test(x.name)) {
            const c = join(cur, x.name, ENGINE_TAIL);
            if (existsSync(c)) return c;
          }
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
    if (t.startsWith('{') && t.endsWith('}')) {
      try {
        const p = JSON.parse(t);
        if (FS.isPlainObject(p)) [t, JSON.stringify(p, null, 2), JSON.stringify(p)].forEach((s) => snips.add(s));
      } catch {}
    }
  }
  for (const s of [...snips].sort((a, b) => b.length - a.length)) if (s && out.includes(s)) out = out.split(s).join('');
  return out;
}

function collectQaReports(root, before, startedAt, explicit, combinedOut, covered) {
  const markers = [...combinedOut.matchAll(/STUDIO_QA_REPORT\s*=\s*(.+)$/gm)].map((m) => m[1]);
  const allExp = [...explicit, ...markers];
  const expSet = new Set(
    allExp
      .map(FS.unq)
      .filter((c) => /\.json$/i.test(c))
      .map((c) => FS.normalizePathKey(SP.resFrom(root, c))),
  );
  const tSet = new Set(covered.map(RC.normalizeEvidencePlatformToken).filter(Boolean));
  const out = [];
  for (const [k, info] of FS.snapAuditJsons(root, allExp)) {
    if (FS.INTERNAL_AUDIT_LEDGER_FILE_RE.test(basename(info.abs)) || info.mtimeMs < startedAt - 1000) continue;
    const prev = before.get(k);
    if (prev && prev.mtimeMs === info.mtimeMs && prev.size === info.size && prev.sha === info.sha) continue;
    if (!expSet.has(k) && tSet.size) {
      let raw = '';
      try {
        raw = readFileSync(info.abs, 'utf8');
      } catch {}
      const ep = RC.detectEvidenceFilePlatforms(basename(info.abs), FS.safeReadJson(info.abs, null), raw);
      if (ep.length && !ep.some((p) => tSet.has(p))) continue;
    }
    out.push(info.abs);
  }
  return out;
}

function auditReports(root, reportPaths, profile, targetPlatform, startedAt, finishedAt = 0) {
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
    const doc = FS.safeReadJson(rp, null);
    if (!FS.isPlainObject(doc)) return fail('QA_REPORT_INVALID_JSON', rp, basename(rp));
    for (const f of FS.sp('kind type mode runner suiteType testKind verificationType'))
      if (typeof doc[f] === 'string' && UNIT_KIND_RE.test(doc[f].trim()))
        return fail('UNIT_TEST_REPORT_REJECTED', rp, `${f}=${doc[f]}`);
    for (const f of FS.sp('command runnerCommand executedCommand'))
      if (typeof doc[f] === 'string' && doc[f].trim()) {
        const cls = RR.classifyVerifyCommand(doc[f].trim(), [], root, profile);
        if (!cls.ok) return fail('UNIT_TEST_REPORT_REJECTED', rp, cls.code);
      }
    if (
      !FS.sp('cases steps scenarios checks').some((k) => Array.isArray(doc[k]) && doc[k].length) &&
      !(FS.isPlainObject(doc.metrics) && Object.keys(doc.metrics).length) &&
      !(typeof doc.passed === 'number' && doc.passed > 0)
    )
      return fail('QA_REPORT_EMPTY_EVIDENCE', rp, basename(rp));
    if (FS.isPlainObject(doc.visualInspection) && doc.visualInspection.ok !== false)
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
    options: {
      targetPlatform,
      ...(startedAt > 0 && { runStartedAtMs: startedAt }),
      ...(finishedAt > 0 && { runFinishedAtMs: finishedAt }),
    },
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
  for (const seg of SP.unwrapSubshellCommands(cmdStr)) {
    const h = SP.extractSegmentHead(seg);
    const ts = SP.tokenizeShellWords(h.argsRest).map((t) => t.toLowerCase());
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
    const doc = FS.safeReadJson(rp, null);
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
  let execBin = commandArgs[0];
  let execArgs = commandArgs.slice(1);
  let useShell = false;
  let winVerb = false;
  const root = resolve(projectDir);
  if (process.platform === 'win32') {
    const bin = FS.unq(execBin);
    if (/\.ps1$/i.test(bin)) {
      execBin = 'powershell.exe';
      execArgs = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', bin, ...execArgs];
    } else if (bin && (/\.(?:cmd|bat)$/i.test(bin) || WIN_WRAP_RE.test(bin))) {
      const target = /\.(?:cmd|bat)$/i.test(bin) ? bin : /^gradlew$/i.test(basename(bin)) ? `${bin}.bat` : `${bin}.cmd`;
      const bad = [target, ...execArgs].findIndex((t) => UNSAFE_WIN_RE.test(String(t ?? '')));
      if (bad !== -1) {
        process.stderr.write(`[UNSAFE_WIN_CMD_ARG] #${bad}\n`);
        return deny('UNSAFE_WIN_CMD_ARG', `bad_arg#${bad}`);
      }
      const q = (a) => (String(a ?? '') === '' ? '""' : `"${String(a).replace(/(\\+)$/, '$1$1')}"`);
      const head = /^[A-Za-z0-9._-]+$/.test(target) ? target : q(target);
      execBin = process.env.ComSpec || 'cmd.exe';
      execArgs = ['/d', '/s', '/c', `"${[head, ...execArgs.map(q)].join(' ')}"`];
      winVerb = true;
    } else if (commandArgs.length === 1) {
      if (FS.safeIsFile(resolve(root, bin))) execBin = bin;
      else if (/\s/.test(bin)) useShell = true;
    }
  }
  const normScope = String(scope || 'platform').toLowerCase();
  const cmdStr = commandArgs.join(' ');
  const cmdQ = SP.formatCommandArgsForClassify(commandArgs, root);
  const profile = FS.loadProjectProfile(root);
  const cmdCls = RR.classifyVerifyCommand(cmdQ, commandArgs, root, profile);
  if (!cmdCls.ok) return deny(cmdCls.code, cmdCls.reason, { subcode: cmdCls.subcode || null });
  const suiteInfo = RR.discoverFullAcceptSuitesByPlatform(root, profile);
  const fullSuites = suiteInfo.all;
  const realPlats = SF.detectProjectRealPlatforms(root, profile);
  const pkgScripts = FS.safeReadJson(join(root, 'package.json'), null)?.scripts || {};
  const isProbe = RR.AD_HOC_LOCAL_PROBE_RE.test(cmdStr);
  if (normScope === 'full-accept') {
    if (isProbe) return deny('LOCAL_PROBE_CANNOT_REPLACE_FULL_ROBOT', cmdStr);
    if (fullSuites.length && !RR.commandMatchesFullAcceptSuite(cmdQ, fullSuites, pkgScripts, root))
      return deny('COMMAND_NOT_OFFICIAL_FULL_ACCEPT_SUITE', fullSuites.join('/'), { expectedSuites: fullSuites });
    const ec = RR.validateRobotSuiteEntry(root, cmdQ, pkgScripts, profile);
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
  let receiptKey = normPlat;
  let coveredPlatforms = [normPlat];
  if (normScope === 'full-accept') {
    const pSet = new Set(RR.classifySuiteTargetPlatforms(RR.normalizeCommandPathsForProject(cmdQ, root)));
    const sepPlats = [];
    for (const p of FP.PLATFORMS) {
      const list = suiteInfo.byPlatform?.[p];
      if (!list?.length) continue;
      sepPlats.push(p);
      if (RR.commandMatchesSuiteList(cmdQ, list, pkgScripts, root)) pSet.add(p);
    }
    const cmdPlats = [...pSet];
    const mGen = suiteInfo.general.length > 0 && RR.commandMatchesSuiteList(cmdQ, suiteInfo.general, pkgScripts, root);
    const otherSep = sepPlats.filter((p) => !cmdPlats.includes(p));
    const isAll = normPlat === 'all' || normPlat === 'full-accept';
    if (
      platformExplicit &&
      normPlat &&
      ((!isAll && ((cmdPlats.length && !cmdPlats.includes(normPlat)) || otherSep.includes(normPlat))) ||
        (isAll && cmdPlats.length && !mGen))
    )
      return deny('PLATFORM_SUITE_MISMATCH', normPlat, { requestedPlatform: normPlat, commandPlatforms: cmdPlats });
    const artPlats = artifactPath ? [...new Set(RR.detectPlatformFromText(artifactPath))] : [];
    const badArt = artPlats.filter((p) => otherSep.includes(p) || (cmdPlats.length && !cmdPlats.includes(p)));
    if (badArt.length) return deny('PLATFORM_SUITE_MISMATCH', badArt.join('/'), { artifactPlatforms: artPlats });
    if (platformExplicit && !isAll && normPlat) {
      receiptKey = `full-accept-${normPlat}`;
      coveredPlatforms = [normPlat];
    } else if (!platformExplicit && !mGen && cmdPlats.length === 1) {
      receiptKey = `full-accept-${cmdPlats[0]}`;
      coveredPlatforms = [cmdPlats[0]];
    } else {
      receiptKey = 'full-accept';
      coveredPlatforms = artPlats.length
        ? artPlats
        : cmdPlats.length
          ? cmdPlats
          : sepPlats.length
            ? realPlats.filter((p) => !sepPlats.includes(p))
            : realPlats.length
              ? realPlats
              : ['desktop'];
    }
  }

  const statePath = U.resolveWorkspaceStatePath(root);
  if (process.env.STUDIO_ZOMBIE_SWEEP_DISABLE !== '1') {
    const now = Date.now();
    let skip = process.env.STUDIO_ZOMBIE_SWEEP_FORCE !== '1';
    if (skip) {
      skip =
        now - lastSweepAt < 300000 || now - Number(BC.loadGateState(statePath, root).lastZombieSweepAt || 0) < 300000;
      if (!skip) {
        try {
          skip = statSync(root).birthtimeMs > now - 1800000;
        } catch {}
      }
    }
    if (!skip) {
      try {
        BC.sweepOrphanProcesses({ workspaceDir: root });
        lastSweepAt = now;
        BC.persistGateState(statePath, Object.assign(BC.loadGateState(statePath, root), { lastZombieSweepAt: now }));
      } catch {}
    }
  }

  const fpBefore = FP.captureLayeredGitFingerprint(root, profile);
  const expOut = U.extractExplicitOutputPathsFromCommand(root, commandArgs);
  const beforeSnap = FS.snapAuditJsons(root, [...(reportPaths || []), ...expOut]);
  const selfArg = commandArgs.slice(1).find((a) => a && !String(a).startsWith('-'));
  const selfCand = selfArg ? SP.resFrom(root, selfArg) : '';
  const witnessSess = RC.createTargetWitnessSession(root, selfCand && existsSync(selfCand) ? selfCand : '');
  const envVerifyTo = Number(process.env.STUDIO_VERIFY_TIMEOUT_MS || 0);
  const effVerifyTimeout =
    Number.isFinite(envVerifyTo) && envVerifyTo >= 1000 && envVerifyTo <= 7200000 ? Math.floor(envVerifyTo) : 1800000;
  const startedAt = Date.now();
  const run = spawnSync(execBin, execArgs, {
    cwd: root,
    env: witnessSess.env,
    encoding: 'utf8',
    shell: useShell,
    windowsVerbatimArguments: winVerb,
    windowsHide: true,
    maxBuffer: 67108864,
    timeout: effVerifyTimeout,
  });
  const finishedAt = Date.now();
  const witness = RC.inspectTargetWitnessSession(root, {
    witnessPath: witnessSess.witnessPath,
    nonce: witnessSess.nonce,
    startedAt,
    selfScriptAbs: witnessSess.selfScriptAbs,
  });
  const exitCode = typeof run.status === 'number' ? run.status : 1;
  const abortedSignal = run.signal || null;
  const timedOut = run.error?.code === 'ETIMEDOUT';
  const spawnErr = run.error && !timedOut ? run.error : null;
  const spawnLine = spawnErr ? `[SPAWN_ERROR] ${spawnErr.message || spawnErr}` : '';
  if (spawnLine) process.stderr.write(`${spawnLine}\n`);
  const rawOut = run.stdout || '';
  const rawErr = `${run.stderr || ''}${spawnLine ? (run.stderr ? '\n' : '') + spawnLine : ''}`;
  const evFail = RC.checkRecentEvidenceFailure(root, startedAt, {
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
  let qaAudit = null;
  let androidOk = null;
  let rejectError = spawnErr ? `SPAWN_ERROR_${spawnErr.code || 'UNKNOWN'}` : null;
  let rejectReason = spawnLine || null;
  const fail = (err, rsn) => {
    passed = false;
    rejectError = err;
    rejectReason = rsn;
  };
  const targetsAndroid =
    coveredPlatforms.includes('android') || normPlat === 'android' || receiptKey === 'full-accept-android';
  const serverOnly =
    (coveredPlatforms.length === 1 && coveredPlatforms[0] === 'server') ||
    (platformExplicit && normPlat === 'server') ||
    receiptKey === 'full-accept-server';
  const auditPlat = serverOnly
    ? 'server'
    : platformExplicit && GUI_SET.includes(normPlat)
      ? normPlat
      : coveredPlatforms.length === 1 && GUI_SET.includes(coveredPlatforms[0]) && realPlats.length
        ? coveredPlatforms[0]
        : '';
  if (passed) {
    qaAudit = auditReports(root, rawQaPaths, profile, auditPlat, startedAt, finishedAt);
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
          const d = FS.safeReadJson(p, null);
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

  const fp = FP.captureLayeredGitFingerprint(root, profile);
  const state = BC.loadGateState(statePath, root);
  const cbStatus = RC.readCircuitBreakerStatus(root, state);
  const platKey = RC.normalizeEvidencePlatformToken(coveredPlatforms.length === 1 ? coveredPlatforms[0] : receiptKey);
  if (passed) {
    const bTd =
      platKey && FP.PLATFORMS.includes(platKey)
        ? fpBefore?.testDigestByPlatform?.[platKey]
        : fpBefore?.testScriptDigest;
    const aTd = platKey && FP.PLATFORMS.includes(platKey) ? fp?.testDigestByPlatform?.[platKey] : fp?.testScriptDigest;
    const toctou = [
      [
        fpBefore?.ok === false || fp?.ok === false || !fpBefore?.productCodeDigest || !fp?.productCodeDigest,
        'TOCTOU_FINGERPRINT_UNAVAILABLE',
        '指纹缺失',
      ],
      [fpBefore?.productCodeDigest !== fp?.productCodeDigest, 'TOCTOU_SOURCE_MUTATED_DURING_VERIFY', '源码变动'],
      [Boolean(bTd && aTd && bTd !== aTd), 'TOCTOU_TEST_MUTATED_DURING_VERIFY', '测试或验收脚本变动'],
      [
        Number(state.invalidatedAt || 0) > startedAt || Number(cbStatus.trippedAtMs || 0) > startedAt,
        'TOCTOU_INVALIDATED_DURING_VERIFY',
        '中止/熔断',
      ],
    ].find(([c]) => c);
    if (toctou) fail(toctou[1], toctou[2]);
  }

  const qaReportPaths = [];
  const originalQaReportPaths = [...rawQaPaths];
  const qaReportSha256s = {};
  const auditDir = join(root, '.audit');
  const boundDir = join(auditDir, 'receipt-reports');
  const receiptPath = join(auditDir, `runtime-verify-${receiptKey}.json`);
  const snapRels = [FS.normRelPosix(relative(root, receiptPath))];
  const pushSnapRel = (abs) => {
    const rq = FS.normRelPosix(relative(root, abs));
    if (rq && !rq.startsWith('..') && !isAbsolute(rq)) snapRels.push(rq);
  };
  for (let i = 0; i < rawQaPaths.length; i++) {
    const absRp = SP.resFrom(root, rawQaPaths[i]);
    if (existsSync(absRp)) {
      const h = FS.sha256File(absRp);
      let boundAbs = absRp;
      try {
        FS.ensureDir(boundDir);
        boundAbs = join(boundDir, `${receiptKey.replace(/[^a-z0-9_-]+/gi, '_')}-${startedAt}-${i}.json`);
        copyFileSync(absRp, boundAbs);
      } catch {
        boundAbs = absRp;
      }
      qaReportPaths.push(boundAbs);
      if (h) qaReportSha256s[U.relOrAbs(root, boundAbs)] = qaReportSha256s[U.relOrAbs(root, absRp)] = h;
      pushSnapRel(boundAbs);
      pushSnapRel(absRp);
    } else qaReportPaths.push(rawQaPaths[i]);
  }
  const absArt = artifactPath ? SP.resFrom(root, artifactPath) : null;
  FS.ensureDir(auditDir);
  const receipt = RC.buildSchema5Receipt({
    root,
    scope: normScope,
    platform: receiptKey,
    coveredPlatforms,
    command: cmdQ,
    startedAt,
    finishedAt,
    qaReportPaths,
    qaReportSha256s,
    qaRes: qaAudit,
    fp,
    platKey,
    witness,
    extra: {
      ok: passed,
      surfaceKind: qaAudit?.surfaceSummary?.overallSurface || (serverOnly ? 'server' : 'cli'),
      scenarios: String(scenarios || '').slice(0, 400),
      exitCode,
      abortedSignal,
      timedOut,
      fatalOutputHit,
      evidenceFailure: evFail || null,
      originalQaReportPaths,
      qaAudit,
      androidRuntimeEvidenceOk: androidOk,
      error: rejectError,
      artifactPath: absArt,
      artifactSha256: absArt && existsSync(absArt) ? FS.sha256File(absArt) : null,
      stdoutTail: rawOut.slice(-1000),
      stderrTail: rawErr.slice(-600),
    },
  });
  RC.sealRuntimeReceiptFile(receiptPath, receipt, root);
  if (passed && receiptKey.startsWith('full-accept-')) {
    const legP = join(auditDir, 'runtime-verify-full-accept.json');
    const ld = legP !== receiptPath && existsSync(legP) ? FS.safeReadJson(legP, null) : undefined;
    const np = receiptKey.slice(12);
    if (
      ld !== undefined &&
      !(ld?.ok === true && (ld.coveredPlatforms || []).some((p) => p && String(p).toLowerCase() !== np)) &&
      (!ld || Number(ld.verifiedAtMs || 0) < startedAt)
    ) {
      try {
        const ad = join(auditDir, 'archive');
        FS.ensureDir(ad);
        renameSync(legP, join(ad, `superseded-full-accept-${Date.now()}.json`));
        snapRels.push('.audit/runtime-verify-full-accept.json');
      } catch {}
    }
  }
  try {
    AS.patchTrustedProtectedSnapshot(root, snapRels);
  } catch {}
  const esOpts = { profile, workspaceDir: root, platformHint: platformExplicit ? normPlat : '', scopeHint: normScope };
  state.activeVerifyRun = null;
  state.lastRunVerifiedEvent = {
    sig: SP.extractEarlyStopIdentity(cmdQ, profile, root, esOpts).key,
    finishedAt,
    ok: passed,
  };
  let cbCleared = '';
  if (passed) {
    const prevFail = U.markRuntimeVerifyPass(state, startedAt, BC.clearCommandFailureOnSuccess(state, cmdQ, esOpts));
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
      if (rem.length) state.snapshotTamperDetected = { ...state.snapshotTamperDetected, driftedFiles: rem };
      else {
        state.snapshotTamperClearedAt = Math.max(Date.now(), Number(state.snapshotTamperDetected.at || 0) + 1);
        state.snapshotTamperDetected = null;
      }
    }
    U.tryRecordAutoLesson(root, state, fp, coveredPlatforms[0] || normPlat, prevFail, cmdQ);
    cbCleared = U.tryReconcileCb(root, state, fp, profile);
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
    BC.recordCommandFailure(state, {
      cmdStr: cmdQ,
      exitCode,
      errorTail: (abortedSignal || timedOut ? '' : rejectReason) || state.lastRuntimeVerifyFailure,
      fp,
      ...esOpts,
    });
  }
  const rvSave = BC.persistGateState(statePath, state, {
    pendingEvent: {
      eventId: `rv-${startedAt}-${FS.sha256Text(`${receiptKey}|${cmdQ}`).slice(0, 12)}`,
      kind: 'state_patch',
      at: finishedAt,
      workspaceDir: root,
      patch: {
        activeVerifyRun: null,
        lastRunVerifiedEvent: state.lastRunVerifiedEvent,
        lastRuntimeVerifyFailed: Boolean(state.lastRuntimeVerifyFailed),
        lastRuntimeVerifyFailure: state.lastRuntimeVerifyFailure || null,
        runtimeVerifyPassedAt: state.runtimeVerifyPassedAt || 0,
        anyTestPassedAt: state.anyTestPassedAt || 0,
        invalidatedAt: state.invalidatedAt || 0,
        runtimeVerifyPlatforms: state.runtimeVerifyPlatforms || {},
      },
    },
  });
  const logE = (from, task, badge, title, decision, diff, result, conclusion) =>
    CL.recordGateDecisionEvent(root, {
      from,
      agent: from,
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
  return {
    ok: passed,
    error: rejectError || undefined,
    reason: rejectReason || undefined,
    receiptPath,
    receipt,
    evidenceTrustScope: witness.trustScope,
    ...(rvSave.ok
      ? {}
      : { statePersistFailed: true, statePersistCode: rvSave.code, queuedPendingEvent: rvSave.queued }),
  };
}
