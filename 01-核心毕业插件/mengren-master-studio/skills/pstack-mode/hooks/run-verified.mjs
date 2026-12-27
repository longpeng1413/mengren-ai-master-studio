import { spawnSync } from 'node:child_process';
import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  INTERNAL_AUDIT_LEDGER_FILE_RE,
  isPlainObject,
  loadProjectProfile,
  normalizePathKey,
  safeReadJson,
  sha256File,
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
  checkRecentEvidenceFailure,
  detectEvidenceFilePlatforms,
  normalizeEvidencePlatformToken,
  readCircuitBreakerStatus,
  writeVerifiedRuntimeReceipt,
} from '../core/receipt.mjs';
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
const UNIT_REPORT_KIND_RE =
  /^(?:unit|unit[-_]?test|cargo[-_ ]?test|vitest|jest|mocha|unittest|pytest[-_]?unit|static[-_]?check|lint)$/i;
const FATAL_OUTPUT_RE =
  /(?:ERR_CONNECTION_REFUSED|localhost:\d{4,5}\s*(?:refused|failed)|BLACK_SCREEN|WHITE_SCREEN|UnhandledPromiseRejection|FATAL|\[FATAL\]|AssertionError|exitCode["']?\s*[:=]\s*[1-9])/i;
const ANDROID_NO_DEVICE_RE =
  /(?:no devices\/emulators found|error:\s*no devices|0 devices connected|device offline|no connected devices)/i;
const PLACEHOLDER_DEV_RE =
  /^(?:mock|fake|dummy|none|null|unknown|n\/a|na|placeholder|todo|tbd|0+|test[-_]?device|stub|simulator[-_]?stub)$/i;
const WIN_CMD_WRAP_RE = /^(?:npm|npx|pnpm|yarn|pnpx|corepack|gradlew)$/i;
const UNSAFE_WIN_CMD_RE = /["\r\n\0%!&|<>^]/;
let lastProcessSweepAt = 0;

function findEngineInAncestors(startDir) {
  let cur = resolve(startDir);
  for (let d = 0; d < 6; d++) {
    try {
      for (const e of readdirSync(cur, { withFileTypes: true })
        .filter((x) => x.isDirectory() && /^01-核心毕业插件(?:-[0-9a-f]{12})?$/i.test(x.name))
        .sort((a, b) => b.name.localeCompare(a.name))) {
        const c = join(cur, e.name, 'mengren-master-studio', 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs');
        if (existsSync(c)) return c;
      }
    } catch {}
    const parent = dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return null;
}

export function resolveStudioEngineScriptPath(root = '') {
  const env = String(process.env.STUDIO_ENGINE_SCRIPT || '').trim();
  if (env && existsSync(env)) return resolve(env);
  for (const c of [
    resolve(THIS_DIR, '..', 'scripts', 'studio-engine.mjs'),
    join(
      GEMINI_CONFIG_DIR,
      'plugins',
      'mengren-master-studio',
      'skills',
      'pstack-mode',
      'scripts',
      'studio-engine.mjs',
    ),
  ]) {
    if (existsSync(c)) return c;
  }
  return (root && findEngineInAncestors(root)) || findEngineInAncestors(THIS_DIR) || null;
}

export function stripAuditedQaReportJsonFromStdout(stdout, auditedReportContents) {
  let cleaned = String(stdout || '').replace(/\r\n/g, '\n');
  if (!cleaned || !Array.isArray(auditedReportContents) || auditedReportContents.length === 0) return cleaned;
  const snippets = [];
  for (const raw of auditedReportContents) {
    const t = String(raw || '')
      .replace(/^\uFEFF/, '')
      .replace(/\r\n/g, '\n')
      .trim();
    if (!t.startsWith('{') || !t.endsWith('}')) continue;
    let p = null;
    try {
      p = JSON.parse(t);
    } catch {}
    if (isPlainObject(p)) snippets.push(t, JSON.stringify(p, null, 2), JSON.stringify(p));
  }
  for (const s of [...new Set(snippets)].sort((a, b) => b.length - a.length))
    if (s && cleaned.includes(s)) cleaned = cleaned.split(s).join('');
  return cleaned;
}

function resolveWinCmdTarget(args) {
  if (process.platform !== 'win32' || !Array.isArray(args) || args.length === 0) return null;
  const bin = String(args[0] || '')
    .trim()
    .replace(/^["']|["']$/g, '');
  if (!bin || /\.ps1$/i.test(bin) || (!/\.(?:cmd|bat)$/i.test(bin) && !WIN_CMD_WRAP_RE.test(bin))) return null;
  const base = basename(bin).replace(/\.(?:cmd|bat)$/i, '');
  return {
    targetCmdBin: /\.(?:cmd|bat)$/i.test(bin) ? bin : /^gradlew$/i.test(base) ? `${bin}.bat` : `${bin}.cmd`,
    execArgs: args.slice(1),
  };
}

function buildWinCmdLine(bin, args) {
  const q = (a) => (String(a ?? '') === '' ? '""' : `"${String(a).replace(/(\\+)$/, '$1$1')}"`);
  // cmd.exe 裸命令加引号破坏 %~dp0
  const head = /^[A-Za-z0-9._-]+$/.test(String(bin || '')) ? String(bin) : q(bin);
  return `"${[head, ...(Array.isArray(args) ? args.map(q) : [])].join(' ')}"`;
}

function snapshotAuditJsons(root, extra = []) {
  const snap = new Map();
  const rec = (full) => {
    try {
      if (!existsSync(full)) return;
      const lst = lstatSync(full);
      if (!lst.isSymbolicLink() && lst.isFile() && lst.size < 2 * 1024 * 1024)
        snap.set(normalizePathKey(full), { abs: full, mtimeMs: lst.mtimeMs, size: lst.size, sha: sha256File(full) });
    } catch {}
  };
  for (const dir of [join(root, '.audit'), join(root, '.audit', 'evidence')])
    if (existsSync(dir))
      try {
        for (const f of readdirSync(dir))
          if (f.endsWith('.json') && !INTERNAL_AUDIT_LEDGER_FILE_RE.test(f)) rec(join(dir, f));
      } catch {}
  for (const p of Array.isArray(extra) ? extra : []) {
    const c = String(p || '')
      .trim()
      .replace(/^["']|["']$/g, '');
    if (c && /\.json$/i.test(c)) rec(isAbsolute(c) ? resolve(c) : resolve(root, c));
  }
  return snap;
}

function collectRunQaReports(
  root,
  beforeSnap,
  startedAt,
  explicitReports,
  explicitOutputs,
  combinedOut,
  coveredPlatforms,
) {
  const out = [];
  const seen = new Set();
  const pushFresh = (rawPath) => {
    const c = String(rawPath || '')
      .trim()
      .replace(/^["']|["']$/g, '');
    if (!c || !/\.json$/i.test(c)) return;
    const abs = isAbsolute(c) ? resolve(c) : resolve(root, c);
    if (INTERNAL_AUDIT_LEDGER_FILE_RE.test(basename(abs)) || !existsSync(abs)) return;
    let st;
    try {
      st = lstatSync(abs);
      if (st.isSymbolicLink() || !st.isFile() || st.size >= 2 * 1024 * 1024) return;
    } catch {
      return;
    }
    if (st.mtimeMs < startedAt - 1000) return;
    const key = normalizePathKey(abs);
    const prev = beforeSnap.get(key);
    if (prev && prev.mtimeMs === st.mtimeMs && prev.size === st.size && prev.sha === sha256File(abs)) return;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(abs);
    }
  };
  for (const p of [
    ...(Array.isArray(explicitReports) ? explicitReports : []),
    ...(Array.isArray(explicitOutputs) ? explicitOutputs : []),
  ])
    pushFresh(p);
  for (const line of String(combinedOut || '').split(/\r?\n/)) {
    const m = line.match(/STUDIO_QA_REPORT\s*=\s*(.+)$/);
    if (m?.[1]) pushFresh(m[1].trim());
  }
  const targetSet = new Set((coveredPlatforms || []).map(normalizeEvidencePlatformToken).filter(Boolean));
  for (const [key, info] of snapshotAuditJsons(root).entries()) {
    const prev = beforeSnap.get(key);
    if (prev && prev.mtimeMs === info.mtimeMs && prev.size === info.size && prev.sha === info.sha) continue;
    if (targetSet.size > 0) {
      let raw = '';
      try {
        raw = readFileSync(info.abs, 'utf8');
      } catch {}
      const evPlats = detectEvidenceFilePlatforms(basename(info.abs), safeReadJson(info.abs, null), raw);
      if (evPlats.length > 0 && !evPlats.some((p) => targetSet.has(p))) continue;
    }
    pushFresh(info.abs);
  }
  return out;
}

function auditQaReportsInProcess(root, reportPaths, profile, targetPlatform = '', runStartedAtMs = 0) {
  const failAudit = (sub, rp, message) => ({
    ok: false,
    code: 'QA_REPORT_AUDIT_FAILED',
    subcode: sub,
    reportCount: reportPaths.length,
    violationCount: 1,
    violations: [{ code: sub, source: rp, message }],
    reportPaths,
  });
  if (!Array.isArray(reportPaths) || reportPaths.length === 0)
    return {
      ok: false,
      code: 'MISSING_STRUCTURED_QA_REPORT',
      reportCount: 0,
      violationCount: 1,
      violations: [
        {
          code: 'MISSING_STRUCTURED_QA_REPORT',
          message: '验收必须产出至少 1 份结构化 QA JSON 报告并通过 audit-qa-report 校验',
        },
      ],
      reportPaths: [],
    };
  for (const rp of reportPaths) {
    const doc = safeReadJson(rp, null);
    if (!isPlainObject(doc)) return failAudit('QA_REPORT_INVALID_JSON', rp, `无法解析 QA 报告: ${basename(rp)}`);
    for (const f of ['kind', 'type', 'mode', 'runner', 'suiteType', 'testKind', 'verificationType'])
      if (typeof doc[f] === 'string' && UNIT_REPORT_KIND_RE.test(doc[f].trim()))
        return failAudit('UNIT_TEST_REPORT_REJECTED', rp, `QA 报告 ${basename(rp)} 标识为纯单测 (${f}=${doc[f]})`);
    for (const f of ['command', 'runnerCommand', 'executedCommand'])
      if (typeof doc[f] === 'string' && doc[f].trim()) {
        const cls = classifyVerifyCommand(doc[f].trim(), [], root, profile);
        if (!cls.ok)
          return failAudit('UNIT_TEST_REPORT_REJECTED', rp, `QA 报告 ${basename(rp)} 底层命令为受限单测 (${cls.code})`);
      }
    const hasSteps =
      ['cases', 'steps', 'scenarios', 'checks'].some((k) => Array.isArray(doc[k]) && doc[k].length > 0) ||
      (isPlainObject(doc.metrics) && Object.keys(doc.metrics).length > 0) ||
      (typeof doc.passed === 'number' && doc.passed > 0);
    if (!hasSteps) return failAudit('QA_REPORT_EMPTY_EVIDENCE', rp, `QA 报告 ${basename(rp)} 缺少结构化过程证据`);
  }
  const res = auditQaReport({
    projectDir: root,
    reportPaths,
    options: {
      targetPlatform,
      ...(Number.isFinite(runStartedAtMs) && runStartedAtMs > 0 ? { runStartedAtMs } : {}),
    },
  });
  const declared = new Set();
  for (const rp of reportPaths) {
    const vi = safeReadJson(rp, null)?.visualInspection;
    if (isPlainObject(vi) && vi.ok !== false && Array.isArray(vi.inspectedSha256s))
      for (const s of vi.inspectedSha256s) {
        const c = String(s || '')
          .trim()
          .toLowerCase();
        if (/^[0-9a-f]{64}$/.test(c)) declared.add(c);
      }
  }
  const verifiedShas = new Set(
    (res.visualSummary?.images || []).map((i) => String(i?.sha256 || '').toLowerCase()).filter(Boolean),
  );
  const matched = [...declared].filter((s) => verifiedShas.has(s));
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
      declared: declared.size > 0,
      ok: matched.length > 0,
      inspectedSha256s: matched,
    },
  };
}

function checkAndroidEvidence(cmdStr, combinedOut, reportPaths) {
  for (const seg of unwrapSubshellCommands(cmdStr)) {
    const h = extractSegmentHead(seg);
    const toks = tokenizeShellWords(h.argsRest).map((t) => t.toLowerCase());
    if (
      (h.firstWord === 'adb' && toks.includes('instrument')) ||
      ((h.firstWord === 'gradle' || h.firstWord === 'gradlew') &&
        toks.some((t) => /^(?:[:a-z0-9_-]*:)?connected[a-z0-9_]*androidtest$/i.test(t))) ||
      (h.firstWord === 'flutter' && toks.includes('drive'))
    ) {
      return ANDROID_NO_DEVICE_RE.test(combinedOut)
        ? { ok: false, reason: 'Android 真机测试输出显示无可用设备（no devices / offline）' }
        : { ok: true };
    }
  }
  const findDev = (n, d = 0) =>
    !n || typeof n !== 'object' || d > 3
      ? ''
      : Array.isArray(n)
        ? n
            .slice(0, 20)
            .map((x) => findDev(x, d + 1))
            .find(Boolean) || ''
        : ['deviceId', 'adbSerial', 'deviceSerial', 'adbDevice', 'serial', 'device_id', 'adb_serial']
            .map((k) =>
              typeof n[k] === 'string' && n[k].trim() && !PLACEHOLDER_DEV_RE.test(n[k].trim()) ? n[k].trim() : '',
            )
            .find(Boolean) ||
          ['runtimeEvidence', 'device', 'android', 'meta', 'telemetry', 'environment', 'target']
            .map((k) => (n[k] && typeof n[k] === 'object' ? findDev(n[k], d + 1) : ''))
            .find(Boolean) ||
          '';
  for (const rp of reportPaths) {
    const doc = safeReadJson(rp, null);
    if (doc && (hasRealAndroidDeviceEvidence(doc) || Boolean(findDev(doc)))) return { ok: true };
  }
  return {
    ok: false,
    reason: 'Android 验收缺少真实设备/运行时触达证据（报告须包含非占位 adbSerial/deviceId 及真实运行指标）',
  };
}

function maybeSweepOrphans(root, statePath) {
  if (process.env.STUDIO_ZOMBIE_SWEEP_DISABLE === '1') return;
  const force = process.env.STUDIO_ZOMBIE_SWEEP_FORCE === '1';
  const now = Date.now();
  if (!force) {
    if (now - lastProcessSweepAt < 300000) return;
    try {
      const st = statSync(root);
      if (st.birthtimeMs > 0 && now - st.birthtimeMs < 1800000) return;
    } catch {}
    if (now - Number(loadGateState(statePath, root).lastZombieSweepAt || 0) < 300000) return;
  }
  try {
    sweepOrphanProcesses({ workspaceDir: root });
    lastProcessSweepAt = now;
    const pre = loadGateState(statePath, root);
    pre.lastZombieSweepAt = now;
    saveGateState(statePath, pre);
  } catch {}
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
  if (!projectDir || !Array.isArray(commandArgs) || commandArgs.length === 0)
    return { ok: false, error: 'RUN_VERIFIED_MISSING_ARGS' };
  const winCmd = resolveWinCmdTarget(commandArgs);
  if (winCmd) {
    const badIdx = [winCmd.targetCmdBin, ...winCmd.execArgs].findIndex((t) => UNSAFE_WIN_CMD_RE.test(String(t ?? '')));
    if (badIdx !== -1) {
      const reason = `Windows cmd.exe 调度参数 #${badIdx} 含禁用元字符，已 Fail-Closed 拒绝执行以防范 BatBadBut 命令注入`;
      process.stderr.write(`[UNSAFE_WIN_CMD_ARG] ${reason}\n`);
      return { ok: false, exitCode: 2, error: 'UNSAFE_WIN_CMD_ARG', reason };
    }
  }
  const root = resolve(projectDir);
  const normScope = String(scope || 'platform').toLowerCase();
  const cmdStr = commandArgs.join(' ');
  const cmdStrQuoted = formatCommandArgsForClassify(commandArgs, root);
  const cmdStrForMatch = normalizeCommandPathsForProject(cmdStrQuoted, root);
  const profile = loadProjectProfile(root);
  const cmdCls = classifyVerifyCommand(cmdStrQuoted, commandArgs, root, profile);
  if (!cmdCls.ok)
    return { ok: false, exitCode: 2, error: cmdCls.code, subcode: cmdCls.subcode || null, reason: cmdCls.reason };

  const suiteInfo = discoverFullAcceptSuitesByPlatform(root, profile);
  const fullSuites = suiteInfo.all;
  const realPlats = detectProjectRealPlatforms(root, profile);
  const pkgScripts = safeReadJson(join(root, 'package.json'), null)?.scripts || {};
  if (normScope === 'full-accept') {
    if (AD_HOC_LOCAL_PROBE_RE.test(cmdStr))
      return {
        ok: false,
        exitCode: 2,
        error: 'LOCAL_PROBE_CANNOT_REPLACE_FULL_ROBOT',
        reason: `严禁用临时局部探针 (${cmdStr}) 顶替项目官方全功能验收机器人！`,
      };
    if (fullSuites.length > 0 && !commandMatchesFullAcceptSuite(cmdStrQuoted, fullSuites, pkgScripts, root))
      return {
        ok: false,
        exitCode: 2,
        error: 'COMMAND_NOT_OFFICIAL_FULL_ACCEPT_SUITE',
        expectedSuites: fullSuites,
        reason: `命令 (${cmdStr}) 不匹配本项目官方全功能验收套件（${fullSuites.join(' / ')}）！`,
      };
    const ec = validateRobotSuiteEntry(root, cmdStrQuoted, pkgScripts, profile);
    if (!ec.ok) return { ok: false, exitCode: 2, error: ec.code || 'INVALID_ROBOT_ENTRY', reason: ec.reason };
  } else if (
    AD_HOC_LOCAL_PROBE_RE.test(cmdStr) &&
    (fullSuites.length > 0 ||
      (profile?.commands?.verify || []).some((c) => c && !/\b(?:lint|typecheck|doctor)\b/i.test(String(c))) ||
      (existsSync(join(root, 'scripts')) &&
        readdirSync(join(root, 'scripts')).some((f) =>
          /^(?:verify-[a-z0-9_-]+|ui-probe[a-z0-9_-]*)\.(?:mjs|js|ts|py|sh|ps1)$/i.test(f),
        )))
  ) {
    return {
      ok: false,
      exitCode: 2,
      error: 'LOCAL_PROBE_REJECTED_OFFICIAL_VERIFY_EXISTS',
      reason: `项目已存在正式验证套件，严禁用临时脚本 (${cmdStr}) 冒充正式真机验证！`,
    };
  }

  let receiptKey;
  let coveredPlatforms = [];
  const normPlat = String(platform || 'desktop').toLowerCase();
  if (normScope === 'full-accept') {
    const cmdPlatSet = new Set(classifySuiteTargetPlatforms(cmdStrForMatch));
    for (const p of ['desktop', 'android', 'web', 'server'])
      if (
        (suiteInfo.byPlatform?.[p] || []).length > 0 &&
        commandMatchesSuiteList(cmdStrQuoted, suiteInfo.byPlatform[p], pkgScripts, root)
      )
        cmdPlatSet.add(p);
    const cmdPlats = [...cmdPlatSet];
    const matchesGen =
      suiteInfo.general.length > 0 && commandMatchesSuiteList(cmdStrQuoted, suiteInfo.general, pkgScripts, root);
    const sepPlats = Object.entries(suiteInfo.byPlatform)
      .filter(([, a]) => a.length > 0)
      .map(([k]) => k);
    const otherSep = sepPlats.filter((p) => !cmdPlats.includes(p));
    const uncovered = realPlats.filter((p) => !sepPlats.includes(p));
    if (
      platformExplicit &&
      normPlat &&
      normPlat !== 'all' &&
      normPlat !== 'full-accept' &&
      ((cmdPlats.length > 0 && !cmdPlats.includes(normPlat)) || otherSep.includes(normPlat))
    )
      return {
        ok: false,
        exitCode: 2,
        error: 'PLATFORM_SUITE_MISMATCH',
        requestedPlatform: normPlat,
        commandPlatforms: cmdPlats,
        reason: `命令 (${cmdStr}) 未匹配 ${normPlat} 端独立验收套件，禁止跨端伪签！`,
      };
    if (platformExplicit && (normPlat === 'all' || normPlat === 'full-accept') && cmdPlats.length > 0 && !matchesGen)
      return {
        ok: false,
        exitCode: 2,
        error: 'PLATFORM_SUITE_MISMATCH',
        requestedPlatform: normPlat,
        commandPlatforms: cmdPlats,
        reason: `纯单端验收套件禁止以 --platform ${normPlat} 冒签通用 full-accept 回执！`,
      };
    const artPlats = artifactPath ? [...new Set(detectPlatformFromText(artifactPath))] : [];
    const badArt = artPlats.filter((p) => otherSep.includes(p) || (cmdPlats.length > 0 && !cmdPlats.includes(p)));
    if (badArt.length > 0)
      return {
        ok: false,
        exitCode: 2,
        error: 'PLATFORM_SUITE_MISMATCH',
        artifactPlatforms: artPlats,
        reason: `产物路径 (${artifactPath}) 指向未覆盖平台 (${badArt.join('/')})，禁止借 --artifact 跨端伪覆！`,
      };
    const genCov = () =>
      artPlats.length > 0
        ? artPlats
        : cmdPlats.length > 0
          ? cmdPlats
          : sepPlats.length > 0
            ? uncovered
            : realPlats.length > 0
              ? realPlats
              : ['desktop'];
    if (platformExplicit && (normPlat === 'all' || normPlat === 'full-accept')) {
      receiptKey = 'full-accept';
      coveredPlatforms = genCov();
    } else if (platformExplicit && normPlat) {
      receiptKey = `full-accept-${normPlat}`;
      coveredPlatforms = [normPlat];
    } else if (matchesGen) {
      receiptKey = 'full-accept';
      coveredPlatforms = genCov();
    } else if (cmdPlats.length === 1) {
      receiptKey = `full-accept-${cmdPlats[0]}`;
      coveredPlatforms = [cmdPlats[0]];
    } else {
      receiptKey = 'full-accept';
      coveredPlatforms = genCov();
    }
  } else {
    receiptKey = normPlat;
    coveredPlatforms = [normPlat];
  }

  const statePath = resolveWorkspaceStatePath(root);
  maybeSweepOrphans(root, statePath);
  const fpBefore = captureLayeredGitFingerprint(root, profile);
  const explicitOutputs = extractExplicitOutputPathsFromCommand(root, commandArgs);
  const beforeSnap = snapshotAuditJsons(root, [...(Array.isArray(reportPaths) ? reportPaths : []), ...explicitOutputs]);
  const startedAt = Date.now();
  let execBin = commandArgs[0];
  let execArgs = commandArgs.slice(1);
  let useShell = false;
  let winVerbatim = false;
  if (process.platform === 'win32') {
    const trimmed = String(execBin || '')
      .trim()
      .replace(/^["']|["']$/g, '');
    if (/\.ps1$/i.test(trimmed)) {
      execArgs = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', trimmed, ...execArgs];
      execBin = 'powershell.exe';
    } else if (winCmd) {
      execArgs = ['/d', '/s', '/c', buildWinCmdLine(winCmd.targetCmdBin, winCmd.execArgs)];
      execBin = process.env.ComSpec || 'cmd.exe';
      winVerbatim = true;
    } else if (commandArgs.length === 1) {
      if (existsSync(resolve(root, trimmed)) && statSync(resolve(root, trimmed)).isFile()) execBin = trimmed;
      else if (/\s/.test(trimmed)) useShell = true;
    }
  }
  const run = spawnSync(execBin, execArgs, {
    cwd: root,
    encoding: 'utf8',
    shell: useShell,
    windowsVerbatimArguments: winVerbatim,
    windowsHide: true,
    maxBuffer: 64 * 1024 * 1024,
    timeout: 900000,
  });
  const finishedAt = Date.now();
  const exitCode = typeof run.status === 'number' ? run.status : 1;
  const abortedSignal = run.signal || null;
  const timedOut = Boolean(run.error?.code === 'ETIMEDOUT');
  const spawnErr = run.error && !timedOut ? run.error : null;
  const spawnLine = spawnErr ? `[SPAWN_ERROR] ${spawnErr.message || String(spawnErr)}` : '';
  if (spawnLine) process.stderr.write(`${spawnLine}\n`);
  const rawStdout = run.stdout || '';
  const rawStderr = `${run.stderr || ''}${spawnLine ? (run.stderr ? '\n' : '') + spawnLine : ''}`;
  const evFail = checkRecentEvidenceFailure(root, startedAt, {
    platform: receiptKey,
    coveredPlatforms,
    explicitOutputPaths: explicitOutputs,
  });
  const qaReportPaths = collectRunQaReports(
    root,
    beforeSnap,
    startedAt,
    reportPaths,
    explicitOutputs,
    `${rawStdout}\n${rawStderr}`,
    coveredPlatforms,
  );

  let passed = exitCode === 0 && !abortedSignal && !timedOut && !spawnErr && !evFail;
  let qaAudit = null;
  let androidOk = null;
  let rejectError = spawnErr ? `SPAWN_ERROR_${spawnErr.code || 'UNKNOWN'}` : null;
  let rejectReason = spawnLine || null;
  const targetsAndroid =
    coveredPlatforms.includes('android') || normPlat === 'android' || receiptKey === 'full-accept-android';
  const serverOnly =
    (coveredPlatforms.length === 1 && coveredPlatforms[0] === 'server') ||
    (platformExplicit && normPlat === 'server') ||
    receiptKey === 'full-accept-server';
  const auditPlat = serverOnly
    ? 'server'
    : platformExplicit && ['android', 'ios', 'web', 'desktop'].includes(normPlat)
      ? normPlat
      : coveredPlatforms.length === 1 &&
          ['android', 'ios', 'web', 'desktop'].includes(coveredPlatforms[0]) &&
          realPlats.length > 0
        ? coveredPlatforms[0]
        : '';
  if (passed) {
    qaAudit = auditQaReportsInProcess(root, qaReportPaths, profile, auditPlat, startedAt);
    if (!qaAudit.ok) {
      passed = false;
      rejectError =
        targetsAndroid &&
        qaAudit.violations?.some((v) => /^ANDROID_(?:REAL_DEVICE|RUNTIME)_EVIDENCE_MISSING$/.test(String(v.code || '')))
          ? 'ANDROID_RUNTIME_EVIDENCE_MISSING'
          : qaAudit.code || 'QA_REPORT_AUDIT_FAILED';
      rejectReason = qaAudit.violations?.[0]?.message || '结构化 QA 报告未通过 audit-qa-report 校验';
    }
  }
  const passContents =
    qaAudit?.ok && qaAudit.violationCount === 0
      ? qaReportPaths
          .map((p) => {
            try {
              const t = readFileSync(p, 'utf8');
              const d = safeReadJson(p, null);
              return d && d.ok !== false && d.passed !== false && !(d.failed > 0) ? t : null;
            } catch {
              return null;
            }
          })
          .filter(Boolean)
      : [];
  const fatalOutputHit =
    exitCode === 0 &&
    FATAL_OUTPUT_RE.test(
      `${passContents.length > 0 ? stripAuditedQaReportJsonFromStdout(rawStdout, passContents) : rawStdout}\n${rawStderr}`,
    );
  if (fatalOutputHit) {
    passed = false;
    if (!rejectError || rejectError === 'MISSING_STRUCTURED_QA_REPORT') {
      rejectError = 'FATAL_ERROR_IN_OUTPUT';
      rejectReason = '运行输出命中致命错误特征 (FATAL_ERROR_IN_OUTPUT)，拒签通过回执';
      process.stderr.write(`[FATAL_ERROR_IN_OUTPUT] ${rejectReason}\n`);
    }
  }
  if (targetsAndroid) {
    if (passed) {
      const ae = checkAndroidEvidence(cmdStrQuoted, `${rawStdout}\n${rawStderr}`, qaReportPaths);
      androidOk = ae.ok;
      if (!ae.ok) {
        passed = false;
        rejectError = 'ANDROID_RUNTIME_EVIDENCE_MISSING';
        rejectReason = ae.reason;
      }
    } else androidOk = false;
  }

  const fp = captureLayeredGitFingerprint(root, profile);
  const state = loadGateState(statePath, root);
  const cbStatus = readCircuitBreakerStatus(root, state);
  const toctouDrifted = Boolean(
    fpBefore?.productCodeDigest && fp?.productCodeDigest && fpBefore.productCodeDigest !== fp.productCodeDigest,
  );
  if (passed && toctouDrifted) {
    passed = false;
    rejectError = 'TOCTOU_SOURCE_MUTATED_DURING_VERIFY';
    rejectReason = '验收命令运行期间产品源码发生改动（跑前与跑后指纹不一致），已拒绝签发通过回执';
  }
  const midRunInvalidated =
    Number(state.invalidatedAt || 0) > startedAt || Number(cbStatus.trippedAtMs || 0) > startedAt;
  if (passed && midRunInvalidated) {
    passed = false;
    rejectError = 'TOCTOU_INVALIDATED_DURING_VERIFY';
    rejectReason = '验收命令运行期间触发了中止或熔断，拒绝洗白为通过回执';
  }
  const verifiedAtMs = startedAt;
  const written = writeVerifiedRuntimeReceipt({
    projectDir: root,
    scope: normScope,
    platform: receiptKey,
    receiptKey,
    coveredPlatforms,
    surfaceKind: qaAudit?.surfaceSummary?.overallSurface || (serverOnly ? 'server' : 'cli'),
    visualEvidence: qaAudit?.visualSummary || { required: false, ok: true, passingCount: 0, images: [] },
    contentIntegrity: qaAudit?.contentIntegritySummary || {
      required: false,
      ok: true,
      auditedReportCount: 0,
      sampledTextCount: 0,
      garbledCount: 0,
    },
    visualInspection: qaAudit?.visualInspectionSummary || { declared: false, ok: false, inspectedSha256s: [] },
    command: cmdStrQuoted,
    scenarios,
    ok: passed,
    exitCode,
    abortedSignal,
    timedOut,
    fatalOutputHit,
    evidenceFailure: evFail || null,
    qaReportPaths,
    qaAudit,
    androidRuntimeEvidenceOk: androidOk,
    error: rejectError,
    durationMs: finishedAt - startedAt,
    verifiedAtMs,
    fp,
    artifactPath,
    stdoutTail: rawStdout,
    stderrTail: rawStderr,
  });

  state.activeVerifyRun = null;
  const esOpts = { profile, workspaceDir: root, platformHint: platformExplicit ? normPlat : '', scopeHint: normScope };
  const ident = extractEarlyStopIdentity(cmdStrQuoted, profile, root, esOpts);
  state.lastRunVerifiedEvent = { sig: ident.key, finishedAt, ok: passed };
  let cbAutoClearedMode = '';
  if (passed) {
    const cl = clearCommandFailureOnSuccess(state, cmdStrQuoted, esOpts);
    const prevFail =
      state.lastRuntimeVerifyFailed || cl.previousRecord
        ? cl.previousRecord?.lastErrorTail || state.lastRuntimeVerifyFailure || ''
        : '';
    Object.assign(state, {
      lastRuntimeVerifyFailed: false,
      lastRuntimeVerifyFailure: null,
      runtimeVerifyPassedAt: verifiedAtMs,
      anyTestPassedAt: verifiedAtMs,
      lastTestFailed: false,
      stopBlockCount: 0,
    });
    state.runtimeVerifyPlatforms[receiptKey] = {
      at: verifiedAtMs,
      source: 'signed_receipt',
      path: written.receiptPath,
    };
    for (const cp of coveredPlatforms)
      state.runtimeVerifyPlatforms[cp] = { at: verifiedAtMs, source: 'signed_receipt', path: written.receiptPath };
    if (
      isPlainObject(state.snapshotTamperDetected) &&
      Array.isArray(state.snapshotTamperDetected.driftedFiles) &&
      state.snapshotTamperDetected.driftedFiles.length > 0
    ) {
      const prevTamperAt = Number(state.snapshotTamperDetected.at || 0);
      const rebuiltRel = `.audit/${basename(written.receiptPath)}`.toLowerCase();
      const remaining = state.snapshotTamperDetected.driftedFiles.filter((d) => {
        const r = String(d?.rel || '').replace(/\\/g, '/').toLowerCase();
        if (r === rebuiltRel) return false;
        if (r.startsWith('.audit/receipt-reports/')) return false;
        return true;
      });
      if (remaining.length === 0) {
        state.snapshotTamperDetected = null;
        state.snapshotTamperClearedAt = Math.max(Date.now(), prevTamperAt + 1);
      } else {
        state.snapshotTamperDetected = { ...state.snapshotTamperDetected, driftedFiles: remaining };
      }
    }
    if (prevFail && (state.mutatedFiles.length > 0 || (fp.codeChangedFiles || []).length > 0)) {
      try {
        recordAutoLessonOnRecovery({
          workspaceDir: root,
          platform: coveredPlatforms[0] || normPlat,
          failureRecord: { symptom: prevFail, cmdStr: cmdStrQuoted },
          mutatedFiles: [...state.mutatedFiles, ...(fp.codeChangedFiles || [])],
        });
      } catch {}
    }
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
      if (rec.action === 'cleared') cbAutoClearedMode = rec.mode || 'full_recovery';
    }
  } else if (abortedSignal || timedOut) {
    invalidateByKill(state, finishedAt);
    state.lastRuntimeVerifyFailure = timedOut ? 'VERIFY_TIMED_OUT' : `VERIFY_ABORTED_${abortedSignal}`;
    recordCommandFailure(state, { cmdStr: cmdStrQuoted, exitCode, errorTail: state.lastRuntimeVerifyFailure, fp, ...esOpts });
  } else {
    state.lastRuntimeVerifyFailed = true;
    state.lastRuntimeVerifyFailure =
      rejectError || evFail || (fatalOutputHit ? 'FATAL_ERROR_IN_OUTPUT' : `EXIT_${exitCode}`);
    delete state.runtimeVerifyPlatforms[receiptKey];
    for (const cp of coveredPlatforms) delete state.runtimeVerifyPlatforms[cp];
    recordCommandFailure(state, {
      cmdStr: cmdStrQuoted,
      exitCode,
      errorTail: rejectReason || state.lastRuntimeVerifyFailure,
      fp,
      ...esOpts,
    });
  }
  saveGateState(statePath, state);
  recordGateDecisionEvent(root, {
    from: 'pstack-qa-monkey',
    to: 'pstack-mode',
    agent: 'pstack-qa-monkey',
    task: `run-verified:${receiptKey}`,
    badge: passed ? '✅ 验收通过' : '❌ 验收拒签',
    title: `运行态验收 (${receiptKey})`,
    message: cmdStr,
    decision: passed
      ? '真机/全功能验收通过并签发防伪回执'
      : `真机/全功能验收拒签 (${rejectError || `EXIT_${exitCode}`})`,
    diff: passed ? '-' : String(rejectReason || rejectError || evFail || `exitCode=${exitCode}`),
    verificationCmd: cmdStr,
    result: passed ? 'PASS' : `FAILED:${rejectError || exitCode}`,
    conclusion: passed ? 'PASS' : 'FAILED',
  });
  if (cbAutoClearedMode) {
    recordGateDecisionEvent(root, {
      from: 'studio-delivery-gate',
      to: 'pstack-mode',
      agent: 'studio-delivery-gate',
      task: `cb-auto-clear:${receiptKey}`,
      badge: '🟢 熔断自动解除',
      title: `验收达标自动清零熔断 (${cbAutoClearedMode})`,
      message: cmdStr,
      decision: '验收绿灯后满足全部熔断解锁条件，已自动清除 .audit/gate-circuit-breaker.json',
      diff: '-',
      verificationCmd: cmdStr,
      result: 'CIRCUIT_BREAKER_CLEARED',
      conclusion: 'CLEARED',
    });
  }
  return {
    ok: passed,
    error: rejectError || undefined,
    reason: rejectReason || undefined,
    receiptPath: written.receiptPath,
    receipt: written.receipt,
  };
}
