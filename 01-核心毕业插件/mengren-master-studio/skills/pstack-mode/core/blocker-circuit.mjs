import { spawnSync } from 'node:child_process';
import {
  closeSync,
  existsSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from 'node:fs';
import { basename, extname, join, relative, resolve } from 'node:path';
import {
  atomicWriteJson,
  atomicWriteText,
  ensureDir,
  isPlainObject,
  loadProjectProfile,
  normRelPosix,
  normalizePathKey,
  safeReadJson,
  scrubText,
  sha256File,
  sha256Text,
  snapAuditJsons,
  sp,
  unq,
  verifyReceiptSignature,
} from './fs-safety.mjs';
import {
  cmdWord,
  extractEarlyStopIdentity,
  resFrom,
  spawnCommandCrossPlatform,
  tokenizeShellWords,
} from './shell-parse.mjs';
import { detectProjectRealPlatforms, detectRealPlatformFromPath } from './surface.mjs';
import { captureLayeredGitFingerprint, isBuildGeneratedPath } from './fingerprint.mjs';
import { auditQaReport } from './qa-auditor.mjs';
import {
  classifyBuildOrReleaseCommand,
  collectRobotConfigEntries,
  commandMatchesFullAcceptSuite,
  commandMatchesSuiteList,
  detectPlatformFromText,
  discoverFullAcceptSuitesByPlatform,
  isCircuitBreakerBlockedGitOrGh,
  isDesktopDeliveryCommand,
  isLiveInstallOrDeployCommand,
  resolveProjectRobotReadiness,
} from './robot-registry.mjs';
import {
  patchTrustedProtectedSnapshot,
  recordTrustedProtectedSnapshot,
  resolveSnapshotBaseDir,
  syncOfficialPluginUpgradeSnapshot,
  verifyOfficialPluginInstallBaseline,
  verifyProtectedSnapshot,
} from './audit-snapshot.mjs';
import {
  buildSchema5Receipt,
  checkRecentEvidenceFailure,
  clearCircuitBreaker,
  collectLatestPassAtByPlatform,
  createTargetWitnessSession,
  deriveCircuitBreakerReasonKinds,
  inspectTargetWitnessSession,
  inspectValidRuntimeProofOnDisk,
  normalizeEvidencePlatformToken,
  readSignedCircuitBreaker,
  runWitnessedTargetProcess,
  sealStagedReceiptFile,
  tripSignedCircuitBreaker,
  writeSignedGovernanceStateFile,
  writeSignedPendingEventFile,
} from './receipt.mjs';
import { parseTestRunnerOutput } from './test-runners.mjs';
import { CANONICAL_SUBAGENT_ROLES, recordGateDecisionEvent } from './collab-ledger.mjs';

const QUICK_PRIO = sp('desktop web server android');

export const SUBAGENT_CAPABLE_HOSTS = new Set(sp('antigravity claude'));

export const TRUSTED_INSPECTORS = new Set(['pstack-mode', 'pstack-qa-monkey', 'subagent', '']);

export const GATE9_TIERS = new Set(sp('L2_QUICK_SINGLE_PLATFORM L2_SUBSTANTIVE_SINGLE L3_MULTI_FILE L4_CROSS_MODULE'));

const DOC_EXTS = new Set(sp('.md .txt .rst .adoc .log'));

const CODE_EXT_RE =
  /\.(?:[cm]?[jt]sx?|rs|py|go|java|kt|kts|dart|swift|c|cc|cpp|h|hpp|cs|vue|svelte|html?|css|scss|less|sql|sh|ps1|bat|cmd|toml|yaml|yml|json|gradle|xml)$/i;

const CORE_GOV_RE =
  /(?:studio-(?:engine|delivery-gate-hook|session-start-hook|pre-tool-guard|universal-guard)\.mjs|hooks(?:\.fragment)?\.json|(?:^|[\\/])core[\\/][^\\/]+\.mjs|(?:^|[\\/])schema[./_-])/i;

export const SHARED_FE_RE = /^(?:app\/src|src|frontend|client|ui|components|pages|views|web\/src)\//i;

const CAT_PAT = 'ENV_FAILURE|MISSING_AUTH_OR_CREDENTIAL|HUMAN_DECISION_REQUIRED|CONSECUTIVE_FAILURE_ESCALATION';

export const ALLOWED_BLOCKER_CATEGORIES = new Set(CAT_PAT.split('|'));

const PREMATURE_RE =
  /(?:已完成全部|全部完成|已完成修复|已修好|已上线|全部通过|交付完毕|正式交付|已放到桌面|测试版已就绪|可以直接体验|可以放心使用|验收全部通过)/i;

const BLOCKER_SIG_RE = new RegExp(
  `(?:\\[STUDIO_BLOCKER\\]|阻塞类别|合法阻塞|遇到阻塞|无法继续|需要老板拍板|${CAT_PAT})`,
  'i',
);

const REAL_ERR_RE =
  /(?:exitCode|exit\s*code|status[=:\s]+[1-9]|ERR_[A-Z0-9_]+|ENOENT|EACCES|EPERM|ECONNREFUSED|ETIMEDOUT|Error:|Exception|FAIL|FAILED|stderr|traceback|panic|adb|no devices|unauthorized|401|403|500|at\s+\S+:\d+|\b[A-Z]{2,}_[A-Z0-9_]{3,}\b)/i;

const BAD_EV_RE = /^(?:none|null|n\/a|na|todo|tbd|unknown|error|failed|阻塞|报错|环境问题|暂无|无|test)+$/i;

const REL_INTENT_RE =
  /(?:正式发版|全端发版|全端发布|发正式版|发布\s*release|全量回归|git\s+push|release\s+track|双端正式)/i;

const ORPHAN_WL = new Set(
  'node pwsh powershell playwright chrome chromium msedge python python3 cargo rustc adb java'.split(' '),
);

export function pruneTaskIdMap(raw, now = Date.now()) {
  if (!isPlainObject(raw)) return {};
  return Object.fromEntries(
    Object.entries(raw)
      .filter(
        ([k, v]) => k && isPlainObject(v) && Number(v.startedAt || 0) > 0 && now - Number(v.startedAt) <= 86400000,
      )
      .sort((a, b) => Number(a[1].startedAt || 0) - Number(b[1].startedAt || 0))
      .slice(-40),
  );
}

function isSubstantive(relPath) {
  const n = String(relPath || '')
    .replace(/\\/g, '/')
    .toLowerCase();
  if (
    !n ||
    n === '.audit' ||
    n.startsWith('.audit/') ||
    n.includes('/.audit/') ||
    n.includes('/.gemini/antigravity/brain/') ||
    n.includes('/scratch/') ||
    n.startsWith('..') ||
    isBuildGeneratedPath(relPath)
  ) {
    return false;
  }
  const ext = extname(relPath).toLowerCase();
  return !DOC_EXTS.has(ext) && (CODE_EXT_RE.test(relPath) || !ext);
}

const mkSub = () => ({ lastOkAt: 0, count: 0, mutatedFilesAtAudit: [], lastTreeDigest: null, lastErrorAt: 0 });

const mkSubs = () => Object.fromEntries([...CANONICAL_SUBAGENT_ROLES].map((r) => [r, mkSub()]));

export function getGateStatePath(workspaceDir) {
  const dir = resolveSnapshotBaseDir();
  ensureDir(dir);
  return join(dir, `ws-${sha256Text(normalizePathKey(workspaceDir || process.cwd())).slice(0, 16)}.json`);
}

export function createEmptyCircuitBreaker(totalTrips = 0) {
  return {
    tripped: false,
    trippedAt: 0,
    totalTrips,
    unresolvedBlockers: [],
    requiredPlatforms: [],
    failedPlatforms: [],
    passedPlatforms: [],
    pendingPlatforms: [],
    blockingReasons: [],
    reasonKinds: [],
    missingRoles: [],
    treeDigest: null,
  };
}

const EMPTY_BUILD_FIELDS = () => ({
  lastCandidateBuildAt: 0,
  lastCandidateBuildAtByPlatform: {},
  lastUnscopedCandidateBuildAt: 0,
  lastBuildAt: 0,
  lastPreprodDeployAt: 0,
  lastPreprodDeployAtByPlatform: {},
  builtPlatforms: [],
});

export function resetCycleWorkFields(state, extra = {}) {
  return Object.assign(
    state,
    {
      cycleStartAt: 0,
      firstCodeMutatedAt: 0,
      codeMutatedAt: 0,
      mutatedFiles: [],
      changedProductPlatforms: [],
      changedTestPlatforms: [],
      ...EMPTY_BUILD_FIELDS(),
      lastFormalReleaseAt: 0,
      formalReleaseTreeDigest: null,
      pendingPreprodInstall: null,
      invalidatedAt: 0,
      activeVerifyRun: null,
      stopBlockCount: 0,
      lastStopBlockFingerprint: null,
    },
    extra,
  );
}

export function createEmptyGateState(workspaceDir = null) {
  return resetCycleWorkFields({
    schema: 4,
    workspaceDir: workspaceDir || null,
    updatedAt: Date.now(),
    baselineTreeDigest: null,
    baselineHead: null,
    baselineCapturedAt: 0,
    lastSessionConversationId: null,
    deliveredToDesktopAt: 0,
    deliveredTargets: [],
    lastLiveInstallAt: 0,
    lastLiveInstallPlatforms: [],
    intakeAt: 0,
    lastTaskId: null,
    freezePassedAt: 0,
    deliveryPassedAt: 0,
    anyTestPassedAt: 0,
    lastTestFailed: false,
    lastTestFailureReason: null,
    runtimeVerifyPassedAt: 0,
    runtimeVerifyPlatforms: {},
    visualInspections: {},
    lastRuntimeVerifyFailed: false,
    lastRuntimeVerifyFailure: null,
    lastRunVerifiedEvent: null,
    activeVerifyTaskIds: {},
    nonVerifyTaskIds: {},
    subagents: mkSubs(),
    dispatchedRoles: {},
    consecutiveFailures: {},
    sessionHealth: { toolCalls: 0, imageReads: 0, transcriptBytes: 0, lastHandoffAt: 0, handoffCount: 0, warnedAt: 0 },
    trackOverride: null,
    lastBlockerReportAt: 0,
    bgSuspend: { count: 0, firstAt: 0, lastAt: 0, lastToolAt: 0 },
    circuitBreaker: createEmptyCircuitBreaker(0),
    parentConversationId: null,
    knownSubagentConversationIds: [],
    subagentRoleByConvId: {},
    writerConversationIds: [],
    pendingSubagentCalls: [],
    appliedPendingEventIds: [],
    lastGreenClearedAt: 0,
    desktopBaselineSchema: 0,
    desktopBaselineCapturedAt: 0,
    desktopBaselineExecutables: null,
    sessionDesktopWrites: {},
    deliveredByConvId: null,
    pendingDesktopPreSnapshot: null,
    approvedStudioProjectGuard: null,
    sessionActivityByConvId: {},
    invalidatedByConvId: null,
    snapshotTamperDetected: null,
    snapshotTamperClearedAt: 0,
    stateTamperDetected: null,
  });
}

function isPidDead(pid) {
  if (!Number.isInteger(pid) || pid <= 0 || pid === process.pid) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (e) {
    return e?.code === 'ESRCH';
  }
}

export function lockState(statePath, opts = {}) {
  const lp = `${statePath}.lock`;
  const maxWait = Math.max(0, Number(opts.maxWaitMs ?? process.env.STUDIO_LOCK_WAIT_MS ?? 1000));
  const stale = Math.max(50, Number(opts.staleMs ?? process.env.STUDIO_LOCK_STALE_MS ?? 3000));
  const dl = Date.now() + maxWait;
  for (let bo = 5; ; bo = Math.min(40, bo * 2)) {
    try {
      const fd = openSync(lp, 'wx');
      writeSync(fd, `${process.pid}:${Date.now()}\n`);
      closeSync(fd);
      return {
        ok: true,
        status: 'acquired',
        lockPath: lp,
        release: () => {
          try {
            unlinkSync(lp);
          } catch {}
        },
      };
    } catch (err) {
      const code = err?.code;
      const isWinTransient =
        process.platform === 'win32' && (code === 'EPERM' || code === 'EACCES' || code === 'EBUSY');
      if (code !== 'EEXIST' && !isWinTransient)
        return {
          ok: false,
          status: 'error',
          reason: 'STATE_LOCK_ERROR',
          lockPath: lp,
          error: String(err?.message || err),
        };
      let cl = false;
      if (code === 'EEXIST') {
        try {
          const age = Date.now() - statSync(lp).mtimeMs;
          let pid = 0;
          try {
            pid = Number(String(readFileSync(lp, 'utf8')).split(':')[0]);
          } catch {}
          if (age > stale || isPidDead(pid)) (unlinkSync(lp), (cl = true));
        } catch {}
      }
      if (cl) continue;
      const rem = dl - Date.now();
      if (rem <= 0) return { ok: false, status: 'busy', reason: 'STATE_LOCK_BUSY', lockPath: lp };
      try {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.min(bo, rem));
      } catch {}
    }
  }
}

const resolveStateArg = (a, b) =>
  typeof a === 'string' && /\.json$/i.test(a)
    ? { statePath: a, workspaceDir: b || null }
    : { statePath: getGateStatePath(a || b || process.cwd()), workspaceDir: a || b || process.cwd() };

const mkTamper = (doc, statePath) => ({
  at: Date.now(),
  reason: doc?.integritySig ? 'STATE_FILE_SIGNATURE_INVALID' : 'STATE_FILE_SIGNATURE_MISSING',
  statePath,
});

const getPendingEventsDir = (p) => `${p}.pending`;

const addUniq = (arr, vals, cap = 0) => {
  const out = [...new Set([...(Array.isArray(arr) ? arr : []), ...(vals || []).filter(Boolean)])];
  return cap > 0 ? out.slice(-cap) : out;
};

const maxTs = (a, b) => Math.max(Number(a || 0), Number(b || 0));

function readValidPendingEvents(statePath, sigRoot) {
  const dir = getPendingEventsDir(statePath);
  if (!existsSync(dir)) return [];
  try {
    return readdirSync(dir)
      .filter((n) => n.endsWith('.json'))
      .sort()
      .map((n) => {
        const filePath = join(dir, n);
        const event = safeReadJson(filePath, null);
        return isPlainObject(event) && event.eventId && verifyReceiptSignature(event, sigRoot)
          ? { filePath, event }
          : null;
      })
      .filter(Boolean)
      .sort((a, b) => Number(a.event.at || 0) - Number(b.event.at || 0));
  } catch {
    return [];
  }
}

const STATE_TS_FIELDS = sp(
  'codeMutatedAt invalidatedAt lastCandidateBuildAt lastPreprodDeployAt deliveredToDesktopAt lastLiveInstallAt',
);

export function applyPendingEventToState(s, ev) {
  if (!isPlainObject(s) || !isPlainObject(ev) || !ev.eventId) return false;
  if (!Array.isArray(s.appliedPendingEventIds)) s.appliedPendingEventIds = [];
  if (s.appliedPendingEventIds.includes(ev.eventId)) return false;
  const [now, k] = [Number(ev.at || Date.now()), String(ev.kind || '')];
  if (k === 'kill_verify') {
    if (ev.taskId && isPlainObject(s.activeVerifyTaskIds)) delete s.activeVerifyTaskIds[ev.taskId];
    Object.assign(s, {
      activeVerifyRun: null,
      lastRuntimeVerifyFailed: true,
      lastRuntimeVerifyFailure: 'VERIFY_ABORTED_BY_KILL',
      invalidatedAt: maxTs(s.invalidatedAt, now),
      runtimeVerifyPassedAt: 0,
      runtimeVerifyPlatforms: {},
      deliveredToDesktopAt: 0,
    });
  } else if (k === 'schedule_task') {
    s.nonVerifyTaskIds ||= {};
    for (const tid of ev.taskIds || []) s.nonVerifyTaskIds[tid] = { startedAt: now, tool: 'schedule' };
    s.nonVerifyTaskIds = pruneTaskIdMap(s.nonVerifyTaskIds, now);
  } else if (k === 'product_mutation') {
    const [prod, desk, cid] = [ev.prodFiles || [], ev.deskWrites || [], String(ev.convId || '')];
    s.changedTestPlatforms = addUniq(s.changedTestPlatforms, ev.testPlatforms);
    if (desk.length) {
      s.sessionDesktopWrites ||= {};
      const dk = cid || '__unknown__';
      const cur = isPlainObject(s.sessionDesktopWrites[dk]) ? { ...s.sessionDesktopWrites[dk] } : {};
      for (const d of desk) if (d?.name) cur[d.name] = { sha256: d.sha256 || null, size: Number(d.size || 0), at: now };
      s.sessionDesktopWrites[dk] = cur;
      s.cycleStartAt ||= now;
      s.deliveredToDesktopAt = maxTs(s.deliveredToDesktopAt, now);
      if (cid) s.deliveredByConvId = cid;
    }
    if (prod.length) {
      s.cycleStartAt ||= now;
      s.firstCodeMutatedAt ||= now;
      s.codeMutatedAt = maxTs(s.codeMutatedAt, now);
      s.mutatedFiles = addUniq(s.mutatedFiles, prod, 80);
      s.changedProductPlatforms = addUniq(s.changedProductPlatforms, ev.changedProductPlatforms);
      Object.assign(s, { lastRuntimeVerifyFailed: false, lastRuntimeVerifyFailure: null, stopBlockCount: 0 });
    }
    if (cid && (prod.length || desk.length || ev.writeToolDelta || ev.execWriteDelta)) {
      s.writerConversationIds = addUniq(s.writerConversationIds, [cid], 30);
      s.sessionActivityByConvId ||= {};
      const p = isPlainObject(s.sessionActivityByConvId[cid]) ? s.sessionActivityByConvId[cid] : {};
      s.sessionActivityByConvId[cid] = {
        writeToolCount: Number(p.writeToolCount || 0) + Number(ev.writeToolDelta || 0),
        execWriteCmdCount: Number(p.execWriteCmdCount || 0) + Number(ev.execWriteDelta || 0),
        mutatedFiles: addUniq(p.mutatedFiles, [...prod, ...desk.map((d) => d.name)], 80),
        lastWriteAt: maxTs(p.lastWriteAt, now),
      };
    }
  } else if (k === 'subagent_result' && ev.role) {
    s.cycleStartAt ||= now;
    const sub = s.subagents?.[ev.role] || mkSub();
    if (ev.hasError) sub.lastErrorAt = maxTs(sub.lastErrorAt, now);
    else {
      sub.lastOkAt = maxTs(sub.lastOkAt, now);
      sub.count = Number(sub.count || 0) + 1;
      s.dispatchedRoles[ev.role] = maxTs(s.dispatchedRoles[ev.role], now);
    }
    s.subagents[ev.role] = sub;
  } else if (k === 'state_patch' && isPlainObject(ev.patch)) {
    const p = ev.patch;
    for (const f of [...STATE_TS_FIELDS, 'anyTestPassedAt', 'runtimeVerifyPassedAt'])
      if (Number(p[f] || 0) > Number(s[f] || 0)) s[f] = Number(p[f]);
    for (const f of sp(
      'lastRuntimeVerifyFailed lastRuntimeVerifyFailure lastTestFailed lastTestFailureReason activeVerifyRun pendingDesktopPreSnapshot snapshotTamperDetected lastRunVerifiedEvent',
    ))
      if (f in p) s[f] = p[f];
    if (isPlainObject(p.runtimeVerifyPlatforms))
      s.runtimeVerifyPlatforms = { ...s.runtimeVerifyPlatforms, ...p.runtimeVerifyPlatforms };
    if (Array.isArray(p.builtPlatforms)) s.builtPlatforms = addUniq(s.builtPlatforms, p.builtPlatforms);
  }
  s.appliedPendingEventIds = [...s.appliedPendingEventIds, ev.eventId].slice(-160);
  return true;
}

export function enqueuePendingGateEvent(workspaceDirOrPath, eventDoc) {
  const { statePath, workspaceDir } = resolveStateArg(workspaceDirOrPath, eventDoc?.workspaceDir);
  const sigRoot = workspaceDir || eventDoc?.workspaceDir || '';
  const eventId = String(eventDoc?.eventId || `ev-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`);
  const dir = getPendingEventsDir(statePath);
  try {
    ensureDir(dir);
    const fullPath = join(dir, `${eventId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 96)}.json`);
    writeSignedPendingEventFile(
      fullPath,
      { schema: 1, at: Date.now(), ...eventDoc, eventId, workspaceDir: sigRoot },
      sigRoot,
    );
    return { ok: true, eventId, path: fullPath };
  } catch (err) {
    return { ok: false, eventId, path: null, error: String(err?.message || err) };
  }
}

export function drainPendingGateEvents(workspaceDirOrPath, maybeWorkspaceDir = null, opts = {}) {
  const { statePath, workspaceDir } = resolveStateArg(workspaceDirOrPath, maybeWorkspaceDir);
  const sigRoot = workspaceDir || maybeWorkspaceDir || '';
  const pending = readValidPendingEvents(statePath, sigRoot);
  if (!pending.length) return { ok: true, drained: 0, remaining: 0 };
  const lock = lockState(statePath, { maxWaitMs: opts.maxWaitMs ?? 0, staleMs: opts.staleMs });
  if (!lock.ok) return { ok: false, code: lock.reason || 'STATE_LOCK_BUSY', drained: 0, remaining: pending.length };
  try {
    const fresh = readValidPendingEvents(statePath, sigRoot);
    if (!fresh.length) return { ok: true, drained: 0, remaining: 0 };
    const st = loadGateState(statePath, sigRoot, { skipPending: true });
    const applied = fresh.filter((it) => applyPendingEventToState(st, it.event)).length;
    saveGateStateLocked(statePath, st, sigRoot, { skipPendingMerge: true });
    for (const it of fresh)
      try {
        unlinkSync(it.filePath);
      } catch {}
    return { ok: true, drained: applied, remaining: 0 };
  } finally {
    lock.release();
  }
}

export function loadGateState(workspaceDirOrPath, maybeWorkspaceDir = null, opts = {}) {
  const { statePath, workspaceDir } = resolveStateArg(workspaceDirOrPath, maybeWorkspaceDir);
  const sigRootHint = workspaceDir || (typeof maybeWorkspaceDir === 'string' ? maybeWorkspaceDir : '') || '';
  if (!opts.skipPending && existsSync(getPendingEventsDir(statePath))) {
    drainPendingGateEvents(statePath, sigRootHint, { maxWaitMs: 0 });
  }
  const base = createEmptyGateState(workspaceDir);
  const overlayPending = (m) => {
    if (opts.skipPending) return m;
    const rem = readValidPendingEvents(statePath, m.workspaceDir || sigRootHint);
    if (rem.length) {
      for (const item of rem) applyPendingEventToState(m, item.event);
      m.hasUnflushedPendingEvents = true;
      m.pendingEventCount = rem.length;
    } else {
      m.hasUnflushedPendingEvents = false;
      m.pendingEventCount = 0;
    }
    return m;
  };
  if (!existsSync(statePath)) return overlayPending(base);
  const parsed = safeReadJson(statePath, null);
  if (!isPlainObject(parsed)) {
    base.stateTamperDetected = { at: Date.now(), reason: 'STATE_FILE_CORRUPT_JSON', statePath };
    return overlayPending(base);
  }
  const sigRoot = workspaceDir || (typeof parsed.workspaceDir === 'string' ? parsed.workspaceDir : '');
  const m = { ...base, ...parsed, schema: 4 };
  if (!verifyReceiptSignature(parsed, sigRoot)) m.stateTamperDetected = mkTamper(parsed, statePath);
  for (const k of sp(
    'sessionDesktopWrites sessionActivityByConvId dispatchedRoles consecutiveFailures runtimeVerifyPlatforms',
  ))
    m[k] = isPlainObject(parsed[k]) ? { ...parsed[k] } : {};
  for (const k of sp(
    'mutatedFiles changedProductPlatforms changedTestPlatforms builtPlatforms deliveredTargets lastLiveInstallPlatforms knownSubagentConversationIds writerConversationIds appliedPendingEventIds',
  ))
    m[k] = Array.isArray(parsed[k]) ? [...parsed[k]] : [];
  for (const k of sp('deliveredByConvId invalidatedByConvId baselineHead lastSessionConversationId'))
    m[k] = typeof parsed[k] === 'string' && parsed[k].trim() ? parsed[k].trim() : null;
  m.pendingDesktopPreSnapshot = isPlainObject(parsed.pendingDesktopPreSnapshot)
    ? parsed.pendingDesktopPreSnapshot
    : null;
  m.subagents = mkSubs();
  for (const role of CANONICAL_SUBAGENT_ROLES) {
    const rs = parsed.subagents?.[role];
    if (isPlainObject(rs))
      m.subagents[role] = {
        ...mkSub(),
        ...rs,
        mutatedFilesAtAudit: Array.isArray(rs.mutatedFilesAtAudit) ? [...rs.mutatedFilesAtAudit] : [],
      };
    if (m.subagents[role].lastOkAt > 0 && !m.dispatchedRoles[role])
      m.dispatchedRoles[role] = m.subagents[role].lastOkAt;
  }
  m.sessionHealth = { ...base.sessionHealth, ...(isPlainObject(parsed.sessionHealth) ? parsed.sessionHealth : {}) };
  m.bgSuspend = { ...base.bgSuspend, ...(isPlainObject(parsed.bgSuspend) ? parsed.bgSuspend : {}) };
  m.trackOverride =
    parsed.trackOverride === 'quick' || parsed.trackOverride === 'release' ? parsed.trackOverride : null;
  m.lastBlockerReportAt = Number(parsed.lastBlockerReportAt || 0);
  m.lastPreprodDeployAt = Number(parsed.lastPreprodDeployAt || 0);
  const rawCb = isPlainObject(parsed.circuitBreaker) ? parsed.circuitBreaker : {};
  m.circuitBreaker = { ...base.circuitBreaker, ...rawCb };
  for (const k of sp(
    'unresolvedBlockers requiredPlatforms failedPlatforms passedPlatforms pendingPlatforms blockingReasons reasonKinds missingRoles',
  ))
    m.circuitBreaker[k] = Array.isArray(rawCb[k]) ? [...rawCb[k]] : [];
  const normTs = (raw) => {
    const o = {};
    if (isPlainObject(raw))
      for (const [k, v] of Object.entries(raw)) {
        const n = normalizeEvidencePlatformToken(k);
        if (n && Number(v || 0) > 0) o[n] = Number(v);
      }
    return o;
  };
  m.lastPreprodDeployAtByPlatform = normTs(parsed.lastPreprodDeployAtByPlatform);
  m.lastCandidateBuildAtByPlatform = normTs(parsed.lastCandidateBuildAtByPlatform);
  m.pendingPreprodInstall =
    isPlainObject(parsed.pendingPreprodInstall) && typeof parsed.pendingPreprodInstall.cmdHash === 'string'
      ? {
          cmdHash: parsed.pendingPreprodInstall.cmdHash,
          platforms: Array.isArray(parsed.pendingPreprodInstall.platforms)
            ? parsed.pendingPreprodInstall.platforms
            : ['android'],
          at: Number(parsed.pendingPreprodInstall.at || 0),
        }
      : null;
  m.approvedStudioProjectGuard =
    isPlainObject(parsed.approvedStudioProjectGuard) && typeof parsed.approvedStudioProjectGuard.sha === 'string'
      ? { sha: parsed.approvedStudioProjectGuard.sha, at: Number(parsed.approvedStudioProjectGuard.at || 0) }
      : null;
  m.lastRunVerifiedEvent =
    isPlainObject(parsed.lastRunVerifiedEvent) && typeof parsed.lastRunVerifiedEvent.sig === 'string'
      ? {
          sig: parsed.lastRunVerifiedEvent.sig,
          finishedAt: Number(parsed.lastRunVerifiedEvent.finishedAt || 0),
          ok: Boolean(parsed.lastRunVerifiedEvent.ok),
        }
      : null;
  const now = Date.now();
  m.stateRev = Number(parsed.stateRev || 0);
  m._loadedRev = m.stateRev;
  m.lastRuntimeVerifyFailedAt = Number(parsed.lastRuntimeVerifyFailedAt || 0);
  m.lastTestFailedAt = Number(parsed.lastTestFailedAt || 0);
  m.removedVerifyTaskIds = Object.fromEntries(
    Object.entries(isPlainObject(parsed.removedVerifyTaskIds) ? parsed.removedVerifyTaskIds : {}).filter(
      ([k, v]) => k && Number(v || 0) > 0 && now - Number(v) <= 86400000,
    ),
  );
  m.activeVerifyTaskIds = pruneTaskIdMap(parsed.activeVerifyTaskIds, now);
  m.nonVerifyTaskIds = pruneTaskIdMap(parsed.nonVerifyTaskIds, now);
  m.pendingSubagentCalls = Array.isArray(parsed.pendingSubagentCalls)
    ? parsed.pendingSubagentCalls.filter((x) => isPlainObject(x) && Number(x.startedAt || 0) > 0)
    : [];
  m.subagentRoleByConvId = Object.fromEntries(
    Object.entries(isPlainObject(parsed.subagentRoleByConvId) ? parsed.subagentRoleByConvId : {}).slice(-80),
  );
  m.visualInspections = Object.fromEntries(
    Object.entries(isPlainObject(parsed.visualInspections) ? parsed.visualInspections : {})
      .filter(([s, e]) => /^[0-9a-f]{64}$/i.test(s) && isPlainObject(e) && Number(e.inspectedAt || 0) > 0)
      .sort((a, b) => Number(a[1].inspectedAt || 0) - Number(b[1].inspectedAt || 0))
      .slice(-64)
      .map(([s, e]) => [
        s.toLowerCase(),
        {
          path: String(e.path || ''),
          sha256: s.toLowerCase(),
          inspectedAt: Number(e.inspectedAt || 0),
          bySubagent: Boolean(e.bySubagent),
          role: String(e.role || 'pstack-mode'),
        },
      ]),
  );
  if (m.deliveredTargets.length) {
    m.deliveredTargets = m.deliveredTargets.filter((t) => isDesktopDeliveryCommand(t));
    if (!m.deliveredTargets.length) m.deliveredToDesktopAt = 0;
  }
  if (workspaceDir && m.builtPlatforms.length) {
    const rp = new Set(detectProjectRealPlatforms(workspaceDir, loadProjectProfile(workspaceDir)));
    if (rp.size) m.builtPlatforms = m.builtPlatforms.filter((p) => rp.has(p));
    else Object.assign(m, EMPTY_BUILD_FIELDS());
  }
  m.lastCandidateBuildAt = m.lastCandidateBuildAt || m.lastBuildAt || 0;
  m.lastBuildAt = m.lastCandidateBuildAt;
  if (!m.firstCodeMutatedAt && m.codeMutatedAt > 0) m.firstCodeMutatedAt = m.codeMutatedAt;
  if (!m.cycleStartAt) {
    const cs = [m.intakeAt, m.firstCodeMutatedAt, m.lastCandidateBuildAt].filter((t) => t > 0);
    if (cs.length) m.cycleStartAt = Math.min(...cs);
  }
  return overlayPending(m);
}

function saveGateStateLocked(statePath, state, sigRoot, opts = {}) {
  const disk = existsSync(statePath) ? safeReadJson(statePath, null) : null;
  const loadedRev = Number(state._loadedRev ?? state.stateRev ?? 0);
  const diskRev = Number(disk?.stateRev || 0);
  const isStaleWriter = isPlainObject(disk) && diskRev > loadedRev;
  if (isPlainObject(disk) && !(Number(state.lastGreenClearedAt || 0) > Number(disk.lastGreenClearedAt || 0))) {
    if (!verifyReceiptSignature(disk, sigRoot) && !state.stateTamperDetected)
      state.stateTamperDetected = mkTamper(disk, statePath);
    if (Array.isArray(disk.appliedPendingEventIds))
      state.appliedPendingEventIds = addUniq(disk.appliedPendingEventIds, state.appliedPendingEventIds, 160);
    if (isPlainObject(disk.sessionDesktopWrites)) {
      const md = { ...disk.sessionDesktopWrites };
      for (const [cid, e] of Object.entries(
        isPlainObject(state.sessionDesktopWrites) ? state.sessionDesktopWrites : {},
      ))
        md[cid] = { ...(isPlainObject(md[cid]) ? md[cid] : {}), ...(isPlainObject(e) ? e : {}) };
      state.sessionDesktopWrites = md;
    }
    if (isPlainObject(disk.sessionActivityByConvId)) {
      const ma = { ...disk.sessionActivityByConvId };
      for (const [cid, a] of Object.entries(
        isPlainObject(state.sessionActivityByConvId) ? state.sessionActivityByConvId : {},
      )) {
        const p = isPlainObject(ma[cid]) ? ma[cid] : {};
        ma[cid] = {
          writeToolCount: maxTs(p.writeToolCount, a?.writeToolCount),
          execWriteCmdCount: maxTs(p.execWriteCmdCount, a?.execWriteCmdCount),
          mutatedFiles: addUniq(p.mutatedFiles, a?.mutatedFiles, 80),
          lastWriteAt: maxTs(p.lastWriteAt, a?.lastWriteAt),
        };
      }
      state.sessionActivityByConvId = ma;
    }
    const mergedRemoved = { ...(isPlainObject(disk.removedVerifyTaskIds) ? disk.removedVerifyTaskIds : {}) };
    for (const [tid, ts] of Object.entries(isPlainObject(state.removedVerifyTaskIds) ? state.removedVerifyTaskIds : {}))
      mergedRemoved[tid] = maxTs(mergedRemoved[tid], ts);
    state.removedVerifyTaskIds = mergedRemoved;
    const mergedTasks = { ...(isPlainObject(disk.activeVerifyTaskIds) ? disk.activeVerifyTaskIds : {}) };
    for (const [tid, info] of Object.entries(
      isPlainObject(state.activeVerifyTaskIds) ? state.activeVerifyTaskIds : {},
    )) {
      if (!mergedTasks[tid] || Number(info?.startedAt || 0) > Number(mergedTasks[tid]?.startedAt || 0))
        mergedTasks[tid] = info;
    }
    for (const [tid, info] of Object.entries(mergedTasks)) {
      const rmAt = Number(mergedRemoved[tid] || 0);
      if (rmAt > 0 && rmAt >= Number(info?.startedAt || 0)) delete mergedTasks[tid];
    }
    state.activeVerifyTaskIds = mergedTasks;
    for (const k of [...STATE_TS_FIELDS, 'lastRuntimeVerifyFailedAt', 'lastTestFailedAt'])
      state[k] = maxTs(state[k], disk[k]);
    for (const mk of sp('lastCandidateBuildAtByPlatform lastPreprodDeployAtByPlatform')) {
      if (isPlainObject(disk[mk])) {
        const cur = isPlainObject(state[mk]) ? { ...state[mk] } : {};
        for (const [p, ts] of Object.entries(disk[mk])) cur[p] = maxTs(cur[p], ts);
        state[mk] = cur;
      }
    }
    for (const ak of sp('builtPlatforms lastLiveInstallPlatforms writerConversationIds'))
      if (Array.isArray(disk[ak]) && disk[ak].length) state[ak] = addUniq(disk[ak], state[ak]);
    for (const [fk, rk, pk, fatk] of [
      ['lastRuntimeVerifyFailed', 'lastRuntimeVerifyFailure', 'runtimeVerifyPassedAt', 'lastRuntimeVerifyFailedAt'],
      ['lastTestFailed', 'lastTestFailureReason', 'anyTestPassedAt', 'lastTestFailedAt'],
    ]) {
      const cp = Number(state[pk] || 0);
      const dp = Number(disk[pk] || 0);
      const diskFailAt = Math.max(
        Number(disk[fatk] || 0),
        Number(disk.invalidatedAt || 0),
        Number(disk.updatedAt || 0),
      );
      const keepDiskFail =
        disk[fk] === true &&
        !state[fk] &&
        ((isStaleWriter && cp <= diskFailAt) || (cp <= Number(disk.updatedAt || 0) && (dp === 0 || cp <= dp)));
      if (keepDiskFail) {
        state[fk] = true;
        if (disk[rk]) state[rk] = disk[rk];
        if (pk === 'runtimeVerifyPassedAt' && dp === 0) state[pk] = 0;
      } else if (!state[fk] && !disk[fk]) {
        const minFresh = Math.max(Number(state.codeMutatedAt || 0), Number(state.invalidatedAt || 0));
        if (dp >= minFresh) state[pk] = maxTs(cp, dp);
      }
    }
    if (isPlainObject(disk.visualInspections))
      state.visualInspections = {
        ...disk.visualInspections,
        ...(isPlainObject(state.visualInspections) ? state.visualInspections : {}),
      };
    if (disk.mutatedFiles?.length) state.mutatedFiles = addUniq(disk.mutatedFiles, state.mutatedFiles, 80);
    state.snapshotTamperClearedAt = maxTs(disk.snapshotTamperClearedAt, state.snapshotTamperClearedAt);
    if (
      disk.snapshotTamperDetected?.driftedFiles?.length &&
      Number(disk.snapshotTamperDetected.at || 0) > state.snapshotTamperClearedAt
    ) {
      const curD = state.snapshotTamperDetected?.driftedFiles || [];
      const seen = new Set(curD.map((d) => `${d?.rel}|${d?.kind}`));
      const drifts = [
        ...curD,
        ...disk.snapshotTamperDetected.driftedFiles.filter((d) => !seen.has(`${d?.rel}|${d?.kind}`)),
      ].slice(0, 10);
      state.snapshotTamperDetected = curD.length
        ? { ...disk.snapshotTamperDetected, ...state.snapshotTamperDetected, driftedFiles: drifts }
        : disk.snapshotTamperDetected;
    }
    if (
      isPlainObject(disk.desktopBaselineExecutables) &&
      (!isPlainObject(state.desktopBaselineExecutables) ||
        Number(disk.desktopBaselineSchema || 0) > Number(state.desktopBaselineSchema || 0))
    ) {
      state.desktopBaselineExecutables = disk.desktopBaselineExecutables;
      state.desktopBaselineSchema = Number(disk.desktopBaselineSchema || 0);
      state.desktopBaselineCapturedAt = Number(disk.desktopBaselineCapturedAt || 0);
    }
  }
  const pendingItems = !opts.skipPendingMerge ? readValidPendingEvents(statePath, sigRoot) : [];
  for (const item of pendingItems) applyPendingEventToState(state, item.event);
  delete state.hasUnflushedPendingEvents;
  delete state.pendingEventCount;
  delete state._loadedRev;
  state.stateRev = Math.max(diskRev, Number(state.stateRev || 0)) + 1;
  state.schema = 4;
  state.lastBuildAt = state.lastCandidateBuildAt || 0;
  state.updatedAt = Date.now();
  writeSignedGovernanceStateFile(statePath, state, sigRoot);
  state._loadedRev = state.stateRev;
  for (const item of pendingItems) {
    try {
      unlinkSync(item.filePath);
    } catch {}
  }
  return { ok: true, written: true, status: 'saved', statePath };
}

export function saveGateState(workspaceDirOrPath, state, opts = {}) {
  const { statePath, workspaceDir } = resolveStateArg(workspaceDirOrPath, state?.workspaceDir);
  ensureDir(resolve(statePath, '..'));
  const lock = lockState(statePath, opts);
  if (!lock.ok) {
    return { ok: false, written: false, status: lock.status, code: lock.reason, statePath, lockPath: lock.lockPath };
  }
  try {
    return saveGateStateLocked(statePath, state, workspaceDir || state?.workspaceDir || '', opts);
  } finally {
    lock.release();
  }
}

export function persistGateState(workspaceDirOrPath, state, { pendingEvent = null, lockOpts = {} } = {}) {
  const res = saveGateState(workspaceDirOrPath, state, lockOpts);
  if (res.ok) return { ...res, queued: false };
  const ws =
    state?.workspaceDir ||
    (typeof workspaceDirOrPath === 'string' && !/\.json$/i.test(workspaceDirOrPath) ? workspaceDirOrPath : '');
  const ev = pendingEvent
    ? { ...pendingEvent, workspaceDir: pendingEvent.workspaceDir || ws }
    : {
        eventId: `patch-${Date.now()}-${sha256Text(JSON.stringify({ m: state?.codeMutatedAt, i: state?.invalidatedAt, f: state?.lastRuntimeVerifyFailed })).slice(0, 10)}`,
        kind: 'state_patch',
        at: Date.now(),
        workspaceDir: ws,
        patch: {
          codeMutatedAt: state?.codeMutatedAt || 0,
          invalidatedAt: state?.invalidatedAt || 0,
          lastRuntimeVerifyFailed: Boolean(state?.lastRuntimeVerifyFailed),
          lastRuntimeVerifyFailure: state?.lastRuntimeVerifyFailure || null,
          lastTestFailed: Boolean(state?.lastTestFailed),
          lastTestFailureReason: state?.lastTestFailureReason || null,
          activeVerifyRun: state?.activeVerifyRun || null,
          pendingDesktopPreSnapshot: state?.pendingDesktopPreSnapshot || null,
          snapshotTamperDetected: state?.snapshotTamperDetected || null,
          lastRunVerifiedEvent: state?.lastRunVerifiedEvent || null,
        },
      };
  const q = enqueuePendingGateEvent(res.statePath || workspaceDirOrPath, ev);
  return { ...res, queued: q.ok, eventId: q.eventId, pendingPath: q.path };
}

export function getRequiredFreshSince(state, platform = null) {
  const base = Math.max(state?.codeMutatedAt || 0, state?.invalidatedAt || 0);
  const np = platform ? normalizeEvidencePlatformToken(platform) : null;
  if (!np)
    return Math.max(base, state?.lastCandidateBuildAt || state?.lastBuildAt || 0, state?.lastPreprodDeployAt || 0);
  const bp = isPlainObject(state?.lastCandidateBuildAtByPlatform) ? state.lastCandidateBuildAtByPlatform : null;
  const bpre = isPlainObject(state?.lastPreprodDeployAtByPlatform) ? state.lastPreprodDeployAtByPlatform : null;
  const unsc = Number(state?.lastUnscopedCandidateBuildAt || 0);
  return Math.max(
    base,
    (bp && Object.keys(bp).length) || unsc > 0
      ? Math.max(Number(bp?.[np] || 0), unsc)
      : Number(state?.lastCandidateBuildAt || state?.lastBuildAt || 0),
    bpre && Object.keys(bpre).length ? Number(bpre[np] || 0) : Number(state?.lastPreprodDeployAt || 0),
  );
}

function fpProductPlats(fp) {
  if (fp?.isGit === false) return [];
  const out = new Set((fp?.changedProductPlatforms || []).map(normalizeEvidencePlatformToken).filter(Boolean));
  const byP = fp?.changedByLayer?.productByPlatform;
  if (isPlainObject(byP)) for (const p of QUICK_PRIO) if (byP[p]?.length) out.add(p);
  return [...out];
}

function collectAffected(root, profile, state, fp, contract) {
  const realPlatforms = detectProjectRealPlatforms(root, profile);
  const affected = new Set();
  const add = (p) => {
    const n = normalizeEvidencePlatformToken(p) || p;
    if (n && (!realPlatforms.length || realPlatforms.includes(n))) affected.add(n);
  };
  [...(state?.builtPlatforms || []), ...(state?.changedProductPlatforms || []), ...fpProductPlats(fp)].forEach(add);
  if ((state?.deliveredToDesktopAt || 0) > 0) {
    const tp = detectPlatformFromText((state.deliveredTargets || []).join(' '));
    add(tp.includes('android') && !tp.includes('desktop') ? 'android' : 'desktop');
  }
  const fpFiles = fp?.isGit === false ? [] : fp?.productChangedFiles || fp?.codeChangedFiles || [];
  const clientPlats = realPlatforms.filter((p) => p !== 'server');
  for (const f of [...new Set([...(state?.mutatedFiles || []), ...fpFiles])].map(normRelPosix).filter(isSubstantive)) {
    const pp = detectRealPlatformFromPath(f);
    const list = Array.isArray(pp) ? pp : pp ? [pp] : [];
    list.forEach(add);
    if (SHARED_FE_RE.test(f) && !list.length && clientPlats.length >= 2) clientPlats.forEach(add);
  }
  for (const rawP of [...(contract?.affectedPlatforms || []), ...(contract?.platforms || [])])
    detectPlatformFromText(rawP).forEach(add);
  return { realPlatforms, affectedPlatforms: [...affected] };
}

export function resolveDeliveryTrack({
  root = '',
  profile = null,
  state = null,
  fp = null,
  contract = null,
  triggerCmd = '',
} = {}) {
  const rRoot = root ? resolve(root) : '';
  const rp = isPlainObject(profile) ? profile : rRoot ? loadProjectProfile(rRoot) : null;
  const { realPlatforms, affectedPlatforms } = collectAffected(rRoot, rp, state, fp, contract);
  const cmdStr = String(triggerCmd || '').trim();
  const bCls = cmdStr ? classifyBuildOrReleaseCommand(cmdStr, rp, rRoot) : null;
  const envT = String(process.env.STUDIO_TRACK || '')
    .trim()
    .toLowerCase();
  const stO = state?.trackOverride || null;
  const cRel =
    contract?.track === 'release' ||
    contract?.releaseMode === true ||
    REL_INTENT_RE.test(`${contract?.objective || ''} ${contract?.rawInput || ''} ${contract?.summary || ''}`);

  let track = 'quick';
  let reason = 'DEFAULT_QUICK_SINGLE_PLATFORM';
  if (envT === 'release' || stO === 'release')
    [track, reason] = ['release', envT === 'release' ? 'ENV_STUDIO_TRACK_RELEASE' : 'STATE_TRACK_OVERRIDE_RELEASE'];
  else if (bCls?.kind === 'formal_release' || bCls?.kind === 'git_push')
    [track, reason] = ['release', bCls.kind === 'git_push' ? 'TRIGGER_GIT_PUSH_OR_TAG' : 'TRIGGER_FORMAL_RELEASE'];
  else if (cRel) [track, reason] = ['release', 'CONTRACT_EXPLICIT_RELEASE'];
  else if (rp?.defaultTrack === 'release' && envT !== 'quick' && stO !== 'quick')
    [track, reason] = ['release', 'PROFILE_DEFAULT_RELEASE'];

  if (track === 'release') {
    return bCls?.scopedSinglePlatform
      ? {
          track,
          reason: `${reason}:SCOPED_${bCls.scopedSinglePlatform.toUpperCase()}`,
          targetPlatforms: [bCls.scopedSinglePlatform],
          deferredPlatformsInQuick: [],
        }
      : {
          track,
          reason,
          targetPlatforms: affectedPlatforms.length ? [...affectedPlatforms] : [...realPlatforms],
          deferredPlatformsInQuick: [],
        };
  }

  const pick = (cands) => {
    const pool = [...new Set((cands || []).map(normalizeEvidencePlatformToken).filter(Boolean))];
    const flt = realPlatforms.length ? pool.filter((p) => realPlatforms.includes(p)) : pool;
    return QUICK_PRIO.find((p) => flt.includes(p)) || flt[0] || null;
  };
  const delP =
    (state?.deliveredToDesktopAt || 0) > 0 ? detectPlatformFromText((state.deliveredTargets || []).join(' ')) : [];
  const lists = [
    [
      cmdStr.match(/--platform(?:=|\s+)["']?([a-z0-9_-]+)["']?/i)?.[1],
      contract?.targetPlatform,
      state?.explicitTargetPlatform,
    ].filter(Boolean),
    bCls && (bCls.kind === 'desktop_delivery' || bCls.kind === 'live_install') ? bCls.platforms : [],
    (state?.deliveredToDesktopAt || 0) > 0 ? (delP.length ? delP : ['desktop']) : [],
    bCls?.kind === 'candidate_build' || bCls?.kind === 'preprod_deploy' ? bCls.platforms : [],
    state?.builtPlatforms?.length
      ? [state.builtPlatforms[state.builtPlatforms.length - 1], ...state.builtPlatforms]
      : [],
    [...fpProductPlats(fp), ...(state?.changedProductPlatforms || [])],
    affectedPlatforms,
    rp?.defaultQuickPlatform ? [rp.defaultQuickPlatform] : [],
    realPlatforms,
  ];
  const primary = lists.map(pick).find(Boolean) || null;
  const targetPlatforms = primary ? [primary] : [];
  return {
    track: 'quick',
    reason,
    targetPlatforms,
    deferredPlatformsInQuick: (affectedPlatforms.length ? affectedPlatforms : realPlatforms).filter(
      (p) => !targetPlatforms.includes(p),
    ),
  };
}

export function classifyChangeTier(arg1, arg2, arg3, arg4) {
  const o =
    isPlainObject(arg1) && !arg2 ? arg1 : { root: arg1, state: arg2, fp: arg3, profile: arg4, trackDecision: null };
  const root = o.root ? resolve(o.root) : '';
  const state = o.state || {};
  const fp = o.fp || {};
  const profile = o.profile || (root ? loadProjectProfile(root) : null);
  const td = o.trackDecision || resolveDeliveryTrack({ root, profile, state, fp });
  const fpFiles = fp?.isGit === false ? [] : fp?.productChangedFiles || fp?.codeChangedFiles || [];
  const substantiveFiles = [...new Set([...(state?.mutatedFiles || []), ...fpFiles])]
    .map(normRelPosix)
    .filter(isSubstantive)
    .sort();
  const hasBuild =
    (state?.lastCandidateBuildAt || state?.lastBuildAt || 0) > 0 || (state?.lastFormalReleaseAt || 0) > 0;
  const hasDeliv = (state?.deliveredToDesktopAt || 0) > 0;
  const mk = (tier, requiredRoles, extra = {}) => ({
    tier,
    track: td.track,
    requiredRoles,
    substantiveFiles,
    changedLines: 0,
    distinctModules: [],
    touchedPlatforms: [],
    touchesCoreGovernance: false,
    ...extra,
  });

  if (!substantiveFiles.length && !hasBuild && !hasDeliv) return mk('L0_DOC_OR_READONLY', []);
  if (
    !substantiveFiles.length &&
    (hasBuild || hasDeliv) &&
    (state?.codeMutatedAt || 0) === 0 &&
    Number(state?.lastCandidateBuildAt || 0) === 0
  ) {
    return mk('L0_ZERO_DIFF_VERIFIED_RELEASE', [], { touchedPlatforms: td.targetPlatforms || [] });
  }

  let changedLines = 0;
  if (root && substantiveFiles.length) {
    const counted = new Set();
    if (fp?.isGit && existsSync(join(root, '.git'))) {
      const r = spawnSync(
        'git',
        fp.head && fp.head !== 'UNBORN' ? ['-C', root, 'diff', '--numstat', 'HEAD'] : ['-C', root, 'diff', '--numstat'],
        { encoding: 'utf8', timeout: 2500, windowsHide: true },
      );
      if (r.status === 0 && r.stdout) {
        for (const line of r.stdout.split(/\r?\n/)) {
          const m = line.match(/^(\d+|-)\t(\d+|-)\t(.+)$/);
          if (!m) continue;
          const rel = normRelPosix(m[3].trim().replace(/^"|"$/g, ''));
          if (isSubstantive(rel)) {
            counted.add(rel);
            changedLines += (m[1] === '-' ? 10 : Number(m[1])) + (m[2] === '-' ? 10 : Number(m[2]));
          }
        }
      }
    }
    for (const rel of substantiveFiles) {
      if (counted.has(rel)) continue;
      try {
        const full = join(root, rel);
        const st = statSync(full);
        if (st.isFile())
          changedLines +=
            st.size <= 256 * 1024
              ? readFileSync(full, 'utf8').split(/\r?\n/).filter(Boolean).length
              : Math.ceil(st.size / 40);
      } catch {}
    }
  }
  const distinctModules = [
    ...new Set(
      substantiveFiles.map((f) => {
        const s = f.split('/').filter(Boolean);
        return s.length <= 1
          ? '(root)'
          : (s[0] === 'app' || s[0] === 'packages') && s.length >= 3
            ? `${s[0]}/${s[1]}`
            : s[0];
      }),
    ),
  ];
  const touchedPlatforms = collectAffected(root, profile, state, fp, null).affectedPlatforms;
  const touchesCoreGovernance = substantiveFiles.some((f) => CORE_GOV_RE.test(f));
  const detail = { changedLines, distinctModules, touchedPlatforms, touchesCoreGovernance };

  if (
    td.track === 'release' ||
    distinctModules.length >= 2 ||
    touchedPlatforms.length >= 2 ||
    substantiveFiles.length >= 5 ||
    touchesCoreGovernance
  ) {
    return mk('L4_CROSS_MODULE', ['pstack-architect', 'pstack-comment-sicko', 'pstack-qa-monkey'], detail);
  }
  if (td.track === 'quick') {
    return substantiveFiles.length === 1 && changedLines <= 15 && !hasBuild && !hasDeliv
      ? mk('L1_TINY_SINGLE', [], detail)
      : mk('L2_QUICK_SINGLE_PLATFORM', ['pstack-qa-monkey'], detail);
  }
  if (substantiveFiles.length >= 2) return mk('L3_MULTI_FILE', ['pstack-comment-sicko', 'pstack-qa-monkey'], detail);
  return changedLines > 15 || hasBuild || hasDeliv
    ? mk('L2_SUBSTANTIVE_SINGLE', ['pstack-qa-monkey'], detail)
    : mk('L1_TINY_SINGLE', [], detail);
}

const fpPair = (fp) => [String(fp?.productCodeDigest || fp?.digest || ''), String(fp?.testScriptDigest || '')];

export function recordCommandFailure(
  state,
  {
    cmdStr = '',
    exitCode = 1,
    errorTail = '',
    fp = null,
    profile = null,
    workspaceDir = '',
    platformHint = '',
    scopeHint = '',
  } = {},
) {
  if (!isPlainObject(state)) return null;
  if (!isPlainObject(state.consecutiveFailures)) state.consecutiveFailures = {};
  const ident = extractEarlyStopIdentity(cmdStr, profile, workspaceDir || state.workspaceDir || '', {
    platformHint,
    scopeHint,
  });
  if (!ident.key) return null;
  const [productDigest, testDigest] = fpPair(fp);
  const now = Date.now();
  const prev = state.consecutiveFailures[ident.key];
  const same =
    isPlainObject(prev) &&
    String(prev.productDigest || '') === productDigest &&
    String(prev.testDigest || '') === testDigest;
  const rec = {
    sig: ident.key,
    kind: ident.kind,
    coreTarget: ident.coreTarget,
    platform: ident.platform,
    cmdSample: scrubText(String(cmdStr || '')).slice(0, 180),
    count: same ? Number(prev.count || 0) + 1 : 1,
    lastExitCode: Number.isFinite(exitCode) ? exitCode : 1,
    lastErrorTail: scrubText(String(errorTail || '')).slice(-400),
    productDigest,
    testDigest,
    firstAt: same && Number(prev.firstAt || 0) > 0 ? prev.firstAt : now,
    lastAt: now,
  };
  state.consecutiveFailures[ident.key] = rec;
  const ents = Object.entries(state.consecutiveFailures);
  if (ents.length > 32)
    state.consecutiveFailures = Object.fromEntries(
      ents.sort((a, b) => Number(a[1]?.lastAt || 0) - Number(b[1]?.lastAt || 0)).slice(-32),
    );
  return rec;
}

const earlyStopId = (state, cmdStr, opts) =>
  extractEarlyStopIdentity(cmdStr, opts?.profile || null, opts?.workspaceDir || state.workspaceDir || '', {
    platformHint: opts?.platformHint || '',
    scopeHint: opts?.scopeHint || '',
  });

export function clearCommandFailureOnSuccess(state, cmdStr = '', opts = {}) {
  if (!isPlainObject(state?.consecutiveFailures)) return { cleared: false, previousRecord: null };
  const ident = earlyStopId(state, cmdStr, opts);
  const prev =
    (ident.key && state.consecutiveFailures[ident.key]) ||
    (ident.exactSig && state.consecutiveFailures[ident.exactSig]) ||
    null;
  if (!prev) return { cleared: false, previousRecord: null };
  if (ident.key) delete state.consecutiveFailures[ident.key];
  if (ident.exactSig && ident.exactSig !== ident.key) delete state.consecutiveFailures[ident.exactSig];
  return { cleared: true, previousRecord: prev };
}

export function checkEarlyStopBeforeRun(state, cmdStr = '', fp = null, opts = {}) {
  if (process.env.STUDIO_EARLY_STOP_DISABLE === '1' || !isPlainObject(state?.consecutiveFailures))
    return { blocked: false };
  const ident = earlyStopId(state, cmdStr, opts);
  const rec = ident.key ? state.consecutiveFailures[ident.key] : null;
  if (!isPlainObject(rec) || Number(rec.count || 0) < 2) return { blocked: false };
  const [pd, td] = fpPair(fp);
  if (String(rec.productDigest || '') !== pd || String(rec.testDigest || '') !== td) {
    const previousCount = rec.count;
    rec.count = 0;
    rec.staleByEdit = true;
    return { blocked: false, fingerprintChanged: true, clearedStale: true, previousCount };
  }
  return {
    blocked: true,
    code: 'EARLY_STOP_CONSECUTIVE_FAILURE',
    sig: ident.key,
    kind: ident.kind,
    coreTarget: ident.coreTarget,
    count: rec.count,
    lastExitCode: rec.lastExitCode,
    lastErrorTail: rec.lastErrorTail || '',
    reason: `【自治止损早停】(${rec.cmdSample || ident.key}) 连续失败 ${rec.count} 次 (exit=${rec.lastExitCode})，请改根因或 report-blocker。`,
  };
}

export function writeStructuredBlockerReport(workspaceDir, input = {}) {
  if (!workspaceDir) throw new Error('BLOCKER_MISSING_WORKSPACE_DIR');
  const root = resolve(workspaceDir);
  const category = String(input.category || '')
    .trim()
    .toUpperCase();
  if (!ALLOWED_BLOCKER_CATEGORIES.has(category)) throw new Error(`BLOCKER_INVALID_CATEGORY:${category}`);
  const options = [
    ...new Set(
      (Array.isArray(input.options) ? input.options : [])
        .map((o) => scrubText(String(o || '')).trim())
        .filter((o) => o.length >= 4),
    ),
  ];
  if (options.length < 2) throw new Error('BLOCKER_REQUIRES_AT_LEAST_TWO_OPTIONS');
  const evidence = scrubText(String(input.evidence ?? input.errorEvidence ?? '')).trim();
  if (
    (category === 'ENV_FAILURE' || category === 'CONSECUTIVE_FAILURE_ESCALATION') &&
    (evidence.replace(/\s+/g, '').length < 16 || BAD_EV_RE.test(evidence.replace(/\s+/g, ' ').trim()))
  ) {
    throw new Error('BLOCKER_EVIDENCE_TOO_SHORT');
  }
  const now = Date.now();
  const doc = {
    schema: 1,
    category,
    summary: scrubText(String(input.summary || input.reason || '')).trim() || category,
    evidence,
    options,
    treeDigest: input.treeDigest || null,
    createdAtMs: now,
    createdAt: new Date(now).toISOString(),
  };
  const outPath = join(root, '.audit', 'blocker-report.json');
  ensureDir(join(root, '.audit'));
  atomicWriteJson(outPath, doc);
  try {
    patchTrustedProtectedSnapshot(root, ['.audit/blocker-report.json']);
  } catch {}
  return { ok: true, path: outPath, report: doc };
}

export function evaluateStructuredBlockerPassThrough({
  workspaceDir = '',
  state = null,
  lastAssistantMessage = '',
  hasUnverifiedDesktopOrInstall = false,
} = {}) {
  const msg = String(lastAssistantMessage || '');
  const deny = (code, reason) => ({ allowed: false, code, reason });
  if (PREMATURE_RE.test(msg) && !BLOCKER_SIG_RE.test(msg))
    return deny('PREMATURE_COMPLETION_CLAIM', '宣称完成未声明阻塞');
  if (hasUnverifiedDesktopOrInstall === true)
    return deny('UNVERIFIED_DELIVERY_OR_INSTALL_PENDING', '有未验桌面投放/装机');

  let parsed = null;
  if (workspaceDir) {
    const p = join(resolve(workspaceDir), '.audit', 'blocker-report.json');
    if (existsSync(p)) {
      try {
        const lst = lstatSync(p);
        const doc = !lst.isSymbolicLink() && lst.isFile() ? safeReadJson(p, null) : null;
        if (isPlainObject(doc)) {
          const ts = Number(doc.createdAtMs || Date.parse(doc.createdAt || '') || lst.mtimeMs || 0);
          if (!(ts > 0 && ts < Math.max(Number(state?.lastGreenClearedAt || 0), Date.now() - 7200000))) {
            parsed = {
              source: 'blocker_file',
              category: String(doc.category || '')
                .trim()
                .toUpperCase(),
              options: Array.isArray(doc.options)
                ? [...new Set(doc.options.map((x) => String(x || '').trim()).filter((x) => x.length >= 4))]
                : [],
              evidence: String(doc.evidence || '').trim(),
              summary: String(doc.summary || '').trim(),
            };
          }
        }
      } catch {}
    }
  }
  if (!parsed && msg.trim()) {
    const cm =
      msg.match(new RegExp(`(?:category|阻塞类别|阻塞类型)\\s*[:：=]\\s*\`?(${CAT_PAT})\`?`, 'i')) ||
      msg.match(new RegExp(`\\b(${CAT_PAT})\\b`));
    if (cm) {
      const opts = [];
      for (const l of msg.split(/\r?\n/)) {
        const m = l
          .trim()
          .match(/^(?:[-*]\s*)?(?:(?:选项|方案|Option)\s*[A-D1-9]|[A-D][.、):：]|[1-9][.、)])\s*(.+)$/i);
        if (m && m[1].trim().length >= 4) opts.push(m[1].trim());
      }
      const evM = msg.match(
        /(?:报错证据|失败证据|错误日志|evidence)\s*[:：]\s*([^\n]+(?:\n(?!\s*(?:选项|方案|Option|[1-9][.、)]|[A-D][.、)])).+){0,4})/i,
      );
      parsed = {
        source: 'assistant_message',
        category: cm[1].toUpperCase(),
        options: [...new Set(opts)],
        evidence: evM ? evM[1].trim() : msg.match(/```[\w-]*\n([\s\S]{16,1200}?)```/)?.[1]?.trim() || '',
        summary: msg.slice(0, 160).trim(),
      };
    }
  }

  if (!parsed) return deny('NO_STRUCTURED_BLOCKER_FOUND', '未检出合法阻塞');
  if (!ALLOWED_BLOCKER_CATEGORIES.has(parsed.category)) return deny('INVALID_BLOCKER_CATEGORY', parsed.category);
  if (parsed.options.length < 2) return deny('INSUFFICIENT_OPTIONS', '需 >=2 选项');
  if (parsed.category === 'ENV_FAILURE' || parsed.category === 'CONSECUTIVE_FAILURE_ESCALATION') {
    const ev = parsed.evidence.replace(/\s+/g, ' ').trim();
    if (ev.length < 16 || BAD_EV_RE.test(ev)) return deny('MISSING_REAL_FAILURE_EVIDENCE', '需 >=16 字真证据');
    const hasFail =
      Boolean(state?.lastTestFailed || state?.lastRuntimeVerifyFailed || state?.circuitBreaker?.tripped) ||
      Number(state?.stopBlockCount || 0) > 0 ||
      Boolean(isPlainObject(state?.consecutiveFailures) && Object.keys(state.consecutiveFailures).length);
    if (!hasFail && !REAL_ERR_RE.test(ev)) return deny('UNCORROBORATED_FAILURE_EVIDENCE', '证据不吻合');
  }
  return {
    allowed: true,
    source: parsed.source,
    category: parsed.category,
    options: parsed.options,
    summary: parsed.summary || parsed.category,
  };
}

export const isPostTripAuditedReceipt = (proof, trippedAtMs = 0) =>
  proof?.ok === true &&
  proof.source === 'signed_receipt' &&
  Number(proof.doc?.schema || 0) >= 4 &&
  proof.doc?.qaAudit?.ok === true &&
  Number(proof.doc?.qaAudit?.violationCount ?? -1) === 0 &&
  Number(proof.doc?.verifiedAtMs || 0) > (trippedAtMs || 0);

export function evaluateCircuitBreakerServerBypass({
  workspaceDir,
  cmd,
  buildCls,
  profile,
  state,
  fp,
  cbStatus,
  realPlatforms,
  requiredFreshSince = 0,
}) {
  const deny = (code, reason) => ({ allowed: false, code, reason });
  if (!cbStatus || cbStatus.corrupt)
    return deny('CIRCUIT_BREAKER_CORRUPT', `熔断损坏/篡改 (${cbStatus?.corruptReason || 'CORRUPT'})`);
  if (buildCls?.scopedSinglePlatform !== 'server')
    return deny('NOT_SCOPED_SINGLE_SERVER_RELEASE', '仅单端 server 可放行');
  const liveChk = buildCls?.liveInstall || isLiveInstallOrDeployCommand(cmd, workspaceDir, { profile });
  if (
    isDesktopDeliveryCommand(cmd) ||
    liveChk.hit ||
    liveChk.testInstall?.hit ||
    buildCls?.testInstall?.hit ||
    isCircuitBreakerBlockedGitOrGh(cmd).blocked
  ) {
    return deny('CROSS_PLATFORM_SIDE_EFFECT_BLOCKED', '含跨端/装机/远端副作用');
  }
  const actualReal = Array.isArray(realPlatforms) ? realPlatforms : detectProjectRealPlatforms(workspaceDir, profile);
  const readiness = resolveProjectRobotReadiness(workspaceDir, profile, ['server'], actualReal);
  if (readiness.status !== 'READY' || !readiness.targets.length)
    return deny('MISSING_FULL_ACCEPT_ROBOT', readiness.reason || '缺 server 机器人');

  const hasDed = (readiness.suiteInfo?.byPlatform?.server || []).length > 0;
  const latestPass = {};
  let best = null;
  for (const tgt of readiness.targets) {
    const proof = inspectValidRuntimeProofOnDisk(workspaceDir, {
      platform: tgt.key,
      sinceMs: state ? getRequiredFreshSince(state, tgt.platform || tgt.key) : requiredFreshSince,
      fp,
      currentTreeDigest: fp?.productCodeDigest || fp?.digest || null,
      invalidatedAt: state?.invalidatedAt || 0,
      profile,
    });
    const ts = Number(proof.doc?.verifiedAtMs || 0);
    if (!isPostTripAuditedReceipt(proof, cbStatus.trippedAtMs)) {
      const stale = proof.ok && ts <= (cbStatus.trippedAtMs || 0);
      return deny(
        stale ? 'SERVER_RECEIPT_PRE_TRIP_STALE' : 'SERVER_RECEIPT_NOT_READY',
        `${stale ? `熔断前旧回执 (${ts}<=${cbStatus.trippedAtMs})` : proof.reason || '缺回执'}${!hasDed && tgt.key === 'full-accept' ? ';请配 commands.robot.server' : ''} (--run-verified --scope full-accept${tgt.platform ? ` --platform ${tgt.platform}` : ''} -- ${tgt.suites[0]})`,
      );
    }
    latestPass.server = Math.max(latestPass.server || 0, ts);
    if (!best || ts > best.verifiedAtMs) best = { receiptPath: proof.path, verifiedAtMs: ts, targetKey: tgt.key };
  }
  const evFail = checkRecentEvidenceFailure(workspaceDir, Math.max(0, requiredFreshSince - 5000), {
    coveredPlatforms: ['server'],
    latestPassAtByPlatform: latestPass,
  });
  return evFail ? deny('SERVER_RECENT_EVIDENCE_FAILURE', `server 失败证据: ${evFail}`) : { allowed: true, ...best };
}

export function evaluateSeparationOfPowersCore({
  root = '',
  state = null,
  fp = null,
  profile = null,
  host = 'antigravity',
  trackDecision = null,
  extraRequiredRoles = [],
} = {}) {
  const normHost = String(host || 'antigravity').toLowerCase();
  const enforced = SUBAGENT_CAPABLE_HOSTS.has(normHost);
  const tier = classifyChangeTier({ root, state, fp, profile, trackDecision });
  const requiredRoles = [
    ...new Set([
      ...tier.requiredRoles,
      ...(Array.isArray(extraRequiredRoles) ? extraRequiredRoles : []).filter((r) => CANONICAL_SUBAGENT_ROLES.has(r)),
    ]),
  ];
  const [missingRoles, staleRoles, advisoryBlockers] = [[], [], []];
  const ret = () => {
    const blockers = enforced ? advisoryBlockers : [];
    return {
      ok: !blockers.length,
      enforced,
      host: normHost,
      ...tier,
      requiredRoles,
      missingRoles,
      staleRoles,
      blockers,
      advisoryBlockers,
    };
  };
  if (!requiredRoles.length) return ret();
  const [reqFresh, inv] = [getRequiredFreshSince(state), state?.invalidatedAt || 0];
  for (const role of requiredRoles) {
    const e = state?.subagents?.[role] || mkSub();
    const lastOk = Math.max(Number(e.lastOkAt || 0), Number(state?.dispatchedRoles?.[role] || 0));
    const tag = `【缺门禁 7 (${tier.tier})】`;
    if (lastOk <= 0 || Number(e.lastErrorAt || 0) > lastOk)
      (missingRoles.push(role),
        advisoryBlockers.push(`${tag}未通过 \`${role}\` (${tier.substantiveFiles.length}文件/${tier.changedLines}行)`));
    else if (role === 'pstack-architect' && lastOk < Math.max(1, state?.cycleStartAt || 0) - 1500)
      (staleRoles.push(role), advisoryBlockers.push(`${tag}\`pstack-architect\` 过期`));
    else if (role === 'pstack-comment-sicko') {
      const aud = new Set(Array.isArray(e.mutatedFilesAtAudit) ? e.mutatedFilesAtAudit : []);
      const un = tier.substantiveFiles.filter((f) => !aud.has(f));
      if (lastOk < Math.max(1, state?.firstCodeMutatedAt || 0) - 1500 || un.length)
        (staleRoles.push(role),
          advisoryBlockers.push(
            `${tag}需重派 \`pstack-comment-sicko\`${un.length ? ` (${un.slice(0, 5).join(',')})` : ''}`,
          ));
    } else if (
      role === 'pstack-qa-monkey' &&
      ((inv > 0 && lastOk <= inv) || (reqFresh > 0 && lastOk < reqFresh - 1500))
    )
      (staleRoles.push(role), advisoryBlockers.push(`${tag}需重派 \`pstack-qa-monkey\``));
  }
  return ret();
}

export function checkVisualInspectionSatisfied({
  state = null,
  proofs = [],
  profile = null,
  tier = '',
  host = 'antigravity',
  reqFresh = 0,
  invalidatedAt = 0,
} = {}) {
  const skip = { required: false, ok: true, missingSamples: [], blockers: [] };
  if (
    !SUBAGENT_CAPABLE_HOSTS.has(String(host || 'antigravity').toLowerCase()) ||
    !GATE9_TIERS.has(tier) ||
    String(profile?.visualInspectionPolicy || '').toLowerCase() === 'advisory'
  )
    return skip;
  const [seen, guiProofs] = [new Set(), []];
  for (const p of Array.isArray(proofs) ? proofs : []) {
    if (
      !p?.ok ||
      p.source !== 'signed_receipt' ||
      p.doc?.visualEvidence?.required !== true ||
      !p.doc?.visualEvidence?.images?.length
    )
      continue;
    const k = normalizePathKey(p.path || `${p.doc?.platform}:${p.doc?.verifiedAtMs}`);
    if (!seen.has(k)) (seen.add(k), guiProofs.push(p));
  }
  if (!guiProofs.length) return skip;
  const insp = Object.values(state?.visualInspections || {}).filter(
    (e) => isPlainObject(e) && typeof e.sha256 === 'string',
  );
  const [blockers, missingSamples] = [[], []];
  for (const proof of guiProofs) {
    const shas = new Set(
      proof.doc.visualEvidence.images
        .map((i) =>
          String(i?.sha256 || '')
            .trim()
            .toLowerCase(),
        )
        .filter((s) => /^[0-9a-f]{64}$/.test(s)),
    );
    const ok =
      !shas.size ||
      insp.some(
        (e) =>
          TRUSTED_INSPECTORS.has(
            String(e.role || '')
              .trim()
              .toLowerCase(),
          ) &&
          shas.has(e.sha256.toLowerCase()) &&
          Number(e.inspectedAt || 0) >= reqFresh - 1500 &&
          Number(e.inspectedAt || 0) > invalidatedAt,
      );
    if (!ok) {
      const samples = proof.doc.visualEvidence.images
        .slice(0, 3)
        .map((i) => i.path || i.absPath)
        .filter(Boolean);
      missingSamples.push(...samples);
      blockers.push(`【缺门禁 9 · GUI_VISUAL_INSPECTION_MISSING】read_file 目检 (${samples.join(', ')})`);
    }
  }
  return { required: true, ok: !blockers.length, missingSamples, blockers };
}

function loadContract(ws) {
  const dir = ws ? join(resolve(ws), '.audit') : '';
  if (!dir || !existsSync(dir)) return null;
  try {
    for (const f of readdirSync(dir)
      .filter((x) => /^contract-.+\.json$/i.test(x))
      .sort((a, b) => statSync(join(dir, b)).mtimeMs - statSync(join(dir, a)).mtimeMs)) {
      const d = safeReadJson(join(dir, f), null);
      if (isPlainObject(d) && typeof d.taskId === 'string' && d.taskId.trim()) return d;
    }
  } catch {}
  return null;
}

export function reconcileCircuitBreaker({
  workspaceDir = '',
  state = null,
  fp = null,
  profile = null,
  host = 'antigravity',
  contract = null,
} = {}) {
  const cbStatus = readSignedCircuitBreaker(workspaceDir, state);
  if (!cbStatus.tripped) return { action: 'noop', tripped: false, cbStatus };
  if (cbStatus.corrupt) return { action: 'keep', tripped: true, reason: 'CIRCUIT_BREAKER_CORRUPT', cbStatus };

  const reasonKinds = cbStatus.reasonKinds?.length
    ? cbStatus.reasonKinds
    : deriveCircuitBreakerReasonKinds({
        blockingReasons: cbStatus.blockingReasons,
        missingRoles: cbStatus.missingRoles,
      });
  if (reasonKinds.includes('SNAPSHOT_TAMPER') || state?.snapshotTamperDetected?.driftedFiles?.length) {
    return { action: 'keep', tripped: true, reason: 'SNAPSHOT_TAMPER', cbStatus };
  }

  const root = resolve(workspaceDir);
  const rp = isPlainObject(profile) ? profile : loadProjectProfile(root);
  const rc = isPlainObject(contract) ? contract : loadContract(root);
  const realPlats = detectProjectRealPlatforms(root, rp);
  const td = resolveDeliveryTrack({ root, profile: rp, state, fp, contract: rc });
  const reqPlats = cbStatus.requiredPlatforms.length
    ? cbStatus.requiredPlatforms
    : td.targetPlatforms.length
      ? td.targetPlatforms
      : realPlats;
  const curDig = fp?.productCodeDigest || fp?.digest || null;
  const inv = state?.invalidatedAt || 0;
  const reqFresh = getRequiredFreshSince(state);
  let contractFailed = false;
  if (rc?.taskId) {
    const lp = join(root, '.audit', `verify-latest-${rc.taskId.trim()}.json`);
    const ld = existsSync(lp) ? safeReadJson(lp, null) : null;
    try {
      contractFailed = Boolean(
        isPlainObject(ld) && ld.ok === false && (state?.runtimeVerifyPassedAt || 0) <= statSync(lp).mtimeMs,
      );
    } catch {}
  }
  const sep = evaluateSeparationOfPowersCore({
    root,
    state,
    fp,
    profile: rp,
    host,
    trackDecision: td,
    extraRequiredRoles: cbStatus.missingRoles,
  });
  const baseEvTs = Math.max(0, Math.max(state?.codeMutatedAt || 0, inv) - 5000);
  const onlyVis =
    reasonKinds.length === 1 &&
    reasonKinds[0] === 'VISUAL_INSPECTION_ONLY' &&
    Boolean(!cbStatus.treeDigest || (curDig && curDig === cbStatus.treeDigest)) &&
    (state?.codeMutatedAt || 0) <= cbStatus.trippedAtMs &&
    !state?.lastRuntimeVerifyFailed &&
    !state?.lastTestFailed &&
    inv <= cbStatus.trippedAtMs &&
    !contractFailed &&
    sep.ok;

  const evalPlats = onlyVis && td.targetPlatforms.length ? td.targetPlatforms : reqPlats;
  const robot = resolveProjectRobotReadiness(root, rp, evalPlats, realPlats);
  if (onlyVis && robot.status === 'MISSING_ROBOT')
    return { action: 'keep', tripped: true, reason: 'MISSING_ROBOT', cbStatus };

  const targets =
    robot.status === 'READY' && robot.targets.length ? robot.targets : evalPlats.map((p) => ({ key: p, platform: p }));
  const proofs = [];
  const passMap = collectLatestPassAtByPlatform(root, Math.max(state?.codeMutatedAt || 0, inv), fp, inv);
  const [nextPass, nextFail, nextPend] = [
    new Set(cbStatus.passedPlatforms),
    new Set(cbStatus.failedPlatforms),
    new Set(cbStatus.pendingPlatforms),
  ];
  let allOk = robot.status !== 'MISSING_ROBOT';

  if (targets.length) {
    for (const tgt of targets) {
      const p = inspectValidRuntimeProofOnDisk(root, {
        platform: tgt.key,
        sinceMs: getRequiredFreshSince(state, tgt.platform || tgt.key),
        fp,
        currentTreeDigest: curDig,
        invalidatedAt: inv,
        profile: rp,
      });
      const valid = onlyVis
        ? p.ok &&
          p.source === 'signed_receipt' &&
          Number(p.doc?.schema || 0) >= 5 &&
          p.doc?.qaAudit?.ok === true &&
          Number(p.doc?.qaAudit?.violationCount ?? -1) === 0
        : isPostTripAuditedReceipt(p, cbStatus.trippedAtMs);
      if (valid) {
        proofs.push(p);
        const cov = onlyVis
          ? [tgt.platform || tgt.key]
          : p.doc?.coveredPlatforms?.length
            ? p.doc.coveredPlatforms
            : tgt.platform
              ? [tgt.platform]
              : [];
        for (const cp of cov) {
          const nk = normalizeEvidencePlatformToken(cp) || (onlyVis ? 'runtime' : '');
          if (nk) {
            passMap[nk] = Math.max(passMap[nk] || 0, Number(p.doc?.verifiedAtMs || 0));
            if (!onlyVis) {
              nextPass.add(nk);
              nextFail.delete(nk);
              nextPend.delete(nk);
            }
          }
        }
      } else allOk = false;
    }
  } else if (!onlyVis) {
    allOk = Boolean(
      !realPlats.length &&
      !robot.validEntries.length &&
      (state?.anyTestPassedAt || 0) > cbStatus.trippedAtMs &&
      !state?.lastTestFailed,
    );
  }

  const readyToClear =
    allOk &&
    !state?.lastRuntimeVerifyFailed &&
    !state?.lastTestFailed &&
    !contractFailed &&
    sep.ok &&
    !checkRecentEvidenceFailure(root, baseEvTs, { coveredPlatforms: evalPlats, latestPassAtByPlatform: passMap }) &&
    checkVisualInspectionSatisfied({ state, proofs, profile: rp, tier: sep.tier, host, reqFresh, invalidatedAt: inv })
      .ok;

  if (readyToClear) {
    clearCircuitBreaker(root);
    if (isPlainObject(state)) state.circuitBreaker = createEmptyCircuitBreaker(state.circuitBreaker?.totalTrips || 0);
    return { action: 'cleared', mode: onlyVis ? 'visual_inspection_only' : 'full_recovery', tripped: false, cbStatus };
  }
  if (onlyVis) return { action: 'keep', tripped: true, reason: 'VISUAL_INSPECTION_PENDING', cbStatus };

  const [passedPlatforms, failedPlatforms, pendingPlatforms] = [[...nextPass], [...nextFail], [...nextPend]];
  const changed =
    passedPlatforms.join(',') !== cbStatus.passedPlatforms.join(',') ||
    failedPlatforms.join(',') !== cbStatus.failedPlatforms.join(',') ||
    pendingPlatforms.join(',') !== cbStatus.pendingPlatforms.join(',');
  let writeError = null;
  if (changed && isPlainObject(state)) {
    Object.assign(state.circuitBreaker, { passedPlatforms, failedPlatforms, pendingPlatforms });
    try {
      tripSignedCircuitBreaker(root, {
        trippedAtMs: cbStatus.trippedAtMs,
        totalTrips: state.circuitBreaker?.totalTrips || 1,
        treeDigest: curDig || cbStatus.treeDigest,
        requiredPlatforms: cbStatus.requiredPlatforms,
        passedPlatforms,
        failedPlatforms,
        pendingPlatforms,
        blockingReasons: cbStatus.blockingReasons,
        unresolvedBlockers: cbStatus.unresolvedBlockers,
        reasonKinds,
        missingRoles: [...new Set([...(sep.missingRoles || []), ...(sep.staleRoles || [])])],
      });
    } catch (err) {
      writeError = err instanceof Error ? err.message : String(err);
    }
  }
  return {
    action: changed ? 'updated' : 'keep',
    tripped: true,
    cbStatus,
    passedPlatforms,
    failedPlatforms,
    pendingPlatforms,
    ...(writeError ? { writeError } : {}),
  };
}

export function reconcileCrossSessionState({
  workspaceDir = '',
  state = null,
  fp = null,
  cbStatus = null,
  conversationId = '',
  isSessionStart = false,
  now = Date.now(),
} = {}) {
  if (!isPlainObject(state) || !fp?.isGit) return { reconciled: false, reason: 'NOT_GIT' };
  const rCb = cbStatus || (workspaceDir ? readSignedCircuitBreaker(workspaceDir, state) : null);
  const cid = String(conversationId || '').trim();
  const isSub = Boolean(cid && state.knownSubagentConversationIds?.includes(cid));
  const curHead = fp.head && fp.head !== 'UNBORN' ? fp.head : null;
  let anchorUpdated = false;
  if (!state.baselineHead && curHead) {
    state.baselineHead = curHead;
    anchorUpdated = true;
  }
  if (cid && !isSub && !state.lastSessionConversationId) {
    state.lastSessionConversationId = cid;
    anchorUpdated = true;
  }
  if (rCb?.tripped || rCb?.corrupt || state.circuitBreaker?.tripped)
    return { reconciled: false, anchorUpdated, reason: 'CIRCUIT_BREAKER_ACTIVE' };
  if ((state.deliveredToDesktopAt || 0) > 0 || (state.lastLiveInstallAt || 0) > 0)
    return { reconciled: false, anchorUpdated, reason: 'DELIVERY_OR_INSTALL_PENDING' };
  if ((fp.codeChangedFiles || []).length) return { reconciled: false, anchorUpdated, reason: 'GIT_TREE_DIRTY' };

  const hasResidual = Boolean(
    (state.codeMutatedAt || 0) > 0 ||
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
    (state.lastPreprodDeployAt || 0) > 0 ||
    state.builtPlatforms?.length ||
    state.lastRuntimeVerifyFailed ||
    state.lastTestFailed ||
    (state.invalidatedAt || 0) > 0 ||
    state.activeVerifyRun !== null ||
    (state.baselineTreeDigest && fp.productCodeDigest && state.baselineTreeDigest !== fp.productCodeDigest),
  );
  if (!hasResidual) {
    if (cid && !isSub && state.lastSessionConversationId !== cid) {
      state.lastSessionConversationId = cid;
      anchorUpdated = true;
    }
    return { reconciled: false, anchorUpdated, reason: 'ALREADY_CLEAN' };
  }

  const headChanged = Boolean(state.baselineHead && curHead && curHead !== state.baselineHead);
  const formalSettled = Boolean(
    (state.lastFormalReleaseAt || 0) > 0 &&
    state.formalReleaseTreeDigest &&
    state.formalReleaseTreeDigest === fp.productCodeDigest &&
    (state.codeMutatedAt || 0) <= state.lastFormalReleaseAt &&
    (state.lastCandidateBuildAt || 0) <= state.lastFormalReleaseAt,
  );
  const hasRed = Boolean(state.lastRuntimeVerifyFailed || state.lastTestFailed || (state.invalidatedAt || 0) > 0);
  const hasMut = (state.codeMutatedAt || 0) > 0;
  const noWork =
    !hasMut && (state.lastCandidateBuildAt || state.lastBuildAt || 0) === 0 && (state.lastPreprodDeployAt || 0) === 0;
  const switched = Boolean(cid && !isSub && state.lastSessionConversationId && cid !== state.lastSessionConversationId);
  const lastAct = Math.max(
    Number(state.updatedAt || 0),
    Number(state.codeMutatedAt || 0),
    Number(state.lastCandidateBuildAt || 0),
    Number(state.invalidatedAt || 0),
  );

  const hasMatchProof = () => {
    const dig = fp?.productCodeDigest || fp?.digest;
    if (!workspaceDir || !dig) return false;
    const root = resolve(workspaceDir);
    const prof = loadProjectProfile(root);
    const rps = detectProjectRealPlatforms(root, prof);
    const req = state.builtPlatforms?.length
      ? state.builtPlatforms
      : state.changedProductPlatforms?.length
        ? state.changedProductPlatforms
        : rps;
    const rob = resolveProjectRobotReadiness(root, prof, req, rps);
    return (
      rob.status === 'READY' &&
      rob.targets.length > 0 &&
      rob.targets.every((t) => {
        const p = inspectValidRuntimeProofOnDisk(root, {
          platform: t.key,
          sinceMs: 0,
          fp,
          currentTreeDigest: dig,
          invalidatedAt: state.invalidatedAt || 0,
          profile: prof,
        });
        return (
          p.ok &&
          p.source === 'signed_receipt' &&
          (p.doc?.layeredDigests?.productCodeDigest || p.doc?.treeDigest) === dig
        );
      })
    );
  };

  const reason =
    headChanged && (switched || isSessionStart) && ((!hasRed && !hasMut) || hasMatchProof())
      ? 'HEAD_CHANGED'
      : formalSettled
        ? 'FORMAL_RELEASE_SETTLED'
        : noWork && switched
          ? 'SESSION_SWITCHED_CLEAN_TREE'
          : noWork && lastAct > 0 && now - lastAct > 14400000
            ? 'STALE_RESIDUAL_CLEAN_TREE'
            : '';
  if (!reason) return { reconciled: false, anchorUpdated, reason: 'ACTIVE_SESSION_WORK' };

  resetCycleWorkFields(state, {
    baselineTreeDigest: fp.productCodeDigest || state.baselineTreeDigest,
    baselineHead: curHead || state.baselineHead,
    baselineCapturedAt: now,
    lastSessionConversationId: cid && !isSub ? cid : state.lastSessionConversationId,
    lastRuntimeVerifyFailed: false,
    lastRuntimeVerifyFailure: null,
    lastTestFailed: false,
    lastTestFailureReason: null,
  });
  return { reconciled: true, anchorUpdated: true, reason };
}

export function sweepOrphanProcesses({ workspaceDir, thresholdMs = 1800000, dryRun = false } = {}) {
  if (process.env.STUDIO_ZOMBIE_SWEEP_DISABLE === '1')
    return { ok: true, skipped: true, reason: 'DISABLED_BY_ENV', matched: [], killed: [] };
  if (!workspaceDir) return { ok: false, skipped: true, reason: 'MISSING_WORKSPACE_DIR', matched: [], killed: [] };
  const [wsAbs, win] = [resolve(workspaceDir), process.platform === 'win32'];
  const [wsNorm, wsBack] = [wsAbs.replace(/\\/g, '/').toLowerCase(), wsAbs.replace(/\//g, '\\').toLowerCase()];
  let procs = [];
  if (win) {
    const r = spawnSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        'Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine,CreationDate | ConvertTo-Json -Compress',
      ],
      { encoding: 'utf8', timeout: 3500, windowsHide: true },
    );
    if (!r.status && r.stdout) {
      try {
        const [arr, now] = [JSON.parse(r.stdout.trim()), Date.now()];
        procs = (Array.isArray(arr) ? arr : [arr])
          .filter((x) => isPlainObject(x) && Number.isFinite(+x.ProcessId))
          .map((x) => {
            const ts =
              typeof x.CreationDate === 'string'
                ? +(x.CreationDate.match(/\/Date\((\d+)\)\//)?.[1] || Date.parse(x.CreationDate))
                : 0;
            return {
              pid: +x.ProcessId,
              ppid: +x.ParentProcessId || 0,
              name: String(x.Name || '')
                .toLowerCase()
                .replace(/\.exe$/i, ''),
              commandLine: String(x.CommandLine || ''),
              ageMs: Number.isFinite(ts) && ts > 0 ? Math.max(0, now - ts) : 0,
            };
          });
      } catch {}
    }
  } else {
    const r = spawnSync('ps', ['-eo', 'pid=,ppid=,etimes=,comm=,args='], { encoding: 'utf8', timeout: 3000 });
    if (!r.status && r.stdout)
      for (const l of r.stdout.split(/\r?\n/)) {
        const m = l.trim().match(/^(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+([\s\S]+)$/);
        if (m)
          procs.push({
            pid: +m[1],
            ppid: +m[2],
            ageMs: +m[3] * 1000,
            name: basename(m[4]).toLowerCase(),
            commandLine: m[5],
          });
      }
  }
  const byPid = new Map(procs.map((p) => [p.pid, p]));
  const prot = new Set([process.pid, process.ppid].filter((x) => x > 0));
  for (let h = 0, c = process.ppid; h < 12 && c > 0; h++) (prot.add(c), (c = byPid.get(c)?.ppid || 0));
  const [matched, killed] = [[], []];
  for (const p of procs) {
    if (prot.has(p.pid) || !ORPHAN_WL.has(p.name) || p.ageMs < thresholdMs) continue;
    const cl = p.commandLine.toLowerCase();
    if (!cl.includes(wsNorm) && !cl.includes(wsBack)) continue;
    matched.push({ pid: p.pid, name: p.name, ageMs: p.ageMs, commandLine: scrubText(p.commandLine).slice(0, 160) });
    if (!dryRun)
      try {
        if (
          win
            ? !spawnSync('taskkill', ['/PID', String(p.pid), '/T', '/F'], {
                encoding: 'utf8',
                timeout: 3000,
                windowsHide: true,
              }).status
            : (process.kill(p.pid, 'SIGTERM'), true)
        )
          killed.push(p.pid);
      } catch {}
  }
  return { ok: true, skipped: false, dryRun: Boolean(dryRun), matched, killed };
}

export function updateSessionHealthAndMaybeWriteHandoff({
  workspaceDir = '',
  state = null,
  fp = null,
  toolName = '',
  isImageRead = false,
  transcriptPath = '',
  thresholds = {},
} = {}) {
  const [mt, mi, mb] = [
    Number.isFinite(thresholds?.maxToolCalls) ? thresholds.maxToolCalls : 25,
    Number.isFinite(thresholds?.maxImageReads) ? thresholds.maxImageReads : 4,
    Number.isFinite(thresholds?.maxTranscriptBytes) ? thresholds.maxTranscriptBytes : 409600,
  ];
  const st = isPlainObject(state) ? state : createEmptyGateState(workspaceDir);
  if (!isPlainObject(st.sessionHealth))
    st.sessionHealth = {
      toolCalls: 0,
      imageReads: 0,
      transcriptBytes: 0,
      lastHandoffAt: 0,
      handoffCount: 0,
      warnedAt: 0,
    };
  const h = st.sessionHealth;
  if (toolName) h.toolCalls = Number(h.toolCalls || 0) + 1;
  if (isImageRead) h.imageReads = Number(h.imageReads || 0) + 1;
  if (transcriptPath && existsSync(transcriptPath))
    try {
      h.transcriptBytes = statSync(transcriptPath).size;
    } catch {}
  const crit =
    h.toolCalls >= Math.ceil(mt * 1.5) ||
    h.imageReads >= Math.ceil(mi * 1.5) ||
    h.transcriptBytes >= Math.ceil(mb * 1.5);
  const warn = crit || h.toolCalls >= mt || h.imageReads >= mi || h.transcriptBytes >= mb;
  const level = crit ? 'critical' : warn ? 'warn' : 'ok';

  let handoffWritten = false;
  let handoffPath = '';
  if (warn && workspaceDir && existsSync(workspaceDir)) {
    const root = resolve(workspaceDir);
    const now = Date.now();
    handoffPath = join(root, '.audit', 'handoff-latest.md');
    const txt = `# Studio Session Handoff\n- at: ${new Date(now).toISOString()}\n- healthLevel: ${level} (tools=${h.toolCalls},img=${h.imageReads},kb=${Math.round((h.transcriptBytes || 0) / 1024)})\n- track: ${st.trackOverride || 'quick'} | head: ${fp?.head || '?'} | changed: ${(fp?.productChangedFiles || fp?.codeChangedFiles || st.mutatedFiles || []).length}\n- fail: ${isPlainObject(st.consecutiveFailures) ? Object.keys(st.consecutiveFailures).length : 0} (${scrubText(st.lastRuntimeVerifyFailure || st.lastTestFailureReason || 'none').slice(0, 120)})\n- next: /compact\n`;
    try {
      ensureDir(join(root, '.audit'));
      atomicWriteText(handoffPath, txt);
      handoffWritten = true;
      h.lastHandoffAt = h.warnedAt = now;
      h.handoffCount = Number(h.handoffCount || 0) + 1;
    } catch {}
  }
  return {
    ok: true,
    level,
    shouldCompact: warn,
    handoffWritten,
    handoffPath,
    metrics: { toolCalls: h.toolCalls, imageReads: h.imageReads, transcriptBytes: h.transcriptBytes },
  };
}

const DEFAULT_RECOVER_TIMEOUT_MS = 1800000;
const MIN_RECOVER_TIMEOUT_MS = 1000;
const MAX_RECOVER_TIMEOUT_MS = 7200000;
const RECOVER_REUSE_WINDOW_MS = 14400000;

function resolveRecoverLockPath(workspaceDir) {
  const baseDir = resolveSnapshotBaseDir();
  ensureDir(baseDir);
  return join(baseDir, `recover-${sha256Text(normalizePathKey(workspaceDir || process.cwd())).slice(0, 16)}.lock.json`);
}

function isPidAlive(pid) {
  const n = Number(pid);
  if (!Number.isInteger(n) || n <= 0) return false;
  try {
    process.kill(n, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

export function hasLiveRecoverProcess(workspaceDir) {
  if (!workspaceDir) return false;
  try {
    const p = resolveRecoverLockPath(resolve(workspaceDir));
    if (!existsSync(p)) return false;
    const doc = safeReadJson(p, null);
    if (!isPlainObject(doc)) return false;
    const startedAt = Number(doc.startedAt || 0);
    if (startedAt <= 0 || Date.now() - startedAt > MAX_RECOVER_TIMEOUT_MS) return false;
    return isPidAlive(doc.pid);
  } catch {
    return false;
  }
}

function resolveEffectiveRecoverTimeoutMs(explicitTimeoutMs) {
  const raw =
    explicitTimeoutMs !== undefined && explicitTimeoutMs !== null && explicitTimeoutMs !== ''
      ? explicitTimeoutMs
      : process.env.STUDIO_RECOVER_TIMEOUT_MS;
  if (raw === undefined || raw === null || String(raw).trim() === '')
    return { ok: true, ms: DEFAULT_RECOVER_TIMEOUT_MS };
  const n = Number(raw);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < MIN_RECOVER_TIMEOUT_MS || n > MAX_RECOVER_TIMEOUT_MS)
    return { ok: false, raw };
  return { ok: true, ms: n };
}

function isPluginCoreOnlyCircuitBreaker(cbStatus) {
  if (!cbStatus || !cbStatus.tripped) return true;
  if (cbStatus.corrupt) return false;
  const reasons = Array.isArray(cbStatus.blockingReasons) ? cbStatus.blockingReasons.filter(Boolean) : [];
  if (!reasons.length) return false;
  return reasons.every(
    (r) =>
      /SNAPSHOT_TAMPER_DETECTED/i.test(r) &&
      /<runtime-guard:plugin-core>/i.test(r) &&
      !/<runtime-guard:(?!plugin-core>)/i.test(r) &&
      !/\.audit\/|\.agents\//i.test(r),
  );
}

function collectReusableValidPlatformReceipts(root, reqPlats, excludePlats, fp, invalidatedAt = 0) {
  const reused = [];
  if (!fp?.productCodeDigest || !reqPlats.length) return reused;
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return reused;
  const now = Date.now();
  const skip = new Set(excludePlats);
  for (const plat of reqPlats) {
    if (skip.has(plat)) continue;
    const rp = join(auditDir, `runtime-verify-full-accept-${plat}.json`);
    if (!existsSync(rp)) continue;
    try {
      const lst = lstatSync(rp);
      if (lst.isSymbolicLink() || !lst.isFile()) continue;
    } catch {
      continue;
    }
    const doc = safeReadJson(rp, null);
    if (!isPlainObject(doc) || doc.ok !== true || Number(doc.schema || 0) < 5) continue;
    if (!verifyReceiptSignature(doc, root)) continue;
    if (doc.evidenceTrustScope !== 'target_process_observed') continue;
    if (doc.treeDigest !== fp.productCodeDigest) continue;
    const expectedTestDigest = fp.testDigestByPlatform?.[plat] || fp.testScriptDigest || null;
    if (expectedTestDigest && doc.testScriptDigest && doc.testScriptDigest !== expectedTestDigest) continue;
    const verifiedAtMs = Number(doc.verifiedAtMs || 0);
    if (verifiedAtMs <= 0 || now - verifiedAtMs > RECOVER_REUSE_WINDOW_MS) continue;
    if (invalidatedAt > 0 && verifiedAtMs <= invalidatedAt) continue;
    const covered = Array.isArray(doc.coveredPlatforms)
      ? doc.coveredPlatforms.map(normalizeEvidencePlatformToken).filter(Boolean)
      : [];
    if (!covered.includes(plat)) continue;
    const qaRes = auditQaReport({ projectDir: root, reportPaths: [rp] });
    if (!qaRes.ok || Number(qaRes.violationCount ?? -1) !== 0) continue;
    reused.push(plat);
  }
  return reused;
}

export function recoverCorruptStudioState({
  workspaceDir,
  confirmOwner = '',
  verifyCmd = '',
  verifyArgs = [],
  targetCmd = '',
  targetArgs = [],
  timeoutMs = null,
  platform = '',
  syncPluginUpgrade = false,
  _injectFault = '',
} = {}) {
  const fail = (code, reason = code, extra = {}) => ({ ok: false, code, reason, ...extra });
  const [root, reason, trimmed] = [
    resolve(workspaceDir || process.cwd()),
    String(confirmOwner || '').trim(),
    String(verifyCmd || '').trim(),
  ];
  if (reason.replace(/[\s\p{P}\p{S}]+/gu, '').length < 6)
    return fail('RECOVER_OWNER_CONFIRMATION_REQUIRED', '需 --confirm-owner');

  if (syncPluginUpgrade) {
    const snap = verifyProtectedSnapshot(root);
    if (snap.reason && /^SNAPSHOT_(?:CORRUPT_JSON|SIGNATURE_INVALID|MISSING_TAMPER)$/.test(snap.reason))
      return fail('RECOVER_PLUGIN_UPGRADE_SNAPSHOT_INVALID', snap.reason);
    const nonPlugin = (snap.driftedFiles || []).filter((d) => d.rel !== '<runtime-guard:plugin-core>');
    if (nonPlugin.length)
      return fail('RECOVER_PLUGIN_UPGRADE_NON_PLUGIN_DRIFT', nonPlugin.map((d) => d.rel).join(','), {
        driftedFiles: nonPlugin,
      });
    const base = verifyOfficialPluginInstallBaseline();
    if (!base.ok) return fail('RECOVER_PLUGIN_UPGRADE_NOT_OFFICIAL', base.reason, { detail: base });
    const sp = getGateStatePath(root);
    ensureDir(resolve(sp, '..'));
    const lock = lockState(sp);
    if (!lock.ok) return fail(lock.reason || 'STATE_LOCK_BUSY', 'STATE_LOCK_BUSY', { statePath: sp });
    try {
      const st = loadGateState(sp, root, { skipPending: true });
      const cb = readSignedCircuitBreaker(root, st);
      if (cb.corrupt) return fail('RECOVER_PLUGIN_UPGRADE_CB_CORRUPT', cb.corruptReason || 'CORRUPT');
      if (cb.tripped && !isPluginCoreOnlyCircuitBreaker(cb))
        return fail('RECOVER_PLUGIN_UPGRADE_NON_PLUGIN_BLOCKER', cb.blockingReasons?.join(';') || 'NON_PLUGIN_CB', {
          blockingReasons: cb.blockingReasons || [],
        });
      const syncRes = syncOfficialPluginUpgradeSnapshot(root);
      if (!syncRes.ok) return fail('RECOVER_PLUGIN_UPGRADE_SYNC_FAILED', syncRes.reason, { detail: syncRes });
      let cbCleared = false;
      if (cb.tripped && isPluginCoreOnlyCircuitBreaker(cb)) {
        clearCircuitBreaker(root);
        cbCleared = true;
      }
      const now = Date.now();
      Object.assign(st, {
        snapshotTamperDetected: null,
        snapshotTamperClearedAt: now,
        ...(cbCleared
          ? {
              circuitBreaker: createEmptyCircuitBreaker(st.circuitBreaker?.totalTrips || 0),
              stopBlockCount: 0,
              lastStopBlockFingerprint: null,
            }
          : {}),
      });
      saveGateStateLocked(sp, st, root);
      const cleanReason = scrubText(reason);
      try {
        recordGateDecisionEvent(root, {
          from: 'pstack-mode',
          to: 'studio-engine.mjs',
          agent: 'studio-engine.mjs',
          task: 'recover-state:sync-plugin-upgrade',
          badge: '🔄 插件基线同步',
          title: 'sync-plugin-upgrade',
          message: `${cleanReason} | v=${syncRes.version || '-'}`,
          decision: `sync-plugin-upgrade (${cleanReason})`,
          diff: cbCleared ? 'cleared_plugin_core_cb' : 'refreshed_plugin_core_guard',
          verificationCmd: 'studio-engine.mjs recover-state --sync-plugin-upgrade',
          result: 'PLUGIN_UPGRADE_SYNCED',
        });
      } catch {}
      return {
        ok: true,
        code: 'PLUGIN_UPGRADE_SYNCED',
        workspaceDir: root,
        confirmOwner: cleanReason,
        pluginVersion: syncRes.version,
        previousPluginCoreSha256: syncRes.previousSha256,
        currentPluginCoreSha256: syncRes.currentSha256,
        circuitBreakerCleared: cbCleared,
        recoveredAt: new Date().toISOString(),
      };
    } finally {
      lock.release();
    }
  }

  const toRes = resolveEffectiveRecoverTimeoutMs(timeoutMs);
  if (!toRes.ok) return fail('RECOVER_INVALID_TIMEOUT_MS', String(toRes.raw));
  const effTimeoutMs = toRes.ms;
  const normReqPlat = platform ? normalizeEvidencePlatformToken(platform) : '';
  if (platform && !normReqPlat) return fail('RECOVER_INVALID_PLATFORM', String(platform));

  if (!trimmed) return fail('RECOVER_VERIFY_CMD_REQUIRED', '需 --cmd');
  let [execBin, execArgs] = [trimmed, Array.isArray(verifyArgs) ? [...verifyArgs] : []];
  if (!execArgs.length && /\s/.test(trimmed) && !existsSync(trimmed)) {
    if (/[|&;><`\r\n\0]|\$\(/.test(trimmed)) return fail('RECOVER_UNSAFE_SHELL_CMD');
    const toks = tokenizeShellWords(trimmed);
    if (!toks.length) return fail('RECOVER_VERIFY_CMD_REQUIRED');
    [execBin, ...execArgs] = toks;
  }
  const [cmdBase, fullCmd] = [cmdWord(unq(execBin)), [execBin, ...execArgs].join(' ').trim()];
  if (
    /^(?:true|:|echo|printf|write-output|rem|exit)$/i.test(cmdBase) ||
    (/^(?:node|python3?|py|pwsh|powershell|bash|sh|git|npm|cargo)$/i.test(cmdBase) &&
      execArgs.some((a) =>
        /^(?:-v|--version|-h|--help|-e|--eval|-p|--print|-c|-Command)$/i.test(String(a || '').trim()),
      ))
  )
    return fail('RECOVER_WEAK_VERIFY_CMD', fullCmd);

  const profile = loadProjectProfile(root);
  const regFull = [
    ...new Set([
      ...(discoverFullAcceptSuitesByPlatform(root, profile).all || []),
      ...collectRobotConfigEntries(profile).map((e) => e.cmd),
    ]),
  ];
  const regTests = (Array.isArray(profile?.commands?.test) ? profile.commands.test : [])
    .map((c) => String(c || '').trim())
    .filter(Boolean);
  const realPlats = detectProjectRealPlatforms(root, profile);
  const reqPlatsAll = realPlats.map(normalizeEvidencePlatformToken).filter(Boolean);
  if (normReqPlat && reqPlatsAll.length && !reqPlatsAll.includes(normReqPlat))
    return fail('RECOVER_INVALID_PLATFORM', normReqPlat, { requiredPlatforms: reqPlatsAll });
  const needsFull = Boolean(regFull.length || realPlats.length);
  if (needsFull) {
    if (!regFull.length) return fail('RECOVER_MISSING_REGISTERED_FULL_ACCEPT');
    if (!commandMatchesFullAcceptSuite(fullCmd, regFull, null, root))
      return fail('RECOVER_CMD_NOT_REGISTERED_FULL_ACCEPT', fullCmd);
  } else {
    if (!regTests.length) return fail('RECOVER_MISSING_REGISTERED_VERIFY_CMD');
    if (!commandMatchesSuiteList(fullCmd, regTests, null, root))
      return fail('RECOVER_CMD_NOT_REGISTERED_TEST', fullCmd);
  }

  const [fpBefore, rPath, beforeR] = [
    captureLayeredGitFingerprint(root, profile),
    join(root, '.audit'),
    snapAuditJsons(root),
  ];
  const cbPath = join(rPath, 'gate-circuit-breaker.json');
  const [initCbExists, initCbSha] = [existsSync(cbPath), existsSync(cbPath) ? sha256File(cbPath) : null];
  const sArg = execArgs.find((a) => a && !String(a).startsWith('-'));
  const selfCand = sArg ? resFrom(root, sArg) : '';
  const wSess = createTargetWitnessSession(root, selfCand && existsSync(selfCand) ? selfCand : '');
  const startedAt = Date.now();
  const recoverLockFile = resolveRecoverLockPath(root);
  let run;
  let finishedAt;
  let witness;
  try {
    try {
      atomicWriteJson(recoverLockFile, {
        pid: process.pid,
        startedAt,
        timeoutMs: effTimeoutMs,
        cmd: fullCmd.slice(0, 160),
      });
    } catch {}
    if (String(targetCmd || '').trim()) {
      const tw = runWitnessedTargetProcess({
        workspaceDir: root,
        commandArgs: [String(targetCmd).trim(), ...(Array.isArray(targetArgs) ? targetArgs : [])],
        witnessFile: wSess.witnessPath,
        witnessNonce: wSess.nonce,
        label: 'recover-target',
        selfScriptAbs: wSess.selfScriptAbs,
      });
      if (!tw.ok) {
        inspectTargetWitnessSession(root, { witnessPath: wSess.witnessPath, nonce: wSess.nonce, startedAt });
        return fail('RECOVER_TARGET_PROCESS_FAILED', tw.error || `exit=${tw.exitCode}`, { exitCode: tw.exitCode });
      }
    }
    run = spawnCommandCrossPlatform(execBin, execArgs, { cwd: root, env: wSess.env, timeout: effTimeoutMs });
    finishedAt = Date.now();
    witness = inspectTargetWitnessSession(root, {
      witnessPath: wSess.witnessPath,
      nonce: wSess.nonce,
      startedAt,
      selfScriptAbs: wSess.selfScriptAbs,
    });
  } finally {
    try {
      if (existsSync(recoverLockFile)) unlinkSync(recoverLockFile);
    } catch {}
  }
  if (run.status !== 0 || run.error) {
    const timedOut = run.error?.code === 'ETIMEDOUT';
    return fail(
      timedOut ? 'RECOVER_VERIFY_TIMED_OUT' : 'RECOVER_VERIFY_FAILED',
      run.error?.message || `exit=${run.status}`,
      { exitCode: run.status ?? 1, timedOut, timeoutMs: effTimeoutMs },
    );
  }
  const fpAfter = captureLayeredGitFingerprint(root, profile);
  if (fpBefore?.ok === false || fpAfter?.ok === false || !fpBefore?.productCodeDigest || !fpAfter?.productCodeDigest)
    return fail('RECOVER_FINGERPRINT_UNAVAILABLE');
  if (
    fpBefore.productCodeDigest !== fpAfter.productCodeDigest ||
    fpBefore.testScriptDigest !== fpAfter.testScriptDigest
  )
    return fail('RECOVER_TOCTOU_MUTATION_DETECTED');

  let [freshR, qaRes, observedRecoverPlats, reusedPlatforms, partialMissingPlats] = [[], null, [], [], []];
  if (needsFull) {
    const expAbs = [...`${run.stdout || ''}\n${run.stderr || ''}`.matchAll(/STUDIO_QA_REPORT\s*=\s*(.+)$/gm)]
      .map((m) => unq(m[1]))
      .filter((c) => /\.json$/i.test(c))
      .map((c) => resFrom(root, c))
      .filter(existsSync);
    const expSet = new Set(expAbs.map(normalizePathKey));
    for (const [k, info] of snapAuditJsons(root, expAbs)) {
      const prev = beforeR.get(k);
      if (
        info.mtimeMs >= startedAt - 1000 &&
        (expSet.has(k) || !prev || prev.mtimeMs !== info.mtimeMs || prev.sha !== info.sha)
      )
        freshR.push(info.abs);
    }
    if (!freshR.length) return fail('RECOVER_MISSING_FRESH_QA_REPORT');
    qaRes = auditQaReport({
      projectDir: root,
      reportPaths: freshR,
      options: { runStartedAtMs: startedAt, runFinishedAtMs: finishedAt },
    });
    if (!qaRes.ok || Number(qaRes.violationCount ?? -1) !== 0)
      return fail('RECOVER_QA_AUDIT_FAILED', qaRes.code, { violations: qaRes.violations?.slice(0, 5) || [] });
    if (witness.trustScope !== 'target_process_observed')
      return fail('RECOVER_TARGET_PROCESS_NOT_OBSERVED', 'script_self_reported', {
        evidenceTrustScope: witness.trustScope,
        targetProcessWitness: witness,
      });
    const platSet = new Set();
    const addP = (v) => {
      const n = normalizeEvidencePlatformToken(v);
      if (n) platSet.add(n);
    };
    for (const rp of freshR) {
      const rdoc = safeReadJson(rp, null);
      rdoc?.coveredPlatforms?.forEach?.(addP);
      addP(rdoc?.platform);
    }
    qaRes?.surfaceSummary?.reports?.forEach?.((sr) => addP(sr?.declaredPlatform));
    observedRecoverPlats = platSet.size ? [...platSet] : ['desktop'];
    if (normReqPlat && !observedRecoverPlats.includes(normReqPlat))
      return fail('RECOVER_INCOMPLETE_PLATFORM_COVERAGE', `missing:${normReqPlat}`, {
        requiredPlatforms: [normReqPlat],
        observedPlatforms: observedRecoverPlats,
        missingPlatforms: [normReqPlat],
      });
    const curStatePreview = loadGateState(getGateStatePath(root), root, { skipPending: true });
    reusedPlatforms = collectReusableValidPlatformReceipts(
      root,
      reqPlatsAll,
      observedRecoverPlats,
      fpAfter,
      Number(curStatePreview?.invalidatedAt || 0),
    );
    const coveredUnion = [...new Set([...observedRecoverPlats, ...reusedPlatforms])];
    const missingPlats = reqPlatsAll.filter((p) => !coveredUnion.includes(p));
    if (missingPlats.length && !normReqPlat)
      return fail('RECOVER_INCOMPLETE_PLATFORM_COVERAGE', `missing:${missingPlats.join(',')}`, {
        requiredPlatforms: reqPlatsAll,
        observedPlatforms: observedRecoverPlats,
        reusedPlatforms,
        missingPlatforms: missingPlats,
      });
    partialMissingPlats = missingPlats;
  } else {
    const pr = parseTestRunnerOutput({
      cmd: execBin,
      args: execArgs,
      stdout: run.stdout || '',
      stderr: run.stderr || '',
      exitCode: 0,
    });
    if (pr.isSyntaxOnly || pr.failCount > 0 || pr.skipCount > 0 || pr.realPassedCount < 1)
      return fail('RECOVER_TEST_NOT_STRICT_PASS', 'no_real_pass', { testSummary: pr });
  }

  const reportShas = freshR.map((rp) => [rp, sha256File(rp)]);
  const shaMap = Object.fromEntries(
    reportShas
      .map(([rp, h]) => {
        const rel = normRelPosix(relative(root, rp));
        return h ? [rel && !rel.startsWith('..') ? rel : rp, h] : null;
      })
      .filter(Boolean),
  );
  const sp = getGateStatePath(root);
  ensureDir(resolve(sp, '..'));
  const lock = lockState(sp);
  if (!lock.ok) return fail(lock.reason || 'STATE_LOCK_BUSY', 'STATE_LOCK_BUSY', { statePath: sp, rolledBack: false });

  const [archived, undos] = [[], []];
  let recoveryReceiptPath = null;
  const fault = (tag, code) => {
    if (_injectFault === tag) throw Object.assign(new Error(code), { code });
  };
  const restoreFile = (p, raw) => (raw !== null ? writeFileSync(p, raw) : existsSync(p) && unlinkSync(p));
  try {
    const fpL = captureLayeredGitFingerprint(root, profile);
    if (
      fpL?.ok === false ||
      fpL.productCodeDigest !== fpAfter.productCodeDigest ||
      fpL.testScriptDigest !== fpAfter.testScriptDigest
    )
      return fail('RECOVER_CONCURRENT_DRIFT_BEFORE_COMMIT');
    if (existsSync(cbPath) !== initCbExists || (initCbExists && sha256File(cbPath) !== initCbSha))
      return fail('RECOVER_INITIAL_STATE_CHANGED');
    if (reportShas.some(([rp, h]) => !existsSync(rp) || sha256File(rp) !== h))
      return fail('RECOVER_REPORT_CHANGED_BEFORE_COMMIT');
    let stagedPath = null;
    const receiptPlatTag =
      normReqPlat || (observedRecoverPlats.length === 1 && reusedPlatforms.length > 0 ? observedRecoverPlats[0] : '');
    if (needsFull && freshR.length && qaRes?.ok) {
      ensureDir(rPath);
      recoveryReceiptPath = join(
        rPath,
        receiptPlatTag ? `runtime-verify-full-accept-${receiptPlatTag}.json` : 'runtime-verify-full-accept.json',
      );
      stagedPath = join(rPath, `.recover-staged-${process.pid}-${Date.now()}.tmp`);
      sealStagedReceiptFile(
        stagedPath,
        buildSchema5Receipt({
          root,
          platform: receiptPlatTag ? `full-accept-${receiptPlatTag}` : 'full-accept',
          coveredPlatforms: receiptPlatTag
            ? [receiptPlatTag]
            : observedRecoverPlats.length
              ? observedRecoverPlats
              : ['desktop'],
          command: fullCmd,
          startedAt,
          finishedAt,
          qaReportPaths: freshR,
          qaReportSha256s: shaMap,
          qaRes,
          fp: fpL,
          platKey: receiptPlatTag || undefined,
          witness,
        }),
        root,
      );
      undos.push(() => existsSync(stagedPath) && unlinkSync(stagedPath));
    }
    if (normReqPlat && partialMissingPlats.length > 0) {
      const prevR = existsSync(recoveryReceiptPath) ? readFileSync(recoveryReceiptPath) : null;
      renameSync(stagedPath, recoveryReceiptPath);
      undos.push(() => restoreFile(recoveryReceiptPath, prevR));
      const patchRels = [
        normRelPosix(relative(root, recoveryReceiptPath)),
        ...freshR.map((rp) => normRelPosix(relative(root, rp))),
      ].filter((r) => r && !r.startsWith('..'));
      try {
        patchTrustedProtectedSnapshot(root, patchRels);
      } catch {}
      return {
        ok: false,
        code: 'RECOVER_PARTIAL_PLATFORM_SAVED',
        partialSaved: true,
        savedPlatform: normReqPlat,
        recoveryReceiptPath,
        requiredPlatforms: reqPlatsAll,
        observedPlatforms: observedRecoverPlats,
        reusedPlatforms,
        coveredPlatforms: [...new Set([...observedRecoverPlats, ...reusedPlatforms])],
        missingPlatforms: partialMissingPlats,
        timeoutMs: effTimeoutMs,
      };
    }
    const toArch = existsSync(rPath)
      ? [
          ...(existsSync(cbPath) ? [cbPath] : []),
          ...readdirSync(rPath)
            .filter((n) => /^runtime-verify-.+\.json$/i.test(n))
            .map((n) => join(rPath, n))
            .filter((p) => {
              const d = safeReadJson(p, null);
              return !d || !verifyReceiptSignature(d, root);
            }),
        ]
      : [];
    if (toArch.length) {
      const archDir = join(rPath, 'archive', `corrupt-${Date.now()}`);
      ensureDir(archDir);
      undos.push(
        () => existsSync(archDir) && !readdirSync(archDir).length && rmSync(archDir, { recursive: true, force: true }),
      );
      fault('archive', 'RECOVER_ARCHIVE_FAILED');
      for (const src of toArch) {
        const [raw, dst] = [readFileSync(src), join(archDir, basename(src))];
        renameSync(src, dst);
        archived.push(basename(src));
        undos.push(() => (existsSync(dst) ? renameSync(dst, src) : writeFileSync(src, raw)));
      }
    }
    const prevSp = existsSync(sp) ? readFileSync(sp) : null;
    const st = loadGateState(sp, root, { skipPending: true });
    const now = Date.now();
    Object.assign(st, {
      circuitBreaker: createEmptyCircuitBreaker(st.circuitBreaker?.totalTrips || 0),
      stopBlockCount: 0,
      lastStopBlockFingerprint: null,
      snapshotTamperDetected: null,
      stateTamperDetected: null,
      snapshotTamperClearedAt: now,
      lastGreenClearedAt: now,
    });
    fault('state_write', 'RECOVER_STATE_WRITE_FAILED');
    saveGateStateLocked(sp, st, root);
    undos.push(() => restoreFile(sp, prevSp));
    if (stagedPath && recoveryReceiptPath) {
      const prevR = existsSync(recoveryReceiptPath) ? readFileSync(recoveryReceiptPath) : null;
      fault('receipt_commit', 'RECOVER_RECEIPT_COMMIT_FAILED');
      renameSync(stagedPath, recoveryReceiptPath);
      undos.push(() => restoreFile(recoveryReceiptPath, prevR));
    }
    fault('snapshot', 'RECOVER_SNAPSHOT_FAILED');
    recordTrustedProtectedSnapshot(root);
  } catch (err) {
    for (let i = undos.length - 1; i >= 0; i--)
      try {
        undos[i]();
      } catch {}
    return fail(err?.code || 'RECOVER_COMMIT_FAILED', String(err?.message || err), { statePath: sp, rolledBack: true });
  } finally {
    lock.release();
  }
  const cleanReason = scrubText(reason);
  try {
    recordGateDecisionEvent(root, {
      from: 'pstack-mode',
      to: 'studio-engine.mjs',
      agent: 'studio-engine.mjs',
      task: 'recover-state',
      badge: '🛠️ 状态恢复',
      title: 'recover-state',
      message: `${cleanReason} | ${archived.join(',') || '-'}`,
      decision: `recover-state (${cleanReason})`,
      diff: archived.join(', ') || '-',
      verificationCmd: fullCmd,
      result: 'RECOVERED',
    });
  } catch {}
  return {
    ok: true,
    code: 'STATE_RECOVERED',
    workspaceDir: root,
    confirmOwner: cleanReason,
    archived,
    evidenceTrustScope: needsFull ? witness.trustScope : 'engine_test_runner_observed',
    ...(needsFull && { targetProcessWitness: witness }),
    ...(recoveryReceiptPath && { recoveryReceiptPath }),
    ...(reusedPlatforms.length > 0 && { reusedPlatforms }),
    timeoutMs: effTimeoutMs,
    recoveredAt: new Date().toISOString(),
  };
}

export { sha256File } from './fs-safety.mjs';
export { clearCircuitBreaker, tripSignedCircuitBreaker } from './receipt.mjs';
