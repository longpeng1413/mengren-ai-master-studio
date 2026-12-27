import { spawnSync } from 'node:child_process';
import {
  closeSync,
  existsSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { basename, extname, join, resolve } from 'node:path';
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
  sha256Text,
} from './fs-safety.mjs';
import { CANONICAL_SUBAGENT_ROLES, recordGateDecisionEvent } from './collab-ledger.mjs';
import { extractEarlyStopIdentity, spawnCommandCrossPlatform, tokenizeShellWords } from './shell-parse.mjs';
import { isBuildGeneratedPath } from './fingerprint.mjs';
import { detectProjectRealPlatforms, detectRealPlatformFromPath } from './surface.mjs';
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
} from './audit-snapshot.mjs';
import {
  checkRecentEvidenceFailure,
  clearCircuitBreaker,
  collectLatestPassAtByPlatform,
  deriveCircuitBreakerReasonKinds,
  inspectValidRuntimeProofOnDisk,
  normalizeEvidencePlatformToken,
  readSignedCircuitBreaker,
  tripSignedCircuitBreaker,
  verifyReceiptSignature,
  writeSignedGovernanceStateFile,
} from './receipt.mjs';

const QUICK_PRIO = ['desktop', 'web', 'server', 'android'];
export const SUBAGENT_CAPABLE_HOSTS = new Set(['antigravity', 'claude']);
export const TRUSTED_INSPECTORS = new Set(['pstack-mode', 'pstack-qa-monkey', 'subagent', '']);
export const GATE9_TIERS = new Set([
  'L2_QUICK_SINGLE_PLATFORM',
  'L2_SUBSTANTIVE_SINGLE',
  'L3_MULTI_FILE',
  'L4_CROSS_MODULE',
]);
const DOC_EXTS = new Set(['.md', '.txt', '.rst', '.adoc', '.log']);
const CODE_EXT_RE =
  /\.(?:[cm]?[jt]sx?|rs|py|go|java|kt|kts|dart|swift|c|cc|cpp|h|hpp|cs|vue|svelte|html?|css|scss|less|sql|sh|ps1|bat|cmd|toml|yaml|yml|json|gradle|xml)$/i;
const CORE_GOV_RE =
  /(?:studio-(?:engine|delivery-gate-hook|session-start-hook|pre-tool-guard|universal-guard)\.mjs|hooks(?:\.fragment)?\.json|(?:^|[\\/])core[\\/][^\\/]+\.mjs|(?:^|[\\/])schema[./_-])/i;
const SHARED_FE_RE = /^(?:app\/src|src|frontend|client|ui|components|pages|views|web\/src)\//i;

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
      lastCandidateBuildAt: 0,
      lastCandidateBuildAtByPlatform: {},
      lastUnscopedCandidateBuildAt: 0,
      lastBuildAt: 0,
      lastPreprodDeployAt: 0,
      lastPreprodDeployAtByPlatform: {},
      lastFormalReleaseAt: 0,
      formalReleaseTreeDigest: null,
      builtPlatforms: [],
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
    lastGreenClearedAt: 0,
    desktopBaselineSchema: 0,
    desktopBaselineCapturedAt: 0,
    desktopBaselineExecutables: null,
    sessionDesktopWrites: {},
    deliveredByConvId: null,
    pendingDesktopPreSnapshot: null,
    sessionActivityByConvId: {},
    invalidatedByConvId: null,
    snapshotTamperDetected: null,
    snapshotTamperClearedAt: 0,
    stateTamperDetected: null,
  });
}

function lockState(statePath) {
  const lp = `${statePath}.lock`;
  for (let i = 0; i < 12; i++) {
    try {
      const fd = openSync(lp, 'wx');
      writeSync(fd, `${process.pid}:${Date.now()}\n`);
      closeSync(fd);
      return () => {
        try {
          unlinkSync(lp);
        } catch {}
      };
    } catch (err) {
      if (err?.code !== 'EEXIST') break;
      try {
        if (Date.now() - statSync(lp).mtimeMs > 3000) {
          unlinkSync(lp);
          continue;
        }
      } catch {}
      try {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
      } catch {}
    }
  }
  return () => {};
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

export function loadGateState(workspaceDirOrPath, maybeWorkspaceDir = null) {
  const { statePath, workspaceDir } = resolveStateArg(workspaceDirOrPath, maybeWorkspaceDir);
  const base = createEmptyGateState(workspaceDir);
  if (!existsSync(statePath)) return base;
  const parsed = safeReadJson(statePath, null);
  if (!isPlainObject(parsed)) {
    base.stateTamperDetected = { at: Date.now(), reason: 'STATE_FILE_CORRUPT_JSON', statePath };
    return base;
  }
  const sigRoot = workspaceDir || (typeof parsed.workspaceDir === 'string' ? parsed.workspaceDir : '');
  const m = { ...base, ...parsed, schema: 4 };
  if (!verifyReceiptSignature(parsed, sigRoot)) m.stateTamperDetected = mkTamper(parsed, statePath);
  for (const k of [
    'sessionDesktopWrites',
    'sessionActivityByConvId',
    'dispatchedRoles',
    'consecutiveFailures',
    'runtimeVerifyPlatforms',
  ]) {
    m[k] = isPlainObject(parsed[k]) ? { ...parsed[k] } : {};
  }
  for (const k of [
    'mutatedFiles',
    'changedProductPlatforms',
    'changedTestPlatforms',
    'builtPlatforms',
    'deliveredTargets',
    'knownSubagentConversationIds',
    'writerConversationIds',
  ]) {
    m[k] = Array.isArray(parsed[k]) ? [...parsed[k]] : [];
  }
  for (const k of ['deliveredByConvId', 'invalidatedByConvId', 'baselineHead', 'lastSessionConversationId']) {
    m[k] = typeof parsed[k] === 'string' && parsed[k].trim() ? parsed[k].trim() : null;
  }
  m.pendingDesktopPreSnapshot = isPlainObject(parsed.pendingDesktopPreSnapshot)
    ? parsed.pendingDesktopPreSnapshot
    : null;
  m.subagents = mkSubs();
  for (const role of CANONICAL_SUBAGENT_ROLES) {
    const rs = parsed.subagents?.[role];
    if (isPlainObject(rs)) {
      m.subagents[role] = {
        ...mkSub(),
        ...rs,
        mutatedFilesAtAudit: Array.isArray(rs.mutatedFilesAtAudit) ? [...rs.mutatedFilesAtAudit] : [],
      };
    }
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
  for (const k of [
    'unresolvedBlockers',
    'requiredPlatforms',
    'failedPlatforms',
    'passedPlatforms',
    'pendingPlatforms',
    'blockingReasons',
    'reasonKinds',
    'missingRoles',
  ]) {
    m.circuitBreaker[k] = Array.isArray(rawCb[k]) ? [...rawCb[k]] : [];
  }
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
  m.lastRunVerifiedEvent =
    isPlainObject(parsed.lastRunVerifiedEvent) && typeof parsed.lastRunVerifiedEvent.sig === 'string'
      ? {
          sig: parsed.lastRunVerifiedEvent.sig,
          finishedAt: Number(parsed.lastRunVerifiedEvent.finishedAt || 0),
          ok: Boolean(parsed.lastRunVerifiedEvent.ok),
        }
      : null;
  const now = Date.now();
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
    else
      Object.assign(m, {
        builtPlatforms: [],
        lastCandidateBuildAt: 0,
        lastCandidateBuildAtByPlatform: {},
        lastUnscopedCandidateBuildAt: 0,
        lastBuildAt: 0,
      });
  }
  m.lastCandidateBuildAt = m.lastCandidateBuildAt || m.lastBuildAt || 0;
  m.lastBuildAt = m.lastCandidateBuildAt;
  if (!m.firstCodeMutatedAt && m.codeMutatedAt > 0) m.firstCodeMutatedAt = m.codeMutatedAt;
  if (!m.cycleStartAt) {
    const cs = [m.intakeAt, m.firstCodeMutatedAt, m.lastCandidateBuildAt].filter((t) => t > 0);
    if (cs.length) m.cycleStartAt = Math.min(...cs);
  }
  return m;
}

export function saveGateState(workspaceDirOrPath, state) {
  const { statePath, workspaceDir } = resolveStateArg(workspaceDirOrPath, state?.workspaceDir);
  ensureDir(resolve(statePath, '..'));
  const unlock = lockState(statePath);
  try {
    const disk = existsSync(statePath) ? safeReadJson(statePath, null) : null;
    const sigRoot = workspaceDir || state?.workspaceDir || '';
    if (isPlainObject(disk) && !(Number(state.lastGreenClearedAt || 0) > Number(disk.lastGreenClearedAt || 0))) {
      if (!verifyReceiptSignature(disk, sigRoot) && !state.stateTamperDetected)
        state.stateTamperDetected = mkTamper(disk, statePath);
      if (isPlainObject(disk.sessionDesktopWrites)) {
        const md = { ...disk.sessionDesktopWrites };
        for (const [cid, e] of Object.entries(
          isPlainObject(state.sessionDesktopWrites) ? state.sessionDesktopWrites : {},
        )) {
          md[cid] = { ...(isPlainObject(md[cid]) ? md[cid] : {}), ...(isPlainObject(e) ? e : {}) };
        }
        state.sessionDesktopWrites = md;
      }
      if (isPlainObject(disk.sessionActivityByConvId)) {
        const ma = { ...disk.sessionActivityByConvId };
        for (const [cid, a] of Object.entries(
          isPlainObject(state.sessionActivityByConvId) ? state.sessionActivityByConvId : {},
        )) {
          const p = isPlainObject(ma[cid]) ? ma[cid] : {};
          ma[cid] = {
            writeToolCount: Math.max(Number(p.writeToolCount || 0), Number(a?.writeToolCount || 0)),
            execWriteCmdCount: Math.max(Number(p.execWriteCmdCount || 0), Number(a?.execWriteCmdCount || 0)),
            mutatedFiles: [
              ...new Set([
                ...(Array.isArray(p.mutatedFiles) ? p.mutatedFiles : []),
                ...(Array.isArray(a?.mutatedFiles) ? a.mutatedFiles : []),
              ]),
            ].slice(-80),
            lastWriteAt: Math.max(Number(p.lastWriteAt || 0), Number(a?.lastWriteAt || 0)),
          };
        }
        state.sessionActivityByConvId = ma;
      }
      for (const k of [
        'codeMutatedAt',
        'invalidatedAt',
        'lastCandidateBuildAt',
        'lastPreprodDeployAt',
        'deliveredToDesktopAt',
        'lastLiveInstallAt',
      ]) {
        if (Number(disk[k] || 0) > Number(state[k] || 0)) state[k] = disk[k];
      }
      for (const [fk, rk, pk] of [
        ['lastRuntimeVerifyFailed', 'lastRuntimeVerifyFailure', 'runtimeVerifyPassedAt'],
        ['lastTestFailed', 'lastTestFailureReason', 'anyTestPassedAt'],
      ]) {
        const cp = Number(state[pk] || 0);
        if (disk[fk] === true && !state[fk] && cp <= Number(disk.updatedAt || 0) && cp <= Number(disk[pk] || 0)) {
          state[fk] = true;
          if (!state[rk] && disk[rk]) state[rk] = disk[rk];
        }
      }
      if (isPlainObject(disk.visualInspections))
        state.visualInspections = {
          ...disk.visualInspections,
          ...(isPlainObject(state.visualInspections) ? state.visualInspections : {}),
        };
      if (disk.mutatedFiles?.length)
        state.mutatedFiles = [
          ...new Set([...disk.mutatedFiles, ...(Array.isArray(state.mutatedFiles) ? state.mutatedFiles : [])]),
        ].slice(-80);
      state.snapshotTamperClearedAt = Math.max(
        Number(disk.snapshotTamperClearedAt || 0),
        Number(state.snapshotTamperClearedAt || 0),
      );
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
    state.schema = 4;
    state.lastBuildAt = state.lastCandidateBuildAt || 0;
    state.updatedAt = Date.now();
    writeSignedGovernanceStateFile(statePath, state, sigRoot);
    return statePath;
  } finally {
    unlock();
  }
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

export function clearCommandFailureOnSuccess(state, cmdStr = '', opts = {}) {
  if (!isPlainObject(state?.consecutiveFailures)) return { cleared: false, previousRecord: null };
  const ident = extractEarlyStopIdentity(
    cmdStr,
    opts?.profile || null,
    opts?.workspaceDir || state.workspaceDir || '',
    { platformHint: opts?.platformHint || '', scopeHint: opts?.scopeHint || '' },
  );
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
  const ident = extractEarlyStopIdentity(
    cmdStr,
    opts?.profile || null,
    opts?.workspaceDir || state.workspaceDir || '',
    { platformHint: opts?.platformHint || '', scopeHint: opts?.scopeHint || '' },
  );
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
  if (
    isDesktopDeliveryCommand(cmd) ||
    isLiveInstallOrDeployCommand(cmd, workspaceDir).hit ||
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
  if (!requiredRoles.length)
    return {
      ok: true,
      enforced,
      host: normHost,
      ...tier,
      requiredRoles,
      missingRoles: [],
      staleRoles: [],
      blockers: [],
      advisoryBlockers: [],
    };
  const reqFresh = getRequiredFreshSince(state);
  const inv = state?.invalidatedAt || 0;
  const [missingRoles, staleRoles, advisoryBlockers] = [[], [], []];
  for (const role of requiredRoles) {
    const e = state?.subagents?.[role] || mkSub();
    const lastOk = Math.max(Number(e.lastOkAt || 0), Number(state?.dispatchedRoles?.[role] || 0));
    if (lastOk <= 0 || Number(e.lastErrorAt || 0) > lastOk) {
      missingRoles.push(role);
      advisoryBlockers.push(
        `【缺门禁 7 (${tier.tier})】未通过 \`${role}\` (${tier.substantiveFiles.length}文件/${tier.changedLines}行)`,
      );
    } else if (role === 'pstack-architect' && lastOk < Math.max(1, state?.cycleStartAt || 0) - 1500) {
      staleRoles.push(role);
      advisoryBlockers.push(`【缺门禁 7 (${tier.tier})】\`pstack-architect\` 过期`);
    } else if (role === 'pstack-comment-sicko') {
      const aud = new Set(Array.isArray(e.mutatedFilesAtAudit) ? e.mutatedFilesAtAudit : []);
      const un = tier.substantiveFiles.filter((f) => !aud.has(f));
      if (lastOk < Math.max(1, state?.firstCodeMutatedAt || 0) - 1500 || un.length) {
        staleRoles.push(role);
        advisoryBlockers.push(
          `【缺门禁 7 (${tier.tier})】需重派 \`pstack-comment-sicko\`${un.length ? ` (${un.slice(0, 5).join(',')})` : ''}`,
        );
      }
    } else if (
      role === 'pstack-qa-monkey' &&
      ((inv > 0 && lastOk <= inv) || (reqFresh > 0 && lastOk < reqFresh - 1500))
    ) {
      staleRoles.push(role);
      advisoryBlockers.push(`【缺门禁 7 (${tier.tier})】需重派 \`pstack-qa-monkey\``);
    }
  }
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
  if (
    !SUBAGENT_CAPABLE_HOSTS.has(String(host || 'antigravity').toLowerCase()) ||
    !GATE9_TIERS.has(tier) ||
    String(profile?.visualInspectionPolicy || '').toLowerCase() === 'advisory'
  ) {
    return { required: false, ok: true, missingSamples: [], blockers: [] };
  }
  const seen = new Set();
  const guiProofs = [];
  for (const p of Array.isArray(proofs) ? proofs : []) {
    if (
      !p?.ok ||
      p.source !== 'signed_receipt' ||
      p.doc?.visualEvidence?.required !== true ||
      !p.doc?.visualEvidence?.images?.length
    )
      continue;
    const k = normalizePathKey(p.path || `${p.doc?.platform}:${p.doc?.verifiedAtMs}`);
    if (!seen.has(k)) {
      seen.add(k);
      guiProofs.push(p);
    }
  }
  if (!guiProofs.length) return { required: false, ok: true, missingSamples: [], blockers: [] };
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
  const wsAbs = resolve(workspaceDir);
  const wsNorm = wsAbs.replace(/\\/g, '/').toLowerCase();
  const wsBack = wsAbs.replace(/\//g, '\\').toLowerCase();

  let procs = [];
  if (process.platform === 'win32') {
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
    if (r.status === 0 && r.stdout) {
      try {
        const parsed = JSON.parse(r.stdout.trim());
        const now = Date.now();
        procs = (Array.isArray(parsed) ? parsed : [parsed])
          .filter((x) => isPlainObject(x) && Number.isFinite(Number(x.ProcessId)))
          .map((x) => {
            const ts =
              typeof x.CreationDate === 'string'
                ? Number(x.CreationDate.match(/\/Date\((\d+)\)\//)?.[1] || Date.parse(x.CreationDate))
                : 0;
            return {
              pid: Number(x.ProcessId),
              ppid: Number(x.ParentProcessId || 0),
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
    if (r.status === 0 && r.stdout) {
      for (const l of r.stdout.split(/\r?\n/)) {
        const m = l.trim().match(/^(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+([\s\S]+)$/);
        if (m)
          procs.push({
            pid: Number(m[1]),
            ppid: Number(m[2]),
            ageMs: Number(m[3]) * 1000,
            name: basename(m[4]).toLowerCase(),
            commandLine: m[5],
          });
      }
    }
  }

  const byPid = new Map(procs.map((p) => [p.pid, p]));
  const prot = new Set([process.pid, process.ppid].filter((x) => x > 0));
  for (let hop = 0, cur = process.ppid; hop < 12 && cur > 0; hop++) {
    prot.add(cur);
    cur = byPid.get(cur)?.ppid || 0;
  }
  const [matched, killed] = [[], []];
  for (const p of procs) {
    if (prot.has(p.pid) || !ORPHAN_WL.has(p.name) || p.ageMs < thresholdMs) continue;
    const cl = p.commandLine.toLowerCase();
    if (!cl.includes(wsNorm) && !cl.includes(wsBack)) continue;
    matched.push({ pid: p.pid, name: p.name, ageMs: p.ageMs, commandLine: scrubText(p.commandLine).slice(0, 160) });
    if (!dryRun) {
      try {
        if (
          process.platform === 'win32'
            ? spawnSync('taskkill', ['/PID', String(p.pid), '/T', '/F'], {
                encoding: 'utf8',
                timeout: 3000,
                windowsHide: true,
              }).status === 0
            : (process.kill(p.pid, 'SIGTERM'), true)
        ) {
          killed.push(p.pid);
        }
      } catch {}
    }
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
    const txt =
      [
        '# Studio Session Handoff',
        `- updatedAt: ${new Date(now).toISOString()}`,
        `- healthLevel: ${level} (tools=${h.toolCalls}, images=${h.imageReads}, transcriptKB=${Math.round((h.transcriptBytes || 0) / 1024)})`,
        `- track: ${st.trackOverride || 'quick'} | gitHead: ${fp?.head || 'unknown'}`,
        `- changedFiles: ${(fp?.productChangedFiles || fp?.codeChangedFiles || st.mutatedFiles || []).length} | built: ${(st.builtPlatforms || []).join(',') || 'none'}`,
        `- consecutiveFailures: ${isPlainObject(st.consecutiveFailures) ? Object.keys(st.consecutiveFailures).length : 0} | lastFailure: ${scrubText(st.lastRuntimeVerifyFailure || st.lastTestFailureReason || 'none').slice(0, 120)}`,
        '- nextAction: /compact 或新窗口续跑',
      ].join('\n') + '\n';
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

export function recoverCorruptStudioState({ workspaceDir, confirmOwner = '', verifyCmd = '', verifyArgs = [] } = {}) {
  const root = resolve(workspaceDir || process.cwd());
  const fail = (code, reason, extra = {}) => ({ ok: false, code, reason, ...extra });
  const reason = String(confirmOwner || '').trim();
  if (reason.replace(/[\s\p{P}\p{S}]+/gu, '').length < 6)
    return fail('RECOVER_OWNER_CONFIRMATION_REQUIRED', '需 --confirm-owner');

  const trimmed = String(verifyCmd || '').trim();
  if (!trimmed) return fail('RECOVER_VERIFY_CMD_REQUIRED', '需 --cmd');
  let execBin = trimmed;
  let execArgs = Array.isArray(verifyArgs) ? [...verifyArgs] : [];
  if (!execArgs.length && /\s/.test(trimmed) && !existsSync(trimmed)) {
    if (/[|&;><`\r\n\0]|\$\(/.test(trimmed)) return fail('RECOVER_UNSAFE_SHELL_CMD', '禁 Shell 元字符');
    const toks = tokenizeShellWords(trimmed);
    if (!toks.length) return fail('RECOVER_VERIFY_CMD_REQUIRED', '需 --cmd');
    [execBin, ...execArgs] = toks;
  }
  const cmdBase = basename(execBin.replace(/^["']|["']$/g, '')).replace(/\.(?:exe|cmd|bat)$/i, '');
  const fullCmd = [execBin, ...execArgs].join(' ').trim();
  if (
    /^(?:true|:|echo|printf|write-output|rem|exit)$/i.test(cmdBase) ||
    (/^(?:node|python3?|py|pwsh|powershell|bash|sh|git|npm|cargo)$/i.test(cmdBase) &&
      execArgs.some((a) =>
        /^(?:-v|--version|-h|--help|-e|--eval|-p|--print|-c|-Command)$/i.test(String(a || '').trim()),
      ))
  ) {
    return fail('RECOVER_WEAK_VERIFY_CMD', `禁空壳命令: ${fullCmd}`);
  }

  const profile = loadProjectProfile(root);
  const regFull = [
    ...new Set([
      ...(discoverFullAcceptSuitesByPlatform(root, profile).all || []),
      ...collectRobotConfigEntries(profile).map((e) => e.cmd),
    ]),
  ];
  const regTests = Array.isArray(profile?.commands?.test)
    ? profile.commands.test.map((c) => String(c || '').trim()).filter(Boolean)
    : [];
  if (regFull.length || detectProjectRealPlatforms(root, profile).length) {
    if (!regFull.length) return fail('RECOVER_MISSING_REGISTERED_FULL_ACCEPT', '未登记全功能验收');
    if (!commandMatchesFullAcceptSuite(fullCmd, regFull, null, root))
      return fail('RECOVER_CMD_NOT_REGISTERED_FULL_ACCEPT', `不匹配: ${fullCmd}`);
  } else {
    if (!regTests.length) return fail('RECOVER_MISSING_REGISTERED_VERIFY_CMD', '未登记测试命令');
    if (!commandMatchesSuiteList(fullCmd, regTests, null, root))
      return fail('RECOVER_CMD_NOT_REGISTERED_TEST', `不匹配: ${fullCmd}`);
  }

  const run = spawnCommandCrossPlatform(execBin, execArgs, {
    cwd: root,
    encoding: 'utf8',
    windowsHide: true,
    maxBuffer: 64 * 1024 * 1024,
    timeout: 300_000,
  });
  if (run.status !== 0 || run.error)
    return fail('RECOVER_VERIFY_FAILED', run.error?.message || `exit=${run.status}`, { exitCode: run.status ?? 1 });

  const auditDir = join(root, '.audit');
  const archived = [];
  if (existsSync(auditDir)) {
    const archDir = join(auditDir, 'archive', `corrupt-${Date.now()}`);
    const move = (p) => {
      try {
        ensureDir(archDir);
        renameSync(p, join(archDir, basename(p)));
        archived.push(basename(p));
      } catch {
        try {
          unlinkSync(p);
          archived.push(`${basename(p)}(removed)`);
        } catch {}
      }
    };
    if (existsSync(join(auditDir, 'gate-circuit-breaker.json'))) move(join(auditDir, 'gate-circuit-breaker.json'));
    try {
      for (const n of readdirSync(auditDir)) {
        if (!/^runtime-verify-.+\.json$/i.test(n)) continue;
        const full = join(auditDir, n);
        const doc = safeReadJson(full, null);
        if (!doc || !verifyReceiptSignature(doc, root)) move(full);
      }
    } catch {}
  }

  const sp = getGateStatePath(root);
  const st = loadGateState(sp, root);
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
  saveGateState(sp, st);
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
  try {
    recordTrustedProtectedSnapshot(root);
  } catch {}
  return {
    ok: true,
    code: 'STATE_RECOVERED',
    workspaceDir: root,
    confirmOwner: cleanReason,
    archived,
    recoveredAt: new Date().toISOString(),
  };
}
