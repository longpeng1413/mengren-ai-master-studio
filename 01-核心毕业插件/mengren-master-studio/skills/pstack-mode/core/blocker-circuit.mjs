import { spawnSync } from 'node:child_process';
import {
  existsSync,
  lstatSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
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
  detectPlatformFromText,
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
  verifyReceiptSignature,
  writeSignedCircuitBreaker,
} from './receipt.mjs';

const MAX_VISUAL_INSPECTIONS = 64;
const MAX_SUBAGENT_CONV_MAP = 80;
const MAX_TRACKED_TASK_IDS = 40;
const TASK_ID_TTL_MS = 24 * 60 * 60 * 1000;
const STALE_RESIDUAL_MS = 4 * 60 * 60 * 1000;
const QUICK_PLATFORM_PRIORITY = ['desktop', 'web', 'server', 'android'];
export const SUBAGENT_CAPABLE_HOSTS = new Set(['antigravity', 'claude']);
export const TRUSTED_INSPECTORS = new Set(['pstack-mode', 'pstack-qa-monkey', 'subagent', '']);
export const GATE9_TIERS = new Set([
  'L2_QUICK_SINGLE_PLATFORM',
  'L2_SUBSTANTIVE_SINGLE',
  'L3_MULTI_FILE',
  'L4_CROSS_MODULE',
]);
const NON_CODE_DOC_EXTS = new Set(['.md', '.txt', '.rst', '.adoc', '.log']);
const CODE_EXT_RE =
  /\.(?:[cm]?[jt]sx?|rs|py|go|java|kt|kts|dart|swift|c|cc|cpp|h|hpp|cs|vue|svelte|html?|css|scss|less|sql|sh|ps1|bat|cmd|toml|yaml|yml|json|gradle|xml)$/i;
const CORE_GOVERNANCE_PATH_RE =
  /(?:studio-engine\.mjs|studio-delivery-gate-hook\.mjs|studio-session-start-hook\.mjs|studio-pre-tool-guard\.mjs|studio-universal-guard\.mjs|hooks\.fragment\.json|hooks\.json|(?:^|[\\/])core[\\/][^\\/]+\.mjs|(?:^|[\\/])schema[./_-])/i;
const SHARED_FRONTEND_PATH_RE = /^(?:app\/src|src|frontend|client|ui|components|pages|views|web\/src)\//i;

export const ALLOWED_BLOCKER_CATEGORIES = new Set([
  'ENV_FAILURE',
  'MISSING_AUTH_OR_CREDENTIAL',
  'HUMAN_DECISION_REQUIRED',
  'CONSECUTIVE_FAILURE_ESCALATION',
]);

const PREMATURE_CLAIM_RE =
  /(?:已完成全部|全部完成|已完成修复|已修好|已上线|全部通过|交付完毕|正式交付|已放到桌面|测试版已就绪|可以直接体验|可以放心使用|验收全部通过)/i;
const EXPLICIT_BLOCKER_SIGNAL_RE =
  /(?:\[STUDIO_BLOCKER\]|阻塞类别|合法阻塞|遇到阻塞|无法继续|需要老板拍板|ENV_FAILURE|MISSING_AUTH_OR_CREDENTIAL|HUMAN_DECISION_REQUIRED|CONSECUTIVE_FAILURE_ESCALATION)/i;
const REAL_ERROR_EVIDENCE_RE =
  /(?:exitCode|exit\s*code|status[=:\s]+[1-9]|ERR_[A-Z0-9_]+|ENOENT|EACCES|EPERM|ECONNREFUSED|ETIMEDOUT|Error:|Exception|FAIL|FAILED|stderr|traceback|panic|adb|no devices|unauthorized|401|403|500|at\s+\S+:\d+|\b[A-Z]{2,}_[A-Z0-9_]{3,}\b)/i;
const PLACEHOLDER_EVIDENCE_RE =
  /^(?:none|null|n\/a|na|todo|tbd|unknown|error|failed|阻塞|报错|环境问题|暂无|无|test)+$/i;
const RELEASE_INTENT_RE =
  /(?:正式发版|全端发版|全端发布|发正式版|发布\s*release|全量回归|git\s+push|release\s+track|双端正式)/i;
const ORPHAN_PROCESS_WHITELIST = new Set([
  'node',
  'pwsh',
  'powershell',
  'playwright',
  'chrome',
  'chromium',
  'msedge',
  'python',
  'python3',
  'cargo',
  'rustc',
  'adb',
  'java',
]);

export function pruneTaskIdMap(raw, now = Date.now()) {
  if (!isPlainObject(raw)) return {};
  const valid = Object.entries(raw)
    .filter(([k, v]) => {
      if (!k || !isPlainObject(v)) return false;
      const ts = Number(v.startedAt || 0);
      return ts > 0 && now - ts <= TASK_ID_TTL_MS;
    })
    .sort((a, b) => Number(a[1].startedAt || 0) - Number(b[1].startedAt || 0))
    .slice(-MAX_TRACKED_TASK_IDS);
  return Object.fromEntries(valid);
}

function isScratchOrAuditPath(relOrAbs) {
  const norm = String(relOrAbs || '')
    .replace(/\\/g, '/')
    .toLowerCase();
  if (!norm) return true;
  if (norm === '.audit' || norm.startsWith('.audit/') || norm.includes('/.audit/')) return true;
  if (norm.includes('/.gemini/antigravity/brain/') || norm.includes('/scratch/')) return true;
  if (norm.startsWith('../') || norm.startsWith('..')) return true;
  return false;
}

function isSubstantiveCodePath(relPath) {
  if (isScratchOrAuditPath(relPath) || isBuildGeneratedPath(relPath)) return false;
  const ext = extname(relPath).toLowerCase();
  if (NON_CODE_DOC_EXTS.has(ext)) return false;
  return CODE_EXT_RE.test(relPath) || !ext;
}

function extractModuleKey(relPath) {
  const segs = String(relPath || '')
    .replace(/\\/g, '/')
    .split('/')
    .filter(Boolean);
  if (segs.length <= 1) return '(root)';
  if ((segs[0] === 'app' || segs[0] === 'packages') && segs.length >= 3) {
    return `${segs[0]}/${segs[1]}`;
  }
  return segs[0];
}

function createEmptySubagentEntry() {
  return { lastOkAt: 0, count: 0, mutatedFilesAtAudit: [], lastTreeDigest: null, lastErrorAt: 0 };
}

function createEmptySubagents() {
  return {
    'pstack-architect': createEmptySubagentEntry(),
    'pstack-builder': createEmptySubagentEntry(),
    'pstack-comment-sicko': createEmptySubagentEntry(),
    'pstack-qa-monkey': createEmptySubagentEntry(),
  };
}

export function getGateStatePath(workspaceDir) {
  const baseDir = resolveSnapshotBaseDir();
  ensureDir(baseDir);
  const wsHash = sha256Text(normalizePathKey(workspaceDir || process.cwd())).slice(0, 16);
  return join(baseDir, `ws-${wsHash}.json`);
}

export function createEmptyGateState(workspaceDir = null) {
  return {
    schema: 4,
    workspaceDir: workspaceDir || null,
    updatedAt: Date.now(),
    baselineTreeDigest: null,
    baselineHead: null,
    baselineCapturedAt: 0,
    lastSessionConversationId: null,
    cycleStartAt: 0,
    firstCodeMutatedAt: 0,
    codeMutatedAt: 0,
    mutatedFiles: [],
    changedProductPlatforms: [],
    changedTestPlatforms: [],
    lastBuildAt: 0,
    lastCandidateBuildAt: 0,
    lastCandidateBuildAtByPlatform: {},
    lastUnscopedCandidateBuildAt: 0,
    lastPreprodDeployAt: 0,
    lastPreprodDeployAtByPlatform: {},
    lastFormalReleaseAt: 0,
    formalReleaseTreeDigest: null,
    builtPlatforms: [],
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
    invalidatedAt: 0,
    activeVerifyRun: null,
    lastRunVerifiedEvent: null,
    activeVerifyTaskIds: {},
    nonVerifyTaskIds: {},
    subagents: createEmptySubagents(),
    dispatchedRoles: {},
    consecutiveFailures: {},
    sessionHealth: {
      toolCalls: 0,
      imageReads: 0,
      transcriptBytes: 0,
      lastHandoffAt: 0,
      handoffCount: 0,
      warnedAt: 0,
    },
    trackOverride: null,
    lastBlockerReportAt: 0,
    bgSuspend: { count: 0, firstAt: 0, lastAt: 0, lastToolAt: 0 },
    circuitBreaker: {
      tripped: false,
      trippedAt: 0,
      totalTrips: 0,
      unresolvedBlockers: [],
      requiredPlatforms: [],
      failedPlatforms: [],
      passedPlatforms: [],
      pendingPlatforms: [],
      blockingReasons: [],
      reasonKinds: [],
      missingRoles: [],
      treeDigest: null,
    },
    parentConversationId: null,
    knownSubagentConversationIds: [],
    subagentRoleByConvId: {},
    writerConversationIds: [],
    pendingSubagentCalls: [],
    lastGreenClearedAt: 0,
    stopBlockCount: 0,
    lastStopBlockFingerprint: null,
    desktopBaselineSchema: 0,
    desktopBaselineCapturedAt: 0,
    desktopBaselineExecutables: null,
    snapshotTamperDetected: null,
    snapshotTamperClearedAt: 0,
  };
}

function resolveStatePathArg(workspaceDirOrPath, maybeWorkspaceDir) {
  if (typeof workspaceDirOrPath === 'string' && /\.json$/i.test(workspaceDirOrPath)) {
    return { statePath: workspaceDirOrPath, workspaceDir: maybeWorkspaceDir || null };
  }
  const ws = workspaceDirOrPath || maybeWorkspaceDir || process.cwd();
  return { statePath: getGateStatePath(ws), workspaceDir: ws };
}

export function loadGateState(workspaceDirOrPath, maybeWorkspaceDir = null) {
  const { statePath, workspaceDir } = resolveStatePathArg(workspaceDirOrPath, maybeWorkspaceDir);
  const base = createEmptyGateState(workspaceDir);
  if (!existsSync(statePath)) return base;
  const parsed = safeReadJson(statePath, null);
  if (!isPlainObject(parsed)) return base;

  const merged = { ...base, ...parsed, schema: 4 };
  const rawSubs = isPlainObject(parsed.subagents) ? parsed.subagents : {};
  merged.subagents = createEmptySubagents();
  for (const role of CANONICAL_SUBAGENT_ROLES) {
    if (isPlainObject(rawSubs[role])) {
      merged.subagents[role] = {
        ...createEmptySubagentEntry(),
        ...rawSubs[role],
        mutatedFilesAtAudit: Array.isArray(rawSubs[role].mutatedFilesAtAudit)
          ? [...rawSubs[role].mutatedFilesAtAudit]
          : [],
      };
    }
  }
  merged.dispatchedRoles = isPlainObject(parsed.dispatchedRoles) ? { ...parsed.dispatchedRoles } : {};
  for (const role of CANONICAL_SUBAGENT_ROLES) {
    if (merged.subagents[role].lastOkAt > 0 && !merged.dispatchedRoles[role]) {
      merged.dispatchedRoles[role] = merged.subagents[role].lastOkAt;
    }
  }

  merged.consecutiveFailures = isPlainObject(parsed.consecutiveFailures) ? { ...parsed.consecutiveFailures } : {};
  merged.sessionHealth = {
    ...base.sessionHealth,
    ...(isPlainObject(parsed.sessionHealth) ? parsed.sessionHealth : {}),
  };
  merged.trackOverride =
    parsed.trackOverride === 'quick' || parsed.trackOverride === 'release' ? parsed.trackOverride : null;
  merged.lastBlockerReportAt = Number(parsed.lastBlockerReportAt || 0);
  merged.bgSuspend = { ...base.bgSuspend, ...(isPlainObject(parsed.bgSuspend) ? parsed.bgSuspend : {}) };

  const rawCb = isPlainObject(parsed.circuitBreaker) ? parsed.circuitBreaker : {};
  merged.circuitBreaker = {
    ...base.circuitBreaker,
    ...rawCb,
    unresolvedBlockers: Array.isArray(rawCb.unresolvedBlockers) ? [...rawCb.unresolvedBlockers] : [],
    requiredPlatforms: Array.isArray(rawCb.requiredPlatforms) ? [...rawCb.requiredPlatforms] : [],
    failedPlatforms: Array.isArray(rawCb.failedPlatforms) ? [...rawCb.failedPlatforms] : [],
    passedPlatforms: Array.isArray(rawCb.passedPlatforms) ? [...rawCb.passedPlatforms] : [],
    pendingPlatforms: Array.isArray(rawCb.pendingPlatforms) ? [...rawCb.pendingPlatforms] : [],
    blockingReasons: Array.isArray(rawCb.blockingReasons) ? [...rawCb.blockingReasons] : [],
    reasonKinds: Array.isArray(rawCb.reasonKinds) ? [...rawCb.reasonKinds] : [],
    missingRoles: Array.isArray(rawCb.missingRoles) ? [...rawCb.missingRoles] : [],
  };
  merged.baselineHead =
    typeof parsed.baselineHead === 'string' && parsed.baselineHead.trim() ? parsed.baselineHead.trim() : null;
  merged.lastSessionConversationId =
    typeof parsed.lastSessionConversationId === 'string' && parsed.lastSessionConversationId.trim()
      ? parsed.lastSessionConversationId.trim()
      : null;
  merged.lastPreprodDeployAt = Number(parsed.lastPreprodDeployAt || 0);
  const rawPreprodByPlat = isPlainObject(parsed.lastPreprodDeployAtByPlatform)
    ? parsed.lastPreprodDeployAtByPlatform
    : {};
  merged.lastPreprodDeployAtByPlatform = {};
  for (const [k, v] of Object.entries(rawPreprodByPlat)) {
    const norm = normalizeEvidencePlatformToken(k);
    const ts = Number(v || 0);
    if (norm && ts > 0) merged.lastPreprodDeployAtByPlatform[norm] = ts;
  }
  merged.lastRunVerifiedEvent =
    isPlainObject(parsed.lastRunVerifiedEvent) && typeof parsed.lastRunVerifiedEvent.sig === 'string'
      ? {
          sig: parsed.lastRunVerifiedEvent.sig,
          finishedAt: Number(parsed.lastRunVerifiedEvent.finishedAt || 0),
          ok: Boolean(parsed.lastRunVerifiedEvent.ok),
        }
      : null;
  const nowLoad = Date.now();
  merged.activeVerifyTaskIds = pruneTaskIdMap(parsed.activeVerifyTaskIds, nowLoad);
  merged.nonVerifyTaskIds = pruneTaskIdMap(parsed.nonVerifyTaskIds, nowLoad);

  merged.mutatedFiles = Array.isArray(parsed.mutatedFiles) ? [...parsed.mutatedFiles] : [];
  merged.changedProductPlatforms = Array.isArray(parsed.changedProductPlatforms)
    ? [...parsed.changedProductPlatforms]
    : [];
  merged.changedTestPlatforms = Array.isArray(parsed.changedTestPlatforms) ? [...parsed.changedTestPlatforms] : [];
  merged.builtPlatforms = Array.isArray(parsed.builtPlatforms) ? [...parsed.builtPlatforms] : [];
  merged.deliveredTargets = Array.isArray(parsed.deliveredTargets) ? [...parsed.deliveredTargets] : [];
  merged.knownSubagentConversationIds = Array.isArray(parsed.knownSubagentConversationIds)
    ? [...parsed.knownSubagentConversationIds]
    : [];
  merged.writerConversationIds = Array.isArray(parsed.writerConversationIds) ? [...parsed.writerConversationIds] : [];
  merged.pendingSubagentCalls = Array.isArray(parsed.pendingSubagentCalls)
    ? parsed.pendingSubagentCalls.filter((x) => isPlainObject(x) && Number(x.startedAt || 0) > 0)
    : [];
  merged.runtimeVerifyPlatforms = isPlainObject(parsed.runtimeVerifyPlatforms)
    ? { ...parsed.runtimeVerifyPlatforms }
    : {};

  const rawRoleMap = isPlainObject(parsed.subagentRoleByConvId) ? parsed.subagentRoleByConvId : {};
  merged.subagentRoleByConvId = Object.fromEntries(Object.entries(rawRoleMap).slice(-MAX_SUBAGENT_CONV_MAP));

  const rawVi = isPlainObject(parsed.visualInspections) ? parsed.visualInspections : {};
  const validVi = Object.entries(rawVi)
    .filter(([sha, e]) => /^[0-9a-f]{64}$/i.test(sha) && isPlainObject(e) && Number(e.inspectedAt || 0) > 0)
    .sort((a, b) => Number(a[1].inspectedAt || 0) - Number(b[1].inspectedAt || 0))
    .slice(-MAX_VISUAL_INSPECTIONS);
  merged.visualInspections = Object.fromEntries(
    validVi.map(([sha, e]) => [
      sha.toLowerCase(),
      {
        path: String(e.path || ''),
        sha256: sha.toLowerCase(),
        inspectedAt: Number(e.inspectedAt || 0),
        bySubagent: Boolean(e.bySubagent),
        role: String(e.role || 'pstack-mode'),
      },
    ]),
  );

  const rawBuildByPlat = isPlainObject(parsed.lastCandidateBuildAtByPlatform)
    ? parsed.lastCandidateBuildAtByPlatform
    : {};
  merged.lastCandidateBuildAtByPlatform = {};
  for (const [k, v] of Object.entries(rawBuildByPlat)) {
    const norm = normalizeEvidencePlatformToken(k);
    const ts = Number(v || 0);
    if (norm && ts > 0) merged.lastCandidateBuildAtByPlatform[norm] = ts;
  }

  if (merged.deliveredTargets.length > 0) {
    const validTargets = merged.deliveredTargets.filter((t) => isDesktopDeliveryCommand(t));
    merged.deliveredTargets = validTargets;
    if (validTargets.length === 0) merged.deliveredToDesktopAt = 0;
  }
  if (workspaceDir && merged.builtPlatforms.length > 0) {
    const realPlats = new Set(detectProjectRealPlatforms(workspaceDir, loadProjectProfile(workspaceDir)));
    if (realPlats.size > 0) {
      merged.builtPlatforms = merged.builtPlatforms.filter((p) => realPlats.has(p));
    } else {
      merged.builtPlatforms = [];
      merged.lastCandidateBuildAt = 0;
      merged.lastCandidateBuildAtByPlatform = {};
      merged.lastUnscopedCandidateBuildAt = 0;
      merged.lastBuildAt = 0;
    }
  }

  if (!merged.lastCandidateBuildAt && merged.lastBuildAt > 0) merged.lastCandidateBuildAt = merged.lastBuildAt;
  merged.lastBuildAt = merged.lastCandidateBuildAt || 0;
  if (!merged.firstCodeMutatedAt && merged.codeMutatedAt > 0) merged.firstCodeMutatedAt = merged.codeMutatedAt;
  if (!merged.cycleStartAt) {
    const cands = [merged.intakeAt, merged.firstCodeMutatedAt, merged.lastCandidateBuildAt].filter((t) => t > 0);
    if (cands.length > 0) merged.cycleStartAt = Math.min(...cands);
  }
  return merged;
}

export function saveGateState(workspaceDirOrPath, state) {
  const { statePath } = resolveStatePathArg(workspaceDirOrPath, state?.workspaceDir);
  const disk = existsSync(statePath) ? safeReadJson(statePath, null) : null;
  if (isPlainObject(disk)) {
    const isExplicitGreenClear = Number(state.lastGreenClearedAt || 0) > Number(disk.lastGreenClearedAt || 0);
    if (!isExplicitGreenClear) {
      const monotonicMaxKeys = [
        'codeMutatedAt',
        'invalidatedAt',
        'lastCandidateBuildAt',
        'lastPreprodDeployAt',
        'deliveredToDesktopAt',
        'lastLiveInstallAt',
      ];
      for (const k of monotonicMaxKeys) {
        if (Number(disk[k] || 0) > Number(state[k] || 0)) {
          state[k] = disk[k];
        }
      }
      const diskPassed = Number(disk.runtimeVerifyPassedAt || 0);
      const curPassed = Number(state.runtimeVerifyPassedAt || 0);
      if (
        disk.lastRuntimeVerifyFailed === true &&
        !state.lastRuntimeVerifyFailed &&
        curPassed <= Number(disk.updatedAt || 0) &&
        curPassed <= diskPassed
      ) {
        state.lastRuntimeVerifyFailed = true;
        if (!state.lastRuntimeVerifyFailure && disk.lastRuntimeVerifyFailure) {
          state.lastRuntimeVerifyFailure = disk.lastRuntimeVerifyFailure;
        }
      }
      const diskTestPassed = Number(disk.anyTestPassedAt || 0);
      const curTestPassed = Number(state.anyTestPassedAt || 0);
      if (
        disk.lastTestFailed === true &&
        !state.lastTestFailed &&
        curTestPassed <= Number(disk.updatedAt || 0) &&
        curTestPassed <= diskTestPassed
      ) {
        state.lastTestFailed = true;
        if (!state.lastTestFailureReason && disk.lastTestFailureReason) {
          state.lastTestFailureReason = disk.lastTestFailureReason;
        }
      }
      if (isPlainObject(disk.visualInspections)) {
        state.visualInspections = {
          ...disk.visualInspections,
          ...(isPlainObject(state.visualInspections) ? state.visualInspections : {}),
        };
      }
      if (Array.isArray(disk.mutatedFiles) && disk.mutatedFiles.length > 0) {
        state.mutatedFiles = [
          ...new Set([...disk.mutatedFiles, ...(Array.isArray(state.mutatedFiles) ? state.mutatedFiles : [])]),
        ].slice(-80);
      }
      state.snapshotTamperClearedAt = Math.max(
        Number(disk.snapshotTamperClearedAt || 0),
        Number(state.snapshotTamperClearedAt || 0),
      );
      if (
        isPlainObject(disk.snapshotTamperDetected) &&
        Array.isArray(disk.snapshotTamperDetected.driftedFiles) &&
        disk.snapshotTamperDetected.driftedFiles.length > 0 &&
        Number(disk.snapshotTamperDetected.at || 0) > state.snapshotTamperClearedAt
      ) {
        if (
          !isPlainObject(state.snapshotTamperDetected) ||
          !Array.isArray(state.snapshotTamperDetected.driftedFiles) ||
          state.snapshotTamperDetected.driftedFiles.length === 0
        ) {
          state.snapshotTamperDetected = disk.snapshotTamperDetected;
        } else {
          const seenDrift = new Set(state.snapshotTamperDetected.driftedFiles.map((d) => `${d?.rel}|${d?.kind}`));
          const mergedDrifts = [...state.snapshotTamperDetected.driftedFiles];
          for (const d of disk.snapshotTamperDetected.driftedFiles) {
            const k = `${d?.rel}|${d?.kind}`;
            if (!seenDrift.has(k)) {
              seenDrift.add(k);
              mergedDrifts.push(d);
            }
          }
          state.snapshotTamperDetected = {
            ...disk.snapshotTamperDetected,
            ...state.snapshotTamperDetected,
            driftedFiles: mergedDrifts.slice(0, 10),
          };
        }
      }
      if (isPlainObject(disk.desktopBaselineExecutables)) {
        const diskSchema = Number(disk.desktopBaselineSchema || 0);
        const curSchema = Number(state.desktopBaselineSchema || 0);
        if (!isPlainObject(state.desktopBaselineExecutables) || diskSchema > curSchema) {
          state.desktopBaselineExecutables = disk.desktopBaselineExecutables;
          state.desktopBaselineSchema = diskSchema;
          state.desktopBaselineCapturedAt = Number(disk.desktopBaselineCapturedAt || 0);
        }
      }
    }
  }
  state.schema = 4;
  state.lastBuildAt = state.lastCandidateBuildAt || 0;
  state.updatedAt = Date.now();
  atomicWriteJson(statePath, state);
  return statePath;
}

export function getRequiredFreshSince(state, platform = null) {
  const base = Math.max(state?.codeMutatedAt || 0, state?.invalidatedAt || 0);
  const normPlat = platform ? normalizeEvidencePlatformToken(platform) : null;
  const byPlat = isPlainObject(state?.lastCandidateBuildAtByPlatform) ? state.lastCandidateBuildAtByPlatform : null;
  const byPreprod = isPlainObject(state?.lastPreprodDeployAtByPlatform) ? state.lastPreprodDeployAtByPlatform : null;
  const hasScopedBuildMap = Boolean(byPlat && Object.keys(byPlat).length > 0);
  const hasScopedPreprodMap = Boolean(byPreprod && Object.keys(byPreprod).length > 0);
  const unscopedTs = Number(state?.lastUnscopedCandidateBuildAt || 0);
  if (normPlat) {
    const buildTs =
      hasScopedBuildMap || unscopedTs > 0
        ? Math.max(Number(byPlat?.[normPlat] || 0), unscopedTs)
        : Number(state?.lastCandidateBuildAt || state?.lastBuildAt || 0);
    const preprodTs = hasScopedPreprodMap
      ? Number(byPreprod?.[normPlat] || 0)
      : Number(state?.lastPreprodDeployAt || 0);
    return Math.max(base, buildTs, preprodTs);
  }
  return Math.max(base, state?.lastCandidateBuildAt || state?.lastBuildAt || 0, state?.lastPreprodDeployAt || 0);
}

function extractChangedProductPlatformsFromFp(fp) {
  if (fp?.isGit === false) return [];
  const out = new Set();
  if (Array.isArray(fp?.changedProductPlatforms)) {
    for (const p of fp.changedProductPlatforms) {
      const norm = normalizeEvidencePlatformToken(p);
      if (norm) out.add(norm);
    }
  }
  const byPlat = fp?.changedByLayer?.productByPlatform;
  if (isPlainObject(byPlat)) {
    for (const p of ['desktop', 'android', 'web', 'server']) {
      if (Array.isArray(byPlat[p]) && byPlat[p].length > 0) out.add(p);
    }
  }
  return [...out];
}

function collectAffectedRealPlatforms(root, profile, state, fp, contract) {
  const realPlatforms = detectProjectRealPlatforms(root, profile);
  const affected = new Set();

  for (const p of state?.builtPlatforms || []) {
    if (realPlatforms.length === 0 || realPlatforms.includes(p)) affected.add(p);
  }
  if ((state?.deliveredToDesktopAt || 0) > 0) {
    const tPlats = detectPlatformFromText((state.deliveredTargets || []).join(' '));
    if (tPlats.includes('android') && !tPlats.includes('desktop')) affected.add('android');
    else affected.add('desktop');
  }
  for (const p of [...(state?.changedProductPlatforms || []), ...extractChangedProductPlatformsFromFp(fp)]) {
    const norm = normalizeEvidencePlatformToken(p);
    if (norm && (realPlatforms.length === 0 || realPlatforms.includes(norm))) affected.add(norm);
  }

  const fpChangedFiles = fp?.isGit === false ? [] : fp?.productChangedFiles || fp?.codeChangedFiles || [];
  const changedFiles = [...new Set([...(state?.mutatedFiles || []), ...fpChangedFiles])]
    .map((f) => normRelPosix(f))
    .filter(isSubstantiveCodePath);
  const clientPlats = realPlatforms.filter((p) => p === 'desktop' || p === 'android' || p === 'web');
  for (const f of changedFiles) {
    const pathPlat = detectRealPlatformFromPath(f);
    const plats = Array.isArray(pathPlat) ? pathPlat : pathPlat ? [pathPlat] : [];
    for (const p of plats) {
      if (realPlatforms.length === 0 || realPlatforms.includes(p)) affected.add(p);
    }
    if (SHARED_FRONTEND_PATH_RE.test(f) && plats.length === 0 && clientPlats.length >= 2) {
      for (const cp of clientPlats) affected.add(cp);
    }
  }

  const contractPlats = [
    ...(Array.isArray(contract?.affectedPlatforms) ? contract.affectedPlatforms : []),
    ...(Array.isArray(contract?.platforms) ? contract.platforms : []),
  ];
  for (const rawP of contractPlats) {
    for (const p of detectPlatformFromText(rawP)) {
      if (realPlatforms.length === 0 || realPlatforms.includes(p)) affected.add(p);
    }
  }

  return { realPlatforms, affectedPlatforms: [...affected] };
}

function pickByPriority(candidates, realPlatforms = []) {
  const pool = [...new Set((candidates || []).map(normalizeEvidencePlatformToken).filter(Boolean))];
  const filtered = realPlatforms.length > 0 ? pool.filter((p) => realPlatforms.includes(p)) : pool;
  if (filtered.length === 0) return null;
  for (const pref of QUICK_PLATFORM_PRIORITY) {
    if (filtered.includes(pref)) return pref;
  }
  return filtered[0];
}

export function resolveDeliveryTrack({
  root = '',
  profile = null,
  state = null,
  fp = null,
  contract = null,
  triggerCmd = '',
} = {}) {
  const resolvedRoot = root ? resolve(root) : '';
  const resolvedProfile = isPlainObject(profile) ? profile : resolvedRoot ? loadProjectProfile(resolvedRoot) : null;
  const { realPlatforms, affectedPlatforms } = collectAffectedRealPlatforms(
    resolvedRoot,
    resolvedProfile,
    state,
    fp,
    contract,
  );
  const cmdStr = String(triggerCmd || '').trim();
  const buildCls = cmdStr ? classifyBuildOrReleaseCommand(cmdStr, resolvedProfile, resolvedRoot) : null;

  const envTrack = String(process.env.STUDIO_TRACK || '')
    .trim()
    .toLowerCase();
  const stateOverride = state?.trackOverride || null;
  const contractText = `${contract?.objective || ''} ${contract?.rawInput || ''} ${contract?.summary || ''}`;
  const contractForcesRelease =
    contract?.track === 'release' || contract?.releaseMode === true || RELEASE_INTENT_RE.test(contractText);

  let track = 'quick';
  let reason = 'DEFAULT_QUICK_SINGLE_PLATFORM';

  if (envTrack === 'release' || stateOverride === 'release') {
    track = 'release';
    reason = envTrack === 'release' ? 'ENV_STUDIO_TRACK_RELEASE' : 'STATE_TRACK_OVERRIDE_RELEASE';
  } else if (buildCls && (buildCls.kind === 'formal_release' || buildCls.kind === 'git_push')) {
    track = 'release';
    reason = buildCls.kind === 'git_push' ? 'TRIGGER_GIT_PUSH_OR_TAG' : 'TRIGGER_FORMAL_RELEASE';
  } else if (contractForcesRelease) {
    track = 'release';
    reason = 'CONTRACT_EXPLICIT_RELEASE';
  } else if (resolvedProfile?.defaultTrack === 'release' && envTrack !== 'quick' && stateOverride !== 'quick') {
    track = 'release';
    reason = 'PROFILE_DEFAULT_RELEASE';
  }

  if (track === 'release') {
    if (buildCls?.scopedSinglePlatform) {
      return {
        track: 'release',
        reason: `${reason}:SCOPED_${buildCls.scopedSinglePlatform.toUpperCase()}`,
        targetPlatforms: [buildCls.scopedSinglePlatform],
        deferredPlatformsInQuick: [],
      };
    }
    const allTargets = affectedPlatforms.length > 0 ? [...affectedPlatforms] : [...realPlatforms];
    return {
      track: 'release',
      reason,
      targetPlatforms: allTargets,
      deferredPlatformsInQuick: [],
    };
  }

  const explicitCmdPlat = cmdStr.match(/--platform(?:=|\s+)["']?([a-z0-9_-]+)["']?/i)?.[1] || '';
  const explicitCandidates = [explicitCmdPlat, contract?.targetPlatform, state?.explicitTargetPlatform].filter(Boolean);

  let primary = pickByPriority(explicitCandidates, realPlatforms);
  if (!primary && buildCls && (buildCls.kind === 'desktop_delivery' || buildCls.kind === 'live_install')) {
    primary = pickByPriority(buildCls.platforms, realPlatforms);
  }
  if (!primary && (state?.deliveredToDesktopAt || 0) > 0) {
    const delPlats = detectPlatformFromText((state.deliveredTargets || []).join(' '));
    primary = pickByPriority(delPlats.length > 0 ? delPlats : ['desktop'], realPlatforms);
  }
  if (
    !primary &&
    (buildCls?.kind === 'candidate_build' || buildCls?.kind === 'preprod_deploy') &&
    buildCls.platforms.length > 0
  ) {
    primary = pickByPriority(buildCls.platforms, realPlatforms);
  }
  if (!primary && Array.isArray(state?.builtPlatforms) && state.builtPlatforms.length > 0) {
    primary = pickByPriority(
      [state.builtPlatforms[state.builtPlatforms.length - 1], ...state.builtPlatforms],
      realPlatforms,
    );
  }
  if (!primary) {
    const diffExclusive = [
      ...new Set([...extractChangedProductPlatformsFromFp(fp), ...(state?.changedProductPlatforms || [])]),
    ];
    if (diffExclusive.length > 0) primary = pickByPriority(diffExclusive, realPlatforms);
  }
  if (!primary && affectedPlatforms.length > 0) {
    primary = pickByPriority(affectedPlatforms, realPlatforms);
  }
  if (!primary && resolvedProfile?.defaultQuickPlatform) {
    primary = pickByPriority([resolvedProfile.defaultQuickPlatform], realPlatforms);
  }
  if (!primary && realPlatforms.length > 0) {
    primary = pickByPriority(realPlatforms, realPlatforms);
  }

  const targetPlatforms = primary ? [primary] : [];
  const allRelevant = affectedPlatforms.length > 0 ? affectedPlatforms : realPlatforms;
  const deferredPlatformsInQuick = allRelevant.filter((p) => !targetPlatforms.includes(p));

  return {
    track: 'quick',
    reason,
    targetPlatforms,
    deferredPlatformsInQuick,
  };
}

function estimateChangedLinesLocal(root, substantiveFiles, fp) {
  if (!root || substantiveFiles.length === 0) return 0;
  const counted = new Set();
  let total = 0;

  if (fp?.isGit && existsSync(join(root, '.git'))) {
    const diffArgs =
      fp.head && fp.head !== 'UNBORN' ? ['-C', root, 'diff', '--numstat', 'HEAD'] : ['-C', root, 'diff', '--numstat'];
    const diffRun = spawnSync('git', diffArgs, { encoding: 'utf8', timeout: 2500, windowsHide: true });
    if (diffRun.status === 0 && diffRun.stdout) {
      for (const line of diffRun.stdout.split(/\r?\n/)) {
        const m = line.match(/^(\d+|-)\t(\d+|-)\t(.+)$/);
        if (!m) continue;
        const rel = normRelPosix(m[3].trim().replace(/^"|"$/g, ''));
        if (!isSubstantiveCodePath(rel)) continue;
        counted.add(rel);
        total += (m[1] === '-' ? 10 : Number(m[1])) + (m[2] === '-' ? 10 : Number(m[2]));
      }
    }
  }
  for (const rel of substantiveFiles) {
    if (counted.has(rel)) continue;
    try {
      const full = join(root, rel);
      const st = statSync(full);
      if (!st.isFile()) continue;
      if (st.size <= 256 * 1024) {
        total += readFileSync(full, 'utf8')
          .split(/\r?\n/)
          .filter((l) => l.length > 0).length;
      } else {
        total += Math.ceil(st.size / 40);
      }
    } catch {}
  }
  return total;
}

export function classifyChangeTier(arg1, arg2, arg3, arg4) {
  const opts =
    isPlainObject(arg1) && !arg2 ? arg1 : { root: arg1, state: arg2, fp: arg3, profile: arg4, trackDecision: null };
  const root = opts.root ? resolve(opts.root) : '';
  const state = opts.state || {};
  const fp = opts.fp || {};
  const profile = opts.profile || (root ? loadProjectProfile(root) : null);
  const trackDecision = opts.trackDecision || resolveDeliveryTrack({ root, profile, state, fp });

  const fpChangedFiles = fp?.isGit === false ? [] : fp?.productChangedFiles || fp?.codeChangedFiles || [];
  const substantiveFiles = [...new Set([...(state?.mutatedFiles || []), ...fpChangedFiles])]
    .map((f) => normRelPosix(f))
    .filter(isSubstantiveCodePath)
    .sort();

  const hasBuild =
    (state?.lastCandidateBuildAt || state?.lastBuildAt || 0) > 0 || (state?.lastFormalReleaseAt || 0) > 0;
  const hasDelivery = (state?.deliveredToDesktopAt || 0) > 0;

  if (substantiveFiles.length === 0 && !hasBuild && !hasDelivery) {
    return {
      tier: 'L0_DOC_OR_READONLY',
      track: trackDecision.track,
      requiredRoles: [],
      substantiveFiles,
      changedLines: 0,
      distinctModules: [],
      touchedPlatforms: [],
      touchesCoreGovernance: false,
    };
  }

  if (
    substantiveFiles.length === 0 &&
    (hasBuild || hasDelivery) &&
    (state?.codeMutatedAt || 0) === 0 &&
    Number(state?.lastCandidateBuildAt || 0) === 0
  ) {
    return {
      tier: 'L0_ZERO_DIFF_VERIFIED_RELEASE',
      track: trackDecision.track,
      requiredRoles: [],
      substantiveFiles,
      changedLines: 0,
      distinctModules: [],
      touchedPlatforms: trackDecision.targetPlatforms || [],
      touchesCoreGovernance: false,
    };
  }

  const changedLines = estimateChangedLinesLocal(root, substantiveFiles, fp);
  const distinctModules = [...new Set(substantiveFiles.map(extractModuleKey))];
  const { affectedPlatforms: touchedPlatforms } = collectAffectedRealPlatforms(root, profile, state, fp, null);
  const touchesCoreGovernance = substantiveFiles.some((f) => CORE_GOVERNANCE_PATH_RE.test(f));

  if (
    trackDecision.track === 'release' ||
    distinctModules.length >= 2 ||
    touchedPlatforms.length >= 2 ||
    substantiveFiles.length >= 5 ||
    touchesCoreGovernance
  ) {
    return {
      tier: 'L4_CROSS_MODULE',
      track: trackDecision.track,
      requiredRoles: ['pstack-architect', 'pstack-comment-sicko', 'pstack-qa-monkey'],
      substantiveFiles,
      changedLines,
      distinctModules,
      touchedPlatforms,
      touchesCoreGovernance,
    };
  }

  if (trackDecision.track === 'quick') {
    if (substantiveFiles.length === 1 && changedLines <= 15 && !hasBuild && !hasDelivery) {
      return {
        tier: 'L1_TINY_SINGLE',
        track: 'quick',
        requiredRoles: [],
        substantiveFiles,
        changedLines,
        distinctModules,
        touchedPlatforms,
        touchesCoreGovernance,
      };
    }
    return {
      tier: 'L2_QUICK_SINGLE_PLATFORM',
      track: 'quick',
      requiredRoles: ['pstack-qa-monkey'],
      substantiveFiles,
      changedLines,
      distinctModules,
      touchedPlatforms,
      touchesCoreGovernance,
    };
  }

  if (substantiveFiles.length >= 2) {
    return {
      tier: 'L3_MULTI_FILE',
      track: trackDecision.track,
      requiredRoles: ['pstack-comment-sicko', 'pstack-qa-monkey'],
      substantiveFiles,
      changedLines,
      distinctModules,
      touchedPlatforms,
      touchesCoreGovernance,
    };
  }

  if (changedLines > 15 || hasBuild || hasDelivery) {
    return {
      tier: 'L2_SUBSTANTIVE_SINGLE',
      track: trackDecision.track,
      requiredRoles: ['pstack-qa-monkey'],
      substantiveFiles,
      changedLines,
      distinctModules,
      touchedPlatforms,
      touchesCoreGovernance,
    };
  }

  return {
    tier: 'L1_TINY_SINGLE',
    track: trackDecision.track,
    requiredRoles: [],
    substantiveFiles,
    changedLines,
    distinctModules,
    touchedPlatforms,
    touchesCoreGovernance,
  };
}

function getFingerprintPair(fp) {
  return {
    productDigest: String(fp?.productCodeDigest || fp?.digest || ''),
    testDigest: String(fp?.testScriptDigest || ''),
  };
}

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
  const sig = ident.key;
  if (!sig) return null;

  const { productDigest, testDigest } = getFingerprintPair(fp);
  const now = Date.now();
  const prev = state.consecutiveFailures[sig];
  const sameCode =
    isPlainObject(prev) &&
    String(prev.productDigest || '') === productDigest &&
    String(prev.testDigest || '') === testDigest;

  const rec = {
    sig,
    kind: ident.kind,
    coreTarget: ident.coreTarget,
    platform: ident.platform,
    cmdSample: scrubText(String(cmdStr || '')).slice(0, 180),
    count: sameCode ? Number(prev.count || 0) + 1 : 1,
    lastExitCode: Number.isFinite(exitCode) ? exitCode : 1,
    lastErrorTail: scrubText(String(errorTail || '')).slice(-400),
    productDigest,
    testDigest,
    firstAt: sameCode && Number(prev.firstAt || 0) > 0 ? prev.firstAt : now,
    lastAt: now,
  };
  state.consecutiveFailures[sig] = rec;

  const entries = Object.entries(state.consecutiveFailures);
  if (entries.length > 32) {
    entries.sort((a, b) => Number(a[1]?.lastAt || 0) - Number(b[1]?.lastAt || 0));
    state.consecutiveFailures = Object.fromEntries(entries.slice(-32));
  }
  return rec;
}

export function clearCommandFailureOnSuccess(state, cmdStr = '', opts = {}) {
  if (!isPlainObject(state) || !isPlainObject(state.consecutiveFailures)) {
    return { cleared: false, previousRecord: null };
  }
  const ident = extractEarlyStopIdentity(
    cmdStr,
    opts?.profile || null,
    opts?.workspaceDir || state.workspaceDir || '',
    { platformHint: opts?.platformHint || '', scopeHint: opts?.scopeHint || '' },
  );
  const sig = ident.key;
  const previousRecord =
    (sig && state.consecutiveFailures[sig]) || (ident.exactSig && state.consecutiveFailures[ident.exactSig]) || null;
  if (!previousRecord) return { cleared: false, previousRecord: null };
  if (sig) delete state.consecutiveFailures[sig];
  if (ident.exactSig && ident.exactSig !== sig) delete state.consecutiveFailures[ident.exactSig];
  return { cleared: true, previousRecord };
}

export function checkEarlyStopBeforeRun(state, cmdStr = '', fp = null, opts = {}) {
  if (process.env.STUDIO_EARLY_STOP_DISABLE === '1') return { blocked: false };
  if (!isPlainObject(state) || !isPlainObject(state.consecutiveFailures)) return { blocked: false };
  const ident = extractEarlyStopIdentity(
    cmdStr,
    opts?.profile || null,
    opts?.workspaceDir || state.workspaceDir || '',
    { platformHint: opts?.platformHint || '', scopeHint: opts?.scopeHint || '' },
  );
  const sig = ident.key;
  if (!sig) return { blocked: false };
  const rec = state.consecutiveFailures[sig];
  if (!isPlainObject(rec) || Number(rec.count || 0) < 2) return { blocked: false };

  const { productDigest, testDigest } = getFingerprintPair(fp);
  const unchanged = String(rec.productDigest || '') === productDigest && String(rec.testDigest || '') === testDigest;
  if (!unchanged) {
    const prevCount = rec.count;
    rec.count = 0;
    rec.staleByEdit = true;
    return { blocked: false, fingerprintChanged: true, clearedStale: true, previousCount: prevCount };
  }

  return {
    blocked: true,
    code: 'EARLY_STOP_CONSECUTIVE_FAILURE',
    sig,
    kind: ident.kind,
    coreTarget: ident.coreTarget,
    count: rec.count,
    lastExitCode: rec.lastExitCode,
    lastErrorTail: rec.lastErrorTail || '',
    reason: `【自治止损早停】命令 (${rec.cmdSample || sig}) 在代码与脚本零改动下已连续失败 ${rec.count} 次（最近退出码=${rec.lastExitCode}），禁止第 ${rec.count + 1} 次盲目重试！请先修改代码/脚本根因，或运行 studio-engine.mjs report-blocker 登记结构化阻塞向老板汇报。`,
  };
}

export function writeStructuredBlockerReport(workspaceDir, reportInput = {}) {
  if (!workspaceDir) throw new Error('BLOCKER_MISSING_WORKSPACE_DIR');
  const root = resolve(workspaceDir);
  const category = String(reportInput.category || '')
    .trim()
    .toUpperCase();
  if (!ALLOWED_BLOCKER_CATEGORIES.has(category)) {
    throw new Error(`BLOCKER_INVALID_CATEGORY:${category}`);
  }
  const options = (Array.isArray(reportInput.options) ? reportInput.options : [])
    .map((o) => scrubText(String(o || '')).trim())
    .filter((o) => o.length >= 4);
  const uniqueOptions = [...new Set(options)];
  if (uniqueOptions.length < 2) {
    throw new Error('BLOCKER_REQUIRES_AT_LEAST_TWO_OPTIONS');
  }
  const summary = scrubText(String(reportInput.summary || reportInput.reason || '')).trim();
  const evidence = scrubText(String(reportInput.evidence ?? reportInput.errorEvidence ?? '')).trim();
  if (category === 'ENV_FAILURE' || category === 'CONSECUTIVE_FAILURE_ESCALATION') {
    const compactEvidence = evidence.replace(/\s+/g, '');
    const normalizedEvidence = evidence.replace(/\s+/g, ' ').trim();
    if (compactEvidence.length < 16 || PLACEHOLDER_EVIDENCE_RE.test(normalizedEvidence)) {
      throw new Error('BLOCKER_EVIDENCE_TOO_SHORT');
    }
  }
  const now = Date.now();
  const doc = {
    schema: 1,
    category,
    summary: summary || category,
    evidence,
    options: uniqueOptions,
    treeDigest: reportInput.treeDigest || null,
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

function parseBlockerFromAssistantMessage(msg) {
  const text = String(msg || '');
  if (!text.trim()) return null;

  let category = '';
  const catMatch =
    text.match(
      /(?:category|阻塞类别|阻塞类型)\s*[:：=]\s*`?(ENV_FAILURE|MISSING_AUTH_OR_CREDENTIAL|HUMAN_DECISION_REQUIRED|CONSECUTIVE_FAILURE_ESCALATION)`?/i,
    ) ||
    text.match(/\b(ENV_FAILURE|MISSING_AUTH_OR_CREDENTIAL|HUMAN_DECISION_REQUIRED|CONSECUTIVE_FAILURE_ESCALATION)\b/);
  if (catMatch) category = catMatch[1].toUpperCase();
  if (!category) return null;

  const optionLines = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    const optM = trimmed.match(
      /^(?:[-*]\s*)?(?:选项\s*[A-D1-9]|方案\s*[A-D1-9]|Option\s*[A-D1-9]|[A-D][.、):：]|[1-9][.、)])\s*(.+)$/i,
    );
    if (optM && optM[1].trim().length >= 4) {
      optionLines.push(optM[1].trim());
    }
  }

  let evidence = '';
  const evMatch = text.match(
    /(?:报错证据|失败证据|错误日志|evidence)\s*[:：]\s*([^\n]+(?:\n(?!\s*(?:选项|方案|Option|[1-9][.、)]|[A-D][.、)])).+){0,4})/i,
  );
  if (evMatch) evidence = evMatch[1].trim();
  else {
    const codeBlock = text.match(/```[\w-]*\n([\s\S]{16,1200}?)```/);
    if (codeBlock) evidence = codeBlock[1].trim();
  }

  return {
    source: 'assistant_message',
    category,
    options: [...new Set(optionLines)],
    evidence,
    summary: text.slice(0, 160).trim(),
  };
}

function readBlockerReportFile(workspaceDir, state) {
  if (!workspaceDir) return null;
  const p = join(resolve(workspaceDir), '.audit', 'blocker-report.json');
  if (!existsSync(p)) return null;
  try {
    const lst = lstatSync(p);
    if (lst.isSymbolicLink() || !lst.isFile()) return null;
    const doc = safeReadJson(p, null);
    if (!isPlainObject(doc)) return null;
    const createdAtMs = Number(doc.createdAtMs || Date.parse(doc.createdAt || '') || lst.mtimeMs || 0);
    const minValidTs = Math.max(Number(state?.lastGreenClearedAt || 0), Date.now() - 2 * 60 * 60 * 1000);
    if (createdAtMs > 0 && createdAtMs < minValidTs) return null;
    return {
      source: 'blocker_file',
      category: String(doc.category || '')
        .trim()
        .toUpperCase(),
      options: Array.isArray(doc.options)
        ? [...new Set(doc.options.map((x) => String(x || '').trim()).filter((x) => x.length >= 4))]
        : [],
      evidence: String(doc.evidence || '').trim(),
      summary: String(doc.summary || '').trim(),
      createdAtMs,
    };
  } catch {
    return null;
  }
}

export function evaluateStructuredBlockerPassThrough({
  workspaceDir = '',
  state = null,
  lastAssistantMessage = '',
  hasUnverifiedDesktopOrInstall = false,
} = {}) {
  const msg = String(lastAssistantMessage || '');

  if (PREMATURE_CLAIM_RE.test(msg) && !EXPLICIT_BLOCKER_SIGNAL_RE.test(msg)) {
    return {
      allowed: false,
      code: 'PREMATURE_COMPLETION_CLAIM',
      reason: '消息宣称已完成/已通过/已交付且未声明结构化阻塞，禁止触发阻塞直通车',
    };
  }

  if (hasUnverifiedDesktopOrInstall === true) {
    return {
      allowed: false,
      code: 'UNVERIFIED_DELIVERY_OR_INSTALL_PENDING',
      reason: '存在未验收的桌面投放或真机装机，禁止借阻塞直通车绕过收口',
    };
  }

  const parsed = readBlockerReportFile(workspaceDir, state) || parseBlockerFromAssistantMessage(msg);
  if (!parsed) {
    return {
      allowed: false,
      code: 'NO_STRUCTURED_BLOCKER_FOUND',
      reason: '未检测到合法的 .audit/blocker-report.json 或标准结构化阻塞块',
    };
  }

  if (!ALLOWED_BLOCKER_CATEGORIES.has(parsed.category)) {
    return {
      allowed: false,
      code: 'INVALID_BLOCKER_CATEGORY',
      reason: `阻塞类别 (${parsed.category || 'empty'}) 不在白名单内`,
    };
  }

  if (!Array.isArray(parsed.options) || parsed.options.length < 2) {
    return {
      allowed: false,
      code: 'INSUFFICIENT_OPTIONS',
      reason: '合法阻塞汇报必须给出至少 2 个明确备选选项供老板拍板',
    };
  }

  if (parsed.category === 'ENV_FAILURE' || parsed.category === 'CONSECUTIVE_FAILURE_ESCALATION') {
    const cleanEv = String(parsed.evidence || '')
      .replace(/\s+/g, ' ')
      .trim();
    if (cleanEv.length < 16 || PLACEHOLDER_EVIDENCE_RE.test(cleanEv)) {
      return {
        allowed: false,
        code: 'MISSING_REAL_FAILURE_EVIDENCE',
        reason: `${parsed.category} 必须附带 >=16 字符真实报错证据，禁止空口装病`,
      };
    }
    const hasRecordedFailure =
      Boolean(state?.lastTestFailed) ||
      Boolean(state?.lastRuntimeVerifyFailed) ||
      Number(state?.stopBlockCount || 0) > 0 ||
      Boolean(state?.circuitBreaker?.tripped) ||
      (isPlainObject(state?.consecutiveFailures) && Object.keys(state.consecutiveFailures).length > 0);
    const matchesErrorPattern = REAL_ERROR_EVIDENCE_RE.test(cleanEv);
    if (!hasRecordedFailure && !matchesErrorPattern) {
      return {
        allowed: false,
        code: 'UNCORROBORATED_FAILURE_EVIDENCE',
        reason: `${parsed.category} 报错证据与状态失败记录或真实错误日志特征不吻合，拒绝装病直通`,
      };
    }
  }

  return {
    allowed: true,
    source: parsed.source,
    category: parsed.category,
    options: parsed.options,
    summary: parsed.summary || parsed.category,
  };
}

export function isPostTripAuditedReceipt(proof, trippedAtMs = 0) {
  return (
    proof?.ok === true &&
    proof.source === 'signed_receipt' &&
    Number(proof.doc?.schema || 0) >= 4 &&
    proof.doc?.qaAudit?.ok === true &&
    Number(proof.doc?.qaAudit?.violationCount ?? -1) === 0 &&
    Number(proof.doc?.verifiedAtMs || 0) > (trippedAtMs || 0)
  );
}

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
  if (!cbStatus || cbStatus.corrupt) {
    return {
      allowed: false,
      code: 'CIRCUIT_BREAKER_CORRUPT',
      reason: `熔断文件损坏或签名篡改 (${cbStatus?.corruptReason || 'CORRUPT'})，禁止任何分层放行，请先排查并通过全绿 Stop 终审恢复`,
    };
  }
  if (buildCls?.scopedSinglePlatform !== 'server') {
    return {
      allowed: false,
      code: 'NOT_SCOPED_SINGLE_SERVER_RELEASE',
      reason: '仅纯单端 server 部署脚本允许在熔断期申请分层放行（多端/复合/未限定端发版一律拦截）',
    };
  }
  if (
    isDesktopDeliveryCommand(cmd) ||
    isLiveInstallOrDeployCommand(cmd, workspaceDir).hit ||
    isCircuitBreakerBlockedGitOrGh(cmd).blocked
  ) {
    return {
      allowed: false,
      code: 'CROSS_PLATFORM_SIDE_EFFECT_BLOCKED',
      reason: '命令包含跨端投放、本机装机或远端发布副作用，熔断期严禁放行',
    };
  }

  const actualReal = Array.isArray(realPlatforms) ? realPlatforms : detectProjectRealPlatforms(workspaceDir, profile);
  const readiness = resolveProjectRobotReadiness(workspaceDir, profile, ['server'], actualReal);
  if (readiness.status !== 'READY' || readiness.targets.length === 0) {
    return {
      allowed: false,
      code: 'MISSING_FULL_ACCEPT_ROBOT',
      reason: readiness.reason || '缺少有效的 server 端全功能检测机器人',
    };
  }

  const hasDedicatedServerRobot = (readiness.suiteInfo?.byPlatform?.server || []).length > 0;
  const invalidatedAt = state?.invalidatedAt || 0;
  const latestPassAtByPlatform = {};
  let bestProof = null;

  for (const tgt of readiness.targets) {
    const tgtFreshSince = state ? getRequiredFreshSince(state, tgt.platform || tgt.key) : requiredFreshSince;
    const proof = inspectValidRuntimeProofOnDisk(workspaceDir, {
      platform: tgt.key,
      sinceMs: tgtFreshSince,
      fp,
      currentTreeDigest: fp?.productCodeDigest || fp?.digest || null,
      invalidatedAt,
      profile,
    });
    const verifiedAtMs = Number(proof.doc?.verifiedAtMs || 0);
    const validForBypass = isPostTripAuditedReceipt(proof, cbStatus.trippedAtMs);

    if (!validForBypass) {
      const stalePreTrip = proof.ok && verifiedAtMs <= (cbStatus.trippedAtMs || 0);
      const splitHint =
        !hasDedicatedServerRobot && tgt.key === 'full-accept'
          ? '；请为 server 端拆分登记 commands.robot.server 并单端跑通以解除跨端死锁'
          : '';
      const detail = stalePreTrip
        ? `仅检测到熔断前旧回执 (verifiedAtMs=${verifiedAtMs} <= trippedAtMs=${cbStatus.trippedAtMs})`
        : proof.reason || '未满足 schema:5 / audit-qa-report 0 违规 / 熔断后新鲜回执要求';
      const platArg = tgt.platform ? ` --platform ${tgt.platform}` : '';
      return {
        allowed: false,
        code: stalePreTrip ? 'SERVER_RECEIPT_PRE_TRIP_STALE' : 'SERVER_RECEIPT_NOT_READY',
        reason: `server 分层放行被拒：${detail}${splitHint}（请先在熔断后运行 --run-verified --scope full-accept${platArg} --project "${workspaceDir}" -- ${tgt.suites[0]}）`,
      };
    }

    latestPassAtByPlatform.server = Math.max(latestPassAtByPlatform.server || 0, verifiedAtMs);
    if (!bestProof || verifiedAtMs > bestProof.verifiedAtMs) {
      bestProof = { receiptPath: proof.path, verifiedAtMs, targetKey: tgt.key };
    }
  }

  const serverEvFail = checkRecentEvidenceFailure(workspaceDir, Math.max(0, requiredFreshSince - 5000), {
    coveredPlatforms: ['server'],
    latestPassAtByPlatform,
  });
  if (serverEvFail) {
    return {
      allowed: false,
      code: 'SERVER_RECENT_EVIDENCE_FAILURE',
      reason: `检测到 server 端在最近通过回执之后出现新的失败证据（${serverEvFail}），禁止分层放行`,
    };
  }

  return {
    allowed: true,
    receiptPath: bestProof.receiptPath,
    verifiedAtMs: bestProof.verifiedAtMs,
    targetKey: bestProof.targetKey,
  };
}

export function evaluateCircuitBreakerForCommand({
  workspaceDir,
  cmdStr = '',
  buildCls = null,
  fp = null,
  profile = null,
  state = null,
  realPlatforms = null,
  requiredFreshSince = 0,
} = {}) {
  const cbStatus = readSignedCircuitBreaker(workspaceDir, state);
  if (!cbStatus.tripped) {
    return { allowed: true, tripped: false, cbStatus };
  }

  const resolvedProfile = isPlainObject(profile) ? profile : workspaceDir ? loadProjectProfile(workspaceDir) : null;
  const cls = buildCls || classifyBuildOrReleaseCommand(cmdStr, resolvedProfile, workspaceDir);
  const gitBlock = cls.gitPushOrRelease?.blocked ? cls.gitPushOrRelease : isCircuitBreakerBlockedGitOrGh(cmdStr);

  if (gitBlock.blocked) {
    return {
      allowed: false,
      tripped: true,
      code: gitBlock.rule,
      reason: `【熔断红灯未解除】存在未闭环熔断 (.audit/gate-circuit-breaker.json)，严禁执行 ${gitBlock.label}！请先重跑全功能检测机器人并通过全绿 Stop 终审解除熔断。`,
      cbStatus,
    };
  }

  if (cls.isDesktopDelivery || cls.kind === 'desktop_delivery') {
    return {
      allowed: false,
      tripped: true,
      code: 'CIRCUIT_BREAKER_BLOCKS_DESKTOP_DELIVERY',
      reason: '【熔断红灯未解除】存在未闭环熔断 (.audit/gate-circuit-breaker.json)，严禁向桌面复制交付测试版！',
      cbStatus,
    };
  }

  if (cls.liveInstall?.hit || cls.kind === 'live_install') {
    return {
      allowed: false,
      tripped: true,
      code: 'CIRCUIT_BREAKER_BLOCKS_LIVE_INSTALL',
      reason: `【熔断红灯未解除】存在未闭环熔断 (.audit/gate-circuit-breaker.json)，严禁执行本机/真机装机部署 (${cls.liveInstall?.kind || 'live_install'})！`,
      cbStatus,
    };
  }

  if (cls.kind === 'formal_release') {
    const bypass = evaluateCircuitBreakerServerBypass({
      workspaceDir,
      cmd: cmdStr,
      buildCls: cls,
      profile: resolvedProfile,
      state,
      fp,
      cbStatus,
      realPlatforms,
      requiredFreshSince,
    });
    if (bypass.allowed) {
      return {
        allowed: true,
        tripped: true,
        bypass: 'scoped_server_only',
        receiptPath: bypass.receiptPath,
        verifiedAtMs: bypass.verifiedAtMs,
        targetKey: bypass.targetKey,
        cbStatus,
      };
    }
    return {
      allowed: false,
      tripped: true,
      code: bypass.code,
      reason: `【熔断红灯未解除】上轮门禁触发熔断，严禁执行正式发版！（${bypass.reason}）`,
      cbStatus,
    };
  }

  return { allowed: true, tripped: true, cbStatus };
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
  if (requiredRoles.length === 0)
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
  const missingRoles = [];
  const staleRoles = [];
  const advisoryBlockers = [];
  for (const role of requiredRoles) {
    const e = state?.subagents?.[role] || { lastOkAt: 0, count: 0, mutatedFilesAtAudit: [], lastErrorAt: 0 };
    const lastOk = Math.max(Number(e.lastOkAt || 0), Number(state?.dispatchedRoles?.[role] || 0));
    if (lastOk <= 0 || Number(e.lastErrorAt || 0) > lastOk) {
      missingRoles.push(role);
      advisoryBlockers.push(
        `【缺门禁 7 · 五岗物理分权 (${tier.tier})】实质改动 ${tier.substantiveFiles.length} 文件 / ${tier.changedLines} 行，尚未实名派单并通过 \`${role}\`！`,
      );
      continue;
    }
    if (role === 'pstack-architect' && lastOk < Math.max(1, state?.cycleStartAt || 0) - 1500) {
      staleRoles.push(role);
      advisoryBlockers.push(
        `【缺门禁 7 · 架构评审已过期 (${tier.tier})】请重新派单 \`pstack-architect\` 完成本轮评审。`,
      );
    } else if (role === 'pstack-comment-sicko') {
      const audited = new Set(Array.isArray(e.mutatedFilesAtAudit) ? e.mutatedFilesAtAudit : []);
      const unaudited = tier.substantiveFiles.filter((f) => !audited.has(f));
      if (lastOk < Math.max(1, state?.firstCodeMutatedAt || 0) - 1500) {
        staleRoles.push(role);
        advisoryBlockers.push(
          `【缺门禁 7 · 除草审计已过期 (${tier.tier})】\`pstack-comment-sicko\` 须在改码后实名执行审计。`,
        );
      } else if (unaudited.length > 0) {
        staleRoles.push(role);
        advisoryBlockers.push(
          `【缺门禁 7 · 新增未审文件 (${tier.tier})】除草审计后又修改了（${unaudited.slice(0, 5).join(', ')}），请重新派单 \`pstack-comment-sicko\` 补审。`,
        );
      }
    } else if (
      role === 'pstack-qa-monkey' &&
      ((inv > 0 && lastOk <= inv) || (reqFresh > 0 && lastOk < reqFresh - 1500))
    ) {
      staleRoles.push(role);
      advisoryBlockers.push(
        `【缺门禁 7 · 质检报告已过期 (${tier.tier})】最终改码/构建/中断后尚未重新派单 \`pstack-qa-monkey\` 独立验收。`,
      );
    }
  }
  const blockers = enforced ? advisoryBlockers : [];
  return {
    ok: blockers.length === 0,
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
  if (guiProofs.length === 0) return { required: false, ok: true, missingSamples: [], blockers: [] };
  const insp = Object.values(state?.visualInspections || {}).filter(
    (e) => isPlainObject(e) && typeof e.sha256 === 'string',
  );
  const blockers = [];
  const missingSamples = [];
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
      shas.size === 0 ||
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
      blockers.push(
        `【缺门禁 9 · GUI_VISUAL_INSPECTION_MISSING】已产出通过态真屏截图但尚未视觉目检！请由总管或 pstack-qa-monkey 调用 read_file 目检至少 1 张截图（${samples.join(', ')}）后再交差！`,
      );
    }
  }
  return { required: true, ok: blockers.length === 0, missingSamples, blockers };
}

function loadLatestTaskContract(workspaceDir) {
  if (!workspaceDir) return null;
  const auditDir = join(resolve(workspaceDir), '.audit');
  if (!existsSync(auditDir)) return null;
  try {
    for (const f of readdirSync(auditDir)
      .filter((x) => /^contract-.+\.json$/i.test(x))
      .sort((a, b) => statSync(join(auditDir, b)).mtimeMs - statSync(join(auditDir, a)).mtimeMs)) {
      const doc = safeReadJson(join(auditDir, f), null);
      if (isPlainObject(doc) && typeof doc.taskId === 'string' && doc.taskId.trim()) return doc;
    }
  } catch {}
  return null;
}

function isLatestContractFailed(workspaceDir, state, contract = null) {
  if (!workspaceDir) return false;
  const resolved = isPlainObject(contract) ? contract : loadLatestTaskContract(workspaceDir);
  const taskId = typeof resolved?.taskId === 'string' ? resolved.taskId.trim() : '';
  if (!taskId) return false;
  const lp = join(resolve(workspaceDir), '.audit', `verify-latest-${taskId}.json`);
  const ld = existsSync(lp) ? safeReadJson(lp, null) : null;
  try {
    return Boolean(isPlainObject(ld) && ld.ok === false && (state?.runtimeVerifyPassedAt || 0) <= statSync(lp).mtimeMs);
  } catch {
    return false;
  }
}

const resetCircuitBreakerFields = (state) => {
  if (!isPlainObject(state)) return;
  state.circuitBreaker = {
    tripped: false,
    trippedAt: 0,
    totalTrips: state.circuitBreaker?.totalTrips || 0,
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
};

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

  const preReasonKinds =
    Array.isArray(cbStatus.reasonKinds) && cbStatus.reasonKinds.length > 0
      ? cbStatus.reasonKinds
      : deriveCircuitBreakerReasonKinds({
          blockingReasons: cbStatus.blockingReasons,
          missingRoles: cbStatus.missingRoles,
        });
  const hasStateTamper =
    isPlainObject(state?.snapshotTamperDetected) &&
    Array.isArray(state.snapshotTamperDetected.driftedFiles) &&
    state.snapshotTamperDetected.driftedFiles.length > 0;
  if (preReasonKinds.includes('SNAPSHOT_TAMPER') || hasStateTamper) {
    return { action: 'keep', tripped: true, reason: 'SNAPSHOT_TAMPER', cbStatus };
  }

  const root = resolve(workspaceDir);
  const resolvedProfile = isPlainObject(profile) ? profile : loadProjectProfile(root);
  const resolvedContract = isPlainObject(contract) ? contract : loadLatestTaskContract(root);
  const realPlats = detectProjectRealPlatforms(root, resolvedProfile);
  const trackDec = resolveDeliveryTrack({ root, profile: resolvedProfile, state, fp, contract: resolvedContract });
  const reqPlats =
    cbStatus.requiredPlatforms.length > 0
      ? cbStatus.requiredPlatforms
      : trackDec.targetPlatforms.length > 0
        ? trackDec.targetPlatforms
        : realPlats;
  const robot = resolveProjectRobotReadiness(root, resolvedProfile, reqPlats, realPlats);
  const curDigest = fp?.productCodeDigest || fp?.digest || null;
  const sameTree = Boolean(!cbStatus.treeDigest || (curDigest && curDigest === cbStatus.treeDigest));
  const reasonKinds =
    Array.isArray(cbStatus.reasonKinds) && cbStatus.reasonKinds.length > 0
      ? cbStatus.reasonKinds
      : deriveCircuitBreakerReasonKinds({
          blockingReasons: cbStatus.blockingReasons,
          missingRoles: cbStatus.missingRoles,
        });
  const inv = state?.invalidatedAt || 0;
  const reqFresh = getRequiredFreshSince(state);
  const contractFailed = isLatestContractFailed(root, state, resolvedContract);
  const sep = evaluateSeparationOfPowersCore({
    root,
    state,
    fp,
    profile: resolvedProfile,
    host,
    trackDecision: trackDec,
    extraRequiredRoles: cbStatus.missingRoles,
  });
  const checkTargets =
    robot.status === 'READY' && robot.targets.length > 0
      ? robot.targets
      : reqPlats.map((p) => ({ key: p, platform: p }));
  const loadTargetProof = (tgt) =>
    inspectValidRuntimeProofOnDisk(root, {
      platform: tgt.key,
      sinceMs: getRequiredFreshSince(state, tgt.platform || tgt.key),
      fp,
      currentTreeDigest: curDigest,
      invalidatedAt: inv,
      profile: resolvedProfile,
    });
  const baseEvTs = Math.max(0, Math.max(state?.codeMutatedAt || 0, inv) - 5000);

  if (
    reasonKinds.length === 1 &&
    reasonKinds[0] === 'VISUAL_INSPECTION_ONLY' &&
    sameTree &&
    (state?.codeMutatedAt || 0) <= cbStatus.trippedAtMs &&
    !state?.lastRuntimeVerifyFailed &&
    !state?.lastTestFailed &&
    inv <= cbStatus.trippedAtMs &&
    !contractFailed &&
    sep.ok
  ) {
    const vPlats = trackDec.targetPlatforms.length > 0 ? trackDec.targetPlatforms : reqPlats;
    const vRobot = resolveProjectRobotReadiness(root, resolvedProfile, vPlats, realPlats);
    if (vRobot.status === 'MISSING_ROBOT') return { action: 'keep', tripped: true, reason: 'MISSING_ROBOT', cbStatus };
    const vTargets =
      vRobot.status === 'READY' && vRobot.targets.length > 0
        ? vRobot.targets
        : vPlats.map((p) => ({ key: p, platform: p }));
    const proofs = [];
    const passMap = collectLatestPassAtByPlatform(root, Math.max(state?.codeMutatedAt || 0, inv), fp, inv);
    let allValid = true;
    for (const tgt of vTargets) {
      const p = loadTargetProof(tgt);
      if (!(
        p.ok &&
        p.source === 'signed_receipt' &&
        Number(p.doc?.schema || 0) >= 5 &&
        p.doc?.qaAudit?.ok === true &&
        Number(p.doc?.qaAudit?.violationCount ?? -1) === 0
      )) {
        allValid = false;
        break;
      }
      proofs.push(p);
      const nk = normalizeEvidencePlatformToken(tgt.platform || tgt.key) || 'runtime';
      passMap[nk] = Math.max(passMap[nk] || 0, Number(p.doc?.verifiedAtMs || 0));
    }
    const evFail = allValid
      ? checkRecentEvidenceFailure(root, baseEvTs, { coveredPlatforms: vPlats, latestPassAtByPlatform: passMap })
      : 'RECEIPT_INVALID';
    const vi =
      allValid && !evFail
        ? checkVisualInspectionSatisfied({
            state,
            proofs,
            profile: resolvedProfile,
            tier: sep.tier,
            host,
            reqFresh,
            invalidatedAt: inv,
          })
        : { ok: false };
    if (allValid && !evFail && vi.ok) {
      clearCircuitBreaker(root);
      resetCircuitBreakerFields(state);
      return { action: 'cleared', mode: 'visual_inspection_only', tripped: false, cbStatus };
    }
    return { action: 'keep', tripped: true, reason: 'VISUAL_INSPECTION_PENDING', cbStatus };
  }

  const proofs = [];
  const passMap = collectLatestPassAtByPlatform(root, Math.max(state?.codeMutatedAt || 0, inv), fp, inv);
  const nextPassSet = new Set(cbStatus.passedPlatforms);
  const nextFailSet = new Set(cbStatus.failedPlatforms);
  const nextPendSet = new Set(cbStatus.pendingPlatforms);
  let allPostTrip = robot.status !== 'MISSING_ROBOT';
  if (checkTargets.length > 0) {
    for (const tgt of checkTargets) {
      const p = loadTargetProof(tgt);
      if (isPostTripAuditedReceipt(p, cbStatus.trippedAtMs)) {
        proofs.push(p);
        const cov =
          Array.isArray(p.doc?.coveredPlatforms) && p.doc.coveredPlatforms.length > 0
            ? p.doc.coveredPlatforms
            : tgt.platform
              ? [tgt.platform]
              : [];
        for (const cp of cov) {
          const nk = normalizeEvidencePlatformToken(cp);
          if (nk) {
            passMap[nk] = Math.max(passMap[nk] || 0, Number(p.doc?.verifiedAtMs || 0));
            nextPassSet.add(nk);
            nextFailSet.delete(nk);
            nextPendSet.delete(nk);
          }
        }
      } else allPostTrip = false;
    }
  } else
    allPostTrip = Boolean(
      realPlats.length === 0 &&
      robot.validEntries.length === 0 &&
      (state?.anyTestPassedAt || 0) > cbStatus.trippedAtMs &&
      !state?.lastTestFailed,
    );

  const evFail = checkRecentEvidenceFailure(root, baseEvTs, {
    coveredPlatforms: reqPlats,
    latestPassAtByPlatform: passMap,
  });
  const vi = checkVisualInspectionSatisfied({
    state,
    proofs,
    profile: resolvedProfile,
    tier: sep.tier,
    host,
    reqFresh,
    invalidatedAt: inv,
  });
  if (
    allPostTrip &&
    !state?.lastRuntimeVerifyFailed &&
    !state?.lastTestFailed &&
    !evFail &&
    !contractFailed &&
    sep.ok &&
    vi.ok
  ) {
    clearCircuitBreaker(root);
    resetCircuitBreakerFields(state);
    return { action: 'cleared', mode: 'full_recovery', tripped: false, cbStatus };
  }

  const nextPassed = [...nextPassSet];
  const nextFailed = [...nextFailSet];
  const nextPending = [...nextPendSet];
  const changed =
    nextPassed.join(',') !== cbStatus.passedPlatforms.join(',') ||
    nextFailed.join(',') !== cbStatus.failedPlatforms.join(',') ||
    nextPending.join(',') !== cbStatus.pendingPlatforms.join(',');
  let writeError = null;
  if (changed && isPlainObject(state)) {
    Object.assign(state.circuitBreaker, {
      passedPlatforms: nextPassed,
      failedPlatforms: nextFailed,
      pendingPlatforms: nextPending,
    });
    try {
      writeSignedCircuitBreaker(root, {
        trippedAtMs: cbStatus.trippedAtMs,
        totalTrips: state.circuitBreaker?.totalTrips || 1,
        treeDigest: curDigest || cbStatus.treeDigest,
        requiredPlatforms: cbStatus.requiredPlatforms,
        passedPlatforms: nextPassed,
        failedPlatforms: nextFailed,
        pendingPlatforms: nextPending,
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
    passedPlatforms: nextPassed,
    failedPlatforms: nextFailed,
    pendingPlatforms: nextPending,
    ...(writeError ? { writeError } : {}),
  };
}

function hasMatchingVerifiedReceipt(workspaceDir, fp, state) {
  const digest = fp?.productCodeDigest || fp?.digest;
  if (!workspaceDir || !digest) return false;
  const root = resolve(workspaceDir);
  const profile = loadProjectProfile(root);
  const realPlats = detectProjectRealPlatforms(root, profile);
  const reqPlats =
    (state?.builtPlatforms || []).length > 0
      ? state.builtPlatforms
      : (state?.changedProductPlatforms || []).length > 0
        ? state.changedProductPlatforms
        : realPlats;
  const robot = resolveProjectRobotReadiness(root, profile, reqPlats, realPlats);
  if (robot.status !== 'READY' || robot.targets.length === 0) return false;
  const inv = state?.invalidatedAt || 0;
  return robot.targets.every((tgt) => {
    const p = inspectValidRuntimeProofOnDisk(root, {
      platform: tgt.key,
      sinceMs: 0,
      fp,
      currentTreeDigest: digest,
      invalidatedAt: inv,
      profile,
    });
    const docDig = p.doc?.layeredDigests?.productCodeDigest || p.doc?.treeDigest;
    return p.ok && p.source === 'signed_receipt' && docDig === digest;
  });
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
  const resolvedCb = cbStatus || (workspaceDir ? readSignedCircuitBreaker(workspaceDir, state) : null);
  const cid = String(conversationId || '').trim();
  const isSub = Boolean(
    cid && Array.isArray(state.knownSubagentConversationIds) && state.knownSubagentConversationIds.includes(cid),
  );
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
  if (resolvedCb?.tripped || resolvedCb?.corrupt || state.circuitBreaker?.tripped)
    return { reconciled: false, anchorUpdated, reason: 'CIRCUIT_BREAKER_ACTIVE' };
  if ((state.deliveredToDesktopAt || 0) > 0 || (state.lastLiveInstallAt || 0) > 0)
    return { reconciled: false, anchorUpdated, reason: 'DELIVERY_OR_INSTALL_PENDING' };
  if ((fp.codeChangedFiles || []).length > 0) return { reconciled: false, anchorUpdated, reason: 'GIT_TREE_DIRTY' };

  const hasResidual =
    (state.codeMutatedAt || 0) > 0 ||
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
    (state.lastPreprodDeployAt || 0) > 0 ||
    (state.builtPlatforms || []).length > 0 ||
    Boolean(state.lastRuntimeVerifyFailed) ||
    Boolean(state.lastTestFailed) ||
    (state.invalidatedAt || 0) > 0 ||
    state.activeVerifyRun !== null ||
    Boolean(state.baselineTreeDigest && fp.productCodeDigest && state.baselineTreeDigest !== fp.productCodeDigest);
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
    fp.productCodeDigest &&
    state.formalReleaseTreeDigest === fp.productCodeDigest &&
    (state.codeMutatedAt || 0) <= state.lastFormalReleaseAt &&
    (state.lastCandidateBuildAt || 0) <= state.lastFormalReleaseAt,
  );
  const hasRedFlag = Boolean(state.lastRuntimeVerifyFailed || state.lastTestFailed || (state.invalidatedAt || 0) > 0);
  const hasMutation = (state.codeMutatedAt || 0) > 0;
  const noPendingWork =
    !hasMutation &&
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) === 0 &&
    (state.lastPreprodDeployAt || 0) === 0;
  const sessionSwitched = Boolean(
    cid && !isSub && state.lastSessionConversationId && cid !== state.lastSessionConversationId,
  );
  const lastAct = Math.max(
    Number(state.updatedAt || 0),
    Number(state.codeMutatedAt || 0),
    Number(state.lastCandidateBuildAt || 0),
    Number(state.invalidatedAt || 0),
  );
  const headSafeToSettle =
    headChanged &&
    (sessionSwitched || isSessionStart) &&
    ((!hasRedFlag && !hasMutation) || hasMatchingVerifiedReceipt(workspaceDir, fp, state));
  const reason = headSafeToSettle
    ? 'HEAD_CHANGED'
    : formalSettled
      ? 'FORMAL_RELEASE_SETTLED'
      : noPendingWork && sessionSwitched
        ? 'SESSION_SWITCHED_CLEAN_TREE'
        : noPendingWork && lastAct > 0 && now - lastAct > STALE_RESIDUAL_MS
          ? 'STALE_RESIDUAL_CLEAN_TREE'
          : '';
  if (!reason) return { reconciled: false, anchorUpdated, reason: 'ACTIVE_SESSION_WORK' };

  Object.assign(state, {
    baselineTreeDigest: fp.productCodeDigest || state.baselineTreeDigest,
    baselineHead: curHead || state.baselineHead,
    baselineCapturedAt: now,
    lastSessionConversationId: cid && !isSub ? cid : state.lastSessionConversationId,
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
    lastRuntimeVerifyFailed: false,
    lastRuntimeVerifyFailure: null,
    lastTestFailed: false,
    lastTestFailureReason: null,
    invalidatedAt: 0,
    activeVerifyRun: null,
    stopBlockCount: 0,
    lastStopBlockFingerprint: null,
  });
  return { reconciled: true, anchorUpdated: true, reason };
}

function listOsProcesses() {
  if (process.platform === 'win32') {
    const psScript =
      'Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine,CreationDate | ConvertTo-Json -Compress';
    const run = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psScript], {
      encoding: 'utf8',
      timeout: 3500,
      windowsHide: true,
    });
    if (run.status !== 0 || !run.stdout) return [];
    try {
      const parsed = JSON.parse(run.stdout.trim());
      const rows = Array.isArray(parsed) ? parsed : [parsed];
      const now = Date.now();
      return rows
        .filter((r) => isPlainObject(r) && Number.isFinite(Number(r.ProcessId)))
        .map((r) => {
          let ageMs = 0;
          if (typeof r.CreationDate === 'string') {
            const msM = r.CreationDate.match(/\/Date\((\d+)\)\//);
            const ts = msM ? Number(msM[1]) : Date.parse(r.CreationDate);
            if (Number.isFinite(ts) && ts > 0) ageMs = Math.max(0, now - ts);
          }
          return {
            pid: Number(r.ProcessId),
            ppid: Number(r.ParentProcessId || 0),
            name: String(r.Name || '')
              .toLowerCase()
              .replace(/\.exe$/i, ''),
            commandLine: String(r.CommandLine || ''),
            ageMs,
          };
        });
    } catch {
      return [];
    }
  }

  const run = spawnSync('ps', ['-eo', 'pid=,ppid=,etimes=,comm=,args='], {
    encoding: 'utf8',
    timeout: 3000,
  });
  if (run.status !== 0 || !run.stdout) return [];
  const out = [];
  for (const line of run.stdout.split(/\r?\n/)) {
    const m = line.trim().match(/^(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+([\s\S]+)$/);
    if (!m) continue;
    out.push({
      pid: Number(m[1]),
      ppid: Number(m[2]),
      ageMs: Number(m[3]) * 1000,
      name: basename(m[4]).toLowerCase(),
      commandLine: m[5],
    });
  }
  return out;
}

export function sweepOrphanProcesses({ workspaceDir, thresholdMs = 30 * 60 * 1000, dryRun = false } = {}) {
  if (process.env.STUDIO_ZOMBIE_SWEEP_DISABLE === '1') {
    return { ok: true, skipped: true, reason: 'DISABLED_BY_ENV', matched: [], killed: [] };
  }
  if (!workspaceDir) {
    return { ok: false, skipped: true, reason: 'MISSING_WORKSPACE_DIR', matched: [], killed: [] };
  }
  const wsAbs = resolve(workspaceDir);
  const wsNorm = wsAbs.replace(/\\/g, '/').toLowerCase();
  const wsBack = wsAbs.replace(/\//g, '\\').toLowerCase();
  const procs = listOsProcesses();

  const byPid = new Map(procs.map((p) => [p.pid, p]));
  const protectedPids = new Set([process.pid, process.ppid].filter((x) => Number.isFinite(x) && x > 0));
  let cur = process.ppid;
  for (let hop = 0; hop < 12 && cur > 0; hop++) {
    protectedPids.add(cur);
    cur = byPid.get(cur)?.ppid || 0;
  }

  const matched = [];
  const killed = [];
  for (const proc of procs) {
    if (protectedPids.has(proc.pid)) continue;
    if (!ORPHAN_PROCESS_WHITELIST.has(proc.name)) continue;
    if (proc.ageMs < thresholdMs) continue;
    const cmdLower = proc.commandLine.toLowerCase();
    if (!cmdLower.includes(wsNorm) && !cmdLower.includes(wsBack)) continue;

    matched.push({
      pid: proc.pid,
      name: proc.name,
      ageMs: proc.ageMs,
      commandLine: scrubText(proc.commandLine).slice(0, 160),
    });

    if (!dryRun) {
      let okKill = false;
      try {
        if (process.platform === 'win32') {
          const kr = spawnSync('taskkill', ['/PID', String(proc.pid), '/T', '/F'], {
            encoding: 'utf8',
            timeout: 3000,
            windowsHide: true,
          });
          okKill = kr.status === 0;
        } else {
          process.kill(proc.pid, 'SIGTERM');
          okKill = true;
        }
      } catch {
        okKill = false;
      }
      if (okKill) killed.push(proc.pid);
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
  const maxToolCalls = Number.isFinite(thresholds?.maxToolCalls) ? thresholds.maxToolCalls : 25;
  const maxImageReads = Number.isFinite(thresholds?.maxImageReads) ? thresholds.maxImageReads : 4;
  const maxTranscriptBytes = Number.isFinite(thresholds?.maxTranscriptBytes)
    ? thresholds.maxTranscriptBytes
    : 400 * 1024;

  const targetState = isPlainObject(state) ? state : createEmptyGateState(workspaceDir);
  if (!isPlainObject(targetState.sessionHealth)) {
    targetState.sessionHealth = {
      toolCalls: 0,
      imageReads: 0,
      transcriptBytes: 0,
      lastHandoffAt: 0,
      handoffCount: 0,
      warnedAt: 0,
    };
  }
  const health = targetState.sessionHealth;
  if (toolName) health.toolCalls = Number(health.toolCalls || 0) + 1;
  if (isImageRead) health.imageReads = Number(health.imageReads || 0) + 1;
  if (transcriptPath && existsSync(transcriptPath)) {
    try {
      health.transcriptBytes = statSync(transcriptPath).size;
    } catch {}
  }

  const hitCritical =
    health.toolCalls >= Math.ceil(maxToolCalls * 1.5) ||
    health.imageReads >= Math.ceil(maxImageReads * 1.5) ||
    health.transcriptBytes >= Math.ceil(maxTranscriptBytes * 1.5);
  const hitWarn =
    hitCritical ||
    health.toolCalls >= maxToolCalls ||
    health.imageReads >= maxImageReads ||
    health.transcriptBytes >= maxTranscriptBytes;
  const level = hitCritical ? 'critical' : hitWarn ? 'warn' : 'ok';

  let handoffWritten = false;
  let handoffPath = '';
  const now = Date.now();

  if (hitWarn && workspaceDir && existsSync(workspaceDir)) {
    const root = resolve(workspaceDir);
    handoffPath = join(root, '.audit', 'handoff-latest.md');
    const changedCount = (fp?.productChangedFiles || fp?.codeChangedFiles || targetState.mutatedFiles || []).length;
    const track = targetState.trackOverride || 'quick';
    const failCount = isPlainObject(targetState.consecutiveFailures)
      ? Object.keys(targetState.consecutiveFailures).length
      : 0;
    const kb = Math.round((health.transcriptBytes || 0) / 1024);
    const lines = [
      '# Studio Session Handoff',
      `- updatedAt: ${new Date(now).toISOString()}`,
      `- healthLevel: ${level} (tools=${health.toolCalls}, images=${health.imageReads}, transcriptKB=${kb})`,
      `- track: ${track}`,
      `- gitHead: ${fp?.head || 'unknown'}`,
      `- changedFiles: ${changedCount}`,
      `- builtPlatforms: ${(targetState.builtPlatforms || []).join(', ') || 'none'}`,
      `- consecutiveFailures: ${failCount}`,
      `- lastFailure: ${scrubText(targetState.lastRuntimeVerifyFailure || targetState.lastTestFailureReason || 'none').slice(0, 120)}`,
      '- nextAction: 若上下文偏满请发送 /compact 或新开窗口后读取本文件继续收口',
    ];
    try {
      ensureDir(join(root, '.audit'));
      atomicWriteText(handoffPath, `${lines.slice(0, 15).join('\n')}\n`);
      handoffWritten = true;
      health.lastHandoffAt = now;
      health.handoffCount = Number(health.handoffCount || 0) + 1;
      health.warnedAt = now;
    } catch {
      handoffWritten = false;
    }
  }

  return {
    ok: true,
    level,
    shouldCompact: hitWarn,
    handoffWritten,
    handoffPath,
    metrics: {
      toolCalls: health.toolCalls,
      imageReads: health.imageReads,
      transcriptBytes: health.transcriptBytes,
    },
  };
}

const WEAK_RECOVER_BIN_RE = /^(?:true|:|echo|printf|write-output|rem|exit)$/i;
const UNSAFE_RECOVER_META_RE = /[|&;><`\r\n\0]|\$\(/;

export function recoverCorruptStudioState({ workspaceDir, confirmOwner = '', verifyCmd = '', verifyArgs = [] } = {}) {
  const root = resolve(workspaceDir || process.cwd());
  const reason = String(confirmOwner || '').trim();
  if (reason.replace(/[\s\p{P}\p{S}]+/gu, '').length < 6) {
    return {
      ok: false,
      code: 'RECOVER_OWNER_CONFIRMATION_REQUIRED',
      reason: 'recover-state 必须通过 --confirm-owner 提供老板确认说明（至少 6 个有效字符）',
    };
  }

  const trimmedCmd = String(verifyCmd || '').trim();
  if (!trimmedCmd) {
    return {
      ok: false,
      code: 'RECOVER_VERIFY_CMD_REQUIRED',
      reason: 'recover-state 必须通过 --cmd 指定并真实跑通项目验收/测试命令后才允许重置受损或篡改状态',
    };
  }
  let execBin = trimmedCmd;
  let execArgs = Array.isArray(verifyArgs) ? [...verifyArgs] : [];
  if (execArgs.length === 0 && /\s/.test(trimmedCmd) && !existsSync(trimmedCmd)) {
    if (UNSAFE_RECOVER_META_RE.test(trimmedCmd)) {
      return {
        ok: false,
        code: 'RECOVER_UNSAFE_SHELL_CMD',
        reason: 'recover-state 拒绝包含 Shell 管道/连接符/重定向/命令替换的 --cmd，请传入单一可执行命令与参数',
      };
    }
    const toks = tokenizeShellWords(trimmedCmd);
    if (toks.length === 0) {
      return {
        ok: false,
        code: 'RECOVER_VERIFY_CMD_REQUIRED',
        reason: 'recover-state 必须通过 --cmd 指定并真实跑通项目验收/测试命令后才允许重置受损或篡改状态',
      };
    }
    execBin = toks[0];
    execArgs = toks.slice(1);
  }
  const cmdBase = basename(execBin.replace(/^["']|["']$/g, '')).replace(/\.(?:exe|cmd|bat)$/i, '');
  if (WEAK_RECOVER_BIN_RE.test(cmdBase)) {
    return {
      ok: false,
      code: 'RECOVER_WEAK_VERIFY_CMD',
      reason: `recover-state 拒绝空壳命令 (${execBin})，必须执行真实测试或全功能验收机器人`,
    };
  }

  const run = spawnCommandCrossPlatform(execBin, execArgs, {
    cwd: root,
    encoding: 'utf8',
    windowsHide: true,
    maxBuffer: 64 * 1024 * 1024,
    timeout: 300_000,
  });
  if (run.status !== 0 || run.error) {
    return {
      ok: false,
      code: 'RECOVER_VERIFY_FAILED',
      exitCode: run.status ?? 1,
      reason: `恢复前验收命令执行失败: ${run.error?.message || `exit=${run.status}`}`,
    };
  }

  const auditDir = join(root, '.audit');
  const archived = [];
  if (existsSync(auditDir)) {
    const archiveDir = join(auditDir, 'archive', `corrupt-${Date.now()}`);
    const moveToArchive = (absPath) => {
      try {
        ensureDir(archiveDir);
        const dst = join(archiveDir, basename(absPath));
        renameSync(absPath, dst);
        archived.push(basename(absPath));
      } catch {
        try {
          unlinkSync(absPath);
          archived.push(`${basename(absPath)}(removed)`);
        } catch {}
      }
    };

    const cbPath = join(auditDir, 'gate-circuit-breaker.json');
    if (existsSync(cbPath)) {
      moveToArchive(cbPath);
    }
    try {
      for (const name of readdirSync(auditDir)) {
        if (!/^runtime-verify-.+\.json$/i.test(name)) continue;
        const full = join(auditDir, name);
        const doc = safeReadJson(full, null);
        if (!doc || !verifyReceiptSignature(doc, root)) {
          moveToArchive(full);
        }
      }
    } catch {}
  }

  const statePath = getGateStatePath(root);
  const state = loadGateState(statePath, root);
  state.circuitBreaker = {
    tripped: false,
    trippedAt: 0,
    totalTrips: state.circuitBreaker?.totalTrips || 0,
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
  state.stopBlockCount = 0;
  state.lastStopBlockFingerprint = null;
  state.snapshotTamperDetected = null;
  state.snapshotTamperClearedAt = Date.now();
  state.lastGreenClearedAt = Date.now();
  saveGateState(statePath, state);
  try {
    recordGateDecisionEvent(root, {
      from: 'pstack-mode',
      to: 'studio-engine.mjs',
      agent: 'studio-engine.mjs',
      task: 'recover-state',
      badge: '🛠️ 状态恢复',
      title: '经老板确认与验收重跑恢复受损门禁状态',
      message: `老板确认说明: ${scrubText(reason)}\n归档文件: ${archived.join(', ') || '(无)'}`,
      decision: `recover-state 恢复完成 (${scrubText(reason)})`,
      diff: archived.join(', ') || '-',
      verificationCmd: [execBin, ...execArgs].join(' '),
      result: 'RECOVERED',
      conclusion: 'RECOVERED',
    });
  } catch {}
  try {
    recordTrustedProtectedSnapshot(root);
  } catch {}

  return {
    ok: true,
    code: 'STATE_RECOVERED',
    workspaceDir: root,
    confirmOwner: scrubText(reason),
    archived,
    recoveredAt: new Date().toISOString(),
  };
}
