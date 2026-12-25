import { spawnSync } from 'node:child_process';
import { existsSync, lstatSync, readFileSync, statSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, extname, join, resolve } from 'node:path';
import {
  atomicWriteJson,
  atomicWriteText,
  ensureDir,
  isPlainObject,
  loadProjectProfile,
  normRelPosix,
  safeReadJson,
  scrubText,
  sha256Text,
} from './fs-safety.mjs';
import { CANONICAL_SUBAGENT_ROLES } from './collab-ledger.mjs';
import { normalizeCommandForSignature } from './shell-parse.mjs';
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
  checkRecentEvidenceFailure,
  inspectValidRuntimeProofOnDisk,
  normalizeEvidencePlatformToken,
  readSignedCircuitBreaker,
} from './receipt.mjs';

const STATE_FALLBACK_DIR = join(homedir(), '.gemini', 'config', 'studio-gate-states');
const MAX_VISUAL_INSPECTIONS = 64;
const MAX_SUBAGENT_CONV_MAP = 80;
const QUICK_PLATFORM_PRIORITY = ['desktop', 'web', 'server', 'android'];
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
  /(?:exitCode|exit\s*code|status[=:\s]+[1-9]|ERR_[A-Z0-9_]+|ENOENT|EACCES|EPERM|ECONNREFUSED|ETIMEDOUT|Error:|Exception|FAIL|FAILED|stderr|traceback|panic|adb|no devices|unauthorized|401|403|500|at\s+\S+:\d+)/i;
const PLACEHOLDER_EVIDENCE_RE =
  /^(?:none|null|n\/a|na|todo|tbd|unknown|error|failed|阻塞|报错|环境问题|暂无|无|test)+$/i;
const RELEASE_INTENT_RE =
  /(?:正式发版|全端发版|全端发布|发正式版|发布\s*release|全量回归|git\s+push|release\s+track|双端正式)/i;
const ORPHAN_PROCESS_WHITELIST = new Set([
  'node', 'pwsh', 'powershell', 'playwright', 'chrome', 'chromium', 'msedge',
  'python', 'python3', 'cargo', 'rustc', 'adb', 'java',
]);

function normalizePathKey(p) {
  return resolve(String(p || '')).replace(/\\/g, '/').toLowerCase();
}

function isScratchOrAuditPath(relOrAbs) {
  const norm = String(relOrAbs || '').replace(/\\/g, '/').toLowerCase();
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
  const segs = String(relPath || '').replace(/\\/g, '/').split('/').filter(Boolean);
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
  const baseDir = process.env.STUDIO_GATE_STATE_DIR || STATE_FALLBACK_DIR || join(tmpdir(), 'studio-gate-states');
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
    baselineCapturedAt: 0,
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
        mutatedFilesAtAudit: Array.isArray(rawSubs[role].mutatedFilesAtAudit) ? [...rawSubs[role].mutatedFilesAtAudit] : [],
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
  };

  merged.mutatedFiles = Array.isArray(parsed.mutatedFiles) ? [...parsed.mutatedFiles] : [];
  merged.changedProductPlatforms = Array.isArray(parsed.changedProductPlatforms) ? [...parsed.changedProductPlatforms] : [];
  merged.changedTestPlatforms = Array.isArray(parsed.changedTestPlatforms) ? [...parsed.changedTestPlatforms] : [];
  merged.builtPlatforms = Array.isArray(parsed.builtPlatforms) ? [...parsed.builtPlatforms] : [];
  merged.deliveredTargets = Array.isArray(parsed.deliveredTargets) ? [...parsed.deliveredTargets] : [];
  merged.knownSubagentConversationIds = Array.isArray(parsed.knownSubagentConversationIds) ? [...parsed.knownSubagentConversationIds] : [];
  merged.writerConversationIds = Array.isArray(parsed.writerConversationIds) ? [...parsed.writerConversationIds] : [];
  merged.pendingSubagentCalls = Array.isArray(parsed.pendingSubagentCalls)
    ? parsed.pendingSubagentCalls.filter((x) => isPlainObject(x) && Number(x.startedAt || 0) > 0)
    : [];
  merged.runtimeVerifyPlatforms = isPlainObject(parsed.runtimeVerifyPlatforms) ? { ...parsed.runtimeVerifyPlatforms } : {};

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

  const rawBuildByPlat = isPlainObject(parsed.lastCandidateBuildAtByPlatform) ? parsed.lastCandidateBuildAtByPlatform : {};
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
  state.schema = 4;
  state.lastBuildAt = state.lastCandidateBuildAt || 0;
  state.updatedAt = Date.now();
  atomicWriteJson(statePath, state);
  return statePath;
}

function getRequiredFreshSinceLocal(state, platform = null) {
  const base = Math.max(state?.codeMutatedAt || 0, state?.invalidatedAt || 0);
  const normPlat = platform ? normalizeEvidencePlatformToken(platform) : null;
  const byPlat = isPlainObject(state?.lastCandidateBuildAtByPlatform) ? state.lastCandidateBuildAtByPlatform : null;
  const hasScopedBuildMap = Boolean(byPlat && Object.keys(byPlat).length > 0);
  const unscopedTs = Number(state?.lastUnscopedCandidateBuildAt || 0);
  if (normPlat) {
    if (hasScopedBuildMap || unscopedTs > 0) {
      return Math.max(base, Number(byPlat?.[normPlat] || 0), unscopedTs);
    }
    return Math.max(base, state?.lastCandidateBuildAt || state?.lastBuildAt || 0);
  }
  return Math.max(base, state?.lastCandidateBuildAt || state?.lastBuildAt || 0);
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

  const fpChangedFiles = fp?.isGit === false ? [] : (fp?.productChangedFiles || fp?.codeChangedFiles || []);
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

  const envTrack = String(process.env.STUDIO_TRACK || '').trim().toLowerCase();
  const stateOverride = state?.trackOverride || null;
  const contractText = `${contract?.objective || ''} ${contract?.rawInput || ''} ${contract?.summary || ''}`;
  const contractForcesRelease =
    contract?.track === 'release' ||
    contract?.releaseMode === true ||
    RELEASE_INTENT_RE.test(contractText);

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
  const explicitCandidates = [
    explicitCmdPlat,
    contract?.targetPlatform,
    state?.explicitTargetPlatform,
  ].filter(Boolean);

  let primary = pickByPriority(explicitCandidates, realPlatforms);
  if (!primary && buildCls && (buildCls.kind === 'desktop_delivery' || buildCls.kind === 'live_install')) {
    primary = pickByPriority(buildCls.platforms, realPlatforms);
  }
  if (!primary && (state?.deliveredToDesktopAt || 0) > 0) {
    const delPlats = detectPlatformFromText((state.deliveredTargets || []).join(' '));
    primary = pickByPriority(delPlats.length > 0 ? delPlats : ['desktop'], realPlatforms);
  }
  if (!primary && buildCls?.kind === 'candidate_build' && buildCls.platforms.length > 0) {
    primary = pickByPriority(buildCls.platforms, realPlatforms);
  }
  if (!primary && Array.isArray(state?.builtPlatforms) && state.builtPlatforms.length > 0) {
    primary = pickByPriority([state.builtPlatforms[state.builtPlatforms.length - 1], ...state.builtPlatforms], realPlatforms);
  }
  if (!primary) {
    const diffExclusive = [...new Set([...extractChangedProductPlatformsFromFp(fp), ...(state?.changedProductPlatforms || [])])];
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
      fp.head && fp.head !== 'UNBORN'
        ? ['-C', root, 'diff', '--numstat', 'HEAD']
        : ['-C', root, 'diff', '--numstat'];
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
        total += readFileSync(full, 'utf8').split(/\r?\n/).filter((l) => l.length > 0).length;
      } else {
        total += Math.ceil(st.size / 40);
      }
    } catch {}
  }
  return total;
}

export function classifyChangeTier(arg1, arg2, arg3, arg4) {
  const opts =
    isPlainObject(arg1) && !arg2
      ? arg1
      : { root: arg1, state: arg2, fp: arg3, profile: arg4, trackDecision: null };
  const root = opts.root ? resolve(opts.root) : '';
  const state = opts.state || {};
  const fp = opts.fp || {};
  const profile = opts.profile || (root ? loadProjectProfile(root) : null);
  const trackDecision =
    opts.trackDecision ||
    resolveDeliveryTrack({ root, profile, state, fp });

  const fpChangedFiles = fp?.isGit === false ? [] : (fp?.productChangedFiles || fp?.codeChangedFiles || []);
  const substantiveFiles = [
    ...new Set([...(state?.mutatedFiles || []), ...fpChangedFiles]),
  ]
    .map((f) => normRelPosix(f))
    .filter(isSubstantiveCodePath)
    .sort();

  const hasBuild =
    (state?.lastCandidateBuildAt || state?.lastBuildAt || 0) > 0 ||
    (state?.lastFormalReleaseAt || 0) > 0;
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

export function recordCommandFailure(state, { cmdStr = '', exitCode = 1, errorTail = '', fp = null } = {}) {
  if (!isPlainObject(state)) return null;
  if (!isPlainObject(state.consecutiveFailures)) state.consecutiveFailures = {};
  const sig = normalizeCommandForSignature(cmdStr);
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

export function clearCommandFailureOnSuccess(state, cmdStr = '') {
  if (!isPlainObject(state) || !isPlainObject(state.consecutiveFailures)) {
    return { cleared: false, previousRecord: null };
  }
  const sig = normalizeCommandForSignature(cmdStr);
  if (!sig || !state.consecutiveFailures[sig]) {
    return { cleared: false, previousRecord: null };
  }
  const previousRecord = state.consecutiveFailures[sig];
  delete state.consecutiveFailures[sig];
  return { cleared: true, previousRecord };
}

export function checkEarlyStopBeforeRun(state, cmdStr = '', fp = null) {
  if (process.env.STUDIO_EARLY_STOP_DISABLE === '1') return { blocked: false };
  if (!isPlainObject(state) || !isPlainObject(state.consecutiveFailures)) return { blocked: false };
  const sig = normalizeCommandForSignature(cmdStr);
  if (!sig) return { blocked: false };
  const rec = state.consecutiveFailures[sig];
  if (!isPlainObject(rec) || Number(rec.count || 0) < 2) return { blocked: false };

  const { productDigest, testDigest } = getFingerprintPair(fp);
  const unchanged =
    String(rec.productDigest || '') === productDigest &&
    String(rec.testDigest || '') === testDigest;
  if (!unchanged) {
    return { blocked: false, fingerprintChanged: true, previousCount: rec.count };
  }

  return {
    blocked: true,
    code: 'EARLY_STOP_CONSECUTIVE_FAILURE',
    sig,
    count: rec.count,
    lastExitCode: rec.lastExitCode,
    lastErrorTail: rec.lastErrorTail || '',
    reason: `【自治止损早停】命令 (${rec.cmdSample || sig}) 在代码与脚本零改动下已连续失败 ${rec.count} 次（最近退出码=${rec.lastExitCode}），禁止第 ${rec.count + 1} 次盲目重试！请先修改代码/脚本根因，或运行 studio-engine.mjs report-blocker 登记结构化阻塞向老板汇报。`,
  };
}

export function writeStructuredBlockerReport(workspaceDir, reportInput = {}) {
  if (!workspaceDir) throw new Error('BLOCKER_MISSING_WORKSPACE_DIR');
  const root = resolve(workspaceDir);
  const category = String(reportInput.category || '').trim().toUpperCase();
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
  return { ok: true, path: outPath, report: doc };
}

function parseBlockerFromAssistantMessage(msg) {
  const text = String(msg || '');
  if (!text.trim()) return null;

  let category = '';
  const catMatch =
    text.match(/(?:category|阻塞类别|阻塞类型)\s*[:：=]\s*`?(ENV_FAILURE|MISSING_AUTH_OR_CREDENTIAL|HUMAN_DECISION_REQUIRED|CONSECUTIVE_FAILURE_ESCALATION)`?/i) ||
    text.match(/\b(ENV_FAILURE|MISSING_AUTH_OR_CREDENTIAL|HUMAN_DECISION_REQUIRED|CONSECUTIVE_FAILURE_ESCALATION)\b/);
  if (catMatch) category = catMatch[1].toUpperCase();
  if (!category) return null;

  const optionLines = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    const optM =
      trimmed.match(/^(?:[-*]\s*)?(?:选项\s*[A-D1-9]|方案\s*[A-D1-9]|Option\s*[A-D1-9]|[A-D][.、):：]|[1-9][.、)])\s*(.+)$/i);
    if (optM && optM[1].trim().length >= 4) {
      optionLines.push(optM[1].trim());
    }
  }

  let evidence = '';
  const evMatch = text.match(/(?:报错证据|失败证据|错误日志|evidence)\s*[:：]\s*([^\n]+(?:\n(?!\s*(?:选项|方案|Option|[1-9][.、)]|[A-D][.、)])).+){0,4})/i);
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
      category: String(doc.category || '').trim().toUpperCase(),
      options: Array.isArray(doc.options) ? [...new Set(doc.options.map((x) => String(x || '').trim()).filter((x) => x.length >= 4))] : [],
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
    const cleanEv = String(parsed.evidence || '').replace(/\s+/g, ' ').trim();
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

function isPostTripAuditedReceipt(proof, trippedAtMs = 0) {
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
    const tgtFreshSince = state ? getRequiredFreshSinceLocal(state, tgt.platform || tgt.key) : requiredFreshSince;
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
            name: String(r.Name || '').toLowerCase().replace(/\.exe$/i, ''),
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

export function sweepOrphanProcesses({
  workspaceDir,
  thresholdMs = 30 * 60 * 1000,
  dryRun = false,
} = {}) {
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
