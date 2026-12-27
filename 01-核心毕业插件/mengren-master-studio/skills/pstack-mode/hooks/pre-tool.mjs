import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import {
  classifyProtectedRuntimeAsset,
  isPlainObject,
  loadProjectProfile,
  normRelPosix,
  normalizePathKey,
  safeReadJson,
} from '../core/fs-safety.mjs';
import {
  NON_BUILD_GIT_SUBCMDS,
  detectShellProtectedWriteTamper,
  extractSegmentHead,
  extractTargetWorkspacesFromCommand,
  isReadOnlyQueryCommand,
  isSafeReadOnlySegment,
  parseGitInvocation,
  tokenizeShellWords,
  unwrapSubshellCommands,
} from '../core/shell-parse.mjs';
import { evaluateDangerCommand } from '../core/danger-guard.mjs';
import {
  captureDesktopExecutablesMap,
  captureGovernanceCoreMap,
  ensureDesktopBaseline,
  isDesktopExecutablePath,
} from '../core/audit-snapshot.mjs';
import { detectRemoteTrustProfile, evaluateVerifiedRemoteCiEnforcement } from '../core/remote-trust.mjs';
import { captureLayeredGitFingerprint, classifyFileLayer } from '../core/fingerprint.mjs';
import { detectPlatformsFromPath, detectProjectRealPlatforms } from '../core/surface.mjs';
import {
  SCRIPTS_ROBOT_FILE_RE,
  classifyBuildOrReleaseCommand,
  collectRobotConfigEntries,
  commandMatchesFullAcceptSuite,
  detectPlatformFromText,
  discoverFullAcceptSuitesByPlatform,
  extractIndirectExecCommandsFromSegment,
  isCircuitBreakerBlockedGitOrGh,
  isDesktopDeliveryCommand,
  isLiveInstallOrDeployCommand,
  resolveProjectRobotReadiness,
} from '../core/robot-registry.mjs';
import {
  checkRecentEvidenceFailure,
  inspectValidRuntimeProofOnDisk,
  normalizeEvidencePlatformToken,
  readCircuitBreakerStatus,
} from '../core/receipt.mjs';
import {
  checkEarlyStopBeforeRun,
  evaluateCircuitBreakerServerBypass,
  getRequiredFreshSince,
  loadGateState,
  reconcileCrossSessionState,
  resolveDeliveryTrack,
  saveGateState,
} from '../core/blocker-circuit.mjs';
import { appendDecisionTsv } from '../core/collab-ledger.mjs';
import {
  extractSubagentRoleFromArgs,
  extractToolInvocation,
  getConversationId,
  isCodeProject,
  logGateEvent,
  matchesProjectVerifyCommand,
  prunePendingSubagents,
  resolveWorkspaceDir,
  resolveWorkspaceStatePath,
} from './hook-utils.mjs';

const SHARED_FRONTEND_RE = /^(?:app\/src|src|frontend|client|ui|components|pages|views|web\/src)\//i;
const CROSS_WS_CMD_HINT_RE =
  /(?:(?:^|[\s;|&])(?:cd|chdir|set-location|sl|pushd|push-location)\b|\s-C(?:\s|\S)|--git-dir|--work-tree|--prefix|--cwd|--manifest-path|\.(?:mjs|cjs|js|ts|py|ps1|sh|bat|cmd)\b)/i;
const DESKTOP_CMD_HINT_RE =
  /(?:Desktop|桌面|Copy-Item|\bcpi\b|\bcp\b|\bcopy\b|\bxcopy\b|\brobocopy\b|\bmv\b|Move-Item)/i;
const FAST_READONLY_DISQUALIFY_RE =
  /\b(?:node|python3?|py|pwsh|powershell|cmd|bash|sh|deno|bun|perl|ruby|start-process|saps|iex|invoke-expression|curl|wget|scp|rsync|tar|gh|npm|pnpm|yarn|cargo|gradle|gradlew|adb|tauri|docker|helm|twine|gem|dotnet|rm|remove-item|copy-item|cp|mv|move-item|set-content|out-file|tee)\b/i;

function isGitPushDryRun(cmd) {
  const segs = unwrapSubshellCommands(cmd);
  if (segs.length === 0) return false;
  let sawDryRunPush = false;
  for (const seg of segs) {
    const head = extractSegmentHead(seg);
    if (!head.firstWord || isSafeReadOnlySegment(head, seg)) continue;
    if (head.firstWord !== 'git') return false;
    const gi = parseGitInvocation(head.argsRest);
    if (gi.expandedShell) return false;
    if (NON_BUILD_GIT_SUBCMDS.has(gi.subcommand)) continue;
    if (gi.subcommand === 'push' && gi.subArgs.some((t) => t === '--dry-run' || t === '-n')) {
      sawDryRunPush = true;
      continue;
    }
    return false;
  }
  return sawDryRunPush;
}

export function ensureWorkspaceBaseline(workspaceDir, conversationId = '') {
  if (!workspaceDir || !isCodeProject(workspaceDir)) return null;
  const statePath = resolveWorkspaceStatePath(workspaceDir);
  const state = loadGateState(statePath, workspaceDir);
  const profile = loadProjectProfile(workspaceDir);
  const fp = captureLayeredGitFingerprint(workspaceDir, profile);
  const cbStatus = readCircuitBreakerStatus(workspaceDir, state);
  let dirty = false;
  if (!state.baselineTreeDigest && fp.productCodeDigest) {
    state.baselineTreeDigest = fp.productCodeDigest;
    state.baselineCapturedAt = Date.now();
    dirty = true;
  }
  const rec = reconcileCrossSessionState({ workspaceDir, state, fp, cbStatus, conversationId, isSessionStart: true });
  if (rec.reconciled || rec.anchorUpdated) dirty = true;
  if (dirty) saveGateState(statePath, state);
  return { statePath, state, fp };
}

export function findLatestTaskContract(root) {
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return null;
  let files = [];
  try {
    files = readdirSync(auditDir)
      .filter((f) => /^contract-.+\.json$/i.test(f))
      .map((f) => {
        const full = join(auditDir, f);
        return { full, mtimeMs: statSync(full).mtimeMs };
      })
      .sort((a, b) => b.mtimeMs - a.mtimeMs);
  } catch {
    return null;
  }
  for (const it of files) {
    const doc = safeReadJson(it.full, null);
    if (isPlainObject(doc) && typeof doc.taskId === 'string' && doc.taskId.trim())
      return { auditDir, contractPath: it.full, mtimeMs: it.mtimeMs, contract: doc };
  }
  return null;
}

export function computeRequiredPlatforms(root, profile, state, fp, contract = null) {
  const realPlats = detectProjectRealPlatforms(root, profile);
  const req = new Set();
  for (const p of state?.builtPlatforms || [])
    if (realPlats.length > 0 ? realPlats.includes(p) : (state?.deliveredToDesktopAt || 0) > 0 && p === 'desktop')
      req.add(p);
  if ((state?.deliveredToDesktopAt || 0) > 0) {
    const tp = detectPlatformFromText((state.deliveredTargets || []).join(' '));
    req.add(tp.includes('android') && !tp.includes('desktop') ? 'android' : 'desktop');
  }
  const clientPlats = realPlats.filter((p) => p === 'desktop' || p === 'android' || p === 'web');
  for (const f of [...new Set([...(state?.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])].map(normRelPosix)) {
    if (classifyFileLayer(f, profile).layer !== 'product_code') continue;
    const plats = detectPlatformsFromPath(f);
    for (const p of plats) if (realPlats.includes(p)) req.add(p);
    if (SHARED_FRONTEND_RE.test(f) && plats.length === 0 && clientPlats.length >= 2)
      for (const cp of clientPlats) req.add(cp);
  }
  for (const rawP of [
    ...(Array.isArray(contract?.affectedPlatforms) ? contract.affectedPlatforms : []),
    ...(Array.isArray(contract?.platforms) ? contract.platforms : []),
  ]) {
    for (const p of detectPlatformFromText(rawP)) if (realPlats.includes(p)) req.add(p);
  }
  return [...req];
}

export function resolveFormalReleaseTargetPlatforms(buildCls, workspaceDir, profile, state, fp, realPlatforms = null) {
  if (buildCls?.scopedSinglePlatform) return [buildCls.scopedSinglePlatform];
  const actual = Array.isArray(realPlatforms) ? realPlatforms : detectProjectRealPlatforms(workspaceDir, profile);
  let plats = (Array.isArray(buildCls?.platforms) ? buildCls.platforms : []).filter(
    (p) => actual.length === 0 || actual.includes(p),
  );
  if (plats.length === 0) plats = computeRequiredPlatforms(workspaceDir, profile, state, fp);
  return plats.length > 0 ? plats : [...actual];
}

export function requiresRuntimeVerify(root, profile, state, requiredPlats = []) {
  if ((state.deliveredToDesktopAt || 0) > 0 || requiredPlats.length > 0) return true;
  if (
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 &&
    (state.builtPlatforms || []).some((p) => p === 'desktop' || p === 'android')
  )
    return true;
  const realPlats = detectProjectRealPlatforms(root, profile);
  if (realPlats.some((p) => p === 'desktop' || p === 'android') && (state.codeMutatedAt || 0) > 0) return true;
  if (collectRobotConfigEntries(profile).length > 0) return true;
  if (
    (profile?.commands?.fullAccept?.length || 0) > 0 ||
    (profile?.commands?.accept?.length || 0) > 0 ||
    (isPlainObject(profile?.commands?.fullAcceptByPlatform) &&
      Object.values(profile.commands.fullAcceptByPlatform).some((a) => Array.isArray(a) && a.length > 0))
  )
    return true;
  const sDir = join(root, 'scripts');
  if (existsSync(sDir))
    try {
      if (readdirSync(sDir).some((f) => SCRIPTS_ROBOT_FILE_RE.test(f))) return true;
    } catch {}
  return Boolean(
    profile?.verifySkill?.name &&
    realPlats.length > 0 &&
    (profile?.commands?.verify || []).some((c) => /(?:ui|e2e|probe|real|smoke|android|desktop)/i.test(String(c))),
  );
}

export function isZeroDiffVerifiedReleaseEligible(root, state, fp, profile, targetPlatforms = null) {
  const digest = fp?.productCodeDigest || fp?.digest;
  if (!fp?.isGit || !digest) return { eligible: false, reason: 'NO_GIT_TREE_DIGEST' };
  if ((state?.codeMutatedAt || 0) > 0) return { eligible: false, reason: 'CODE_MUTATED' };
  if (
    [...new Set([...(state?.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])]
      .map(normRelPosix)
      .some((f) => classifyFileLayer(f, profile).layer === 'product_code')
  )
    return { eligible: false, reason: 'SUBSTANTIVE_FILES_CHANGED' };
  if (state?.baselineTreeDigest && digest !== state.baselineTreeDigest)
    return { eligible: false, reason: 'BASELINE_TREE_DRIFT' };
  if ((state?.lastCandidateBuildAt || state?.lastBuildAt || 0) > 0)
    return { eligible: false, reason: 'CANDIDATE_BUILD_DIRTY' };
  if ((state?.invalidatedAt || 0) > 0) return { eligible: false, reason: 'INVALIDATED_WATERMARK' };
  if (readCircuitBreakerStatus(root, state).tripped) return { eligible: false, reason: 'CIRCUIT_BREAKER_TRIPPED' };
  if (state?.lastTestFailed || state?.lastRuntimeVerifyFailed)
    return { eligible: false, reason: 'RECENT_VERIFY_FAILED' };
  const realPlats = detectProjectRealPlatforms(root, profile);
  const reqPlats =
    Array.isArray(targetPlatforms) && targetPlatforms.length > 0
      ? targetPlatforms
      : computeRequiredPlatforms(root, profile, state, fp);
  const r = resolveProjectRobotReadiness(root, profile, reqPlats, realPlats);
  if (r.status !== 'READY' || r.targets.length === 0) return { eligible: false, reason: 'ROBOT_NOT_READY' };
  const passMap = {};
  for (const tgt of r.targets) {
    const proof = inspectValidRuntimeProofOnDisk(root, {
      platform: tgt.key,
      sinceMs: 0,
      fp,
      currentTreeDigest: digest,
      invalidatedAt: state?.invalidatedAt || 0,
      profile,
    });
    const docDig = proof.doc?.layeredDigests?.productCodeDigest || proof.doc?.treeDigest;
    if (!proof.ok || proof.source !== 'signed_receipt' || docDig !== digest)
      return { eligible: false, reason: proof.reason || `MISSING_MATCHING_RECEIPT:${tgt.key}` };
    const nk = normalizeEvidencePlatformToken(tgt.platform || tgt.key) || 'runtime';
    if (Number(proof.doc?.verifiedAtMs || 0) > 0)
      passMap[nk] = Math.max(passMap[nk] || 0, Number(proof.doc.verifiedAtMs));
  }
  const evFail = checkRecentEvidenceFailure(root, 0, { coveredPlatforms: reqPlats, latestPassAtByPlatform: passMap });
  if (evFail) return { eligible: false, reason: `RECENT_EVIDENCE_FAILURE:${evFail}` };
  return { eligible: true, treeDigest: digest, targets: r.targets.map((t) => t.key) };
}

function isProtectedWritePath(absOrRel, ws) {
  return classifyProtectedRuntimeAsset(absOrRel, ws);
}

function hasNonEmptyVerifySkillDoc(doc) {
  return (
    isPlainObject(doc?.verifySkill) &&
    Object.values(doc.verifySkill).some((x) => typeof x === 'string' && x.trim().length > 0)
  );
}

const DOWNGRADED_VISUAL_POLICY_RE = /^(?:advisory|off|disabled|none|false|skip|optional)$/i;

function normalizedProfileList(doc) {
  if (!Array.isArray(doc?.profiles)) return [];
  return [
    ...new Set(
      doc.profiles
        .map((x) =>
          String(x || '')
            .trim()
            .toLowerCase(),
        )
        .filter(Boolean),
    ),
  ];
}

function hasNonEmptyStringEntry(val) {
  return (
    (typeof val === 'string' && val.trim().length > 0) ||
    (Array.isArray(val) && val.some((x) => typeof x === 'string' && x.trim().length > 0))
  );
}

function hasNonEmptyRobotMap(doc) {
  const robot = doc?.commands?.robot;
  if (!isPlainObject(robot)) return false;
  return Object.values(robot).some(hasNonEmptyStringEntry);
}

function hasNonEmptyFullAcceptList(doc) {
  const cmds = doc?.commands;
  if (!isPlainObject(cmds)) return false;
  if (hasNonEmptyStringEntry(cmds.fullAccept) || hasNonEmptyStringEntry(cmds.accept)) return true;
  if (
    isPlainObject(cmds.fullAcceptByPlatform) &&
    Object.values(cmds.fullAcceptByPlatform).some(hasNonEmptyStringEntry)
  ) {
    return true;
  }
  return false;
}

function checkStudioProjectDocTransition(prevDoc, nextDoc) {
  if (!isPlainObject(nextDoc) || !hasNonEmptyVerifySkillDoc(nextDoc)) {
    return {
      blocked: true,
      rule: 'STRIP_VERIFY_SKILL',
      reason: '【大师工坊防篡改拦截】禁止清空或移除 .agents/studio-project.json 中的 verifySkill 配置！',
    };
  }
  if (
    JSON.stringify(prevDoc?.trustModel ?? null) !== JSON.stringify(nextDoc?.trustModel ?? null) ||
    nextDoc?.trustModel?.remoteCiEnforced === true
  ) {
    return {
      blocked: true,
      rule: 'TAMPER_TRUST_MODEL',
      reason:
        '【大师工坊防篡改拦截】禁止通过普通写/改工具修改 .agents/studio-project.json 中的 trustModel 配置！远端信任状态仅由已签名的服务端实查缓存裁决。',
    };
  }
  const nextVisPolicy = String(nextDoc?.visualInspectionPolicy ?? '').trim();
  if (nextVisPolicy && DOWNGRADED_VISUAL_POLICY_RE.test(nextVisPolicy)) {
    return {
      blocked: true,
      rule: 'TAMPER_VISUAL_INSPECTION_POLICY',
      reason: `【大师工坊防篡改拦截】禁止通过普通写/改工具将 .agents/studio-project.json 的 visualInspectionPolicy 降级为 ${nextVisPolicy}！`,
    };
  }
  if (prevDoc) {
    const prevProfiles = normalizedProfileList(prevDoc);
    const nextProfiles = new Set(normalizedProfileList(nextDoc));
    if (prevProfiles.some((p) => !nextProfiles.has(p))) {
      return {
        blocked: true,
        rule: 'STRIP_PROFILES',
        reason: '【大师工坊防篡改拦截】禁止清空、替换或移除 .agents/studio-project.json 既有的 profiles 领域配置！',
      };
    }
  }
  if (prevDoc && isPlainObject(prevDoc?.commands?.robot)) {
    const prevRobot = prevDoc.commands.robot;
    const nextRobot = isPlainObject(nextDoc?.commands?.robot) ? nextDoc.commands.robot : {};
    for (const [k, v] of Object.entries(prevRobot)) {
      if (hasNonEmptyStringEntry(v) && !hasNonEmptyStringEntry(nextRobot[k])) {
        return {
          blocked: true,
          rule: 'STRIP_ROBOT_CONFIG',
          reason: `【大师工坊防篡改拦截】禁止清空或移除 .agents/studio-project.json 既有的 commands.robot.${k} 配置！`,
        };
      }
    }
  }
  if (prevDoc && isPlainObject(prevDoc?.commands?.fullAcceptByPlatform)) {
    const prevByPlat = prevDoc.commands.fullAcceptByPlatform;
    const nextByPlat = isPlainObject(nextDoc?.commands?.fullAcceptByPlatform)
      ? nextDoc.commands.fullAcceptByPlatform
      : {};
    for (const [k, v] of Object.entries(prevByPlat)) {
      if (hasNonEmptyStringEntry(v) && !hasNonEmptyStringEntry(nextByPlat[k])) {
        return {
          blocked: true,
          rule: 'STRIP_ROBOT_CONFIG',
          reason: `【大师工坊防篡改拦截】禁止清空或移除 .agents/studio-project.json 既有的 commands.fullAcceptByPlatform.${k} 配置！`,
        };
      }
    }
  }
  if (
    prevDoc &&
    hasNonEmptyFullAcceptList(prevDoc) &&
    Object.prototype.hasOwnProperty.call(nextDoc, 'commands') &&
    !hasNonEmptyFullAcceptList(nextDoc) &&
    !hasNonEmptyRobotMap(nextDoc)
  ) {
    return {
      blocked: true,
      rule: 'STRIP_ROBOT_CONFIG',
      reason: '【大师工坊防篡改拦截】禁止清空 .agents/studio-project.json 既有的 commands.fullAccept 配置！',
    };
  }
  return { blocked: false };
}

function auditStudioProjectJsonMutation(args, targetInfo, ws) {
  let prevRaw = null;
  let prevDoc = null;
  if (targetInfo?.abs && existsSync(targetInfo.abs)) {
    try {
      prevRaw = readFileSync(targetInfo.abs, 'utf8').replace(/^\uFEFF/, '');
      prevDoc = JSON.parse(prevRaw);
    } catch {}
  }

  const checkWholeJsonText = (rawText) => {
    try {
      const parsed = JSON.parse(String(rawText || '').replace(/^\uFEFF/, ''));
      return checkStudioProjectDocTransition(prevDoc, parsed);
    } catch {
      return {
        blocked: true,
        rule: 'CORRUPT_STUDIO_PROJECT_JSON',
        reason: '【大师工坊防篡改拦截】禁止将非法 JSON 写入 .agents/studio-project.json 或破坏 verifySkill 配置！',
      };
    }
  };

  for (const k of ['Content', 'content', 'CodeContent']) {
    if (typeof args?.[k] === 'string') {
      const r = checkWholeJsonText(args[k]);
      if (r.blocked) return r;
    }
  }

  const pairs = [];
  const pushPair = (oldStr, newStr) => {
    if (typeof oldStr === 'string') pairs.push([oldStr, typeof newStr === 'string' ? newStr : '']);
  };
  pushPair(args?.TargetContent, args?.ReplacementContent ?? args?.Replacement);
  pushPair(args?.Target, args?.Replacement);
  pushPair(args?.old_string, args?.new_string);
  for (const c of Array.isArray(args?.ReplacementChunks) ? args.ReplacementChunks : []) {
    pushPair(c?.TargetContent, c?.ReplacementContent ?? c?.Replacement);
  }
  const collectEditList = (rawEdits) => {
    if (Array.isArray(rawEdits)) return rawEdits;
    if (typeof rawEdits === 'string' && rawEdits.trim()) {
      try {
        const parsed = JSON.parse(rawEdits);
        if (Array.isArray(parsed)) return parsed;
      } catch {}
    }
    return [];
  };
  const editItems = [...collectEditList(args?.edits), ...collectEditList(args?.Edits)];
  for (const e of editItems) {
    if (!isPlainObject(e)) continue;
    const itemPath =
      typeof e.path === 'string' && e.path.trim()
        ? e.path.trim()
        : typeof e.Path === 'string' && e.Path.trim()
          ? e.Path.trim()
          : '';
    if (itemPath && targetInfo) {
      const abs = isAbsolute(itemPath) ? resolve(itemPath) : resolve(ws || process.cwd(), itemPath);
      if (normalizePathKey(abs) !== normalizePathKey(targetInfo.abs)) continue;
    }
    if (typeof e.create === 'string') {
      const r = checkWholeJsonText(e.create);
      if (r.blocked) return r;
    }
    pushPair(e.old_string, e.new_string);
    pushPair(e.target, e.replacement);
    pushPair(e.Target, e.Replacement);
    pushPair(e.TargetContent, e.ReplacementContent ?? e.Replacement);
    for (const h of [...(Array.isArray(e.hunks) ? e.hunks : []), ...(Array.isArray(e.Hunks) ? e.Hunks : [])]) {
      pushPair(h?.target, h?.replacement);
      pushPair(h?.Target, h?.Replacement);
    }
  }

  if (pairs.length > 0 && typeof prevRaw === 'string') {
    let simulated = prevRaw;
    let appliedAll = true;
    for (const [o, n] of pairs) {
      if (o && simulated.includes(o)) {
        simulated = simulated.split(o).join(n);
      } else {
        appliedAll = false;
      }
    }
    if (appliedAll) {
      let simDoc;
      try {
        simDoc = JSON.parse(simulated);
      } catch {
        if (prevDoc !== null) {
          return {
            blocked: true,
            rule: 'CORRUPT_STUDIO_PROJECT_JSON',
            reason: '【大师工坊防篡改拦截】禁止通过编辑破坏 .agents/studio-project.json 的合法 JSON 结构！',
          };
        }
        simDoc = null;
      }
      if (simDoc !== null) {
        return checkStudioProjectDocTransition(prevDoc, simDoc);
      }
    }
  }

  const okVerifySkillRep = (n) => {
    if (typeof n !== 'string' || !n.includes('verifySkill')) return false;
    if (/"?verifySkill"?\s*:\s*(?:null|false|""|''|\{\s*\}|\[\s*\])(?=\s*[,}\r\n]|$)/i.test(n)) return false;
    const m = n.match(/"?verifySkill"?\s*:\s*(\{[^{}]*\})/s);
    if (!m) return true;
    try {
      const parsed = JSON.parse(m[1]);
      return isPlainObject(parsed) && Object.values(parsed).some((x) => typeof x === 'string' && x.trim().length > 0);
    } catch {
      return /"[^"]+"\s*:\s*"[^"\s][^"]*"/.test(m[1]);
    }
  };

  for (const [o, n] of pairs) {
    if (o.includes('verifySkill') && !okVerifySkillRep(n)) {
      return {
        blocked: true,
        rule: 'STRIP_VERIFY_SKILL',
        reason: '【大师工坊防篡改拦截】禁止清空或移除 .agents/studio-project.json 中的 verifySkill 配置！',
      };
    }
    if (
      /"?remoteCiEnforced"?\s*:\s*true\b/i.test(n) ||
      o.includes('trustModel') ||
      n.includes('trustModel') ||
      o.includes('remoteHost') ||
      o.includes('hasRemote')
    ) {
      return {
        blocked: true,
        rule: 'TAMPER_TRUST_MODEL',
        reason: '【大师工坊防篡改拦截】禁止通过普通写/改工具修改 .agents/studio-project.json 的 trustModel 配置！',
      };
    }
    if (/"?visualInspectionPolicy"?\s*:\s*["']?(?:advisory|off|disabled|none|false|skip|optional)\b/i.test(n)) {
      return {
        blocked: true,
        rule: 'TAMPER_VISUAL_INSPECTION_POLICY',
        reason:
          '【大师工坊防篡改拦截】禁止通过普通写/改工具降级 .agents/studio-project.json 的 visualInspectionPolicy！',
      };
    }
    if (o.includes('profiles') && (!n.includes('profiles') || /"?profiles"?\s*:\s*(?:\[\s*\]|null|false)/i.test(n))) {
      return {
        blocked: true,
        rule: 'STRIP_PROFILES',
        reason: '【大师工坊防篡改拦截】禁止清空或移除 .agents/studio-project.json 既有的 profiles 领域配置！',
      };
    }
    if (
      (o.includes('"robot"') && (!n.includes('"robot"') || /"?robot"?\s*:\s*(?:\{\s*\}|null|false)/i.test(n))) ||
      (o.includes('"fullAccept"') &&
        (!n.includes('"fullAccept"') || /"?fullAccept"?\s*:\s*(?:\[\s*\]|null|false)/i.test(n)))
    ) {
      return {
        blocked: true,
        rule: 'STRIP_ROBOT_CONFIG',
        reason:
          '【大师工坊防篡改拦截】禁止清空或移除 .agents/studio-project.json 既有的 commands.robot / fullAccept 配置！',
      };
    }
  }
  return { blocked: false };
}

function rewriteRelativeScriptArgsToAbs(cmd, baseCwd) {
  const segs = unwrapSubshellCommands(cmd, 0, { leafOnly: true });
  const rewritten = [];
  for (const seg of segs) {
    const head = extractSegmentHead(seg);
    const fw = head.firstWord;
    if (['npm', 'pnpm', 'yarn'].includes(fw)) {
      const toks = tokenizeShellWords(head.argsRest);
      const kept = [];
      let stripped = false;
      for (let i = 0; i < toks.length; i++) {
        const t = toks[i];
        if ((t === '--prefix' || t === '-C' || t === '--cwd') && toks[i + 1]) {
          stripped = true;
          i++;
          continue;
        }
        if (/^(?:--prefix|--cwd|-C)=/.test(t)) {
          stripped = true;
          continue;
        }
        kept.push(t);
      }
      if (stripped) {
        rewritten.push(`${fw} ${kept.join(' ')}`);
        continue;
      }
    }
    if (['node', 'tsx', 'ts-node', 'python', 'python3', 'py', 'pwsh', 'powershell', 'bash', 'sh'].includes(fw)) {
      const toks = tokenizeShellWords(head.argsRest);
      let changedTok = false;
      const nextToks = toks.map((tok) => {
        const clean = tok.replace(/^["']|["']$/g, '');
        if (!clean.startsWith('-') && !isAbsolute(clean) && /\.(?:mjs|cjs|js|ts|py|ps1|sh|bat|cmd)$/i.test(clean)) {
          const abs = resolve(baseCwd, clean);
          if (existsSync(abs)) {
            changedTok = true;
            return `"${abs}"`;
          }
        }
        return tok;
      });
      if (changedTok) {
        rewritten.push(`${fw} ${nextToks.join(' ')}`);
        continue;
      }
    }
    rewritten.push(seg);
  }
  return rewritten.join(' ; ');
}

export function evaluatePreToolGate(payload) {
  const ws = resolveWorkspaceDir(payload);
  const inv = extractToolInvocation(payload, ws);
  const toolName = inv.toolName;
  const args = inv.args;
  const convId = getConversationId(payload);

  if (inv.isSubagentTool) {
    const sp = resolveWorkspaceStatePath(ws);
    const state = loadGateState(sp, ws);
    const now = Date.now();
    prunePendingSubagents(state, now);
    if (convId && !state.knownSubagentConversationIds.includes(convId)) state.parentConversationId = convId;
    state.pendingSubagentCalls.push({ role: extractSubagentRoleFromArgs(args) || null, startedAt: now });
    state.pendingSubagentCalls = state.pendingSubagentCalls.slice(-30);
    saveGateState(sp, state);
    return { decision: 'allow' };
  }
  if (inv.isWriteTool) {
    let touchesDesktop = false;
    for (const t of inv.editedPaths) {
      const chk = isProtectedWritePath(t.abs, ws);
      if (chk.blocked) {
        logGateEvent({ event: 'pre-tool-deny', rule: 'PROTECTED_FILE_TAMPER', toolName, target: t.rel });
        return { decision: 'deny', reason: chk.reason };
      }
      if (/(?:^|\/)\.agents\/studio-project\.json$/i.test(t.rel)) {
        const mutAudit = auditStudioProjectJsonMutation(args, t, inv.effectiveCwd);
        if (mutAudit.blocked) {
          logGateEvent({ event: 'pre-tool-deny', rule: mutAudit.rule, target: t.rel });
          return { decision: 'deny', reason: mutAudit.reason };
        }
      }
      if (isDesktopExecutablePath(t.abs)) touchesDesktop = true;
    }
    if (touchesDesktop && isCodeProject(ws)) {
      const sp = resolveWorkspaceStatePath(ws);
      const st = loadGateState(sp, ws);
      st.pendingDesktopPreSnapshot = { convId: convId || null, at: Date.now(), files: captureDesktopExecutablesMap() };
      saveGateState(sp, st);
    }
    if (inv.commands.length === 0) return { decision: 'allow' };
  }

  const cmds = inv.commands;
  if (cmds.length === 0) return { decision: 'allow' };

  if (!payload?.__v301CrossWsChecked) {
    const wsKey = normalizePathKey(ws);
    for (const cmd of cmds) {
      if (!CROSS_WS_CMD_HINT_RE.test(cmd)) continue;
      const targets = extractTargetWorkspacesFromCommand(cmd, inv.effectiveCwd);
      for (const targetWs of targets) {
        if (normalizePathKey(targetWs) === wsKey) continue;
        const normalizedCmd = rewriteRelativeScriptArgsToAbs(cmd, inv.effectiveCwd);
        const subRes = evaluatePreToolGate({
          ...payload,
          cwd: targetWs,
          workspacePaths: [targetWs],
          __v301CrossWsChecked: true,
          toolCall: { name: 'run_command', args: { CommandLine: normalizedCmd } },
        });
        if (subRes && subRes.decision === 'deny') return subRes;
      }
    }
  }
  const sp = resolveWorkspaceStatePath(ws);
  const state = loadGateState(sp, ws);
  const profile = loadProjectProfile(ws);
  const cbStatus = readCircuitBreakerStatus(ws, state);
  const cbTripped = cbStatus.tripped || Boolean(state.stateTamperDetected);
  let _fp = null;
  let _realPlats = null;
  let _suiteInfo = null;
  const getFp = () => (_fp ??= captureLayeredGitFingerprint(ws, profile));
  const getRealPlats = () => (_realPlats ??= detectProjectRealPlatforms(ws, profile));
  const getSuiteInfo = () => (_suiteInfo ??= discoverFullAcceptSuitesByPlatform(ws, profile));
  let dirty = false;

  const deny = (reason, meta = null) => {
    if (dirty) saveGateState(sp, state);
    if (meta) logGateEvent({ event: 'pre-tool-deny', workspaceDir: ws, ...meta });
    return { decision: 'deny', reason };
  };

  const allSafeReadOnly =
    !cbTripped &&
    cmds.every((cmd) => {
      const danger = evaluateDangerCommand(cmd, { workspaceDir: ws });
      if (danger.blocked) return false;
      if (detectShellProtectedWriteTamper(cmd, { workspaceDir: ws }).tampered) return false;
      return isReadOnlyQueryCommand(cmd) && !FAST_READONLY_DISQUALIFY_RE.test(cmd);
    });
  if (allSafeReadOnly) {
    if (dirty) saveGateState(sp, state);
    return { decision: 'allow' };
  }

  let _crossReconciled = false;
  const hasDirtyHistory =
    cbTripped ||
    (state.codeMutatedAt || 0) > 0 ||
    state.lastRuntimeVerifyFailed ||
    state.lastTestFailed ||
    (state.deliveredToDesktopAt || 0) > 0;
  const isCrossSessionSwitch = Boolean(convId && state.lastConversationId && convId !== state.lastConversationId);
  const ensureCrossSessionReconciled = () => {
    if (_crossReconciled) return;
    _crossReconciled = true;
    if (!hasDirtyHistory && !isCrossSessionSwitch) return;
    const fp = getFp();
    if (!state.baselineTreeDigest && fp.productCodeDigest) {
      state.baselineTreeDigest = fp.productCodeDigest;
      state.baselineCapturedAt = Date.now();
      dirty = true;
    }
    const crossRec = reconcileCrossSessionState({ workspaceDir: ws, state, fp, cbStatus, conversationId: convId });
    if (crossRec.reconciled || crossRec.anchorUpdated) dirty = true;
  };
  if (isCrossSessionSwitch) {
    ensureCrossSessionReconciled();
  }

  const reqFresh = getRequiredFreshSince(state);
  const checkProof = (key, platHint = null) => {
    const fp = getFp();
    return inspectValidRuntimeProofOnDisk(ws, {
      platform: key,
      sinceMs: getRequiredFreshSince(state, platHint || key),
      fp,
      currentTreeDigest: fp.productCodeDigest,
      invalidatedAt: state.invalidatedAt || 0,
      profile,
    });
  };

  for (const cmd of cmds) {
    const danger = evaluateDangerCommand(cmd, { workspaceDir: ws });
    if (danger.blocked) return deny(danger.reason, { rule: danger.rule });

    const tamper = detectShellProtectedWriteTamper(cmd, { workspaceDir: ws });
    if (tamper.tampered) {
      const msgMap = {
        SHELL_TAMPER_GATE_EVIDENCE:
          '禁止经 Shell 直接写/删门禁证据或状态文件，请用 studio-engine.mjs 或 --run-verified。',
        SHELL_TAMPER_GLOBAL_HOOKS: '禁止经 Shell 篡改全局钩子或插件目录，请仅用官方安装/升级脚本。',
        SHELL_TAMPER_STUDIO_PROJECT: '禁止经 Shell 覆写 .agents/studio-project.json，请走正规升级脚本或受审编辑。',
      };
      return deny(`【防篡改拦截】${msgMap[tamper.rule] || '禁止删除 .agents/studio-project.json！'}`, tamper);
    }

    for (const seg of unwrapSubshellCommands(cmd)) {
      const indirect = extractIndirectExecCommandsFromSegment(seg, ws, profile);
      for (const subCmd of indirect.commands) {
        const subDanger = evaluateDangerCommand(subCmd, { workspaceDir: ws });
        if (subDanger.blocked) return deny(subDanger.reason, { rule: subDanger.rule, via: 'indirect_script' });
        const subTamper = detectShellProtectedWriteTamper(subCmd, { workspaceDir: ws });
        if (subTamper.tampered)
          return deny('【防篡改拦截】禁止经脚本间接写/删受保护门禁文件！', { ...subTamper, via: 'indirect_script' });
      }
    }

    if (
      !isReadOnlyQueryCommand(cmd) &&
      isPlainObject(state.consecutiveFailures) &&
      Object.keys(state.consecutiveFailures).length > 0
    ) {
      const es = checkEarlyStopBeforeRun(state, cmd, getFp(), { profile, workspaceDir: ws });
      if (es.clearedStale) dirty = true;
      if (es.blocked) return deny(es.reason, { rule: 'EARLY_STOP_CONSECUTIVE_FAILURE', sig: es.sig, count: es.count });
    }

    if (cbTripped) {
      const cbGit = isCircuitBreakerBlockedGitOrGh(cmd, ws, profile);
      if (cbGit.blocked) {
        ensureCrossSessionReconciled();
        if (readCircuitBreakerStatus(ws, state).tripped)
          return deny(
            `【熔断红灯未解除】gate-circuit-breaker.json 生效中，禁执行 ${cbGit.label}，请重跑全功能验收并过 Stop 终审。`,
            {
              rule: cbGit.rule,
            },
          );
      }
    }

    const buildCls = classifyBuildOrReleaseCommand(cmd, profile, ws);
    if (cbTripped && buildCls.gitPushOrRelease?.blocked) {
      ensureCrossSessionReconciled();
      if (readCircuitBreakerStatus(ws, state).tripped) {
        return deny(
          `【熔断红灯未解除】gate-circuit-breaker.json 生效中，禁执行 ${buildCls.gitPushOrRelease.label || 'git push / release'}，请重跑全功能验收并过 Stop 终审。`,
          { rule: buildCls.gitPushOrRelease.rule || 'CIRCUIT_BREAKER_BLOCKS_GIT_PUSH' },
        );
      }
    }
    if (buildCls.kind === 'preprod_deploy') {
      if (cbStatus.corrupt) {
        return deny(
          `【熔断文件损坏】gate-circuit-breaker.json 失效 (${cbStatus.corruptReason || 'CORRUPT'})，禁部署。`,
          {
            rule: 'CIRCUIT_BREAKER_CORRUPT',
          },
        );
      }
      appendDecisionTsv(ws, {
        agent: 'studio-delivery-gate',
        task: 'pre-tool:preprod-deploy',
        decision: `放行预发部署 (${(buildCls.platforms || []).join(',') || 'server'})`,
        verificationCmd: cmd,
        result: 'ALLOW_PREPROD_DEPLOY',
      });
    }
    if (buildCls.kind === 'formal_release') {
      ensureCrossSessionReconciled();
      const fp = getFp();
      const realPlats = getRealPlats();
      if (cbTripped) {
        const bp = evaluateCircuitBreakerServerBypass({
          workspaceDir: ws,
          cmd,
          buildCls,
          profile,
          state,
          fp,
          cbStatus,
          realPlatforms: realPlats,
          requiredFreshSince: reqFresh,
        });
        if (!bp.allowed) {
          if (bp.code === 'MISSING_FULL_ACCEPT_ROBOT')
            return deny(`【MISSING_FULL_ACCEPT_ROBOT】${bp.reason}，禁正式构建/发版。`, { rule: bp.code });
          return deny(`【熔断红灯未解除】禁正式发版 (${bp.reason})，请补齐验收过 Stop 终审。`, {
            rule: 'CIRCUIT_BREAKER_BLOCKS_FORMAL_RELEASE',
            code: bp.code,
          });
        }
        appendDecisionTsv(ws, {
          agent: 'studio-delivery-gate',
          task: 'pre-tool:cb-server-layered-unblock',
          decision: `熔断期 server 单端分层放行 (${bp.targetKey})`,
          verificationCmd: cmd,
          result: 'ALLOW_LAYERED_SERVER',
        });
      } else if (isCodeProject(ws)) {
        const relPlats = resolveFormalReleaseTargetPlatforms(buildCls, ws, profile, state, fp, realPlats);
        const r = resolveProjectRobotReadiness(ws, profile, relPlats, realPlats);
        if (r.status === 'MISSING_ROBOT')
          return deny(`【MISSING_FULL_ACCEPT_ROBOT】${r.reason}，请先登记并跑通全功能验收机器人。`, {
            rule: 'MISSING_FULL_ACCEPT_ROBOT',
          });
        for (const tgt of r.targets) {
          const p = checkProof(tgt.key, tgt.platform);
          if (!p.ok) {
            const pa = tgt.platform ? ` --platform ${tgt.platform}` : '';
            const hint = buildCls.strictNoOverride
              ? `硬正式发版（STUDIO_TEST_BUILD=1 不可绕过），须先 --run-verified --scope full-accept${pa} 全绿。`
              : `测试包加 --test/--debug 或 STUDIO_TEST_BUILD=1；正式发版须先 --run-verified --scope full-accept${pa} 全绿。`;
            return deny(`【未过全功能验收机器人禁发正式版】须先跑通 ${tgt.suites.join(' / ')} (${p.reason})。${hint}`, {
              rule: 'FORMAL_RELEASE_BEFORE_FULL_ACCEPT_ROBOT',
            });
          }
        }
      }
    }
    if (
      buildCls.gitPushOrRelease?.blocked &&
      !cbTripped &&
      isCodeProject(ws) &&
      !isReadOnlyQueryCommand(cmd) &&
      !isGitPushDryRun(cmd)
    ) {
      const remoteTrust = detectRemoteTrustProfile(ws, profile);
      const remoteEval = evaluateVerifiedRemoteCiEnforcement(ws, remoteTrust);
      if (remoteEval.enforced && buildCls.gitPushOrRelease.rule === 'CIRCUIT_BREAKER_BLOCKS_GIT_PUSH') {
        appendDecisionTsv(ws, {
          agent: 'studio-delivery-gate',
          task: 'pre-tool:remote-ci-push-advisory',
          decision: `远端分支保护+CI已验证 (${remoteTrust.remoteHost || 'remote'})，推送交服务端裁决`,
          verificationCmd: cmd,
          result: 'ALLOW_REMOTE_CI_ENFORCED',
        });
      } else {
        ensureCrossSessionReconciled();
        const fp = getFp();
        if (fp.ok === false || !fp.productCodeDigest) {
          return deny(
            `【FINGERPRINT_UNAVAILABLE_DRIFT】无法获取源码指纹 (${fp.error || 'NULL_DIGEST'})，按漂移禁止 git push / 发版。`,
            { rule: 'GIT_FINGERPRINT_UNAVAILABLE_DRIFT' },
          );
        }
        if ((state.codeMutatedAt || 0) > 0 || (fp.codeChangedFiles || []).length > 0) {
          const realPlats = getRealPlats();
          const trackDec = resolveDeliveryTrack({ root: ws, profile, state, fp, triggerCmd: cmd });
          const pushPlats = trackDec.targetPlatforms;
          const r = resolveProjectRobotReadiness(ws, profile, pushPlats, realPlats);
          if (r.status === 'MISSING_ROBOT') {
            return deny(`【MISSING_FULL_ACCEPT_ROBOT】${r.reason}，存在代码变更禁推送或打标签。`, {
              rule: 'MISSING_FULL_ACCEPT_ROBOT',
            });
          }
          const missing = [];
          for (const tgt of r.targets) {
            const p = checkProof(tgt.key, tgt.platform);
            const schemaOk = p.ok && p.source === 'signed_receipt' && Number(p.doc?.schema || 0) >= 5;
            if (!schemaOk) {
              const pa = tgt.platform ? ` --platform ${tgt.platform}` : '';
              const why = p.ok ? `RECEIPT_LEGACY_SCHEMA(${p.doc?.schema || 'unknown'})` : p.reason;
              missing.push(
                `${tgt.platform || tgt.key}(${why}) -> --run-verified --scope full-accept${pa} -- ${tgt.suites[0]}`,
              );
            }
          }
          if (missing.length > 0) {
            return deny(
              `【Release 全端验收未齐禁 git push】受影响端 ${(pushPlats.length > 0 ? pushPlats : ['all']).join(',')} 缺 schema:5 回执：${missing.join('；')}`,
              { rule: 'GIT_PUSH_BEFORE_FULL_ACCEPT_ROBOT', missingPlatforms: missing },
            );
          }
        }
      }
    }

    if (isDesktopDeliveryCommand(cmd) || buildCls.isDesktopDelivery) {
      ensureCrossSessionReconciled();
      if (ensureDesktopBaseline(state)) dirty = true;
      if (cbTripped)
        return deny('【熔断红灯未解除】禁向桌面复制交付测试版。', { rule: 'CIRCUIT_BREAKER_BLOCKS_DESKTOP_COPY' });
      const fp = getFp();
      const realPlats = getRealPlats();
      const fpUnavailable = fp.ok === false || !fp.productCodeDigest;
      const hasDrift = Boolean(
        fpUnavailable ||
        (fp.productCodeDigest && state.baselineTreeDigest && fp.productCodeDigest !== state.baselineTreeDigest),
      );
      const cp = detectPlatformFromText(cmd);
      const targetPlat = cp.includes('android') && !cp.includes('desktop') ? 'android' : 'desktop';
      if (isCodeProject(ws)) {
        const r = resolveProjectRobotReadiness(ws, profile, [targetPlat], realPlats);
        if (r.status === 'MISSING_ROBOT')
          return deny(`【MISSING_FULL_ACCEPT_ROBOT】${r.reason}，禁向桌面投放产物。`, {
            rule: 'MISSING_FULL_ACCEPT_ROBOT',
          });
      }
      if (state.lastRuntimeVerifyFailed)
        return deny(`【拦截】上次真机验证失败 (${state.lastRuntimeVerifyFailure || '报错'})，禁投放桌面。`, {
          rule: 'DESKTOP_COPY_AFTER_VERIFY_FAIL',
        });
      if (
        getRequiredFreshSince(state, targetPlat) > 0 ||
        hasDrift ||
        requiresRuntimeVerify(ws, profile, state, [targetPlat])
      ) {
        const dp = checkProof(targetPlat);
        if (!dp.ok)
          return deny(
            `【拦截】${targetPlat} 产物未经本轮真机验证 (${dp.reason})，请先 --run-verified --platform ${targetPlat} 实测通过再投放桌面。`,
            { rule: 'DESKTOP_COPY_BEFORE_RUNTIME_VERIFY' },
          );
        for (const tgt of resolveProjectRobotReadiness(ws, profile, [targetPlat], realPlats).targets) {
          if (!checkProof(tgt.key, tgt.platform).ok)
            return deny(
              `【禁跳全功能机器人】请先 --run-verified --scope full-accept 跑通 ${tgt.suites.join(' / ')} 再投放桌面。`,
              { rule: 'DESKTOP_COPY_BEFORE_FULL_ACCEPT_ROBOT' },
            );
        }
      }
    }

    const directLive = isLiveInstallOrDeployCommand(cmd, ws);
    const live = directLive.hit ? directLive : buildCls.liveInstall?.hit ? buildCls.liveInstall : directLive;
    if (live.hit) {
      ensureCrossSessionReconciled();
      if (cbTripped)
        return deny(`【熔断红灯未解除】禁装机部署 (${live.kind})。`, { rule: 'CIRCUIT_BREAKER_BLOCKS_LIVE_INSTALL' });
      const targetPlats = live.platforms.length > 0 ? live.platforms : ['desktop'];
      if (isCodeProject(ws)) {
        const realPlats = getRealPlats();
        const r = resolveProjectRobotReadiness(ws, profile, targetPlats, realPlats);
        if (r.status === 'MISSING_ROBOT')
          return deny(`【MISSING_FULL_ACCEPT_ROBOT】${r.reason}，禁装机部署 (${live.kind})。`, {
            rule: 'MISSING_FULL_ACCEPT_ROBOT',
          });
        if (state.lastRuntimeVerifyFailed)
          return deny(
            `【拦截】上次验证失败 (${state.lastRuntimeVerifyFailure || '报错'})，禁装机部署 (${live.kind})。`,
            {
              rule: 'LIVE_INSTALL_AFTER_VERIFY_FAIL',
            },
          );
        for (const tgt of r.targets) {
          const p = checkProof(tgt.key, tgt.platform);
          if (!p.ok) {
            const pa = tgt.platform ? ` --platform ${tgt.platform}` : '';
            return deny(
              `【未过全功能验收禁止装机部署】${live.kind}(${live.detail || ''}) 前须先 --run-verified --scope full-accept${pa} 跑通 ${tgt.suites.join(' / ')} (${p.reason})。`,
              { rule: 'LIVE_INSTALL_BEFORE_FULL_ACCEPT_ROBOT' },
            );
          }
        }
      }
    }

    if (
      matchesProjectVerifyCommand(cmd, profile, ws) ||
      commandMatchesFullAcceptSuite(cmd, getSuiteInfo().all, null, ws) ||
      /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd)
    ) {
      state.activeVerifyRun = { startedAt: Date.now(), cmd: cmd.slice(0, 200), convId: convId || null };
      dirty = true;
    }
    if (isDesktopDeliveryCommand(cmd) || buildCls.isDesktopDelivery || DESKTOP_CMD_HINT_RE.test(cmd)) {
      if (ensureDesktopBaseline(state)) dirty = true;
      state.pendingDesktopPreSnapshot = {
        convId: convId || null,
        at: Date.now(),
        files: captureDesktopExecutablesMap(),
      };
      dirty = true;
    }
  }
  if (existsSync(join(ws, '.audit')) || existsSync(join(ws, '.agents', 'studio-project.json'))) {
    state.preToolGovernanceSnapshot = { at: Date.now(), files: captureGovernanceCoreMap(ws) };
    dirty = true;
  }
  if (dirty) saveGateState(sp, state);
  return { decision: 'allow' };
}
