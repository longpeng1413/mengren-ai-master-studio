import { existsSync, statSync } from 'node:fs';
import { basename, isAbsolute, join, relative, resolve } from 'node:path';
import { isPlainObject, loadProjectProfile, normRelPosix, sha256File } from '../core/fs-safety.mjs';
import {
  extractEarlyStopIdentity,
  extractSegmentHead,
  extractShellRedirectionTargets,
  hasShellCommandSubstitution,
  isPassiveContextOrAssignSegment,
  isReadOnlyQueryCommand,
  isTrustedNodeToolSegment,
  stripInlineShellComment,
  unwrapSubshellCommands,
} from '../core/shell-parse.mjs';
import { captureLayeredGitFingerprint, classifyFileLayer } from '../core/fingerprint.mjs';
import {
  captureDesktopExecutablesMap,
  isDesktopExecutablePath,
  recordSessionDesktopWrites,
  verifyGovernanceCoreSnapshot,
} from '../core/audit-snapshot.mjs';
import { detectPlatformsFromPath, detectProjectRealPlatforms } from '../core/surface.mjs';
import {
  classifyBuildOrReleaseCommand,
  commandMatchesFullAcceptSuite,
  detectPlatformFromText,
  discoverFullAcceptSuitesByPlatform,
  isDesktopDeliveryCommand,
  isLiveInstallOrDeployCommand,
  resolveProjectRobotReadiness,
} from '../core/robot-registry.mjs';
import {
  checkRecentEvidenceFailure,
  inspectValidRuntimeProofOnDisk,
  normalizeEvidencePlatformToken,
  readCircuitBreakerStatus,
  tripSignedCircuitBreaker,
} from '../core/receipt.mjs';
import {
  TRUSTED_INSPECTORS,
  clearCommandFailureOnSuccess,
  getRequiredFreshSince,
  loadGateState,
  pruneTaskIdMap,
  reconcileCircuitBreaker,
  recordCommandFailure,
  saveGateState,
  updateSessionHealthAndMaybeWriteHandoff,
} from '../core/blocker-circuit.mjs';
import { isImageFilePath } from '../core/visual-audit.mjs';
import {
  ENGINE_SUBCMD_LABELS,
  appendCollabLog,
  appendDecisionTsv,
  recordGateDecisionEvent,
  recordSubagentCompletion,
  recordSubagentDispatch,
} from '../core/collab-ledger.mjs';
import { recordAutoLessonOnRecovery } from '../core/lessons.mjs';
import {
  EXEC_TOOL_NAMES,
  PENDING_TTL,
  READ_IMAGE_TOOL_NAMES,
  SUBAGENT_TOOL_NAMES,
  WEAK_NON_VERIFY_RE,
  WRITE_TOOL_NAMES,
  extractExplicitOutputPathsFromCommand,
  extractSubagentRoleFromArgs,
  extractToolInvocation,
  getConversationId,
  isParentSessionFromTranscript,
  isSubagentFromTranscript,
  logGateEvent,
  matchesProjectVerifyCommand,
  normalizeSubagentRole,
  prunePendingSubagents,
  resolveTranscriptPath,
  resolveWorkspaceDir,
  resolveWorkspaceStatePath,
  safeRecordCollab,
  upsertSubagentRoleMap,
} from './hook-utils.mjs';

export { CANONICAL_SUBAGENT_ROLES } from '../core/collab-ledger.mjs';
export { TRUSTED_INSPECTORS, getRequiredFreshSince };
export {
  GEMINI_CONFIG_DIR,
  GEMINI_DIR,
  TRANSCRIPT_MSG_RE,
  extractEditedPaths,
  getCommandList,
  getToolArgs,
  getToolName,
  isCodeProject,
} from './hook-utils.mjs';
export {
  EXEC_TOOL_NAMES,
  READ_IMAGE_TOOL_NAMES,
  SUBAGENT_TOOL_NAMES,
  WRITE_TOOL_NAMES,
  extractExplicitOutputPathsFromCommand,
  extractSubagentRoleFromArgs,
  extractToolInvocation,
  getConversationId,
  isParentSessionFromTranscript,
  isSubagentFromTranscript,
  logGateEvent,
  matchesProjectVerifyCommand,
  normalizeSubagentRole,
  prunePendingSubagents,
  resolveTranscriptPath,
  resolveWorkspaceDir,
  resolveWorkspaceStatePath,
  safeRecordCollab,
  upsertSubagentRoleMap,
};

const GENERIC_TEST_RE =
  /\b(?:npm\s+(?:run\s+)?test(?::\S+)?|node\s+[^\r\n]*--test\b|cargo\s+test|pytest\b|python(?:3)?\s+-m\s+unittest|go\s+test|flutter\s+test|vitest\b|jest\b|playwright\b|cypress\b|verify(?::|[-_])\S+|ui-probe\b|e2e\b)\b/i;
const WEAK_FIRST_WORDS = new Set(
  'true : echo printf write-output select-string get-content cat rg grep pwd ls dir head tail whoami hostname date'.split(
    ' ',
  ),
);
const STRICT_RO_FIRST_WORDS = new Set(
  'ls dir pwd cat head tail wc echo printf write-output get-childitem get-content get-filehash test-path measure-object select-object sort-object format-table select-string'.split(
    ' ',
  ),
);
const KILL_CMD_RE = /\b(?:taskkill|Stop-Process|kill\s+-(?:9|SIGKILL)|pkill|killall)\b/i;
const TEST_KILL_RE =
  /\b(?:playwright|vitest|jest|pytest|verify-[a-z0-9_-]*|e2e-robot|accept-robot|cargo\s+test|flutter\s+test)\b/i;
const ENGINE_SUBCMD_RE =
  /\b(intake|audit-verify-skill|freeze-and-verify|audit-qa-report|sync-regressions|backfill-lesson|verify-delivery|verify-bundle|report-blocker)\b/i;
const TIMER_TASK_PREFIX_RE = /^(?:timer|cron|sched|schedule)[-_]/i;
const NODE_OPTIONS_RE = /(?:^|[\s;|&"'`$:(\[])NODE_OPTIONS(?:\s*=|[\s;|&"'\])]|$)/i;
const PAYLOAD_RESULT_KEYS = ['toolResponse', 'tool_response', 'toolResult', 'result', 'output'];
const NESTED_RESULT_KEYS = ['data', 'result', 'output', 'content', 'response', 'metadata'];

function walkPayloadIds(payload, keys, regexes) {
  const found = new Set();
  const walk = (val, d = 0) => {
    if (d > 4 || val == null) return;
    if (typeof val === 'string') {
      try {
        const p = JSON.parse(val);
        if (p && typeof p === 'object') walk(p, d + 1);
      } catch {}
      for (const re of regexes) for (const m of val.matchAll(re)) found.add(m[1] || m[0]);
    } else if (Array.isArray(val)) {
      for (const x of val.slice(0, 20)) walk(x, d + 1);
    } else if (typeof val === 'object') {
      for (const k of keys) if (typeof val[k] === 'string' && val[k].trim()) found.add(val[k].trim());
      for (const n of NESTED_RESULT_KEYS) if (val[n] !== undefined) walk(val[n], d + 1);
    }
  };
  for (const k of PAYLOAD_RESULT_KEYS) walk(payload?.[k]);
  walk(payload?.toolCall?.result);
  walk(payload?.toolCall?.output);
  return [...found];
}

const extractTaskIds = (payload) =>
  walkPayloadIds(
    payload,
    ['TaskId', 'taskId', 'task_id', 'timerId', 'scheduleId'],
    [
      /\b(?:task[_-]?id|TaskId|timer[_-]?id|schedule[_-]?id)\s*[:=]\s*["'`]?([A-Za-z0-9._-]{2,80})/gi,
      /\b(task-\d+[A-Za-z0-9_-]*|timer-[A-Za-z0-9_-]+|cron-[A-Za-z0-9_-]+|sched(?:ule)?-[A-Za-z0-9_-]+)\b/gi,
    ],
  );

const extractChildConvIds = (payload) =>
  walkPayloadIds(
    payload,
    ['conversationId', 'conversation_id', 'subagentConversationId', 'agentId', 'agent_id', 'childConversationId'],
    [
      /(?:conversation[_-]?id|subagentConversationId|agent[_-]?id)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{6,})/gi,
      /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
    ],
  );

export const invalidateByKill = (st, now, convId = null) =>
  Object.assign(st, {
    invalidatedAt: Math.max(now, (st.runtimeVerifyPassedAt || 0) + 1, (st.invalidatedAt || 0) + 1),
    invalidatedByConvId: convId || st.invalidatedByConvId || null,
    lastRuntimeVerifyFailed: true,
    lastRuntimeVerifyFailure: 'VERIFY_ABORTED_BY_KILL',
    runtimeVerifyPassedAt: 0,
    runtimeVerifyPlatforms: {},
    activeVerifyRun: null,
  });

function recordSessionWriteActivity(
  st,
  convId,
  { writeTool = false, execWrite = false, files = [], now = Date.now() } = {},
) {
  if (!convId) return;
  const key = String(convId);
  if (!isPlainObject(st.sessionActivityByConvId)) st.sessionActivityByConvId = {};
  const prev = isPlainObject(st.sessionActivityByConvId[key]) ? st.sessionActivityByConvId[key] : {};
  st.sessionActivityByConvId[key] = {
    writeToolCount: Number(prev.writeToolCount || 0) + (writeTool ? 1 : 0),
    execWriteCmdCount: Number(prev.execWriteCmdCount || 0) + (execWrite ? 1 : 0),
    mutatedFiles: [...new Set([...(Array.isArray(prev.mutatedFiles) ? prev.mutatedFiles : []), ...files])].slice(-80),
    lastWriteAt: now,
  };
  const keys = Object.keys(st.sessionActivityByConvId);
  if (keys.length > 20) for (const oldK of keys.slice(0, keys.length - 20)) delete st.sessionActivityByConvId[oldK];
}

function recordWriter(st, convId, payload, now) {
  if (!convId) return;
  const id = String(convId);
  if (payload && isSubagentFromTranscript(payload)) {
    st.knownSubagentConversationIds = [...new Set([...st.knownSubagentConversationIds, id])].slice(-60);
    return;
  }
  if (st.knownSubagentConversationIds.includes(id)) return;
  prunePendingSubagents(st, now);
  if (st.parentConversationId && id !== st.parentConversationId && st.pendingSubagentCalls.length > 0) {
    st.knownSubagentConversationIds = [...new Set([...st.knownSubagentConversationIds, id])].slice(-60);
    return;
  }
  if (payload && isParentSessionFromTranscript(payload)) {
    st.parentConversationId = id;
    st.knownSubagentConversationIds = st.knownSubagentConversationIds.filter((x) => x !== id);
  }
  if (!st.writerConversationIds.includes(id)) st.writerConversationIds = [...st.writerConversationIds, id].slice(-20);
}

function recordProductMutation(st, files, now, convId, realPlats, profile, payload) {
  if (!st.cycleStartAt) st.cycleStartAt = now;
  if (!st.firstCodeMutatedAt) st.firstCodeMutatedAt = now;
  Object.assign(st, {
    codeMutatedAt: now,
    mutatedFiles: [...new Set([...(st.mutatedFiles || []), ...files])].slice(-80),
    freezePassedAt: 0,
    deliveryPassedAt: 0,
    anyTestPassedAt: 0,
    runtimeVerifyPassedAt: 0,
    runtimeVerifyPlatforms: {},
    stopBlockCount: 0,
  });
  recordWriter(st, convId, payload, now);
  for (const f of files) {
    const cls = classifyFileLayer(f, profile);
    const plats =
      cls.platform === 'sharedCore'
        ? realPlats.length > 0
          ? realPlats
          : detectPlatformsFromPath(f)
        : cls.platform
          ? [cls.platform]
          : detectPlatformsFromPath(f);
    for (const p of plats) {
      if (realPlats.length === 0 || realPlats.includes(p)) {
        if (!st.changedProductPlatforms.includes(p)) st.changedProductPlatforms.push(p);
        if (!st.builtPlatforms.includes(p)) st.builtPlatforms.push(p);
      }
    }
  }
}

const isWeakCmd = (cmd) => {
  if (!cmd || WEAK_NON_VERIFY_RE.test(cmd)) return true;
  const s = unwrapSubshellCommands(cmd);
  return (
    s.length === 0 ||
    s.every((x) => !extractSegmentHead(x).firstWord || WEAK_FIRST_WORDS.has(extractSegmentHead(x).firstWord))
  );
};

function isStrictZeroSideEffectReadOnlySegment(seg) {
  const s = String(seg || '').trim();
  if (!s || hasShellCommandSubstitution(s) || extractShellRedirectionTargets(s).length > 0 || /[><]/.test(s))
    return false;
  const fw = extractSegmentHead(s).firstWord;
  return Boolean(fw) && (fw === 'git' || STRICT_RO_FIRST_WORDS.has(fw)) && isReadOnlyQueryCommand(s);
}

export function isStrictlyTrustedGovernanceCommand(cmdStr, workspaceDir = '') {
  const raw = String(cmdStr || '').trim();
  if (!raw || hasShellCommandSubstitution(raw) || NODE_OPTIONS_RE.test(raw)) return false;
  const leafSegs = unwrapSubshellCommands(raw, 0, { leafOnly: true })
    .map(stripInlineShellComment)
    .filter((s) => s && !isPassiveContextOrAssignSegment(s));
  if (leafSegs.length === 0) return false;
  let sawTrusted = false;
  for (const seg of leafSegs) {
    if (hasShellCommandSubstitution(seg) || NODE_OPTIONS_RE.test(seg)) return false;
    const head = extractSegmentHead(seg);
    if (head.firstWord === 'node' || head.firstWord === 'nodejs') {
      if (
        !isTrustedNodeToolSegment(head, seg, workspaceDir, {
          requireExisting: true,
          allowEventFlag: false,
          includeHostTools: false,
          checkMeta: false,
        })
      ) {
        return false;
      }
      sawTrusted = true;
      continue;
    }
    if (!isStrictZeroSideEffectReadOnlySegment(seg)) return false;
  }
  return sawTrusted;
}

function tryReconcileCb(ws, state, getFp, profile) {
  const cbStatus = readCircuitBreakerStatus(ws, state);
  if (!cbStatus.tripped || cbStatus.corrupt) return '';
  const rec = reconcileCircuitBreaker({
    workspaceDir: ws,
    state,
    fp: getFp(),
    profile,
    host: 'antigravity',
    contract: null,
  });
  if (rec.writeError) logGateEvent({ event: 'circuit-breaker-io-error', workspaceDir: ws, error: rec.writeError });
  return rec.action === 'cleared' ? rec.mode || 'reconciled' : '';
}

export function evaluatePostToolGate(payload) {
  const ws = resolveWorkspaceDir(payload);
  const inv = extractToolInvocation(payload, ws);
  const { toolName, args } = inv;
  const hasErr = Boolean(payload?.error && String(payload.error).trim());

  if (READ_IMAGE_TOOL_NAMES.has(toolName)) {
    if (hasErr) return {};
    const raw = String(
      args?.Path ?? args?.path ?? args?.file_path ?? args?.AbsolutePath ?? args?.filePath ?? '',
    ).trim();
    if (!raw || !isImageFilePath(raw)) return {};
    const abs = isAbsolute(raw) ? resolve(raw) : resolve(ws, raw);
    try {
      const st = statSync(abs);
      if (!st.isFile() || st.size <= 0 || st.size > 25 * 1024 * 1024) return {};
    } catch {
      return {};
    }
    const sha = sha256File(abs)?.toLowerCase();
    if (!sha) return {};
    const sp = resolveWorkspaceStatePath(ws);
    const state = loadGateState(sp, ws);
    const now = Date.now();
    const cid = getConversationId(payload);
    const bySub =
      isSubagentFromTranscript(payload) ||
      Boolean(
        payload?.isSubagent === true ||
        payload?.parentConversationId ||
        payload?.subagentName ||
        payload?.subagentType ||
        (cid && state.knownSubagentConversationIds?.includes(cid)),
      );
    const role =
      normalizeSubagentRole(payload?.subagentName || payload?.subagentType || payload?.agent_type || '') ||
      (cid && state.subagentRoleByConvId?.[cid]) ||
      (bySub ? 'subagent' : 'pstack-mode');
    const prev = state.visualInspections[sha];
    if (!(
      prev &&
      TRUSTED_INSPECTORS.has(String(prev.role || '').toLowerCase()) &&
      !TRUSTED_INSPECTORS.has(String(role || '').toLowerCase())
    )) {
      const rel = normRelPosix(relative(ws, abs));
      state.visualInspections[sha] = {
        path: rel && !rel.startsWith('..') ? rel : abs,
        sha256: sha,
        inspectedAt: now,
        bySubagent: bySub,
        role,
      };
    }
    const ents = Object.entries(state.visualInspections);
    if (ents.length > 64) {
      state.visualInspections = Object.fromEntries(
        ents.sort((a, b) => Number(a[1]?.inspectedAt || 0) - Number(b[1]?.inspectedAt || 0)).slice(-64),
      );
    }
    const profile = loadProjectProfile(ws);
    const cbCleared = tryReconcileCb(ws, state, () => captureLayeredGitFingerprint(ws, profile), profile);
    updateSessionHealthAndMaybeWriteHandoff({
      workspaceDir: ws,
      state,
      toolName,
      isImageRead: true,
      transcriptPath: resolveTranscriptPath(payload) || '',
    });
    saveGateState(sp, state);
    safeRecordCollab('visual-inspection', () => {
      appendCollabLog(ws, {
        from: role,
        to: 'all',
        badge: '👁️ 视觉目检',
        message: `目检 ${basename(abs)} (sha256=${sha.slice(0, 12)})`,
        diff: '-',
        conclusion: 'OK',
        state,
      });
      if (cbCleared) {
        appendCollabLog(ws, {
          from: 'studio-delivery-gate',
          to: 'pstack-mode',
          badge: '🟢 熔断自动解除',
          title: `目检达标清熔断 (${cbCleared})`,
          message: `${basename(abs)} 目检达标，已清熔断`,
          diff: '-',
          conclusion: 'CLEARED',
          state,
        });
      }
    });
    return {};
  }

  if (toolName === 'send_message' || toolName === 'sendmessage') {
    safeRecordCollab('send-message', () => {
      const st = loadGateState(resolveWorkspaceStatePath(ws), ws);
      const cid = getConversationId(payload);
      const isSub = isSubagentFromTranscript(payload) || Boolean(cid && st.knownSubagentConversationIds?.includes(cid));
      let from =
        normalizeSubagentRole(payload?.subagentName || payload?.subagentType || payload?.agent_type || '') ||
        (cid && st.subagentRoleByConvId?.[cid]) ||
        '';
      if (!from) {
        if (isSub) {
          const roles = [
            ...new Set(
              (st.pendingSubagentCalls || [])
                .filter((p) => p?.role && Date.now() - Number(p.startedAt || 0) <= PENDING_TTL)
                .map((p) => p.role),
            ),
          ];
          from = roles.length === 1 ? roles[0] : 'subagent';
        } else from = 'pstack-mode';
      }
      recordSubagentCompletion(ws, {
        fromRole: from,
        toRole: String(args?.Recipient || args?.recipient || args?.to || 'peer').trim() || 'peer',
        message: String(args?.Message || args?.message || args?.content || '').trim() || `(${toolName})`,
        hasError: hasErr,
        error: payload?.error || '',
        state: st,
      });
    });
    return {};
  }

  if (toolName === 'swarm' || toolName === 'run_workflow') {
    safeRecordCollab('workflow-swarm', () => {
      const title = String(args?.title || args?.name || args?.workflow || args?.action || toolName).trim() || toolName;
      const body = String(
        args?.brief || args?.Description || args?.description || args?.prompt || args?.task || '',
      ).trim();
      recordGateDecisionEvent(ws, {
        from: 'pstack-mode',
        to: toolName,
        agent: 'pstack-mode',
        task: title,
        badge: hasErr ? '❌ 并发编排失败' : '🐝 并发编排',
        title,
        message: body && body !== title ? body : '',
        decision: body && body !== title ? `并发编排: ${title} — ${body}` : `并发编排: ${title}`,
        diff: hasErr ? String(payload.error) : '-',
        verificationCmd: toolName,
        result: hasErr ? 'FAILED' : 'OK',
      });
    });
    return {};
  }

  const isWrite = WRITE_TOOL_NAMES.has(toolName);
  const isExec = EXEC_TOOL_NAMES.has(toolName);
  const isSubagent = SUBAGENT_TOOL_NAMES.has(toolName);
  const isManage = toolName === 'manage_task';
  const isSchedule = toolName === 'schedule';
  if (!isWrite && !isExec && !isSubagent && !isManage && !isSchedule) return {};

  const sp = resolveWorkspaceStatePath(ws);
  const state = loadGateState(sp, ws);
  state.workspaceDir = ws;
  const now = Date.now();
  const profile = loadProjectProfile(ws);
  let _fp = null;
  let changed = (state.bgSuspend?.count || 0) > 0;
  state.bgSuspend = { count: 0, firstAt: 0, lastAt: 0, lastToolAt: now };
  const getFp = () => {
    if (!_fp) {
      _fp = captureLayeredGitFingerprint(ws, profile);
      if (!state.baselineTreeDigest && _fp.productCodeDigest) {
        state.baselineTreeDigest = _fp.productCodeDigest;
        state.baselineCapturedAt = now;
        changed = true;
      }
      if (!state.baselineHead && _fp.isGit && _fp.head && _fp.head !== 'UNBORN') {
        state.baselineHead = _fp.head;
        changed = true;
      }
    }
    return _fp;
  };
  const touchHealth = (fpVal) =>
    updateSessionHealthAndMaybeWriteHandoff({
      workspaceDir: ws,
      state,
      fp: fpVal,
      toolName,
      transcriptPath: resolveTranscriptPath(payload) || '',
    });

  if (isSchedule) {
    if (!hasErr) {
      const tids = extractTaskIds(payload);
      if (tids.length > 0) {
        if (!isPlainObject(state.nonVerifyTaskIds)) state.nonVerifyTaskIds = {};
        for (const tid of tids) state.nonVerifyTaskIds[tid] = { startedAt: now, tool: 'schedule' };
        state.nonVerifyTaskIds = pruneTaskIdMap(state.nonVerifyTaskIds, now);
        changed = true;
      }
    }
    if (changed) saveGateState(sp, state);
    return {};
  }

  if (isManage) {
    if (String(args?.Action || args?.action || '').toLowerCase() === 'kill') {
      const tid = String(args?.TaskId || args?.taskId || args?.task_id || '').trim();
      if (tid && state.activeVerifyTaskIds?.[tid]) {
        delete state.activeVerifyTaskIds[tid];
        invalidateByKill(state, now);
        changed = true;
      } else if (tid && (state.nonVerifyTaskIds?.[tid] || TIMER_TASK_PREFIX_RE.test(tid))) {
        if (state.nonVerifyTaskIds?.[tid]) {
          delete state.nonVerifyTaskIds[tid];
          changed = true;
        }
      } else if (
        state.activeVerifyRun !== null ||
        (state.codeMutatedAt || 0) > 0 ||
        (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
        (state.lastPreprodDeployAt || 0) > 0 ||
        (state.runtimeVerifyPassedAt || 0) > 0 ||
        Object.keys(state.runtimeVerifyPlatforms || {}).length > 0 ||
        (getFp().codeChangedFiles || []).length > 0
      ) {
        invalidateByKill(state, now);
        changed = true;
      }
    }
    if (changed) saveGateState(sp, state);
    return {};
  }

  if (isSubagent) {
    const cid = getConversationId(payload);
    if (cid && !state.knownSubagentConversationIds.includes(cid)) state.parentConversationId = cid;
    const childIds = extractChildConvIds(payload).filter((x) => x !== cid);
    const role = extractSubagentRoleFromArgs(args);
    if (childIds.length > 0) {
      state.knownSubagentConversationIds = [...new Set([...state.knownSubagentConversationIds, ...childIds])].slice(
        -60,
      );
      if (role)
        upsertSubagentRoleMap(
          state,
          childIds.map((c) => [c, role]),
        );
    }
    prunePendingSubagents(state, now);
    if (state.pendingSubagentCalls.length > 0) {
      state.pendingSubagentCalls.splice(
        Math.max(0, role ? state.pendingSubagentCalls.findIndex((p) => p.role === role) : 0),
        1,
      );
    }
    const subErr =
      hasErr ||
      [...PAYLOAD_RESULT_KEYS.map((k) => payload?.[k]), payload?.toolCall?.result].some(
        (s) => isPlainObject(s) && (s.ok === false || s.isError === true),
      );
    let cbCleared = '';
    if (role) {
      if (!state.cycleStartAt) state.cycleStartAt = now;
      const e = state.subagents[role] || {
        lastOkAt: 0,
        count: 0,
        mutatedFilesAtAudit: [],
        lastTreeDigest: null,
        lastErrorAt: 0,
      };
      if (subErr) e.lastErrorAt = now;
      else {
        const fp = getFp();
        Object.assign(e, { lastOkAt: now, count: (e.count || 0) + 1, lastTreeDigest: fp.productCodeDigest || null });
        if (role === 'pstack-comment-sicko') {
          e.mutatedFilesAtAudit = [...new Set([...(state.mutatedFiles || []), ...(fp.codeChangedFiles || [])])]
            .map(normRelPosix)
            .filter(Boolean)
            .sort();
        }
        state.dispatchedRoles[role] = now;
        cbCleared = tryReconcileCb(ws, state, getFp, profile);
      }
      state.subagents[role] = e;
    }
    touchHealth(_fp);
    saveGateState(sp, state);
    safeRecordCollab('subagent', () => {
      recordSubagentDispatch(ws, {
        role:
          role ||
          String(
            args?.TypeName ||
              args?.SubagentType ||
              args?.subagent_type ||
              args?.Role ||
              args?.role ||
              args?.agent ||
              args?.name ||
              'subagent',
          ),
        title: String(args?.Role || args?.TaskName || args?.Description || args?.description || '').trim(),
        prompt: String(args?.Prompt ?? args?.prompt ?? args?.Task ?? args?.task ?? '').trim(),
        toolName,
        hasError: subErr,
        error: payload?.error || '',
        state,
      });
      if (cbCleared) {
        appendCollabLog(ws, {
          from: 'studio-delivery-gate',
          to: 'pstack-mode',
          badge: '🟢 熔断自动解除',
          title: `角色闭环清熔断 (${cbCleared})`,
          message: `${role} 入账达标，已清熔断`,
          diff: '-',
          conclusion: 'CLEARED',
          state,
        });
      }
    });
    return {};
  }

  const realPlats = detectProjectRealPlatforms(ws, profile);
  const convId = getConversationId(payload);
  const cmds = inv.commands;
  const isTrustedGovernanceCmd = cmds.length > 0 && cmds.every((c) => isStrictlyTrustedGovernanceCommand(c, ws));

  const checkGovernanceSnapshotAfterTool = () => {
    if (isTrustedGovernanceCmd) return;
    if (!isPlainObject(state.preToolGovernanceSnapshot?.files) && !existsSync(join(ws, '.audit'))) return;
    const snapRes = verifyGovernanceCoreSnapshot(ws);
    if (!snapRes.ok && snapRes.driftedFiles.length > 0) {
      state.snapshotTamperDetected = { at: now, toolName, driftedFiles: snapRes.driftedFiles.slice(0, 10) };
      try {
        tripSignedCircuitBreaker(ws, {
          trippedAtMs: now,
          totalTrips: (state.circuitBreaker?.totalTrips || 0) + 1,
          blockingReasons: [
            `SNAPSHOT_TAMPER_DETECTED: (${toolName}) 改写受保护文件: ${snapRes.driftedFiles.map((d) => `${d.rel}(${d.kind})`).join(', ')}`,
          ],
        });
      } catch {}
      changed = true;
    }
    state.preToolGovernanceSnapshot = null;
  };

  if (isWrite && !hasErr) {
    const prod = [];
    const deskWrites = [];
    for (const e of inv.editedPaths) {
      const hit = isDesktopExecutablePath(e.abs);
      if (hit && existsSync(hit.abs)) {
        try {
          deskWrites.push({ name: hit.rel, sha256: sha256File(hit.abs), size: statSync(hit.abs).size });
        } catch {}
      }
      if (!e.insideWorkspace) continue;
      const cls = classifyFileLayer(e.rel, profile);
      if (cls.layer === 'product_code') prod.push(e.rel);
      else if (cls.layer === 'test_script') {
        const tp = cls.platform || 'general';
        if (!state.changedTestPlatforms.includes(tp)) {
          state.changedTestPlatforms.push(tp);
          changed = true;
        }
      }
    }
    if (deskWrites.length > 0) {
      if (recordSessionDesktopWrites(state, convId, deskWrites)) changed = true;
      if (!state.cycleStartAt) state.cycleStartAt = now;
      state.deliveredToDesktopAt = now;
      state.deliveredByConvId = convId || state.deliveredByConvId || null;
      recordSessionWriteActivity(state, convId, { writeTool: true, files: deskWrites.map((d) => d.name), now });
      recordWriter(state, convId, payload, now);
      changed = true;
    }
    if (prod.length > 0) {
      recordProductMutation(state, prod, now, convId, realPlats, profile, payload);
      recordSessionWriteActivity(state, convId, { writeTool: true, files: prod, now });
      changed = true;
    }
    checkGovernanceSnapshotAfterTool();
    touchHealth(_fp);
    if (cmds.length === 0) {
      state.pendingDesktopPreSnapshot = null;
      if (changed) saveGateState(sp, state);
      return {};
    }
  }

  const fp = getFp();
  checkGovernanceSnapshotAfterTool();
  if (cmds.length === 0) {
    state.pendingDesktopPreSnapshot = null;
    if (changed) saveGateState(sp, state);
    return {};
  }
  const cmd = cmds.join(' ; ');
  if (isPlainObject(state.pendingDesktopPreSnapshot?.files)) {
    const pre = state.pendingDesktopPreSnapshot;
    if ((!pre.convId || !convId || pre.convId === convId) && now - Number(pre.at || 0) <= 120_000) {
      const delta = Object.entries(captureDesktopExecutablesMap())
        .filter(
          ([name, cur]) =>
            !pre.files[name] || pre.files[name].sha256 !== cur.sha256 || pre.files[name].size !== cur.size,
        )
        .map(([name, cur]) => ({ name, sha256: cur.sha256, size: cur.size }));
      if (delta.length > 0) {
        if (recordSessionDesktopWrites(state, convId, delta)) changed = true;
        state.deliveredToDesktopAt = now;
        state.deliveredByConvId = convId || state.deliveredByConvId || null;
        recordSessionWriteActivity(state, convId, { execWrite: true, files: delta.map((d) => d.name), now });
        changed = true;
      }
    }
    state.pendingDesktopPreSnapshot = null;
  }

  const suiteInfo = discoverFullAcceptSuitesByPlatform(ws, profile);
  const isVerifyCmd =
    matchesProjectVerifyCommand(cmd, profile, ws) ||
    commandMatchesFullAcceptSuite(cmd, suiteInfo.all, null, ws) ||
    /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd);
  const bgTaskIds = extractTaskIds(payload);
  if (bgTaskIds.length > 0 && !hasErr) {
    const isVerifyBg = isVerifyCmd || (GENERIC_TEST_RE.test(cmd) && !isWeakCmd(cmd));
    const mapKey = isVerifyBg ? 'activeVerifyTaskIds' : 'nonVerifyTaskIds';
    if (!isPlainObject(state[mapKey])) state[mapKey] = {};
    for (const tid of bgTaskIds) {
      state[mapKey][tid] = isVerifyBg
        ? { startedAt: now, cmd: cmd.slice(0, 160), convId: convId || null }
        : { startedAt: now, tool: toolName };
    }
    state[mapKey] = pruneTaskIdMap(state[mapKey], now);
    changed = true;
  }

  const ownActiveVerify =
    state.activeVerifyRun !== null &&
    (!state.activeVerifyRun.convId || !convId || state.activeVerifyRun.convId === convId);
  if (KILL_CMD_RE.test(cmd) && (ownActiveVerify || TEST_KILL_RE.test(cmd))) {
    invalidateByKill(state, now, convId);
    changed = true;
  }
  if (state.activeVerifyRun && isVerifyCmd) {
    state.activeVerifyRun = null;
    changed = true;
  }
  if (
    fp.productCodeDigest &&
    state.baselineTreeDigest &&
    fp.productCodeDigest !== state.baselineTreeDigest &&
    fp.productCodeDigest !== (state.lastObservedTreeDigest || state.baselineTreeDigest) &&
    (fp.codeChangedFiles || []).length > 0 &&
    !isReadOnlyQueryCommand(cmd)
  ) {
    state.lastObservedTreeDigest = fp.productCodeDigest;
    recordProductMutation(state, fp.codeChangedFiles, now, convId, realPlats, profile, payload);
    recordSessionWriteActivity(state, convId, { execWrite: true, files: fp.codeChangedFiles, now });
    changed = true;
  }

  if (/studio-engine\.mjs/i.test(cmd)) {
    changed = true;
    if (/\bintake\b/i.test(cmd) && !hasErr) {
      if (!state.cycleStartAt) state.cycleStartAt = now;
      state.intakeAt = now;
    }
    if (/\bfreeze-and-verify\b/i.test(cmd)) {
      Object.assign(
        state,
        hasErr
          ? { freezePassedAt: 0, lastTestFailed: true, lastTestFailureReason: String(payload.error).slice(0, 200) }
          : {
              freezePassedAt: now,
              anyTestPassedAt: now,
              lastTestFailed: false,
              lastTestFailureReason: null,
              stopBlockCount: 0,
            },
      );
    }
    if (/\bverify-delivery\b/i.test(cmd))
      Object.assign(state, hasErr ? { deliveryPassedAt: 0 } : { deliveryPassedAt: now, stopBlockCount: 0 });
    if (/\breport-blocker\b/i.test(cmd) && !hasErr) state.lastBlockerReportAt = now;
  }

  const buildCls = classifyBuildOrReleaseCommand(cmd, profile, ws);
  if (buildCls.kind === 'formal_release' || buildCls.kind === 'candidate_build' || buildCls.kind === 'preprod_deploy') {
    changed = true;
    if (hasErr) {
      recordCommandFailure(state, {
        cmdStr: cmd,
        exitCode: 1,
        errorTail: String(payload.error || 'BUILD_FAILED'),
        fp,
        profile,
        workspaceDir: ws,
      });
    } else {
      clearCommandFailureOnSuccess(state, cmd, { profile, workspaceDir: ws });
      if (!state.cycleStartAt) state.cycleStartAt = now;
      recordWriter(state, convId, payload, now);
      const vPlats = buildCls.platforms.filter((p) => realPlats.length === 0 || realPlats.includes(p));
      const markBuild = (plats, isPreprod) => {
        Object.assign(state, {
          ...(isPreprod ? { lastPreprodDeployAt: now } : {}),
          lastCandidateBuildAt: now,
          lastBuildAt: now,
          stopBlockCount: 0,
        });
        if (!isPlainObject(state.lastCandidateBuildAtByPlatform)) state.lastCandidateBuildAtByPlatform = {};
        if (isPreprod && !isPlainObject(state.lastPreprodDeployAtByPlatform)) state.lastPreprodDeployAtByPlatform = {};
        for (const p of plats) {
          if (!state.builtPlatforms.includes(p)) state.builtPlatforms.push(p);
          state.lastCandidateBuildAtByPlatform[p] = now;
          if (isPreprod) state.lastPreprodDeployAtByPlatform[p] = now;
          delete state.runtimeVerifyPlatforms[p];
        }
        if (plats.length === 0)
          Object.assign(state, {
            lastUnscopedCandidateBuildAt: now,
            runtimeVerifyPassedAt: 0,
            runtimeVerifyPlatforms: {},
          });
      };
      if (buildCls.kind === 'preprod_deploy') {
        markBuild(vPlats.length > 0 ? vPlats : realPlats.includes('server') ? ['server'] : [], true);
      } else {
        let approved = false;
        if (buildCls.kind === 'formal_release') {
          const r = resolveProjectRobotReadiness(
            ws,
            profile,
            buildCls.scopedSinglePlatform ? [buildCls.scopedSinglePlatform] : vPlats.length > 0 ? vPlats : realPlats,
            realPlats,
          );
          if (r.status === 'READY' && r.targets.length > 0) {
            approved = r.targets.every(
              (t) =>
                inspectValidRuntimeProofOnDisk(ws, {
                  platform: t.key,
                  sinceMs: getRequiredFreshSince(state, t.platform || t.key),
                  fp,
                  currentTreeDigest: fp.productCodeDigest,
                  invalidatedAt: state.invalidatedAt || 0,
                  profile,
                }).ok,
            );
          }
        }
        if (approved)
          Object.assign(state, {
            lastFormalReleaseAt: now,
            formalReleaseTreeDigest: fp.productCodeDigest || null,
            stopBlockCount: 0,
          });
        else markBuild(vPlats, false);
      }
    }
  }

  if (isDesktopDeliveryCommand(cmd) && !hasErr) {
    changed = true;
    if (!state.cycleStartAt) state.cycleStartAt = now;
    state.deliveredToDesktopAt = now;
    state.deliveredByConvId = convId || state.deliveredByConvId || null;
    state.deliveredTargets = [...new Set([...(state.deliveredTargets || []), cmd.slice(0, 512)])].slice(-10);
    recordSessionWriteActivity(state, convId, { execWrite: true, files: ['desktop-delivery'], now });
    recordWriter(state, convId, payload, now);
  }
  if (isLiveInstallOrDeployCommand(cmd, ws).hit && !hasErr) {
    changed = true;
    if (!state.cycleStartAt) state.cycleStartAt = now;
    state.lastLiveInstallAt = now;
    recordWriter(state, convId, payload, now);
  }

  const isProjVerify = matchesProjectVerifyCommand(cmd, profile, ws);
  const isGenTest = !isProjVerify && GENERIC_TEST_RE.test(cmd) && !isWeakCmd(cmd);
  const cmdIdent = extractEarlyStopIdentity(cmd, profile, ws);
  const activeLeafs = unwrapSubshellCommands(cmd, 0, { leafOnly: true })
    .map(stripInlineShellComment)
    .filter((s) => s && !isPassiveContextOrAssignSegment(s));
  const skipDup = Boolean(
    activeLeafs.length === 1 &&
    /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(activeLeafs[0]) &&
    state.lastRunVerifiedEvent &&
    now - Number(state.lastRunVerifiedEvent.finishedAt || 0) <= 15000 &&
    state.lastRunVerifiedEvent.sig === cmdIdent.key,
  );
  if (skipDup) {
    state.lastRunVerifiedEvent = null;
    changed = true;
  }
  const tryLesson = (plat, reason) => {
    if (reason && (state.mutatedFiles.length > 0 || (fp.codeChangedFiles || []).length > 0)) {
      try {
        recordAutoLessonOnRecovery({
          workspaceDir: ws,
          platform: plat,
          failureRecord: { symptom: reason, cmdStr: cmd },
          mutatedFiles: [...state.mutatedFiles, ...(fp.codeChangedFiles || [])],
        });
      } catch {}
    }
  };

  if (isProjVerify) {
    changed = true;
    const em = cmd.match(/--platform(?:=|\s+)["']?([a-z0-9_-]+)["']?/i);
    const tPlats = em ? [normalizeEvidencePlatformToken(em[1])].filter(Boolean) : detectPlatformFromText(cmd);
    const evFail = checkRecentEvidenceFailure(ws, now - 60000, {
      coveredPlatforms: tPlats,
      explicitOutputPaths: extractExplicitOutputPathsFromCommand(ws, cmd),
    });
    if (hasErr || evFail) {
      const m = evFail || String(payload.error || 'EXIT_NON_ZERO').slice(0, 200);
      Object.assign(state, { lastRuntimeVerifyFailed: true, lastRuntimeVerifyFailure: m, runtimeVerifyPassedAt: 0 });
      for (const p of tPlats) delete state.runtimeVerifyPlatforms[p];
      if (!skipDup)
        recordCommandFailure(state, { cmdStr: cmd, exitCode: 1, errorTail: m, fp, profile, workspaceDir: ws });
    } else {
      const cl = skipDup
        ? { previousRecord: null }
        : clearCommandFailureOnSuccess(state, cmd, { profile, workspaceDir: ws });
      for (const plat of tPlats.length > 0 ? tPlats : ['runtime']) {
        const proof = inspectValidRuntimeProofOnDisk(ws, {
          platform: plat,
          sinceMs: getRequiredFreshSince(state, plat),
          fp,
          currentTreeDigest: fp.productCodeDigest,
          invalidatedAt: state.invalidatedAt || 0,
          profile,
        });
        if (proof.ok) {
          const prev =
            state.lastRuntimeVerifyFailed || cl.previousRecord
              ? cl.previousRecord?.lastErrorTail || state.lastRuntimeVerifyFailure || ''
              : '';
          Object.assign(state, {
            lastRuntimeVerifyFailed: false,
            lastRuntimeVerifyFailure: null,
            runtimeVerifyPassedAt: now,
            anyTestPassedAt: now,
            lastTestFailed: false,
            stopBlockCount: 0,
          });
          state.runtimeVerifyPlatforms[plat] = { at: now, source: proof.source, path: proof.path };
          tryLesson(plat, prev);
        }
      }
    }
  } else if (isGenTest) {
    changed = true;
    if (hasErr) {
      const m = String(payload.error || 'TEST_FAILED').slice(0, 200);
      Object.assign(state, { lastTestFailed: true, lastTestFailureReason: m });
      if (!skipDup)
        recordCommandFailure(state, { cmdStr: cmd, exitCode: 1, errorTail: m, fp, profile, workspaceDir: ws });
    } else {
      const cl = skipDup
        ? { previousRecord: null }
        : clearCommandFailureOnSuccess(state, cmd, { profile, workspaceDir: ws });
      const prev =
        state.lastTestFailed || cl.previousRecord
          ? cl.previousRecord?.lastErrorTail || state.lastTestFailureReason || ''
          : '';
      Object.assign(state, { anyTestPassedAt: now, lastTestFailed: false, lastTestFailureReason: null });
      tryLesson('all', prev);
    }
  }

  touchHealth(fp);
  if (changed) saveGateState(sp, state);

  safeRecordCollab('exec', () => {
    if (/\blog-decision\.mjs\b/i.test(cmd) || /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd)) return;
    const em = /studio-engine\.mjs/i.test(cmd) ? cmd.match(ENGINE_SUBCMD_RE) : null;
    if (em) {
      const sub = em[1].toLowerCase();
      const label = ENGINE_SUBCMD_LABELS[sub] || sub;
      recordGateDecisionEvent(ws, {
        from: 'pstack-mode',
        to: 'studio-engine.mjs',
        agent: 'studio-engine.mjs',
        task: sub,
        badge: hasErr ? '❌ 治理门禁失败' : '⚙️ 治理引擎',
        title: `治理引擎 ${sub}（${label}）`,
        message: cmd,
        decision: `治理引擎 ${sub}（${label}）`,
        diff: hasErr ? String(payload.error) : '-',
        verificationCmd: cmd,
        result: hasErr ? 'FAILED' : 'OK',
      });
    } else if (isProjVerify || isGenTest) {
      const failed = hasErr || (isProjVerify && state.lastRuntimeVerifyFailed);
      const role = isProjVerify ? 'pstack-qa-monkey' : 'pstack-builder';
      appendDecisionTsv(ws, {
        agent: role,
        task: isProjVerify ? 'project-verify' : 'automated-test',
        decision: isProjVerify ? '项目验证' : '自动化测试',
        verificationCmd: cmd,
        result: failed ? 'FAILED' : 'PASS',
      });
      if (isProjVerify || failed) {
        appendCollabLog(ws, {
          from: role,
          to: 'pstack-mode',
          badge: failed ? '❌ 验证失败' : '✅ 验证通过',
          title: isProjVerify ? '项目验证' : '自动化测试',
          message: cmd,
          diff: failed ? String(payload.error || state.lastRuntimeVerifyFailure || 'EXIT_NON_ZERO') : '-',
          conclusion: failed ? 'FAILED' : 'PASS',
        });
      }
    }
  });
  return {};
}
