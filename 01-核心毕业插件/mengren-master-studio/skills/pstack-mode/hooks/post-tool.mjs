import { existsSync, statSync } from 'node:fs';
import { basename, isAbsolute, join, resolve } from 'node:path';
import { isImageFilePath } from '../core/visual-audit.mjs';
import * as U from './hook-utils.mjs';

const { FS, SP, SF, FP, RR, AS, RC, CL, BC } = U.C;

const GENERIC_TEST_RE =
  /\b(?:npm\s+(?:run\s+)?test(?::\S+)?|node\s+[^\r\n]*--test\b|cargo\s+test|pytest\b|python(?:3)?\s+-m\s+unittest|go\s+test|flutter\s+test|vitest\b|jest\b|playwright\b|cypress\b|verify(?::|[-_])\S+|ui-probe\b|e2e\b)\b/i;
const STRICT_RO_WORDS = new Set(
  FS.sp(
    'ls dir pwd cat head tail wc echo printf write-output get-childitem get-content get-filehash test-path measure-object select-object sort-object format-table select-string',
  ),
);
const KILL_CMD_RE = /\b(?:taskkill|Stop-Process|kill\s+-(?:9|SIGKILL)|pkill|killall)\b/i;
const TEST_KILL_RE =
  /\b(?:playwright|vitest|jest|pytest|verify-[a-z0-9_-]*|e2e-robot|accept-robot|cargo\s+test|flutter\s+test)\b/i;
const ENGINE_SUBCMD_RE =
  /\b(intake|audit-verify-skill|freeze-and-verify|audit-qa-report|sync-regressions|backfill-lesson|verify-delivery|verify-bundle|report-blocker)\b/i;
const TIMER_TASK_PREFIX_RE = /^(?:timer|cron|sched|schedule)[-_]/i;
const PAYLOAD_RESULT_KEYS = FS.sp('toolResponse tool_response toolResult result output');
const NESTED_RESULT_KEYS = FS.sp('data result output content response metadata');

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
    } else if (Array.isArray(val)) for (const x of val.slice(0, 20)) walk(x, d + 1);
    else if (typeof val === 'object') {
      for (const k of keys) if (typeof val[k] === 'string' && val[k].trim()) found.add(val[k].trim());
      for (const n of NESTED_RESULT_KEYS) if (val[n] !== undefined) walk(val[n], d + 1);
    }
  };
  for (const k of PAYLOAD_RESULT_KEYS) walk(payload?.[k]);
  walk(payload?.toolCall?.result);
  walk(payload?.toolCall?.output);
  return [...found];
}

const extractTaskIds = (p) =>
  walkPayloadIds(p, FS.sp('TaskId taskId task_id timerId scheduleId'), [
    /\b(?:task[\s_-]?id|TaskId|timer[\s_-]?id|schedule[\s_-]?id)\s*[:=]\s*["'`]?([A-Za-z0-9._/-]{2,120})/gi,
    /\b(?:task-\d+[A-Za-z0-9_-]*|(?:timer|cron|sched(?:ule)?)-[A-Za-z0-9_-]+)\b/gi,
  ]);

const extractChildConvIds = (p) =>
  walkPayloadIds(
    p,
    FS.sp('conversationId conversation_id subagentConversationId agentId agent_id childConversationId'),
    [
      /(?:conversation[_-]?id|subagentConversationId|agent[_-]?id)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{6,})/gi,
      /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
    ],
  );

export const invalidateByKill = (st, now, convId = null) => {
  const ts = Math.max(now, (st.runtimeVerifyPassedAt || 0) + 1, (st.invalidatedAt || 0) + 1);
  return Object.assign(st, {
    invalidatedAt: ts,
    invalidatedByConvId: convId || st.invalidatedByConvId || null,
    lastRuntimeVerifyFailed: true,
    lastRuntimeVerifyFailure: 'VERIFY_ABORTED_BY_KILL',
    lastRuntimeVerifyFailedAt: Math.max(now, (st.runtimeVerifyPassedAt || 0) + 1),
    runtimeVerifyPassedAt: 0,
    runtimeVerifyPlatforms: {},
    activeVerifyRun: null,
  });
};

function recordSessionWriteActivity(
  st,
  convId,
  { writeTool = false, execWrite = false, files = [], now = Date.now() } = {},
) {
  if (!convId) return;
  const key = String(convId);
  if (!FS.isPlainObject(st.sessionActivityByConvId)) st.sessionActivityByConvId = {};
  const prev = FS.isPlainObject(st.sessionActivityByConvId[key]) ? st.sessionActivityByConvId[key] : {};
  st.sessionActivityByConvId[key] = {
    writeToolCount: Number(prev.writeToolCount || 0) + (writeTool ? 1 : 0),
    execWriteCmdCount: Number(prev.execWriteCmdCount || 0) + (execWrite ? 1 : 0),
    mutatedFiles: U.addUniq(prev.mutatedFiles, files, 80),
    lastWriteAt: now,
  };
  const keys = Object.keys(st.sessionActivityByConvId);
  if (keys.length > 20) for (const oldK of keys.slice(0, keys.length - 20)) delete st.sessionActivityByConvId[oldK];
}

function recordWriter(st, convId, payload, now) {
  if (!convId) return;
  const id = String(convId);
  if (payload && U.isSubagentFromTranscript(payload)) {
    st.knownSubagentConversationIds = U.addUniq(st.knownSubagentConversationIds, [id], 60);
    return;
  }
  if (st.knownSubagentConversationIds.includes(id)) return;
  U.prunePendingSubagents(st, now);
  if (st.parentConversationId && id !== st.parentConversationId && st.pendingSubagentCalls.length) {
    st.knownSubagentConversationIds = U.addUniq(st.knownSubagentConversationIds, [id], 60);
    return;
  }
  if (payload && U.isParentSessionFromTranscript(payload)) {
    st.parentConversationId = id;
    st.knownSubagentConversationIds = st.knownSubagentConversationIds.filter((x) => x !== id);
  }
  if (!st.writerConversationIds.includes(id)) st.writerConversationIds = U.addUniq(st.writerConversationIds, [id], 20);
}

function recordProductMutation(st, files, now, convId, realPlats, profile, payload) {
  st.cycleStartAt ||= now;
  st.firstCodeMutatedAt ||= now;
  Object.assign(st, {
    codeMutatedAt: now,
    mutatedFiles: U.addUniq(st.mutatedFiles, files, 80),
    freezePassedAt: 0,
    deliveryPassedAt: 0,
    anyTestPassedAt: 0,
    runtimeVerifyPassedAt: 0,
    runtimeVerifyPlatforms: {},
    stopBlockCount: 0,
  });
  recordWriter(st, convId, payload, now);
  for (const f of files) {
    const cls = FP.classifyFileLayer(f, profile);
    const plats =
      cls.platform === 'sharedCore'
        ? realPlats.length
          ? realPlats
          : SF.detectPlatformsFromPath(f)
        : cls.platform
          ? [cls.platform]
          : SF.detectPlatformsFromPath(f);
    for (const p of plats)
      if (!realPlats.length || realPlats.includes(p)) {
        if (!st.changedProductPlatforms.includes(p)) st.changedProductPlatforms.push(p);
        if (!st.builtPlatforms.includes(p)) st.builtPlatforms.push(p);
      }
  }
}

const isWeakCmd = (cmd) => {
  if (!cmd || U.WEAK_NON_VERIFY_RE.test(cmd)) return true;
  const s = SP.unwrapSubshellCommands(cmd);
  return (
    !s.length ||
    s.every((x) => !SP.extractSegmentHead(x).firstWord || RR.WEAK_WORDS.has(SP.extractSegmentHead(x).firstWord))
  );
};

export function isStrictlyTrustedGovernanceCommand(cmdStr, workspaceDir = '') {
  const raw = String(cmdStr || '').trim();
  if (!raw || SP.hasShellCommandSubstitution(raw) || SP.NODE_OPTS_RE.test(raw)) return false;
  const leafSegs = SP.unwrapSubshellCommands(raw, 0, { leafOnly: true })
    .map(SP.stripInlineShellComment)
    .filter((s) => s && !SP.isPassiveContextOrAssignSegment(s));
  if (!leafSegs.length) return false;
  let sawTrusted = false;
  for (const seg of leafSegs) {
    if (SP.hasShellCommandSubstitution(seg) || SP.NODE_OPTS_RE.test(seg)) return false;
    const head = SP.extractSegmentHead(seg);
    if (head.firstWord === 'node' || head.firstWord === 'nodejs') {
      if (
        !SP.isTrustedNodeToolSegment(head, seg, workspaceDir, {
          requireExisting: true,
          allowEventFlag: false,
          includeHostTools: false,
          checkMeta: false,
        })
      )
        return false;
      sawTrusted = true;
      continue;
    }
    if (
      SP.extractShellRedirectionTargets(seg).length ||
      /[><]/.test(seg) ||
      !(
        head.firstWord &&
        (head.firstWord === 'git' || STRICT_RO_WORDS.has(head.firstWord)) &&
        SP.isReadOnlyQueryCommand(seg)
      )
    )
      return false;
  }
  return sawTrusted;
}

const putTaskIds = (state, key, tids, makeVal, now) => {
  if (!FS.isPlainObject(state[key])) state[key] = {};
  for (const tid of tids) state[key][tid] = makeVal();
  state[key] = BC.pruneTaskIdMap(state[key], now);
};

export function evaluatePostToolGate(payload) {
  const ws = U.resolveWorkspaceDir(payload);
  const inv = U.extractToolInvocation(payload, ws);
  const { toolName, args } = inv;
  const hasErr = Boolean(payload?.error && String(payload.error).trim());

  if (U.READ_IMAGE_TOOL_NAMES.has(toolName)) {
    if (hasErr) return {};
    const raw = String(
      args?.Path ?? args?.path ?? args?.file_path ?? args?.AbsolutePath ?? args?.filePath ?? '',
    ).trim();
    if (!raw || !isImageFilePath(raw)) return {};
    const abs = isAbsolute(raw) ? resolve(raw) : resolve(ws, raw);
    try {
      const st = statSync(abs);
      if (!st.isFile() || st.size <= 0 || st.size > 26214400) return {};
    } catch {
      return {};
    }
    const sha = FS.sha256File(abs)?.toLowerCase();
    if (!sha) return {};
    const { state, profile, getFp, save } = U.openGateCtx(ws);
    const now = Date.now();
    const { role, bySub } = U.resolveActorRole(payload, state, U.getConversationId(payload));
    const prev = state.visualInspections[sha];
    if (!(
      prev &&
      BC.TRUSTED_INSPECTORS.has(String(prev.role || '').toLowerCase()) &&
      !BC.TRUSTED_INSPECTORS.has(String(role || '').toLowerCase())
    ))
      state.visualInspections[sha] = {
        path: U.relOrAbs(ws, abs),
        sha256: sha,
        inspectedAt: now,
        bySubagent: bySub,
        role,
      };
    const ents = Object.entries(state.visualInspections);
    if (ents.length > 64)
      state.visualInspections = Object.fromEntries(
        ents.sort((a, b) => Number(a[1]?.inspectedAt || 0) - Number(b[1]?.inspectedAt || 0)).slice(-64),
      );
    const cbCleared = U.tryReconcileCb(ws, state, getFp, profile);
    BC.updateSessionHealthAndMaybeWriteHandoff({
      workspaceDir: ws,
      state,
      toolName,
      isImageRead: true,
      transcriptPath: U.resolveTranscriptPath(payload) || '',
    });
    const visSave = save();
    U.safeRecordCollab('visual', () => {
      CL.appendCollabLog(ws, {
        from: role,
        badge: '👁️ 视觉目检',
        message: `目检 ${basename(abs)} (sha256=${sha.slice(0, 12)})`,
        conclusion: 'OK',
        state,
      });
      if (cbCleared) U.logCbCleared(ws, `目检达标(${cbCleared})`, `${basename(abs)} 目检达标清熔断`, state);
    });
    return U.mkPersistErr(visSave);
  }

  if (toolName === 'send_message' || toolName === 'sendmessage') {
    U.safeRecordCollab('send-msg', () => {
      const st = BC.loadGateState(U.resolveWorkspaceStatePath(ws), ws);
      const { role } = U.resolveActorRole(payload, st, U.getConversationId(payload), true);
      CL.recordSubagentCompletion(ws, {
        fromRole: role,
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
    U.safeRecordCollab('swarm', () => {
      const title = String(args?.title || args?.name || args?.workflow || args?.action || toolName).trim() || toolName;
      const body = String(
        args?.brief || args?.Description || args?.description || args?.prompt || args?.task || '',
      ).trim();
      CL.recordGateDecisionEvent(ws, {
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

  const isWrite = U.WRITE_TOOL_NAMES.has(toolName);
  const isExec = U.EXEC_TOOL_NAMES.has(toolName);
  const isSubagent = U.SUBAGENT_TOOL_NAMES.has(toolName);
  const isManage = toolName === 'manage_task';
  const isSchedule = toolName === 'schedule';
  if (!isWrite && !isExec && !isSubagent && !isManage && !isSchedule) return {};

  const ctx = U.openGateCtx(ws);
  const { state, profile, getRealPlats, checkProof, save } = ctx;
  state.workspaceDir = ws;
  const now = Date.now();
  const convId = U.getConversationId(payload);
  const toolCallId = U.getToolCallId(payload);
  let _fp = null;
  let changed = (state.bgSuspend?.count || 0) > 0;
  state.bgSuspend = { count: 0, firstAt: 0, lastAt: 0, lastToolAt: now };
  const getFp = () => {
    if (!_fp) {
      _fp = ctx.getFp();
      if (U.ensureBaselineDigest(state, _fp, true, now)) changed = true;
    }
    return _fp;
  };
  const touchHealth = (fpVal) =>
    BC.updateSessionHealthAndMaybeWriteHandoff({
      workspaceDir: ws,
      state,
      fp: fpVal,
      toolName,
      transcriptPath: U.resolveTranscriptPath(payload) || '',
    });
  const mkEventId = (kind, seed) =>
    toolCallId ? `${kind}-${toolCallId}` : `${kind}-${FS.sha256Text(`${convId}|${seed}`).slice(0, 16)}`;
  const commitState = (pendingEvent = null) => {
    const r = save(pendingEvent);
    if (!r.ok) U.logGateEvent({ event: 'persist-fail', ws, toolName, code: r.code });
    return U.mkPersistErr(r);
  };
  const markDesktop = ({
    writes = null,
    files = [],
    target = '',
    writeTool = false,
    execWrite = false,
    withWriter = false,
  }) => {
    if (writes?.length) AS.recordSessionDesktopWrites(state, convId, writes);
    if (withWriter) state.cycleStartAt ||= now;
    state.deliveredToDesktopAt = now;
    state.deliveredByConvId = convId || state.deliveredByConvId || null;
    if (target) state.deliveredTargets = U.addUniq(state.deliveredTargets, [target], 10);
    recordSessionWriteActivity(state, convId, { writeTool, execWrite, files, now });
    if (withWriter) recordWriter(state, convId, payload, now);
    changed = true;
  };

  if (isSchedule) {
    let schedEv = null;
    if (!hasErr) {
      const tids = extractTaskIds(payload);
      if (tids.length) {
        putTaskIds(state, 'nonVerifyTaskIds', tids, () => ({ startedAt: now, tool: 'schedule' }), now);
        schedEv = { eventId: mkEventId('schedule', tids.join(',')), kind: 'schedule_task', at: now, taskIds: tids };
        changed = true;
      }
    }
    return changed ? commitState(schedEv) : {};
  }

  if (isManage) {
    let killEv = null;
    if (String(args?.Action || args?.action || '').toLowerCase() === 'kill') {
      const tid = String(args?.TaskId || args?.taskId || args?.task_id || '').trim();
      if (tid && state.activeVerifyTaskIds?.[tid]) {
        delete state.activeVerifyTaskIds[tid];
        if (!FS.isPlainObject(state.removedVerifyTaskIds)) state.removedVerifyTaskIds = {};
        state.removedVerifyTaskIds[tid] = now;
        invalidateByKill(state, now);
        killEv = { eventId: mkEventId('kill_verify', tid), kind: 'kill_verify', at: now, taskId: tid };
        changed = true;
      } else if (tid && (state.nonVerifyTaskIds?.[tid] || TIMER_TASK_PREFIX_RE.test(tid))) {
        if (state.nonVerifyTaskIds?.[tid]) {
          delete state.nonVerifyTaskIds[tid];
          changed = true;
        }
      } else if (
        state.activeVerifyRun !== null ||
        U.hasWorkFields(state) ||
        (state.runtimeVerifyPassedAt || 0) > 0 ||
        Object.keys(state.runtimeVerifyPlatforms || {}).length ||
        (getFp().codeChangedFiles || []).length
      ) {
        invalidateByKill(state, now);
        killEv = { eventId: mkEventId('kill_verify', tid || 'any'), kind: 'kill_verify', at: now, taskId: tid };
        changed = true;
      }
    }
    return changed ? commitState(killEv) : {};
  }

  if (isSubagent) {
    if (convId && !state.knownSubagentConversationIds.includes(convId)) state.parentConversationId = convId;
    const childIds = extractChildConvIds(payload).filter((x) => x !== convId);
    const role = U.extractSubagentRoleFromArgs(args);
    if (childIds.length) {
      state.knownSubagentConversationIds = U.addUniq(state.knownSubagentConversationIds, childIds, 60);
      if (role)
        U.upsertSubagentRoleMap(
          state,
          childIds.map((c) => [c, role]),
        );
    }
    U.prunePendingSubagents(state, now);
    if (state.pendingSubagentCalls.length)
      state.pendingSubagentCalls.splice(
        Math.max(0, role ? state.pendingSubagentCalls.findIndex((p) => p.role === role) : 0),
        1,
      );
    const subErr =
      hasErr ||
      [...PAYLOAD_RESULT_KEYS.map((k) => payload?.[k]), payload?.toolCall?.result].some(
        (s) => FS.isPlainObject(s) && (s.ok === false || s.isError === true),
      );
    let cbCleared = '';
    if (role) {
      state.cycleStartAt ||= now;
      const e = state.subagents[role] || U.mkSubEntry();
      if (subErr) e.lastErrorAt = now;
      else {
        const fp = getFp();
        Object.assign(e, { lastOkAt: now, count: (e.count || 0) + 1, lastTreeDigest: fp.productCodeDigest || null });
        if (role === 'pstack-comment-sicko') e.mutatedFilesAtAudit = U.mutatedCodeList(state, fp);
        state.dispatchedRoles[role] = now;
        cbCleared = U.tryReconcileCb(ws, state, getFp, profile);
      }
      state.subagents[role] = e;
    }
    touchHealth(_fp);
    const subPersist = commitState(
      role
        ? {
            eventId: mkEventId('subagent', `${role}|${childIds.join(',')}|${subErr ? 'err' : 'ok'}`),
            kind: 'subagent_result',
            at: now,
            role,
            hasError: subErr,
          }
        : null,
    );
    U.safeRecordCollab('subagent', () => {
      CL.recordSubagentDispatch(ws, {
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
      if (cbCleared) U.logCbCleared(ws, `角色闭环(${cbCleared})`, `${role} 入账达标清熔断`, state);
    });
    return subPersist;
  }

  const realPlats = getRealPlats();
  const cmds = inv.commands;
  const isTrustedGov = cmds.length > 0 && cmds.every((c) => isStrictlyTrustedGovernanceCommand(c, ws));
  const isPureRoExec = isExec && !isWrite && cmds.length > 0 && cmds.every((c) => SP.isReadOnlyQueryCommand(c));
  const checkGovSnap = () => {
    if (isTrustedGov) return;
    if (!FS.isPlainObject(state.preToolGovernanceSnapshot?.files) && !existsSync(join(ws, '.audit'))) return;
    let shouldTripCb = true;
    if (isPureRoExec && FS.isPlainObject(state.preToolGovernanceSnapshot?.files)) {
      const preDiff = AS.diffProtectedMaps(state.preToolGovernanceSnapshot.files, AS.captureGovernanceCoreMap(ws));
      if (!preDiff.length) shouldTripCb = false;
    }
    if (U.auditGovSnap(ws, state, now, toolName, shouldTripCb)) changed = true;
    state.preToolGovernanceSnapshot = null;
  };

  let writePendingEv = null;
  if (isWrite && !hasErr) {
    const prod = [];
    const testPlatsHit = [];
    const deskWrites = [];
    for (const e of inv.editedPaths) {
      const hit = AS.isDesktopExecutablePath(e.abs);
      if (hit && existsSync(hit.abs)) {
        try {
          deskWrites.push({ name: hit.rel, sha256: FS.sha256File(hit.abs), size: statSync(hit.abs).size });
        } catch {}
      }
      if (!e.insideWorkspace) continue;
      const cls = FP.classifyFileLayer(e.rel, profile);
      if (cls.layer === 'product_code') prod.push(e.rel);
      else if (cls.layer === 'test_script') {
        const tp = cls.platform || 'general';
        testPlatsHit.push(tp);
        if (!state.changedTestPlatforms.includes(tp)) {
          state.changedTestPlatforms.push(tp);
          changed = true;
        }
      }
    }
    if (deskWrites.length)
      markDesktop({ writes: deskWrites, files: deskWrites.map((d) => d.name), writeTool: true, withWriter: true });
    if (prod.length) {
      recordProductMutation(state, prod, now, convId, realPlats, profile, payload);
      recordSessionWriteActivity(state, convId, { writeTool: true, files: prod, now });
      changed = true;
    }
    if (prod.length || deskWrites.length || testPlatsHit.length)
      writePendingEv = {
        eventId: mkEventId(
          'product_mutation',
          JSON.stringify([
            toolName,
            prod,
            deskWrites.map((d) => d.name),
            testPlatsHit,
            String(args?.Target || args?.target || '').slice(0, 64),
            String(args?.Replacement || args?.replacement || args?.Content || '').slice(0, 64),
          ]),
        ),
        kind: 'product_mutation',
        at: now,
        convId,
        prodFiles: prod,
        changedProductPlatforms: [...(state.changedProductPlatforms || [])],
        testPlatforms: testPlatsHit,
        deskWrites,
        writeToolDelta: (prod.length ? 1 : 0) + (deskWrites.length ? 1 : 0),
        execWriteDelta: 0,
      };
    const ag = state.approvedStudioProjectGuard;
    if (FS.isPlainObject(ag)) {
      state.approvedStudioProjectGuard = null;
      changed = true;
      if (ag.sha && now - Number(ag.at || 0) <= 120000 && AS.captureStudioProjectGuardSha(ws) === ag.sha) {
        try {
          AS.patchTrustedProtectedSnapshot(ws, ['.agents/studio-project.json']);
        } catch {}
      }
    }
    checkGovSnap();
    touchHealth(_fp);
    if (!cmds.length) {
      state.pendingDesktopPreSnapshot = null;
      return changed ? commitState(writePendingEv) : {};
    }
  }
  if (FS.isPlainObject(state.approvedStudioProjectGuard)) {
    state.approvedStudioProjectGuard = null;
    changed = true;
  }

  const fp = getFp();
  checkGovSnap();
  if (!cmds.length) {
    state.pendingDesktopPreSnapshot = null;
    return changed ? commitState(writePendingEv) : {};
  }
  const cmd = cmds.join(' ; ');
  const cmdHash = FS.sha256Text(cmd.trim());
  if (FS.isPlainObject(state.pendingDesktopPreSnapshot?.files)) {
    const pre = state.pendingDesktopPreSnapshot;
    const ok =
      (!pre.convId || !convId || pre.convId === convId) &&
      (!(pre.toolCallId && toolCallId) || pre.toolCallId === toolCallId) &&
      (!pre.cmdHash || pre.cmdHash === cmdHash) &&
      now - Number(pre.at || 0) <= 120000;
    if (ok) {
      let attributed = Object.entries(AS.captureDesktopExecutablesMap())
        .filter(([n, c]) => !pre.files[n] || pre.files[n].sha256 !== c.sha256 || pre.files[n].size !== c.size)
        .map(([name, c]) => ({ name, sha256: c.sha256, size: c.size }));
      if (pre.targetScope?.kind === 'exact_files' && pre.targetScope.names?.length) {
        const allowSet = new Set(pre.targetScope.names.map((n) => String(n || '').toLowerCase()));
        attributed = attributed.filter((d) => {
          const full = String(d.name || '')
            .replace(/\\/g, '/')
            .toLowerCase();
          return allowSet.has(full) || allowSet.has(basename(full));
        });
      }
      if (attributed.length) markDesktop({ writes: attributed, files: attributed.map((d) => d.name), execWrite: true });
    }
    state.pendingDesktopPreSnapshot = null;
  }

  const isRecoverCmd = /studio-engine\.mjs[^\r\n]*\brecover-state\b/i.test(cmd);
  const isVerifyCmd = U.isVerifyCmdForWs(cmd, profile, ws, RR.discoverFullAcceptSuitesByPlatform(ws, profile).all);
  const bgTaskIds = extractTaskIds(payload);
  if (bgTaskIds.length && !hasErr) {
    const isVerifyBg = isVerifyCmd || isRecoverCmd || (GENERIC_TEST_RE.test(cmd) && !isWeakCmd(cmd));
    putTaskIds(
      state,
      isVerifyBg ? 'activeVerifyTaskIds' : 'nonVerifyTaskIds',
      bgTaskIds,
      () =>
        isVerifyBg
          ? {
              startedAt: now,
              cmd: cmd.slice(0, 160),
              convId: convId || null,
              ...(isRecoverCmd ? { kind: 'recover-state' } : {}),
            }
          : { startedAt: now, tool: toolName },
      now,
    );
    changed = true;
  }

  const ownActive =
    state.activeVerifyRun !== null &&
    (!state.activeVerifyRun.convId || !convId || state.activeVerifyRun.convId === convId);
  if (KILL_CMD_RE.test(cmd) && (ownActive || TEST_KILL_RE.test(cmd))) {
    invalidateByKill(state, now, convId);
    changed = true;
  }
  if (state.activeVerifyRun && (isVerifyCmd || isRecoverCmd) && !bgTaskIds.length) {
    state.activeVerifyRun = null;
    changed = true;
  }
  if (
    fp.productCodeDigest &&
    state.baselineTreeDigest &&
    fp.productCodeDigest !== state.baselineTreeDigest &&
    fp.productCodeDigest !== (state.lastObservedTreeDigest || state.baselineTreeDigest) &&
    (fp.codeChangedFiles || []).length &&
    !SP.isReadOnlyQueryCommand(cmd)
  ) {
    state.lastObservedTreeDigest = fp.productCodeDigest;
    recordProductMutation(state, fp.codeChangedFiles, now, convId, realPlats, profile, payload);
    recordSessionWriteActivity(state, convId, { execWrite: true, files: fp.codeChangedFiles, now });
    changed = true;
  }

  if (/studio-engine\.mjs/i.test(cmd)) {
    changed = true;
    if (/\bintake\b/i.test(cmd) && !hasErr) {
      state.cycleStartAt ||= now;
      state.intakeAt = now;
    }
    if (/\bfreeze-and-verify\b/i.test(cmd))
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
    if (/\bverify-delivery\b/i.test(cmd))
      Object.assign(state, hasErr ? { deliveryPassedAt: 0 } : { deliveryPassedAt: now, stopBlockCount: 0 });
    if (/\breport-blocker\b/i.test(cmd) && !hasErr) state.lastBlockerReportAt = now;
  }

  const buildCls = RR.classifyBuildOrReleaseCommand(cmd, profile, ws);
  const ppi = state.pendingPreprodInstall;
  const matchedPending = FS.isPlainObject(ppi) && ppi.cmdHash === cmdHash && now - Number(ppi.at || 0) <= 600000;
  if (matchedPending) {
    state.pendingPreprodInstall = null;
    changed = true;
  }
  const effKind = buildCls.kind === 'preprod_deploy' || matchedPending ? 'preprod_deploy' : buildCls.kind;
  const effTestPlats = buildCls.testInstall?.hit
    ? buildCls.testInstall.platforms || ['android']
    : matchedPending
      ? ppi.platforms || ['android']
      : null;

  if (effKind === 'formal_release' || effKind === 'candidate_build' || effKind === 'preprod_deploy') {
    changed = true;
    if (hasErr)
      BC.recordCommandFailure(state, {
        cmdStr: cmd,
        exitCode: 1,
        errorTail: String(payload.error || 'BUILD_FAILED'),
        fp,
        profile,
        workspaceDir: ws,
      });
    else {
      BC.clearCommandFailureOnSuccess(state, cmd, { profile, workspaceDir: ws });
      state.cycleStartAt ||= now;
      recordWriter(state, convId, payload, now);
      const vPlats = buildCls.platforms.filter((p) => !realPlats.length || realPlats.includes(p));
      const markBuild = (plats, isPre) => {
        Object.assign(state, {
          ...(isPre && { lastPreprodDeployAt: now }),
          lastCandidateBuildAt: now,
          lastBuildAt: now,
          stopBlockCount: 0,
        });
        if (!FS.isPlainObject(state.lastCandidateBuildAtByPlatform)) state.lastCandidateBuildAtByPlatform = {};
        if (isPre && !FS.isPlainObject(state.lastPreprodDeployAtByPlatform)) state.lastPreprodDeployAtByPlatform = {};
        for (const p of plats) {
          if (!state.builtPlatforms.includes(p)) state.builtPlatforms.push(p);
          state.lastCandidateBuildAtByPlatform[p] = now;
          if (isPre) state.lastPreprodDeployAtByPlatform[p] = now;
          delete state.runtimeVerifyPlatforms[p];
        }
        if (!plats.length)
          Object.assign(state, {
            lastUnscopedCandidateBuildAt: now,
            runtimeVerifyPassedAt: 0,
            runtimeVerifyPlatforms: {},
          });
      };
      if (effKind === 'preprod_deploy') {
        const prePlats = effTestPlats
          ? U.addUniq(vPlats, effTestPlats).filter((p) => !realPlats.length || realPlats.includes(p))
          : vPlats.length
            ? vPlats
            : realPlats.includes('server')
              ? ['server']
              : [];
        markBuild(prePlats, true);
      } else {
        const r =
          effKind === 'formal_release'
            ? RR.resolveProjectRobotReadiness(
                ws,
                profile,
                buildCls.scopedSinglePlatform ? [buildCls.scopedSinglePlatform] : vPlats.length ? vPlats : realPlats,
                realPlats,
              )
            : null;
        if (
          r?.status === 'READY' &&
          r.targets.length &&
          r.targets.every((t) => checkProof(t.key, t.platform || t.key).ok)
        )
          Object.assign(state, {
            lastFormalReleaseAt: now,
            formalReleaseTreeDigest: fp.productCodeDigest || null,
            stopBlockCount: 0,
          });
        else markBuild(vPlats, false);
      }
    }
  }

  if (RR.isDesktopDeliveryCommand(cmd) && !hasErr)
    markDesktop({ files: ['desktop-delivery'], target: cmd.slice(0, 512), execWrite: true, withWriter: true });
  if (!matchedPending && buildCls.liveInstall?.hit && !hasErr) {
    changed = true;
    state.cycleStartAt ||= now;
    state.lastLiveInstallAt = now;
    state.lastLiveInstallPlatforms = U.addUniq(
      state.lastLiveInstallPlatforms,
      buildCls.liveInstall.platforms?.length ? buildCls.liveInstall.platforms : ['desktop'],
    );
    recordWriter(state, convId, payload, now);
  }

  const isProjVerify = U.matchesProjectVerifyCommand(cmd, profile, ws);
  const isGenTest = !isProjVerify && GENERIC_TEST_RE.test(cmd) && !isWeakCmd(cmd);
  const activeLeafs = SP.unwrapSubshellCommands(cmd, 0, { leafOnly: true })
    .map(SP.stripInlineShellComment)
    .filter((s) => s && !SP.isPassiveContextOrAssignSegment(s));
  const skipDup = Boolean(
    activeLeafs.length === 1 &&
    /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(activeLeafs[0]) &&
    state.lastRunVerifiedEvent &&
    now - Number(state.lastRunVerifiedEvent.finishedAt || 0) <= 15000 &&
    state.lastRunVerifiedEvent.sig === SP.extractEarlyStopIdentity(cmd, profile, ws).key,
  );
  if (skipDup) {
    state.lastRunVerifiedEvent = null;
    changed = true;
  }
  const recFail = (m) =>
    !skipDup &&
    BC.recordCommandFailure(state, { cmdStr: cmd, exitCode: 1, errorTail: m, fp, profile, workspaceDir: ws });
  const clrOk = () =>
    skipDup ? { previousRecord: null } : BC.clearCommandFailureOnSuccess(state, cmd, { profile, workspaceDir: ws });

  if (isProjVerify) {
    changed = true;
    const em = cmd.match(/--platform(?:=|\s+)["']?([a-z0-9_-]+)["']?/i);
    const tPlats = em ? [RC.normalizeEvidencePlatformToken(em[1])].filter(Boolean) : RR.detectPlatformFromText(cmd);
    const evFail = RC.checkRecentEvidenceFailure(ws, now - 60000, {
      coveredPlatforms: tPlats,
      explicitOutputPaths: U.extractExplicitOutputPathsFromCommand(ws, cmd),
    });
    if (hasErr || evFail) {
      const m = evFail || String(payload.error || 'EXIT_NON_ZERO').slice(0, 200);
      Object.assign(state, { lastRuntimeVerifyFailed: true, lastRuntimeVerifyFailure: m, runtimeVerifyPassedAt: 0 });
      for (const p of tPlats) delete state.runtimeVerifyPlatforms[p];
      recFail(m);
    } else {
      const cl = clrOk();
      for (const plat of tPlats.length ? tPlats : ['runtime']) {
        const proof = checkProof(plat, plat);
        if (proof.ok) {
          const prev = U.markRuntimeVerifyPass(state, now, cl);
          state.runtimeVerifyPlatforms[plat] = { at: now, source: proof.source, path: proof.path };
          U.tryRecordAutoLesson(ws, state, fp, plat, prev, cmd);
        }
      }
    }
  } else if (isGenTest) {
    changed = true;
    if (hasErr) {
      const m = String(payload.error || 'TEST_FAILED').slice(0, 200);
      Object.assign(state, { lastTestFailed: true, lastTestFailureReason: m });
      recFail(m);
    } else {
      const cl = clrOk();
      const prev =
        state.lastTestFailed || cl.previousRecord
          ? cl.previousRecord?.lastErrorTail || state.lastTestFailureReason || ''
          : '';
      Object.assign(state, { anyTestPassedAt: now, lastTestFailed: false, lastTestFailureReason: null });
      U.tryRecordAutoLesson(ws, state, fp, 'all', prev, cmd);
    }
  }

  touchHealth(fp);
  const persistOut = changed ? commitState(writePendingEv) : {};

  U.safeRecordCollab('exec', () => {
    if (/\blog-decision\.mjs\b/i.test(cmd) || /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd)) return;
    const em = /studio-engine\.mjs/i.test(cmd) ? cmd.match(ENGINE_SUBCMD_RE) : null;
    if (em) {
      const sub = em[1].toLowerCase();
      const title = `治理引擎 ${sub}（${CL.ENGINE_SUBCMD_LABELS[sub] || sub}）`;
      CL.recordGateDecisionEvent(ws, {
        from: 'pstack-mode',
        to: 'studio-engine.mjs',
        agent: 'studio-engine.mjs',
        task: sub,
        badge: hasErr ? '❌ 治理门禁失败' : '⚙️ 治理引擎',
        title,
        message: cmd,
        decision: title,
        diff: hasErr ? String(payload.error) : '-',
        verificationCmd: cmd,
        result: hasErr ? 'FAILED' : 'OK',
      });
    } else if (isProjVerify || isGenTest) {
      const failed = hasErr || (isProjVerify && state.lastRuntimeVerifyFailed);
      const role = isProjVerify ? 'pstack-qa-monkey' : 'pstack-builder';
      const label = isProjVerify ? '项目验证' : '自动化测试';
      CL.appendDecisionTsv(ws, {
        agent: role,
        task: isProjVerify ? 'project-verify' : 'automated-test',
        decision: label,
        verificationCmd: cmd,
        result: failed ? 'FAILED' : 'PASS',
      });
      if (isProjVerify || failed)
        CL.appendCollabLog(ws, {
          from: role,
          to: 'pstack-mode',
          badge: failed ? '❌ 验证失败' : '✅ 验证通过',
          title: label,
          message: cmd,
          diff: failed ? String(payload.error || state.lastRuntimeVerifyFailure || 'EXIT_NON_ZERO') : '-',
          conclusion: failed ? 'FAILED' : 'PASS',
        });
    }
  });
  return persistOut;
}

export { resolveWorkspaceStatePath } from './hook-utils.mjs';
