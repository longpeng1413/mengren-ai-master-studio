import { closeSync, existsSync, openSync, readSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { isPlainObject, loadProjectProfile, normRelPosix, safeReadJson } from '../core/fs-safety.mjs';
import {
  recordTrustedProtectedSnapshot,
  refreshDesktopBaseline,
  verifyDesktopDeliveryWhitelist,
  verifyGovernanceCoreSnapshot,
} from '../core/audit-snapshot.mjs';
import { captureLayeredGitFingerprint } from '../core/fingerprint.mjs';
import { detectProjectRealPlatforms } from '../core/surface.mjs';
import { detectPlatformFromText, resolveProjectRobotReadiness } from '../core/robot-registry.mjs';
import {
  checkRecentEvidenceFailure,
  clearCircuitBreaker,
  collectLatestPassAtByPlatform,
  deriveCircuitBreakerReasonKinds,
  inspectValidRuntimeProofOnDisk,
  normalizeEvidencePlatformToken,
  readCircuitBreakerStatus,
  writeSignedCircuitBreaker,
} from '../core/receipt.mjs';
import {
  SUBAGENT_CAPABLE_HOSTS,
  checkVisualInspectionSatisfied,
  evaluateSeparationOfPowersCore,
  evaluateStructuredBlockerPassThrough,
  getRequiredFreshSince,
  isPostTripAuditedReceipt,
  loadGateState,
  reconcileCircuitBreaker,
  reconcileCrossSessionState,
  resolveDeliveryTrack,
  saveGateState,
} from '../core/blocker-circuit.mjs';
import { appendCollabLog, recordGateDecisionEvent } from '../core/collab-ledger.mjs';
import {
  CANONICAL_SUBAGENT_ROLES,
  GEMINI_CONFIG_DIR,
  SUBAGENT_TOOL_NAMES,
  TRANSCRIPT_MSG_RE,
  extractSubagentRoleFromArgs,
  getConversationId,
  isCodeProject,
  isParentSessionFromTranscript,
  isSubagentFromTranscript,
  logGateEvent,
  resolveTranscriptPath,
  resolveWorkspaceDir,
  resolveWorkspaceStatePath,
  upsertSubagentRoleMap,
} from './hook-utils.mjs';
import { findLatestTaskContract, computeRequiredPlatforms, requiresRuntimeVerify } from './pre-tool.mjs';
import { filterLegitimateSignedGovernanceDrift } from './post-tool.mjs';

export { SUBAGENT_CAPABLE_HOSTS };
const MAX_STOP_BLOCKS = 3;
const MAX_BG_SUSPEND = 3;
const MAX_BG_IDLE_MS = 15 * 60 * 1000;
const PREMATURE_RE =
  /(?:正式交付|交付验收|交付给你|已完成全部|全部完成|已放到桌面|测试版已就绪|桌面测试版已|全部通过[^。！？\n]{0,20}直接体验|可以直接体验|验收全部通过|可以放心使用)/i;
const WAIT_BG_RE =
  /(?:后台[^。！？\n]{0,16}(?:运行|执行|编译|测试|验证|跑)|等待[^。！？\n]{0,16}(?:完成|结束|回调|结果)|完成后[^。！？\n]{0,16}(?:通知|继续|核验|汇报)|挂起等待|仍在运行)/i;
const FAIL_REASON_RE =
  /^(?:RECEIPT_FAILED|SIGNATURE_INVALID|INVALID_UNIT_TEST_COMMAND|QA_REPORT_|ANDROID_RUNTIME_EVIDENCE_MISSING|ARTIFACT_SHA_DRIFT|GUI_RECEIPT_LEGACY_SCHEMA_FORBIDDEN|GUI_VISUAL_EVIDENCE_MISSING|GUI_SCREENSHOT_MISSING_OR_TAMPERED|GUI_CONTENT_INTEGRITY_MISSING)/;

const MARKER_PLANNER_BUF = Buffer.from('PLANNER_RESPONSE');
const MARKER_CREATED_BUF = Buffer.from('Created the following subagent:');
const MARKER_MSG_BUF = Buffer.from('[Message]');
const TRANSCRIPT_CHUNK_BYTES = 256 * 1024;

export function syncSubagentsFromTranscript(state, payload, fp) {
  const tp = resolveTranscriptPath(payload);
  if (!tp) return false;
  let st;
  try {
    st = statSync(tp);
  } catch {
    return false;
  }
  if (!st.isFile() || st.size <= 0) return false;

  const prevSync = isPlainObject(state.transcriptSync) ? state.transcriptSync : null;
  const sameFile = Boolean(
    prevSync &&
    prevSync.path === tp &&
    Number(prevSync.offset || 0) <= st.size &&
    (!st.ino || !prevSync.ino || prevSync.ino === st.ino),
  );
  const startOffset = sameFile ? Number(prevSync.offset || 0) : 0;
  if (sameFile && startOffset >= st.size) return false;

  const pending = sameFile && Array.isArray(prevSync.pending) ? prevSync.pending.map((p) => ({ ...p })) : [];
  const childRoleMap = new Map(sameFile && Array.isArray(prevSync.childRoleEntries) ? prevSync.childRoleEntries : []);
  const childIds = new Set();
  const roleReplies = new Map();
  const minTs = Number(state.lastGreenClearedAt || 0);

  const processLineBuf = (lineBuf) => {
    if (lineBuf.length === 0) return;
    if (
      !lineBuf.includes(MARKER_PLANNER_BUF) &&
      !lineBuf.includes(MARKER_CREATED_BUF) &&
      !lineBuf.includes(MARKER_MSG_BUF)
    ) {
      return;
    }
    let step = null;
    try {
      step = JSON.parse(lineBuf.toString('utf8'));
    } catch {}
    if (!isPlainObject(step)) return;
    if (step.type === 'PLANNER_RESPONSE' && Array.isArray(step.tool_calls)) {
      const dispatchedAt = Date.parse(step.created_at || '') || 0;
      for (const tc of step.tool_calls) {
        if (SUBAGENT_TOOL_NAMES.has(String(tc?.name || '').toLowerCase())) {
          pending.push({ role: extractSubagentRoleFromArgs(tc?.args), dispatchedAt });
        }
      }
    } else if (
      step.type === 'GENERIC' &&
      typeof step.content === 'string' &&
      step.content.includes('Created the following subagent:')
    ) {
      const m = step.content.match(/"conversationId"\s*:\s*"([0-9a-f-]{8,})"/i);
      if (m) {
        childIds.add(m[1]);
        const d = pending.shift();
        if (d?.role) childRoleMap.set(m[1], d);
      }
    } else if (step.source === 'SYSTEM' && step.type === 'SYSTEM_MESSAGE' && typeof step.content === 'string') {
      const m = step.content.match(TRANSCRIPT_MSG_RE);
      const disp = m ? childRoleMap.get(m[2]) : null;
      if (!disp?.role) return;
      const replyAt = Date.parse(m[1]) || Date.parse(step.created_at || '') || disp.dispatchedAt || 0;
      if (replyAt <= minTs) return;
      const cur = roleReplies.get(disp.role) || { maxReplyAt: 0, minDispatchedAt: Infinity, senders: new Set() };
      cur.maxReplyAt = Math.max(cur.maxReplyAt, replyAt);
      if (disp.dispatchedAt > 0) cur.minDispatchedAt = Math.min(cur.minDispatchedAt, disp.dispatchedAt);
      cur.senders.add(m[2]);
      roleReplies.set(disp.role, cur);
    }
  };

  let fd = -1;
  let nextOffset = startOffset;
  try {
    fd = openSync(tp, 'r');
    const chunkBuf = Buffer.allocUnsafe(TRANSCRIPT_CHUNK_BYTES);
    let carry = Buffer.alloc(0);
    let pos = startOffset;
    while (pos < st.size) {
      const toRead = Math.min(TRANSCRIPT_CHUNK_BYTES, st.size - pos);
      const n = readSync(fd, chunkBuf, 0, toRead, pos);
      if (n <= 0) break;
      pos += n;
      const slice = chunkBuf.subarray(0, n);
      const combined = carry.length > 0 ? Buffer.concat([carry, slice]) : slice;
      let lineStart = 0;
      while (lineStart < combined.length) {
        const nl = combined.indexOf(0x0a, lineStart);
        if (nl === -1) break;
        const lineEnd = nl > lineStart && combined[nl - 1] === 0x0d ? nl - 1 : nl;
        processLineBuf(combined.subarray(lineStart, lineEnd));
        lineStart = nl + 1;
      }
      carry = lineStart < combined.length ? Buffer.from(combined.subarray(lineStart)) : Buffer.alloc(0);
    }
    if (carry.length > 0) {
      const end = carry[carry.length - 1] === 0x0d ? carry.length - 1 : carry.length;
      processLineBuf(carry.subarray(0, end));
    }
    nextOffset = pos;
  } catch {
    return false;
  } finally {
    if (fd !== -1) {
      try {
        closeSync(fd);
      } catch {}
    }
  }

  state.transcriptSync = {
    path: tp,
    offset: nextOffset,
    size: st.size,
    ino: st.ino || 0,
    pending: pending.slice(-30),
    childRoleEntries: [...childRoleMap.entries()].slice(-60),
  };

  let mutated = false;
  if (childIds.size > 0) {
    const merged = [...new Set([...(state.knownSubagentConversationIds || []), ...childIds])].slice(-60);
    if (merged.length !== (state.knownSubagentConversationIds || []).length) {
      state.knownSubagentConversationIds = merged;
      mutated = true;
    }
  }
  if (
    childRoleMap.size > 0 &&
    upsertSubagentRoleMap(
      state,
      [...childRoleMap.entries()].map(([cid, d]) => [cid, d?.role]),
    )
  )
    mutated = true;
  const curFiles = [...new Set([...(state.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])]
    .map(normRelPosix)
    .filter(Boolean)
    .sort();
  for (const [role, rSt] of roleReplies.entries()) {
    const e = state.subagents[role] || {
      lastOkAt: 0,
      count: 0,
      mutatedFilesAtAudit: [],
      lastTreeDigest: null,
      lastErrorAt: 0,
    };
    if (rSt.maxReplyAt > Number(e.lastOkAt || 0)) {
      e.lastOkAt = rSt.maxReplyAt;
      e.count = Math.max(Number(e.count || 0), rSt.senders.size);
      e.lastTreeDigest = fp?.productCodeDigest || fp?.digest || e.lastTreeDigest || null;
      if (role === 'pstack-comment-sicko' && rSt.maxReplyAt >= Number(state.firstCodeMutatedAt || 0))
        e.mutatedFilesAtAudit = curFiles;
      if (
        role === 'pstack-architect' &&
        Number.isFinite(rSt.minDispatchedAt) &&
        (!state.cycleStartAt || rSt.minDispatchedAt < state.cycleStartAt)
      )
        state.cycleStartAt = rSt.minDispatchedAt;
      state.subagents[role] = e;
      state.dispatchedRoles[role] = rSt.maxReplyAt;
      mutated = true;
    }
  }
  return mutated;
}

export function evaluateSeparationOfPowers(root, state, fp, profile = null, opts = {}) {
  const res = evaluateSeparationOfPowersCore({
    root,
    state,
    fp,
    profile,
    host: opts?.host || 'antigravity',
    trackDecision: opts?.trackDecision || null,
  });
  if (!res.enforced && res.advisoryBlockers.length > 0) {
    logGateEvent({
      event: 'separation-of-powers-advisory',
      host: res.host,
      workspaceDir: root,
      tier: res.tier,
      missingRoles: res.missingRoles,
      staleRoles: res.staleRoles,
    });
  }
  return res;
}

function extractBlockerCategoryKey(blockers) {
  return [
    ...new Set(
      (Array.isArray(blockers) ? blockers : [])
        .map((b) => {
          const s = String(b || '');
          const head = s.match(/【([^】]+)】/);
          const code = s.match(/\b[A-Z][A-Z0-9_]{5,}\b/);
          const normHead = head ? head[1].replace(/\d+/g, '#').trim() : s.slice(0, 40).replace(/\d+/g, '#').trim();
          return code ? `${normHead}::${code[0]}` : normHead;
        })
        .filter(Boolean),
    ),
  ]
    .sort()
    .join('|');
}

function applyStopBlock(state, statePath, ws, fp, blockers, buildReason, cbCtx = null) {
  const fpKey = extractBlockerCategoryKey(blockers);
  state.stopBlockCount = state.lastStopBlockFingerprint === fpKey ? (state.stopBlockCount || 0) + 1 : 1;
  state.lastStopBlockFingerprint = fpKey;
  if (state.stopBlockCount > MAX_STOP_BLOCKS) {
    const now = Date.now();
    const trips = (state.circuitBreaker?.totalTrips || 0) + 1;
    const blockingReasons = (cbCtx?.blockingReasons?.length ? cbCtx.blockingReasons : blockers).slice(0, 8);
    const missingRoles = [...new Set(cbCtx?.missingRoles || [])];
    const reasonKinds = deriveCircuitBreakerReasonKinds({ blockingReasons, missingRoles });
    const cbData = {
      trippedAtMs: now,
      totalTrips: trips,
      treeDigest: fp?.productCodeDigest || fp?.digest || null,
      requiredPlatforms: [...new Set(cbCtx?.requiredPlatforms || [])],
      failedPlatforms: [...new Set(cbCtx?.failedPlatforms || [])],
      passedPlatforms: [...new Set(cbCtx?.passedPlatforms || [])],
      pendingPlatforms: [...new Set(cbCtx?.pendingPlatforms || [])],
      blockingReasons,
      unresolvedBlockers: blockers.slice(0, 8),
      reasonKinds,
      missingRoles,
    };
    state.circuitBreaker = { tripped: true, trippedAt: now, ...cbData };
    state.stopBlockCount = 0;
    state.lastStopBlockFingerprint = null;
    if (statePath) saveGateState(statePath, state);
    try {
      writeSignedCircuitBreaker(ws, cbData);
    } catch (e) {
      logGateEvent({ event: 'circuit-breaker-io-error', workspaceDir: ws, error: String(e) });
    }
    recordGateDecisionEvent(ws, {
      badge: `🔥 触发熔断 (#${trips})`,
      title: `Stop 终审触发熔断 (#${trips})`,
      message: blockers
        .slice(0, 5)
        .map((b, i) => `- ${i + 1}. ${b}`)
        .join('\n'),
      decision: `Stop 终审熔断 (${blockers.length} 项阻塞)`,
      result: 'CIRCUIT_BREAKER_TRIPPED',
    });
    return {};
  }
  if (statePath) saveGateState(statePath, state);
  recordGateDecisionEvent(ws, {
    badge: `🛑 终审拦截 (${state.stopBlockCount}/${MAX_STOP_BLOCKS})`,
    title: `Stop 终审拦截 (${state.stopBlockCount}/${MAX_STOP_BLOCKS})`,
    message: blockers
      .slice(0, 5)
      .map((b, i) => `- ${i + 1}. ${b}`)
      .join('\n'),
    decision: `拦截未闭环交付 (${blockers.length} 项阻塞)`,
    result: `BLOCKED_${state.stopBlockCount}`,
    conclusion: 'BLOCKED',
  });
  return { decision: 'continue', reason: buildReason(state.stopBlockCount) };
}

export function evaluateNonIdleStop(payload, state, ws, fp, statePath = null) {
  const now = Date.now();
  const msg = String(
    payload?.lastAssistantMessage ||
      payload?.last_assistant_message ||
      payload?.assistantMessage ||
      payload?.finalResponse ||
      '',
  );
  if (PREMATURE_RE.test(msg) && !WAIT_BG_RE.test(msg)) {
    const b =
      '【大师工坊物理停机拦截 · 严禁后台任务未完偷跑交货】后台任务仍在运行（fullyIdle=false），严禁宣称完工或可交付！';
    return applyStopBlock(state, statePath, ws, fp, [b], () => b);
  }
  if ((state.deliveredToDesktopAt || 0) > 0) {
    const tp = detectPlatformFromText((state.deliveredTargets || []).join(' '));
    const plat = tp.includes('android') && !tp.includes('desktop') ? 'android' : 'desktop';
    const proof = inspectValidRuntimeProofOnDisk(ws, {
      platform: plat,
      sinceMs: getRequiredFreshSince(state),
      fp,
      currentTreeDigest: fp?.productCodeDigest || fp?.digest || null,
      invalidatedAt: state.invalidatedAt || 0,
    });
    if (!proof.ok) {
      const b = `【大师工坊物理停机拦截 · 未验桌面交付禁止挂起】已向桌面投放 ${plat} 产物但尚无新鲜真机回执（${proof.reason}），严禁挂起交货！`;
      return applyStopBlock(state, statePath, ws, fp, [b], () => b);
    }
  }
  const cnt = Number(state.bgSuspend?.count || 0);
  const firstAt = Number(state.bgSuspend?.firstAt || 0);
  const timedOut = firstAt > 0 && now - firstAt > MAX_BG_IDLE_MS;
  if (cnt >= MAX_BG_SUSPEND || timedOut) {
    const b = `【大师工坊物理停机拦截 · 僵尸后台任务告警】后台挂起已达上限（连续 ${cnt} 次${timedOut ? '，超 15 分钟' : ''}），请检查并清理僵尸后台任务！`;
    return applyStopBlock(state, statePath, ws, fp, [b], () => b);
  }
  state.bgSuspend = {
    count: cnt + 1,
    firstAt: firstAt || now,
    lastAt: now,
    lastToolAt: Number(state.bgSuspend?.lastToolAt || state.updatedAt || now),
  };
  if (statePath) saveGateState(statePath, state);
  return {};
}

export function evaluateStopGate(payload, opts = {}) {
  if (
    payload?.isSubagent === true ||
    payload?.parentConversationId ||
    payload?.subagentName ||
    payload?.subagentType ||
    (payload?.agent_id && payload?.agent_type)
  )
    return {};
  if (isSubagentFromTranscript(payload)) return {};
  if (String(payload?.terminationReason || 'NO_TOOL_CALL') !== 'NO_TOOL_CALL') return {};
  if (/^\/(?:compact|clear|help|status|model|theme|plugin)\b/i.test(String(payload?.lastUserInput || '').trim()))
    return {};

  const ws = resolveWorkspaceDir(payload);
  if (!isCodeProject(ws)) return {};
  const sp = resolveWorkspaceStatePath(ws);
  const state = loadGateState(sp, ws);
  const cid = getConversationId(payload);
  if (isParentSessionFromTranscript(payload)) {
    if (cid) {
      state.parentConversationId = cid;
      state.knownSubagentConversationIds = (state.knownSubagentConversationIds || []).filter((x) => x !== cid);
    }
  } else if (
    (cid && state.knownSubagentConversationIds.includes(cid)) ||
    (state.parentConversationId &&
      cid &&
      cid !== state.parentConversationId &&
      !state.writerConversationIds.includes(cid)) ||
    (!state.parentConversationId &&
      state.writerConversationIds.length > 0 &&
      cid &&
      !state.writerConversationIds.includes(cid))
  )
    return {};

  const profile = loadProjectProfile(ws);
  const fp = captureLayeredGitFingerprint(ws, profile);
  let cbStatus = readCircuitBreakerStatus(ws, state);
  const crossRec = reconcileCrossSessionState({ workspaceDir: ws, state, fp, cbStatus, conversationId: cid });
  if (crossRec.reconciled || crossRec.anchorUpdated) saveGateState(sp, state);
  const hasProductDrift = Boolean(
    fp.productCodeDigest &&
    state.baselineTreeDigest &&
    fp.productCodeDigest !== state.baselineTreeDigest &&
    (fp.codeChangedFiles || []).length > 0,
  );
  const snapCheck = verifyGovernanceCoreSnapshot(ws);
  if (!snapCheck.ok && snapCheck.driftedFiles.length > 0) {
    const unapprovedDrift = filterLegitimateSignedGovernanceDrift(
      ws,
      snapCheck.driftedFiles,
      snapCheck.currentCore,
      snapCheck.updatedAt,
    );
    if (unapprovedDrift.length > 0) {
      state.snapshotTamperDetected = {
        at: Date.now(),
        toolName: 'stop-snapshot-audit',
        driftedFiles: unapprovedDrift.slice(0, 10),
      };
      saveGateState(sp, state);
    }
  }
  const hasSnapshotTamper =
    isPlainObject(state.snapshotTamperDetected) &&
    Array.isArray(state.snapshotTamperDetected.driftedFiles) &&
    state.snapshotTamperDetected.driftedFiles.length > 0;

  const hasWork =
    (state.codeMutatedAt || 0) > 0 ||
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
    (state.lastPreprodDeployAt || 0) > 0 ||
    (state.deliveredToDesktopAt || 0) > 0 ||
    (state.lastLiveInstallAt || 0) > 0 ||
    hasProductDrift ||
    hasSnapshotTamper ||
    cbStatus.tripped;
  if (!hasWork) return {};
  if (payload?.fullyIdle === false) return evaluateNonIdleStop(payload, state, ws, fp, sp);

  const checkProof = (key, platHint = null) =>
    inspectValidRuntimeProofOnDisk(ws, {
      platform: key,
      sinceMs: getRequiredFreshSince(state, platHint || key),
      fp,
      currentTreeDigest: fp.productCodeDigest,
      invalidatedAt: state.invalidatedAt || 0,
      profile,
    });

  const lastMsg = String(
    payload?.lastAssistantMessage ||
      payload?.last_assistant_message ||
      payload?.assistantMessage ||
      payload?.finalResponse ||
      '',
  );
  const hasUnverifiedDeliv =
    ((state.deliveredToDesktopAt || 0) > 0 || (state.lastLiveInstallAt || 0) > 0) &&
    (() => {
      const tp = detectPlatformFromText((state.deliveredTargets || []).join(' '));
      return !checkProof(tp.includes('android') && !tp.includes('desktop') ? 'android' : 'desktop').ok;
    })();
  const blockerPass =
    hasSnapshotTamper || cbStatus.corrupt
      ? { allowed: false }
      : evaluateStructuredBlockerPassThrough({
          workspaceDir: ws,
          state,
          lastAssistantMessage: lastMsg,
          hasUnverifiedDesktopOrInstall: hasUnverifiedDeliv,
        });
  if (blockerPass.allowed) {
    state.lastBlockerReportAt = Date.now();
    saveGateState(sp, state);
    appendCollabLog(ws, {
      from: 'studio-delivery-gate',
      to: 'pstack-mode',
      badge: '🚧 合法阻塞直通',
      title: `合法阻塞汇报 (${blockerPass.category})`,
      message: blockerPass.summary,
      diff: '-',
      conclusion: 'BLOCKER_ESCALATED',
    });
    return {};
  }

  const latestMut = state.codeMutatedAt || 0;
  const reqFresh = getRequiredFreshSince(state);
  const inv = state.invalidatedAt || 0;
  const blockers = [];
  const contractInfo = profile ? findLatestTaskContract(ws) : null;
  syncSubagentsFromTranscript(state, payload, fp);
  if (cbStatus.tripped && !cbStatus.corrupt) {
    const rec = reconcileCircuitBreaker({
      workspaceDir: ws,
      state,
      fp,
      profile,
      host: opts.host || 'antigravity',
      contract: contractInfo?.contract || null,
    });
    if (rec.writeError) logGateEvent({ event: 'circuit-breaker-io-error', workspaceDir: ws, error: rec.writeError });
    if (rec.action === 'cleared') {
      cbStatus = readCircuitBreakerStatus(ws, state);
      saveGateState(sp, state);
    }
  }
  const trackDec = resolveDeliveryTrack({ root: ws, profile, state, fp, contract: contractInfo?.contract || null });
  const reqPlats = trackDec.targetPlatforms;
  const realPlats = detectProjectRealPlatforms(ws, profile);

  if (contractInfo) {
    const lp = join(contractInfo.auditDir, `verify-latest-${contractInfo.contract.taskId}.json`);
    const ld = existsSync(lp) ? safeReadJson(lp, null) : null;
    if (isPlainObject(ld) && ld.ok === false && (state.runtimeVerifyPassedAt || 0) <= statSync(lp).mtimeMs) {
      blockers.push(
        `【红灯合同未修复】.audit/verify-latest-${contractInfo.contract.taskId}.json 记录失败（${ld.code || 'FAILED'}），请先修通后再交货。`,
      );
    }
  }

  let passMap = {};
  const platProofs = [];
  if (requiresRuntimeVerify(ws, profile, state, reqPlats)) {
    const baseFresh = Math.max(latestMut, inv);
    passMap = collectLatestPassAtByPlatform(ws, baseFresh, fp, inv);
    for (const plat of reqPlats.length > 0 ? reqPlats : ['runtime']) {
      const dp = checkProof(plat);
      platProofs.push({ plat, diskProof: dp });
      if (dp.ok) {
        const at = Number(dp.doc?.verifiedAtMs || (dp.path && existsSync(dp.path) ? statSync(dp.path).mtimeMs : 0));
        if (at > 0) {
          const nk = normalizeEvidencePlatformToken(plat) || 'runtime';
          passMap[nk] = Math.max(passMap[nk] || 0, at);
        }
      }
    }
    const evFail = checkRecentEvidenceFailure(ws, Math.max(0, baseFresh - 5000), {
      coveredPlatforms: reqPlats,
      latestPassAtByPlatform: passMap,
    });
    if (state.lastRuntimeVerifyFailed || evFail)
      blockers.push(
        `【缺底线 1 · 真机探针失败未修复】真机/运行态验证失败（${evFail || state.lastRuntimeVerifyFailure || 'EXIT_NON_ZERO'}），严禁带红灯交货！`,
      );
    for (const { plat, diskProof } of platProofs) {
      if (!diskProof.ok)
        blockers.push(
          `【缺底线 1 · 缺目标端 (${plat}) 有效运行态回执】${trackDec.track} 轨道尚未拿到 ${plat} 端通过凭证（${diskProof.reason}）。请运行 \`node "${join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs')}" --run-verified --platform ${plat} --project "${ws}" -- <验收命令>\`！`,
        );
    }
  } else {
    const pp = contractInfo ? join(contractInfo.auditDir, `verify-pass-${contractInfo.contract.taskId}.json`) : null;
    const pd = pp && existsSync(pp) ? safeReadJson(pp, null) : null;
    const freshPass = Boolean(
      pd?.ok === true && !pd.invalidatedByLaterFailure && statSync(pp).mtimeMs >= latestMut - 1500,
    );
    if (state.lastTestFailed)
      blockers.push(
        `【保底门禁 · 最新测试失败】最近一次测试/校验失败（${state.lastTestFailureReason || 'EXIT_NON_ZERO'}），严禁带红灯交货。`,
      );
    else if ((latestMut > 0 || hasProductDrift) && (state.anyTestPassedAt || 0) < latestMut && !freshPass)
      blockers.push('【保底门禁 · 改后未测】本轮修改了业务源码，但修改后尚未执行并通过任何自动化测试或校验命令。');
  }

  const robot = resolveProjectRobotReadiness(ws, profile, reqPlats, realPlats);
  const hasBldDeliv =
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
    (state.lastFormalReleaseAt || 0) > 0 ||
    (state.deliveredToDesktopAt || 0) > 0 ||
    (state.lastLiveInstallAt || 0) > 0;
  const robotProofs = [];
  if (
    (hasBldDeliv || realPlats.length > 0 || robot.invalidEntries.length > 0 || robot.validEntries.length > 0) &&
    robot.status === 'MISSING_ROBOT'
  ) {
    blockers.push(
      `【缺底线 1 · MISSING_FULL_ACCEPT_ROBOT】${robot.reason}！严禁在缺少全功能检测机器人的情况下交付应用/发布版本。`,
    );
  } else if (robot.status === 'READY') {
    for (const tgt of robot.targets) {
      const fp2 = checkProof(tgt.key, tgt.platform);
      robotProofs.push({ tgt, fullProof: fp2 });
      if (!fp2.ok)
        blockers.push(
          `【缺底线 1 · 跳过全功能测试机器人】请运行 \`node "${join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs')}" --run-verified --scope full-accept${tgt.platform ? ` --platform ${tgt.platform}` : ''} --project "${ws}" -- ${tgt.suites[0]}\`（原因: ${fp2.reason}）！`,
        );
    }
  }

  if (cbStatus.tripped && (realPlats.length > 0 || robot.validEntries.length > 0 || cbStatus.corrupt)) {
    if (cbStatus.corrupt)
      blockers.push(
        `【缺底线 1 · 熔断文件损坏/篡改】.audit/gate-circuit-breaker.json 损坏或签名失效 (${cbStatus.corruptReason || 'CORRUPT'})。`,
      );
    else {
      const onlyVisualCb =
        cbStatus.reasonKinds?.length === 1 &&
        cbStatus.reasonKinds[0] === 'VISUAL_INSPECTION_ONLY' &&
        (!cbStatus.treeDigest || cbStatus.treeDigest === (fp.productCodeDigest || fp.digest)) &&
        !state.lastRuntimeVerifyFailed &&
        !state.lastTestFailed &&
        inv <= cbStatus.trippedAtMs;
      const tgts = robot.targets.length > 0 ? robot.targets : [{ key: 'full-accept', platform: null }];
      if (
        !onlyVisualCb &&
        !(
          robot.status === 'READY' &&
          tgts.every((t) => isPostTripAuditedReceipt(checkProof(t.key, t.platform), cbStatus.trippedAtMs))
        )
      ) {
        blockers.push(
          '【缺底线 1 · 熔断防洗白锁】熔断后必须重跑 `--run-verified --scope full-accept` 生成 0 违规 schema:5 新鲜回执方可解除。',
        );
      }
    }
  }

  const sep = evaluateSeparationOfPowers(ws, state, fp, profile, {
    host: opts.host || 'antigravity',
    trackDecision: trackDec,
  });
  if (sep.blockers.length > 0) blockers.push(...sep.blockers);

  const viRes = checkVisualInspectionSatisfied({
    state,
    proofs: [...platProofs.map((r) => r.diskProof), ...robotProofs.map((r) => r.fullProof)],
    profile,
    tier: sep.tier,
    host: opts.host || 'antigravity',
    reqFresh,
    invalidatedAt: inv,
  });
  if (!viRes.ok) blockers.push(...viRes.blockers);

  if (
    isPlainObject(state.snapshotTamperDetected) &&
    Array.isArray(state.snapshotTamperDetected.driftedFiles) &&
    state.snapshotTamperDetected.driftedFiles.length > 0
  ) {
    const detail = state.snapshotTamperDetected.driftedFiles.map((d) => `${d.rel}(${d.kind})`).join(', ');
    blockers.push(
      `【缺底线 1 · SNAPSHOT_TAMPER_DETECTED】事后快照比对检测到非受信任工具修改了受保护治理文件 (${detail})！请使用 studio-engine.mjs recover-state 或重跑全量验收。`,
    );
  }

  const validProofsForDesk = [...platProofs.map((r) => r.diskProof), ...robotProofs.map((r) => r.fullProof)].filter(
    (p) => p?.ok === true && p?.doc,
  );
  const prevDeskSchema = Number(state.desktopBaselineSchema || 0);
  const deskWl = verifyDesktopDeliveryWhitelist(state, validProofsForDesk);
  const deskMigrated = Number(state.desktopBaselineSchema || 0) !== prevDeskSchema;
  if (!deskWl.ok) {
    const names = deskWl.unexpectedFiles.map((f) => f.name).join(', ');
    blockers.push(
      `【缺底线 1 · DESKTOP_ARTIFACT_NOT_IN_VERIFIED_WHITELIST】桌面检测到本轮新增/变更的未登记可执行文件 (${names})，其 SHA-256 与已验回执 artifactSha256 不匹配！请先通过 --run-verified --artifact 验通后再投放桌面。`,
    );
  }

  if (blockers.length === 0) {
    if (fp.productCodeDigest) state.baselineTreeDigest = fp.productCodeDigest;
    if (fp.isGit && fp.head && fp.head !== 'UNBORN') state.baselineHead = fp.head;
    refreshDesktopBaseline(state);
    try {
      recordTrustedProtectedSnapshot(ws);
    } catch {}
    Object.assign(state, {
      stopBlockCount: 0,
      lastStopBlockFingerprint: null,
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
      deliveredToDesktopAt: 0,
      deliveredTargets: [],
      lastLiveInstallAt: 0,
      builtPlatforms: [],
      invalidatedAt: 0,
      activeVerifyRun: null,
      activeVerifyTaskIds: {},
      pendingSubagentCalls: [],
      snapshotTamperDetected: null,
      snapshotTamperClearedAt: Date.now(),
      lastGreenClearedAt: Date.now(),
      bgSuspend: { count: 0, firstAt: 0, lastAt: 0, lastToolAt: 0 },
      circuitBreaker: {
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
      },
    });
    for (const r of CANONICAL_SUBAGENT_ROLES) {
      state.subagents[r] = {
        lastOkAt: 0,
        count: state.subagents[r]?.count || 0,
        mutatedFilesAtAudit: [],
        lastTreeDigest: null,
        lastErrorAt: 0,
      };
      delete state.dispatchedRoles[r];
    }
    clearCircuitBreaker(ws);
    saveGateState(sp, state);
    return {};
  }

  const cpPath = join(ws, '.audit', 'checkpoints', 'latest.json');
  if (
    existsSync(cpPath) &&
    (state.deliveredToDesktopAt || 0) === 0 &&
    !state.lastRuntimeVerifyFailed &&
    !hasSnapshotTamper &&
    !cbStatus.corrupt &&
    deskWl.ok
  ) {
    const cp = safeReadJson(cpPath, null);
    if (cp?.blockedByHuman === true && statSync(cpPath).mtimeMs >= reqFresh - 1500) {
      if (deskMigrated) saveGateState(sp, state);
      return {};
    }
  }

  const affectedPlats = computeRequiredPlatforms(ws, profile, state, fp, contractInfo?.contract || null);
  const cbPlats = [
    ...new Set(
      [...reqPlats, ...affectedPlats, ...(reqPlats.length === 0 && affectedPlats.length === 0 ? realPlats : [])].filter(
        (p) => ['desktop', 'android', 'web', 'server'].includes(p),
      ),
    ),
  ];
  const cbRobot = resolveProjectRobotReadiness(ws, profile, cbPlats, realPlats);
  const cbFail = [];
  const cbPass = [];
  const cbPend = [];
  const pMap = new Map(platProofs.map((r) => [r.plat, r.diskProof]));
  for (const plat of cbPlats) {
    const rp = pMap.get(plat) || checkProof(plat);
    const tps = cbRobot.targets
      .filter((t) => t.platform === plat || t.platform === null)
      .map((t) => checkProof(t.key, t.platform));
    const ev = checkRecentEvidenceFailure(ws, Math.max(0, reqFresh - 5000), {
      coveredPlatforms: [plat],
      latestPassAtByPlatform: passMap,
    });
    const missR =
      cbRobot.status === 'MISSING_ROBOT' &&
      (cbRobot.missingPlatforms.includes(plat) || cbRobot.missingPlatforms.includes('all'));
    const expF =
      (!rp.ok && FAIL_REASON_RE.test(String(rp.reason || ''))) ||
      tps.some((t) => !t.ok && FAIL_REASON_RE.test(String(t.reason || '')));
    const okP = (p) => (cbStatus.tripped ? isPostTripAuditedReceipt(p, cbStatus.trippedAtMs) : p.ok === true);
    if (ev || missR || expF) cbFail.push(plat);
    else if (rp.ok && (tps.length === 0 || tps.every(okP))) cbPass.push(plat);
    else cbPend.push(plat);
  }
  return applyStopBlock(
    state,
    sp,
    ws,
    fp,
    blockers,
    (c) =>
      [
        `【大师工坊物理停机拦截（第 ${c}/${MAX_STOP_BLOCKS} 次）· ${trackDec.track.toUpperCase()} 轨道未过硬底线】`,
        ...blockers.map((b, i) => `${i + 1}. ${b}`),
        '请先逐项补齐后再结束；若遇外部环境/权限/需老板拍板的真实阻塞，请经 `studio-engine.mjs report-blocker` 或按结构化阻塞格式给出 >=2 个选项直接汇报。',
      ].join('\n'),
    {
      requiredPlatforms: cbPlats,
      failedPlatforms: cbFail,
      passedPlatforms: cbPass,
      pendingPlatforms: cbPend,
      blockingReasons: blockers.slice(0, 8),
      missingRoles: [...new Set([...(sep.missingRoles || []), ...(sep.staleRoles || [])])],
    },
  );
}
