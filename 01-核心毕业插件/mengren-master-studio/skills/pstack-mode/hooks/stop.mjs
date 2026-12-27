import { closeSync, existsSync, openSync, readSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { isPlainObject, loadProjectProfile, normRelPosix, safeReadJson } from '../core/fs-safety.mjs';
import {
  recordTrustedProtectedSnapshot,
  refreshDesktopBaseline,
  runAuditGarbageCollection,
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
  tripSignedCircuitBreaker,
  verifyReceiptSignature,
} from '../core/receipt.mjs';
import {
  SUBAGENT_CAPABLE_HOSTS,
  checkVisualInspectionSatisfied,
  createEmptyCircuitBreaker,
  evaluateSeparationOfPowersCore,
  evaluateStructuredBlockerPassThrough,
  getRequiredFreshSince,
  isPostTripAuditedReceipt,
  loadGateState,
  reconcileCircuitBreaker,
  reconcileCrossSessionState,
  resetCycleWorkFields,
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

export { SUBAGENT_CAPABLE_HOSTS };
const MAX_BLOCKS = 3;
const PREMATURE_RE =
  /(?:正式交付|交付验收|交付给你|已完成全部|全部完成|已放到桌面|测试版已就绪|桌面测试版已|全部通过[^。！？\n]{0,20}直接体验|可以直接体验|验收全部通过|可以放心使用)/i;
const WAIT_BG_RE =
  /(?:后台[^。！？\n]{0,16}(?:运行|执行|编译|测试|验证|跑)|等待[^。！？\n]{0,16}(?:完成|结束|回调|结果)|完成后[^。！？\n]{0,16}(?:通知|继续|核验|汇报)|挂起等待|仍在运行)/i;
const FAIL_RE =
  /^(?:RECEIPT_FAILED|SIGNATURE_INVALID|INVALID_UNIT_TEST_COMMAND|QA_REPORT_|ANDROID_RUNTIME_EVIDENCE_MISSING|ARTIFACT_SHA_DRIFT|GUI_RECEIPT_LEGACY_SCHEMA_FORBIDDEN|GUI_VISUAL_EVIDENCE_MISSING|GUI_SCREENSHOT_MISSING_OR_TAMPERED|GUI_CONTENT_INTEGRITY_MISSING)/;
const MARKERS = ['PLANNER_RESPONSE', 'Created the following subagent:', '[Message]'].map((s) => Buffer.from(s));
const getLastMsg = (p) =>
  String(p?.lastAssistantMessage || p?.last_assistant_message || p?.assistantMessage || p?.finalResponse || '');

export function syncSubagentsFromTranscript(state, payload, fp) {
  const tp = resolveTranscriptPath(payload);
  let st;
  try {
    st = tp ? statSync(tp) : null;
  } catch {
    return false;
  }
  if (!st?.isFile() || st.size <= 0) return false;

  const prev = isPlainObject(state.transcriptSync) ? state.transcriptSync : null;
  const same = Boolean(
    prev && prev.path === tp && Number(prev.offset || 0) <= st.size && (!st.ino || !prev.ino || prev.ino === st.ino),
  );
  let pos = same ? Number(prev.offset || 0) : 0;
  if (same && pos >= st.size) return false;

  const pending = same && Array.isArray(prev.pending) ? prev.pending.map((p) => ({ ...p })) : [];
  const roleMap = new Map(same && Array.isArray(prev.childRoleEntries) ? prev.childRoleEntries : []);
  const cids = new Set();
  const replies = new Map();
  const minTs = Number(state.lastGreenClearedAt || 0);

  const onLine = (b) => {
    if (!b.length || !MARKERS.some((m) => b.includes(m))) return;
    let s;
    try {
      s = JSON.parse(b.toString('utf8'));
    } catch {
      return;
    }
    if (!isPlainObject(s)) return;
    if (s.type === 'PLANNER_RESPONSE' && Array.isArray(s.tool_calls)) {
      const at = Date.parse(s.created_at || '') || 0;
      for (const tc of s.tool_calls)
        if (SUBAGENT_TOOL_NAMES.has(String(tc?.name || '').toLowerCase()))
          pending.push({ role: extractSubagentRoleFromArgs(tc?.args), dispatchedAt: at });
    } else if (
      s.type === 'GENERIC' &&
      typeof s.content === 'string' &&
      s.content.includes('Created the following subagent:')
    ) {
      const m = s.content.match(/"conversationId"\s*:\s*"([0-9a-f-]{8,})"/i);
      if (m) {
        cids.add(m[1]);
        const d = pending.shift();
        if (d?.role) roleMap.set(m[1], d);
      }
    } else if (s.source === 'SYSTEM' && s.type === 'SYSTEM_MESSAGE' && typeof s.content === 'string') {
      const m = s.content.match(TRANSCRIPT_MSG_RE);
      const d = m ? roleMap.get(m[2]) : null;
      if (!d?.role) return;
      const at = Date.parse(m[1]) || Date.parse(s.created_at || '') || d.dispatchedAt || 0;
      if (at <= minTs) return;
      const c = replies.get(d.role) || { max: 0, minD: Infinity, s: new Set() };
      c.max = Math.max(c.max, at);
      if (d.dispatchedAt > 0) c.minD = Math.min(c.minD, d.dispatchedAt);
      c.s.add(m[2]);
      replies.set(d.role, c);
    }
  };

  let fd = -1;
  try {
    fd = openSync(tp, 'r');
    const buf = Buffer.allocUnsafe(262144);
    let carry = Buffer.alloc(0);
    while (pos < st.size) {
      const n = readSync(fd, buf, 0, Math.min(262144, st.size - pos), pos);
      if (n <= 0) break;
      pos += n;
      const comb = carry.length ? Buffer.concat([carry, buf.subarray(0, n)]) : buf.subarray(0, n);
      let s = 0;
      for (let nl; (nl = comb.indexOf(0x0a, s)) !== -1; s = nl + 1)
        onLine(comb.subarray(s, nl > s && comb[nl - 1] === 0x0d ? nl - 1 : nl));
      carry = s < comb.length ? Buffer.from(comb.subarray(s)) : Buffer.alloc(0);
    }
    if (carry.length) onLine(carry.subarray(0, carry[carry.length - 1] === 0x0d ? carry.length - 1 : carry.length));
  } catch {
    return false;
  } finally {
    if (fd !== -1)
      try {
        closeSync(fd);
      } catch {}
  }

  state.transcriptSync = {
    path: tp,
    offset: pos,
    size: st.size,
    ino: st.ino || 0,
    pending: pending.slice(-30),
    childRoleEntries: [...roleMap.entries()].slice(-60),
  };

  let mutated = false;
  if (cids.size) {
    const merged = [...new Set([...(state.knownSubagentConversationIds || []), ...cids])].slice(-60);
    if (merged.length !== (state.knownSubagentConversationIds || []).length) {
      state.knownSubagentConversationIds = merged;
      mutated = true;
    }
  }
  if (
    roleMap.size &&
    upsertSubagentRoleMap(
      state,
      [...roleMap.entries()].map(([cid, d]) => [cid, d?.role]),
    )
  )
    mutated = true;
  const files = [...new Set([...(state.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])]
    .map(normRelPosix)
    .filter(Boolean)
    .sort();
  for (const [role, r] of replies) {
    const e = state.subagents[role] || {
      lastOkAt: 0,
      count: 0,
      mutatedFilesAtAudit: [],
      lastTreeDigest: null,
      lastErrorAt: 0,
    };
    if (r.max > Number(e.lastOkAt || 0)) {
      Object.assign(e, {
        lastOkAt: r.max,
        count: Math.max(Number(e.count || 0), r.s.size),
        lastTreeDigest: fp?.productCodeDigest || fp?.digest || e.lastTreeDigest || null,
      });
      if (role === 'pstack-comment-sicko' && r.max >= Number(state.firstCodeMutatedAt || 0))
        e.mutatedFilesAtAudit = files;
      if (
        role === 'pstack-architect' &&
        Number.isFinite(r.minD) &&
        (!state.cycleStartAt || r.minD < state.cycleStartAt)
      )
        state.cycleStartAt = r.minD;
      state.subagents[role] = e;
      state.dispatchedRoles[role] = r.max;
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
  if (!res.enforced && res.advisoryBlockers.length) {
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

function applyStopBlock(state, sp, ws, fp, blockers, buildReason, cbCtx = null) {
  const fpKey = [
    ...new Set(
      blockers
        .map((b) => {
          const s = String(b || '');
          const h = (s.match(/【([^】]+)】/)?.[1] || s.slice(0, 40)).replace(/\d+/g, '#').trim();
          const c = s.match(/\b[A-Z][A-Z0-9_]{5,}\b/)?.[0];
          return c ? `${h}::${c}` : h;
        })
        .filter(Boolean),
    ),
  ]
    .sort()
    .join('|');
  state.stopBlockCount = state.lastStopBlockFingerprint === fpKey ? (state.stopBlockCount || 0) + 1 : 1;
  state.lastStopBlockFingerprint = fpKey;
  const msg = blockers
    .slice(0, 5)
    .map((b, i) => `- ${i + 1}. ${b}`)
    .join('\n');
  const tripped = state.stopBlockCount > MAX_BLOCKS;
  if (tripped) {
    const now = Date.now();
    const trips = (state.circuitBreaker?.totalTrips || 0) + 1;
    const blockingReasons = (cbCtx?.blockingReasons?.length ? cbCtx.blockingReasons : blockers).slice(0, 8);
    const missingRoles = [...new Set(cbCtx?.missingRoles || [])];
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
      reasonKinds: deriveCircuitBreakerReasonKinds({ blockingReasons, missingRoles }),
      missingRoles,
    };
    state.circuitBreaker = { tripped: true, trippedAt: now, ...cbData };
    state.stopBlockCount = 0;
    state.lastStopBlockFingerprint = null;
    if (sp) saveGateState(sp, state);
    try {
      tripSignedCircuitBreaker(ws, cbData);
    } catch (e) {
      logGateEvent({ event: 'circuit-breaker-io-error', workspaceDir: ws, error: String(e) });
    }
    recordGateDecisionEvent(ws, {
      badge: `🔥 触发熔断 (#${trips})`,
      title: `Stop 熔断 (#${trips})`,
      message: msg,
      decision: `Stop 熔断 (${blockers.length})`,
      result: 'CIRCUIT_BREAKER_TRIPPED',
    });
    return {};
  }
  if (sp) saveGateState(sp, state);
  recordGateDecisionEvent(ws, {
    badge: `🛑 终审拦截 (${state.stopBlockCount}/${MAX_BLOCKS})`,
    title: `Stop 拦截 (${state.stopBlockCount}/${MAX_BLOCKS})`,
    message: msg,
    decision: `拦截 (${blockers.length})`,
    result: `BLOCKED_${state.stopBlockCount}`,
    conclusion: 'BLOCKED',
  });
  return { decision: 'continue', reason: buildReason(state.stopBlockCount) };
}

export function evaluateNonIdleStop(payload, state, ws, fp, sp = null) {
  const now = Date.now();
  const msg = getLastMsg(payload);
  if (PREMATURE_RE.test(msg) && !WAIT_BG_RE.test(msg)) {
    const b = '【禁偷跑交货】后台未完 (fullyIdle=false)';
    return applyStopBlock(state, sp, ws, fp, [b], () => b);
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
      const b = `【未验桌面交付】${plat} 缺新鲜回执 (${proof.reason})`;
      return applyStopBlock(state, sp, ws, fp, [b], () => b);
    }
  }
  const cnt = Number(state.bgSuspend?.count || 0);
  const firstAt = Number(state.bgSuspend?.firstAt || 0);
  const to = firstAt > 0 && now - firstAt > 900000;
  if (cnt >= 3 || to) {
    const b = `【僵尸后台】挂起超限 (${cnt}次${to ? '/超15分' : ''})`;
    return applyStopBlock(state, sp, ws, fp, [b], () => b);
  }
  state.bgSuspend = {
    count: cnt + 1,
    firstAt: firstAt || now,
    lastAt: now,
    lastToolAt: Number(state.bgSuspend?.lastToolAt || state.updatedAt || now),
  };
  if (sp) saveGateState(sp, state);
  return {};
}

export function evaluateStopGate(payload, opts = {}) {
  if (
    payload?.isSubagent === true ||
    payload?.parentConversationId ||
    payload?.subagentName ||
    payload?.subagentType ||
    (payload?.agent_id && payload?.agent_type) ||
    isSubagentFromTranscript(payload) ||
    String(payload?.terminationReason || 'NO_TOOL_CALL') !== 'NO_TOOL_CALL' ||
    /^\/(?:compact|clear|help|status|model|theme|plugin)\b/i.test(String(payload?.lastUserInput || '').trim())
  )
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
    cid &&
    (state.knownSubagentConversationIds.includes(cid) ||
      (state.parentConversationId &&
        cid !== state.parentConversationId &&
        !state.writerConversationIds.includes(cid)) ||
      (!state.parentConversationId &&
        state.writerConversationIds.length > 0 &&
        !state.writerConversationIds.includes(cid)))
  )
    return {};

  const profile = loadProjectProfile(ws);
  const fp = captureLayeredGitFingerprint(ws, profile);
  let cbStatus = readCircuitBreakerStatus(ws, state);
  const cross = reconcileCrossSessionState({ workspaceDir: ws, state, fp, cbStatus, conversationId: cid });
  if (cross.reconciled || cross.anchorUpdated) saveGateState(sp, state);

  const hasStTamper = isPlainObject(state.stateTamperDetected);
  const fpUnavail = Boolean(fp.isGit && (fp.ok === false || !fp.productCodeDigest));
  const hasDrift = Boolean(
    fpUnavail ||
    (fp.productCodeDigest &&
      state.baselineTreeDigest &&
      fp.productCodeDigest !== state.baselineTreeDigest &&
      (fp.codeChangedFiles || []).length),
  );
  const snap = verifyGovernanceCoreSnapshot(ws);
  if (!snap.ok && snap.driftedFiles.length) {
    state.snapshotTamperDetected = {
      at: Date.now(),
      toolName: 'stop-snapshot-audit',
      driftedFiles: snap.driftedFiles.slice(0, 10),
    };
    saveGateState(sp, state);
  }
  const hasSnapTamper = Boolean(state.snapshotTamperDetected?.driftedFiles?.length);
  const hasWork =
    (state.codeMutatedAt || 0) > 0 ||
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
    (state.lastPreprodDeployAt || 0) > 0 ||
    (state.deliveredToDesktopAt || 0) > 0 ||
    (state.lastLiveInstallAt || 0) > 0 ||
    cbStatus.tripped;

  if (cid && !hasStTamper && !hasSnapTamper && !cbStatus.corrupt) {
    const sa = state.sessionActivityByConvId?.[cid];
    const ownW = Boolean(
      state.writerConversationIds.includes(cid) ||
      (isPlainObject(sa) && (Number(sa.writeToolCount || 0) > 0 || Number(sa.execWriteCmdCount || 0) > 0)) ||
      (isPlainObject(state.sessionDesktopWrites?.[cid]) && Object.keys(state.sessionDesktopWrites[cid]).length) ||
      state.deliveredByConvId === cid,
    );
    if (!ownW && !(state.writerConversationIds.length === 0 && hasWork)) {
      logGateEvent({
        event: 'stop-readonly-session-exempt',
        workspaceDir: ws,
        conversationId: cid,
        externalDrift: hasDrift,
      });
      return {};
    }
  }
  if (!hasWork && !hasDrift && !hasSnapTamper && !hasStTamper) return {};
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

  const unvDeliv =
    ((state.deliveredToDesktopAt || 0) > 0 || (state.lastLiveInstallAt || 0) > 0) &&
    (() => {
      const tp = detectPlatformFromText((state.deliveredTargets || []).join(' '));
      return !checkProof(tp.includes('android') && !tp.includes('desktop') ? 'android' : 'desktop').ok;
    })();
  const bp =
    hasSnapTamper || hasStTamper || cbStatus.corrupt
      ? { allowed: false }
      : evaluateStructuredBlockerPassThrough({
          workspaceDir: ws,
          state,
          lastAssistantMessage: getLastMsg(payload),
          hasUnverifiedDesktopOrInstall: unvDeliv,
        });
  if (bp.allowed) {
    state.lastBlockerReportAt = Date.now();
    saveGateState(sp, state);
    appendCollabLog(ws, {
      from: 'studio-delivery-gate',
      to: 'pstack-mode',
      badge: '🚧 合法阻塞直通',
      title: `阻塞 (${bp.category})`,
      message: bp.summary,
      diff: '-',
      conclusion: 'BLOCKER_ESCALATED',
    });
    return {};
  }

  const latestMut = state.codeMutatedAt || 0;
  const reqFresh = getRequiredFreshSince(state);
  const inv = state.invalidatedAt || 0;
  const blockers = [];
  const cInfo = profile ? findLatestTaskContract(ws) : null;
  const hook = join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs');
  syncSubagentsFromTranscript(state, payload, fp);

  if (cbStatus.tripped && !cbStatus.corrupt) {
    const rec = reconcileCircuitBreaker({
      workspaceDir: ws,
      state,
      fp,
      profile,
      host: opts.host || 'antigravity',
      contract: cInfo?.contract || null,
    });
    if (rec.writeError) logGateEvent({ event: 'circuit-breaker-io-error', workspaceDir: ws, error: rec.writeError });
    if (rec.action === 'cleared') {
      cbStatus = readCircuitBreakerStatus(ws, state);
      saveGateState(sp, state);
    }
  }
  const td = resolveDeliveryTrack({ root: ws, profile, state, fp, contract: cInfo?.contract || null });
  const reqPlats = td.targetPlatforms;
  const realPlats = detectProjectRealPlatforms(ws, profile);

  if (cInfo) {
    const lp = join(cInfo.auditDir, `verify-latest-${cInfo.contract.taskId}.json`);
    const ld = existsSync(lp) ? safeReadJson(lp, null) : null;
    if (isPlainObject(ld) && ld.ok === false && (state.runtimeVerifyPassedAt || 0) <= statSync(lp).mtimeMs) {
      blockers.push(`【红灯合同】verify-latest-${cInfo.contract.taskId}.json (${ld.code || 'FAILED'})`);
    }
  }

  let passMap = {};
  const platProofs = [];
  if (requiresRuntimeVerify(ws, profile, state, reqPlats)) {
    const baseF = Math.max(latestMut, inv);
    passMap = collectLatestPassAtByPlatform(ws, baseF, fp, inv);
    for (const plat of reqPlats.length ? reqPlats : ['runtime']) {
      const dp = checkProof(plat);
      platProofs.push({ plat, diskProof: dp });
      if (dp.ok) {
        const at = Number(dp.doc?.verifiedAtMs || (dp.path && existsSync(dp.path) ? statSync(dp.path).mtimeMs : 0));
        if (at > 0)
          passMap[normalizeEvidencePlatformToken(plat) || 'runtime'] = Math.max(
            passMap[normalizeEvidencePlatformToken(plat) || 'runtime'] || 0,
            at,
          );
      }
    }
    const evF = checkRecentEvidenceFailure(ws, Math.max(0, baseF - 5000), {
      coveredPlatforms: reqPlats,
      latestPassAtByPlatform: passMap,
    });
    if (state.lastRuntimeVerifyFailed || evF)
      blockers.push(`【底线 1】真机失败 (${evF || state.lastRuntimeVerifyFailure || 'EXIT_NON_ZERO'})`);
    for (const { plat, diskProof } of platProofs) {
      if (!diskProof.ok)
        blockers.push(
          `【底线 1】缺 ${plat} 回执 (${diskProof.reason})，跑 \`node "${hook}" --run-verified --platform ${plat} --project "${ws}" -- <cmd>\``,
        );
    }
  } else {
    const pp = cInfo ? join(cInfo.auditDir, `verify-pass-${cInfo.contract.taskId}.json`) : null;
    const pd = pp && existsSync(pp) ? safeReadJson(pp, null) : null;
    const freshPass = Boolean(
      pd?.ok === true &&
      verifyReceiptSignature(pd, ws) &&
      !pd.invalidatedByLaterFailure &&
      statSync(pp).mtimeMs >= latestMut - 1500,
    );
    if (state.lastTestFailed) blockers.push(`【保底门禁】测试失败 (${state.lastTestFailureReason || 'EXIT_NON_ZERO'})`);
    else if ((latestMut > 0 || hasDrift) && (state.anyTestPassedAt || 0) < latestMut && !freshPass)
      blockers.push('【保底门禁】改后未测');
  }

  const robot = resolveProjectRobotReadiness(ws, profile, reqPlats, realPlats);
  const hasBld =
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
    (state.lastFormalReleaseAt || 0) > 0 ||
    (state.deliveredToDesktopAt || 0) > 0 ||
    (state.lastLiveInstallAt || 0) > 0;
  const robotProofs = [];
  if (
    (hasBld || realPlats.length || robot.invalidEntries.length || robot.validEntries.length) &&
    robot.status === 'MISSING_ROBOT'
  ) {
    blockers.push(`【底线 1 · MISSING_FULL_ACCEPT_ROBOT】${robot.reason}`);
  } else if (robot.status === 'READY') {
    for (const tgt of robot.targets) {
      const fp2 = checkProof(tgt.key, tgt.platform);
      robotProofs.push({ tgt, fullProof: fp2 });
      if (!fp2.ok)
        blockers.push(
          `【底线 1 · 跳过全功能测试机器人】\`node "${hook}" --run-verified --scope full-accept${tgt.platform ? ` --platform ${tgt.platform}` : ''} --project "${ws}" -- ${tgt.suites[0]}\` (${fp2.reason})`,
        );
    }
  }

  if (cbStatus.tripped && (realPlats.length || robot.validEntries.length || cbStatus.corrupt)) {
    if (cbStatus.corrupt) blockers.push(`【底线 1 · 熔断损坏/篡改】(${cbStatus.corruptReason || 'CORRUPT'})`);
    else {
      const onlyVis =
        cbStatus.reasonKinds?.length === 1 &&
        cbStatus.reasonKinds[0] === 'VISUAL_INSPECTION_ONLY' &&
        (!cbStatus.treeDigest || cbStatus.treeDigest === (fp.productCodeDigest || fp.digest)) &&
        !state.lastRuntimeVerifyFailed &&
        !state.lastTestFailed &&
        inv <= cbStatus.trippedAtMs;
      const tgts = robot.targets.length ? robot.targets : [{ key: 'full-accept', platform: null }];
      if (
        !onlyVis &&
        !(
          robot.status === 'READY' &&
          tgts.every((t) => isPostTripAuditedReceipt(checkProof(t.key, t.platform), cbStatus.trippedAtMs))
        )
      ) {
        blockers.push('【底线 1 · 熔断防洗白锁】请熔断后重跑 `--run-verified --scope full-accept` (schema:5)');
      }
    }
  }

  const sep = evaluateSeparationOfPowers(ws, state, fp, profile, {
    host: opts.host || 'antigravity',
    trackDecision: td,
  });
  blockers.push(...sep.blockers);

  const allProofs = [...platProofs.map((r) => r.diskProof), ...robotProofs.map((r) => r.fullProof)];
  const vi = checkVisualInspectionSatisfied({
    state,
    proofs: allProofs,
    profile,
    tier: sep.tier,
    host: opts.host || 'antigravity',
    reqFresh,
    invalidatedAt: inv,
  });
  if (!vi.ok) blockers.push(...vi.blockers);

  if (hasStTamper)
    blockers.push(`【底线 1 · STATE_TAMPER_DETECTED】(${state.stateTamperDetected.reason || 'SIGNATURE_INVALID'})`);
  if (fpUnavail) blockers.push(`【底线 1 · FINGERPRINT_UNAVAILABLE_DRIFT】(${fp.error || 'NULL_DIGEST'})`);
  if (hasSnapTamper)
    blockers.push(
      `【底线 1 · SNAPSHOT_TAMPER_DETECTED】(${state.snapshotTamperDetected.driftedFiles.map((d) => `${d.rel}(${d.kind})`).join(',')})`,
    );

  const prevDeskS = Number(state.desktopBaselineSchema || 0);
  const deskWl = verifyDesktopDeliveryWhitelist(
    state,
    allProofs.filter((p) => p?.ok === true && p?.doc),
    undefined,
    { convId: cid, strictSessionOnly: Boolean(cid) },
  );
  if (!deskWl.ok)
    blockers.push(
      `【底线 1 · DESKTOP_ARTIFACT_NOT_IN_VERIFIED_WHITELIST】(${deskWl.unexpectedFiles.map((f) => f.name).join(',')})`,
    );

  if (!blockers.length) {
    if (fp.productCodeDigest) state.baselineTreeDigest = fp.productCodeDigest;
    if (fp.isGit && fp.head && fp.head !== 'UNBORN') state.baselineHead = fp.head;
    refreshDesktopBaseline(state);
    try {
      recordTrustedProtectedSnapshot(ws);
    } catch {}
    resetCycleWorkFields(state, {
      deliveredToDesktopAt: 0,
      deliveredByConvId: null,
      deliveredTargets: [],
      sessionDesktopWrites: {},
      pendingDesktopPreSnapshot: null,
      lastLiveInstallAt: 0,
      invalidatedByConvId: null,
      activeVerifyTaskIds: {},
      pendingSubagentCalls: [],
      snapshotTamperDetected: null,
      stateTamperDetected: null,
      snapshotTamperClearedAt: Date.now(),
      lastGreenClearedAt: Date.now(),
      bgSuspend: { count: 0, firstAt: 0, lastAt: 0, lastToolAt: 0 },
      circuitBreaker: createEmptyCircuitBreaker(state.circuitBreaker?.totalTrips || 0),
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
    try {
      runAuditGarbageCollection({ workspaceDir: ws, maxTotalBytes: 512 * 1024 });
    } catch {}
    return {};
  }

  const cpPath = join(ws, '.audit', 'checkpoints', 'latest.json');
  if (
    existsSync(cpPath) &&
    !(state.deliveredToDesktopAt || 0) &&
    !state.lastRuntimeVerifyFailed &&
    !hasSnapTamper &&
    !hasStTamper &&
    !cbStatus.corrupt &&
    deskWl.ok
  ) {
    if (safeReadJson(cpPath, null)?.blockedByHuman === true && statSync(cpPath).mtimeMs >= reqFresh - 1500) {
      if (Number(state.desktopBaselineSchema || 0) !== prevDeskS) saveGateState(sp, state);
      return {};
    }
  }

  const affPlats = computeRequiredPlatforms(ws, profile, state, fp, cInfo?.contract || null);
  const cbPlats = [
    ...new Set(
      [...reqPlats, ...affPlats, ...(!reqPlats.length && !affPlats.length ? realPlats : [])].filter((p) =>
        ['desktop', 'android', 'web', 'server'].includes(p),
      ),
    ),
  ];
  const cbRob = resolveProjectRobotReadiness(ws, profile, cbPlats, realPlats);
  const [cbFail, cbPass, cbPend] = [[], [], []];
  const pMap = new Map(platProofs.map((r) => [r.plat, r.diskProof]));
  for (const plat of cbPlats) {
    const rp = pMap.get(plat) || checkProof(plat);
    const tps = cbRob.targets
      .filter((t) => t.platform === plat || t.platform === null)
      .map((t) => checkProof(t.key, t.platform));
    const ev = checkRecentEvidenceFailure(ws, Math.max(0, reqFresh - 5000), {
      coveredPlatforms: [plat],
      latestPassAtByPlatform: passMap,
    });
    const missR =
      cbRob.status === 'MISSING_ROBOT' &&
      (cbRob.missingPlatforms.includes(plat) || cbRob.missingPlatforms.includes('all'));
    const expF =
      (!rp.ok && FAIL_RE.test(String(rp.reason || ''))) ||
      tps.some((t) => !t.ok && FAIL_RE.test(String(t.reason || '')));
    const okP = (p) => (cbStatus.tripped ? isPostTripAuditedReceipt(p, cbStatus.trippedAtMs) : p.ok === true);
    if (ev || missR || expF) cbFail.push(plat);
    else if (rp.ok && (!tps.length || tps.every(okP))) cbPass.push(plat);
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
        `【停机拦截 (${c}/${MAX_BLOCKS}) · ${td.track.toUpperCase()}】`,
        ...blockers.map((b, i) => `${i + 1}. ${b}`),
        '阻塞请走 report-blocker (>=2选项)。',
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
