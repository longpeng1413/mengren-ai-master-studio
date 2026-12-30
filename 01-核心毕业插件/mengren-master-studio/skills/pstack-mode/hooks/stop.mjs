import { closeSync, existsSync, openSync, readSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { resolveStudioAuditDir } from '../core/test-runners.mjs';
import * as U from './hook-utils.mjs';
import { computeRequiredPlatforms, findLatestTaskContract, requiresRuntimeVerify } from './pre-tool.mjs';

const { FS, FP, RR, AS, RC, CL, BC } = U.C;

const MAX_BLOCKS = 3;
const PT_PREMATURE_RE =
  /(?:正式交付|交付验收|交付给你|已完成全部|全部完成|已放到桌面|测试版已就绪|桌面测试版已|全部通过[^。！？\n]{0,20}直接体验|可以直接体验|验收全部通过|可以放心使用)/i;
const WAIT_BG_RE =
  /(?:后台[^。！？\n]{0,16}(?:运行|执行|编译|测试|验证|跑)|等待[^。！？\n]{0,16}(?:完成|结束|回调|结果)|完成后[^。！？\n]{0,16}(?:通知|继续|核验|汇报)|挂起等待|仍在运行)/i;
const FAIL_RE =
  /^(?:RECEIPT_FAILED|SIGNATURE_INVALID|INVALID_UNIT_TEST_COMMAND|QA_REPORT_|ANDROID_RUNTIME_EVIDENCE_MISSING|ARTIFACT_SHA_DRIFT|GUI_(?:RECEIPT_LEGACY_SCHEMA_FORBIDDEN|VISUAL_EVIDENCE_MISSING|SCREENSHOT_MISSING_OR_TAMPERED|CONTENT_INTEGRITY_MISSING))/;
const MARKERS = ['PLANNER_RESPONSE', 'Created the following subagent:', '[Message]'].map((s) => Buffer.from(s));
const getLastMsg = (p) =>
  String(p?.lastAssistantMessage || p?.last_assistant_message || p?.assistantMessage || p?.finalResponse || '');

export function syncSubagentsFromTranscript(state, payload, fp) {
  const tp = U.resolveTranscriptPath(payload);
  let st;
  try {
    st = tp ? statSync(tp) : null;
  } catch {
    return false;
  }
  if (!st?.isFile() || st.size <= 0) return false;
  const prev = FS.isPlainObject(state.transcriptSync) ? state.transcriptSync : null;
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
    if (!FS.isPlainObject(s)) return;
    if (s.type === 'PLANNER_RESPONSE' && Array.isArray(s.tool_calls)) {
      const at = Date.parse(s.created_at || '') || 0;
      for (const tc of s.tool_calls)
        if (U.SUBAGENT_TOOL_NAMES.has(String(tc?.name || '').toLowerCase()))
          pending.push({ role: U.extractSubagentRoleFromArgs(tc?.args), dispatchedAt: at });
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
      const m = s.content.match(U.TRANSCRIPT_MSG_RE);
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
    if (fd !== -1) {
      try {
        closeSync(fd);
      } catch {}
    }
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
    const merged = U.addUniq(state.knownSubagentConversationIds, [...cids], 60);
    if (merged.length !== (state.knownSubagentConversationIds || []).length) {
      state.knownSubagentConversationIds = merged;
      mutated = true;
    }
  }
  if (
    roleMap.size &&
    U.upsertSubagentRoleMap(
      state,
      [...roleMap.entries()].map(([cid, d]) => [cid, d?.role]),
    )
  )
    mutated = true;
  const files = U.mutatedCodeList(state, fp);
  for (const [role, r] of replies) {
    const e = state.subagents[role] || U.mkSubEntry();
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
  const res = BC.evaluateSeparationOfPowersCore({
    root,
    state,
    fp,
    profile,
    host: opts?.host || 'antigravity',
    trackDecision: opts?.trackDecision || null,
  });
  if (!res.enforced && res.advisoryBlockers.length) U.logGateEvent({ event: 'sep-adv', ws: root, tier: res.tier });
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
  if (state.stopBlockCount > MAX_BLOCKS) {
    const now = Date.now();
    const trips = (state.circuitBreaker?.totalTrips || 0) + 1;
    const uniq = (a) => [...new Set(a || [])];
    const blockingReasons = (cbCtx?.blockingReasons?.length ? cbCtx.blockingReasons : blockers).slice(0, 8);
    const missingRoles = uniq(cbCtx?.missingRoles);
    const cbData = {
      trippedAtMs: now,
      totalTrips: trips,
      treeDigest: fp?.productCodeDigest || fp?.digest || null,
      requiredPlatforms: uniq(cbCtx?.requiredPlatforms),
      failedPlatforms: uniq(cbCtx?.failedPlatforms),
      passedPlatforms: uniq(cbCtx?.passedPlatforms),
      pendingPlatforms: uniq(cbCtx?.pendingPlatforms),
      blockingReasons,
      unresolvedBlockers: blockers.slice(0, 8),
      reasonKinds: RC.deriveCircuitBreakerReasonKinds({ blockingReasons, missingRoles }),
      missingRoles,
    };
    state.circuitBreaker = { tripped: true, trippedAt: now, ...cbData };
    state.stopBlockCount = 0;
    state.lastStopBlockFingerprint = null;
    if (sp) BC.persistGateState(sp, state);
    try {
      RC.tripSignedCircuitBreaker(ws, cbData);
    } catch (e) {
      U.logGateEvent({ event: 'cb-io-err', ws, error: String(e) });
    }
    CL.recordGateDecisionEvent(ws, {
      badge: `🔥 触发熔断 (#${trips})`,
      title: `Stop 熔断 (#${trips})`,
      message: msg,
      decision: `Stop 熔断 (${blockers.length})`,
      result: 'CIRCUIT_BREAKER_TRIPPED',
    });
    return {};
  }
  if (sp) BC.persistGateState(sp, state);
  CL.recordGateDecisionEvent(ws, {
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
  const blk = (b) => applyStopBlock(state, sp, ws, fp, [b], () => b);
  if (PT_PREMATURE_RE.test(msg) && !WAIT_BG_RE.test(msg)) return blk('【禁偷跑交货】后台未完 (fullyIdle=false)');
  const activeBgIds = BC.pruneTaskIdMap(state.activeVerifyTaskIds, now);
  const hasActiveVerifyOrRecoverBg = Boolean(
    Object.keys(activeBgIds).length > 0 ||
    (state.activeVerifyRun && now - Number(state.activeVerifyRun.startedAt || 0) <= 3600000) ||
    BC.hasLiveRecoverProcess(ws),
  );
  if (!hasActiveVerifyOrRecoverBg && (state.deliveredToDesktopAt || 0) > 0) {
    const plat = U.resolveDesktopPlatform(state.deliveredTargets);
    const proof = RC.inspectValidRuntimeProofOnDisk(ws, {
      platform: plat,
      sinceMs: BC.getRequiredFreshSince(state),
      fp,
      currentTreeDigest: fp?.productCodeDigest || fp?.digest || null,
      invalidatedAt: state.invalidatedAt || 0,
    });
    if (!proof.ok) return blk(`【未验桌面交付】${plat} 缺新鲜回执 (${proof.reason})`);
  }
  const cnt = Number(state.bgSuspend?.count || 0);
  const firstAt = Number(state.bgSuspend?.firstAt || 0);
  const maxWaitMs = hasActiveVerifyOrRecoverBg ? 2100000 : 900000;
  const to = firstAt > 0 && now - firstAt > maxWaitMs;
  if (cnt >= 3 || to) return blk(`【僵尸后台】挂起超限 (${cnt}次${to ? `/超${Math.round(maxWaitMs / 60000)}分` : ''})`);
  state.bgSuspend = {
    count: cnt + 1,
    firstAt: firstAt || now,
    lastAt: now,
    lastToolAt: Number(state.bgSuspend?.lastToolAt || state.updatedAt || now),
  };
  if (sp) BC.persistGateState(sp, state);
  return {};
}

export function evaluateStopGate(payload, opts = {}) {
  if (
    U.isSubagentMeta(payload) ||
    (payload?.agent_id && payload?.agent_type) ||
    U.isSubagentFromTranscript(payload) ||
    String(payload?.terminationReason || 'NO_TOOL_CALL') !== 'NO_TOOL_CALL' ||
    /^\/(?:compact|clear|help|status|model|theme|plugin)\b/i.test(String(payload?.lastUserInput || '').trim())
  )
    return {};
  const ws = U.resolveWorkspaceDir(payload);
  if (!U.isCodeProject(ws)) return {};
  const { sp, state, profile, getFp, getRealPlats, getCb, checkProof, save } = U.openGateCtx(ws, { cacheProofs: true });
  const cid = U.getConversationId(payload);
  if (U.isParentSessionFromTranscript(payload)) {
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
  const fp = getFp();
  let cbStatus = getCb();
  const cross = BC.reconcileCrossSessionState({ workspaceDir: ws, state, fp, cbStatus, conversationId: cid });
  if (cross.reconciled || cross.anchorUpdated) save();
  const hasStTamper = FS.isPlainObject(state.stateTamperDetected);
  const fpUnavail = Boolean(fp.isGit && (fp.ok === false || !fp.productCodeDigest));
  const hasDrift = Boolean(
    fpUnavail ||
    (fp.productCodeDigest &&
      state.baselineTreeDigest &&
      fp.productCodeDigest !== state.baselineTreeDigest &&
      (fp.codeChangedFiles || []).length),
  );
  if (U.auditGovSnap(ws, state, Date.now(), 'stop-snapshot-audit')) save();
  const hasSnapTamper = Boolean(state.snapshotTamperDetected?.driftedFiles?.length);
  const pendMsg = U.checkUnflushedPending(sp, ws, state);
  if (pendMsg) return { decision: 'continue', reason: pendMsg };
  const hasWork = U.hasWorkFields(state) || cbStatus.tripped;
  if (cid && !hasStTamper && !hasSnapTamper && !cbStatus.corrupt) {
    const sa = state.sessionActivityByConvId?.[cid];
    const ownW = Boolean(
      state.writerConversationIds.includes(cid) ||
      (FS.isPlainObject(sa) && (Number(sa.writeToolCount || 0) > 0 || Number(sa.execWriteCmdCount || 0) > 0)) ||
      (FS.isPlainObject(state.sessionDesktopWrites?.[cid]) && Object.keys(state.sessionDesktopWrites[cid]).length) ||
      state.deliveredByConvId === cid,
    );
    if (!ownW && !(state.writerConversationIds.length === 0 && hasWork)) return {};
  }
  if (!hasWork && !hasDrift && !hasSnapTamper && !hasStTamper) return {};
  if (payload?.fullyIdle === false) return evaluateNonIdleStop(payload, state, ws, fp, sp);
  const unvDeliv =
    ((state.deliveredToDesktopAt || 0) > 0 || (state.lastLiveInstallAt || 0) > 0) &&
    (() => {
      const plats = new Set();
      if ((state.deliveredToDesktopAt || 0) > 0) plats.add(U.resolveDesktopPlatform(state.deliveredTargets));
      if ((state.lastLiveInstallAt || 0) > 0) {
        const lp = (state.lastLiveInstallPlatforms || []).filter(Boolean);
        if (lp.length) lp.forEach((p) => plats.add(p));
        else if (!plats.size) plats.add('desktop');
      }
      return [...plats].some((p) => !checkProof(p).ok);
    })();
  const bp =
    hasSnapTamper || hasStTamper || cbStatus.corrupt
      ? { allowed: false }
      : BC.evaluateStructuredBlockerPassThrough({
          workspaceDir: ws,
          state,
          lastAssistantMessage: getLastMsg(payload),
          hasUnverifiedDesktopOrInstall: unvDeliv,
        });
  if (bp.allowed) {
    state.lastBlockerReportAt = Date.now();
    save();
    CL.appendCollabLog(ws, {
      from: 'studio-delivery-gate',
      to: 'pstack-mode',
      badge: '🚧 合法阻塞直通',
      title: `阻塞 (${bp.category})`,
      message: bp.summary,
      conclusion: 'BLOCKER_ESCALATED',
    });
    return {};
  }
  const latestMut = state.codeMutatedAt || 0;
  const reqFresh = BC.getRequiredFreshSince(state);
  const inv = state.invalidatedAt || 0;
  const blockers = [];
  const cInfo = profile ? findLatestTaskContract(ws) : null;
  const hook = join(U.GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs');
  const rvCmd = (args, tail = '<cmd>') => `\`node "${hook}" --run-verified ${args} --project "${ws}" -- ${tail}\``;
  syncSubagentsFromTranscript(state, payload, fp);
  if (U.tryReconcileCb(ws, state, fp, profile, opts.host || 'antigravity', cInfo?.contract || null)) {
    cbStatus = getCb();
    save();
  }
  const td = BC.resolveDeliveryTrack({ root: ws, profile, state, fp, contract: cInfo?.contract || null });
  const reqPlats = td.targetPlatforms;
  const realPlats = getRealPlats();
  const safeMtimeMs = (p) => {
    try {
      return p && existsSync(p) ? statSync(p).mtimeMs : 0;
    } catch {
      return 0;
    }
  };
  if (cInfo) {
    const lp = join(cInfo.auditDir, `verify-latest-${cInfo.contract.taskId}.json`);
    const ld = existsSync(lp) ? FS.safeReadJson(lp, null) : null;
    if (FS.isPlainObject(ld) && ld.ok === false && (state.runtimeVerifyPassedAt || 0) <= safeMtimeMs(lp))
      blockers.push(`【红灯合同】${cInfo.contract.taskId}(${ld.code || 'FAILED'})`);
  }
  let passMap = {};
  const platProofs = [];
  if (requiresRuntimeVerify(ws, profile, state, reqPlats)) {
    const baseF = Math.max(latestMut, inv);
    passMap = RC.collectLatestPassAtByPlatform(ws, baseF, fp, inv);
    for (const plat of reqPlats.length ? reqPlats : ['runtime']) {
      const dp = checkProof(plat);
      platProofs.push(dp);
      if (dp.ok) {
        const at = Number(dp.doc?.verifiedAtMs || safeMtimeMs(dp.path));
        const nk = RC.normalizeEvidencePlatformToken(plat) || 'runtime';
        if (at > 0) passMap[nk] = Math.max(passMap[nk] || 0, at);
      } else blockers.push(`【底线 1】缺${plat}回执(${dp.reason})，跑 ${rvCmd(`--platform ${plat}`)}`);
    }
    const evF = RC.checkRecentEvidenceFailure(ws, Math.max(0, baseF - 5000), {
      coveredPlatforms: reqPlats,
      latestPassAtByPlatform: passMap,
    });
    if (state.lastRuntimeVerifyFailed || evF)
      blockers.unshift(`【底线 1】真机失败(${evF || state.lastRuntimeVerifyFailure || 'EXIT_NON_ZERO'})`);
  } else {
    const pp = cInfo ? join(cInfo.auditDir, `verify-pass-${cInfo.contract.taskId}.json`) : null;
    const pd = pp && existsSync(pp) ? FS.safeReadJson(pp, null) : null;
    const freshPass = Boolean(
      pd?.ok === true &&
      FS.verifyReceiptSignature(pd, ws) &&
      !pd.invalidatedByLaterFailure &&
      safeMtimeMs(pp) >= latestMut - 1500,
    );
    if (state.lastTestFailed) blockers.push(`【保底】测试失败(${state.lastTestFailureReason || 'EXIT_NON_ZERO'})`);
    else if ((latestMut > 0 || hasDrift) && (state.anyTestPassedAt || 0) < latestMut && !freshPass)
      blockers.push('【保底】改后未测');
  }
  const robot = RR.resolveProjectRobotReadiness(ws, profile, reqPlats, realPlats);
  const hasBld =
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
    (state.lastFormalReleaseAt || 0) > 0 ||
    (state.deliveredToDesktopAt || 0) > 0 ||
    (state.lastLiveInstallAt || 0) > 0;
  const robotProofs = [];
  if (
    (hasBld || realPlats.length || robot.invalidEntries.length || robot.validEntries.length) &&
    robot.status === 'MISSING_ROBOT'
  )
    blockers.push(`【底线 1 · MISSING_FULL_ACCEPT_ROBOT】${robot.reason}`);
  else if (robot.status === 'READY')
    for (const tgt of robot.targets) {
      const fp2 = checkProof(tgt.key, tgt.platform);
      robotProofs.push(fp2);
      if (!fp2.ok)
        blockers.push(
          `【底线 1 · 全功能测试机器人】${rvCmd(`--scope full-accept${tgt.platform ? ` --platform ${tgt.platform}` : ''}`, tgt.suites[0])} (${fp2.reason})`,
        );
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
          tgts.every((t) => BC.isPostTripAuditedReceipt(checkProof(t.key, t.platform), cbStatus.trippedAtMs))
        )
      )
        blockers.push('【底线 1 · 熔断防洗白锁】重跑 --run-verified --scope full-accept (schema:5)');
    }
  }
  const sep = evaluateSeparationOfPowers(ws, state, fp, profile, {
    host: opts.host || 'antigravity',
    trackDecision: td,
  });
  blockers.push(...sep.blockers);
  const allProofs = [...platProofs, ...robotProofs];
  const vi = BC.checkVisualInspectionSatisfied({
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
  const deskWl = AS.verifyDesktopDeliveryWhitelist(
    state,
    allProofs.filter((p) => p?.ok && p.doc),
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
    AS.refreshDesktopBaseline(state);
    try {
      AS.recordTrustedProtectedSnapshot(ws);
    } catch {}
    const now = Date.now();
    BC.resetCycleWorkFields(state, {
      deliveredToDesktopAt: 0,
      deliveredByConvId: null,
      deliveredTargets: [],
      sessionDesktopWrites: {},
      pendingDesktopPreSnapshot: null,
      lastLiveInstallAt: 0,
      lastLiveInstallPlatforms: [],
      invalidatedByConvId: null,
      activeVerifyTaskIds: {},
      pendingSubagentCalls: [],
      snapshotTamperDetected: null,
      stateTamperDetected: null,
      snapshotTamperClearedAt: now,
      lastGreenClearedAt: now,
      bgSuspend: { count: 0, firstAt: 0, lastAt: 0, lastToolAt: 0 },
      circuitBreaker: BC.createEmptyCircuitBreaker(state.circuitBreaker?.totalTrips || 0),
    });
    for (const r of CL.CANONICAL_SUBAGENT_ROLES) {
      state.subagents[r] = U.mkSubEntry(state.subagents[r]?.count || 0);
      delete state.dispatchedRoles[r];
    }
    RC.clearCircuitBreaker(ws);
    save();
    try {
      AS.runAuditGarbageCollection({ workspaceDir: ws, maxTotalBytes: 524288 });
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
    deskWl.ok &&
    FS.safeReadJson(cpPath, null)?.blockedByHuman === true &&
    safeMtimeMs(cpPath) >= reqFresh - 1500
  ) {
    if (Number(state.desktopBaselineSchema || 0) !== prevDeskS) save();
    return {};
  }
  const affPlats = computeRequiredPlatforms(ws, profile, state, fp, cInfo?.contract || null);
  const cbPlats = U.addUniq(reqPlats, [...affPlats, ...(!reqPlats.length && !affPlats.length ? realPlats : [])]).filter(
    (p) => FP.PLATFORMS.includes(p),
  );
  const cbRob = RR.resolveProjectRobotReadiness(ws, profile, cbPlats, realPlats);
  const cbFail = [];
  const cbPass = [];
  const cbPend = [];
  for (const plat of cbPlats) {
    const rp = checkProof(plat);
    const tps = cbRob.targets
      .filter((t) => t.platform === plat || t.platform === null)
      .map((t) => checkProof(t.key, t.platform));
    const ev = RC.checkRecentEvidenceFailure(ws, Math.max(0, reqFresh - 5000), {
      coveredPlatforms: [plat],
      latestPassAtByPlatform: passMap,
    });
    const missR =
      cbRob.status === 'MISSING_ROBOT' &&
      (cbRob.missingPlatforms.includes(plat) || cbRob.missingPlatforms.includes('all'));
    const expF =
      (!rp.ok && FAIL_RE.test(String(rp.reason || ''))) ||
      tps.some((t) => !t.ok && FAIL_RE.test(String(t.reason || '')));
    const okP = (p) => (cbStatus.tripped ? BC.isPostTripAuditedReceipt(p, cbStatus.trippedAtMs) : p.ok === true);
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
      missingRoles: U.addUniq(sep.missingRoles, sep.staleRoles || []),
    },
  );
}

export const CLI_BOOL_FLAGS = new Set(
  FS.sp(
    'amend read-only writable partial-debug allow-partial-debug bootstrap update-map scan-fake-green audit-qa-reports clean-replay auto-entrypoint-probe pure-lf can-write can-exec help require-robot require-full-accept-robot allow-headless-ci dry-run include-rework sync-plugin-upgrade',
  ),
);
export const CLI_QA_NUM_FLAGS = FS.sp(
  'max-unresolved-ratio min-progress-ratio max-consecutive-stalls tail-dead-window min-items-baseline max-left-blank-ratio min-filled-ratio min-passing-screenshots min-screenshot-width min-screenshot-height',
);
export const CLI_KNOWN_FLAGS = new Set([
  ...CLI_BOOL_FLAGS,
  ...CLI_QA_NUM_FLAGS,
  ...FS.sp(
    'project project-dir contract task-id request platforms positive negative event-id defer req-ids reason phase coord-dir resource owner ttl-ms now token generation next-owner cmd arg failure-key premise-note premise-evidence verified unverified pending-effects next additional-request defect-id symptom root-cause regression-test first-failure fix-pass verify-cmd verify-arg case supersede-id supersede-reason app-name entry subcommand script report profile platform kind detail decision qa-report bindings bundle-dir manifest min-files category summary evidence option threshold-ms timeout-ms limit format confirm-owner target-cmd target-arg retention-days keep-recent-tasks max-log-bytes max-total-bytes',
  ),
]);

export const cliBool = (v, d = false) => {
  if (v == null) return d;
  if (typeof v === 'boolean') return v;
  const t = String(v).trim().toLowerCase();
  if (/^(?:true|1|yes|on)$/.test(t)) return true;
  if (/^(?:false|0|no|off)$/.test(t)) return false;
  throw new Error(`INVALID_BOOLEAN_FLAG:${v}`);
};
export const cliNum = (f, k) => {
  if (f[k] === undefined) return undefined;
  const x = Number(f[k]);
  if (!Number.isFinite(x)) throw new Error(`INVALID_NUMERIC_FLAG:${k}=${f[k]}`);
  return x;
};
export const cliStr = (f, k, d = '') => (typeof f[k] === 'string' ? f[k] : d);
export const cliCsv = (f, k) =>
  typeof f[k] === 'string'
    ? f[k]
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean)
    : [];
const CLI_USAGE = {
  'audit-qa-report':
    'audit-qa-report [--project <dir>] [--report <path>] [--platform <p>] [--max-unresolved-ratio <n>]',
  'report-blocker': 'report-blocker --project <dir> --category <c> --summary <s> --evidence <e> --option <o>',
  'recover-state':
    'recover-state --project <dir> --confirm-owner <r> (--cmd <cmd> [--arg <a>] [--timeout-ms <ms>] [--platform <p>] | --sync-plugin-upgrade)',
};

export const cliHelp = (cmds, t = '') =>
  [
    'Studio Deterministic Governance Engine CLI (studio-engine.mjs)',
    '6 条最常用一行命令速查: intake | intake --amend | freeze-and-verify | verify-delivery | checkpoint | resume (--project <dir> --contract <path>)',
    ...(t ? [`Command [${t}]: node studio-engine.mjs ${CLI_USAGE[t] || `${t} --project <dir> [options]`}`] : []),
    `Available Commands (${cmds.length}): ${cmds.join(', ')}`,
  ].join('\n');

export const inferProj = (p) => {
  if (typeof p !== 'string' || !p.trim()) return '';
  const par = dirname(resolve(p.trim()));
  return /^contract-.+\.json$/i.test(basename(p.trim())) && basename(par) === '.audit' ? dirname(par) : '';
};

export function resolveCliTaskId(proj, f) {
  const expId = cliStr(f, 'task-id').trim();
  if (!f.contract) return expId;
  if (typeof f.contract !== 'string' || !f.contract.trim()) throw new Error('CLI_INVALID_CONTRACT_FILE');
  const raw = f.contract.trim();
  const abs = resolve(isAbsolute(raw) ? raw : proj && existsSync(resolve(proj, raw)) ? resolve(proj, raw) : raw);
  const cId = String(FS.safeReadJson(abs, null)?.taskId || '').trim();
  if (!cId) throw new Error(`CLI_INVALID_CONTRACT_FILE:${raw}`);
  if (proj && String(proj).trim()) {
    const pRoot = resolve(proj);
    const sep = process.platform === 'win32' ? '\\' : '/';
    const cDir = FS.normRealKey(dirname(abs));
    const allowed = [
      resolve(pRoot, '.audit'),
      resolveStudioAuditDir(pRoot, true),
      resolveStudioAuditDir(pRoot, false),
    ].map(FS.normRealKey);
    if (!allowed.some((ad) => cDir === ad || cDir.startsWith(`${ad}${sep}`)))
      throw new Error(`CLI_CONTRACT_PROJECT_SCOPE_MISMATCH:${abs}`);
  }
  if (expId && expId !== cId) throw new Error(`CLI_TASK_ID_CONTRACT_MISMATCH:${expId}!=${cId}`);
  return cId;
}

export { SUBAGENT_CAPABLE_HOSTS } from '../core/blocker-circuit.mjs';
