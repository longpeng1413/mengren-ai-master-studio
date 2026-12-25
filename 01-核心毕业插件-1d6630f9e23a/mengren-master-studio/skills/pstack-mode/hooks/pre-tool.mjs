import { existsSync, readdirSync, statSync } from 'node:fs';
import { basename, isAbsolute, join, resolve } from 'node:path';
import { PROTECTED_GATE_FILE_RE, isPlainObject, loadProjectProfile, normRelPosix, normalizePathKey, safeReadJson } from '../core/fs-safety.mjs';
import {
  NON_BUILD_GIT_SUBCMDS, detectShellProtectedWriteTamper, extractSegmentHead, isReadOnlyQueryCommand,
  isSafeReadOnlySegment, stripQuotedText, tokenizeShellWords, unwrapSubshellCommands,
} from '../core/shell-parse.mjs';
import { captureLayeredGitFingerprint, classifyFileLayer } from '../core/fingerprint.mjs';
import { detectPlatformsFromPath, detectProjectRealPlatforms } from '../core/surface.mjs';
import {
  SCRIPTS_ROBOT_FILE_RE, classifyBuildOrReleaseCommand, collectRobotConfigEntries, commandMatchesFullAcceptSuite,
  detectPlatformFromText, discoverFullAcceptSuitesByPlatform, isCircuitBreakerBlockedGitOrGh,
  isDesktopDeliveryCommand, isLiveInstallOrDeployCommand, resolveProjectRobotReadiness,
} from '../core/robot-registry.mjs';
import { checkRecentEvidenceFailure, inspectValidRuntimeProofOnDisk, normalizeEvidencePlatformToken, readCircuitBreakerStatus } from '../core/receipt.mjs';
import {
  checkEarlyStopBeforeRun, evaluateCircuitBreakerServerBypass, getRequiredFreshSince, loadGateState,
  reconcileCrossSessionState, resolveDeliveryTrack, saveGateState,
} from '../core/blocker-circuit.mjs';
import { appendDecisionTsv } from '../core/collab-ledger.mjs';
import {
  GEMINI_CONFIG_DIR, SUBAGENT_TOOL_NAMES, WRITE_TOOL_NAMES, extractEditedPaths, extractSubagentRoleFromArgs,
  getCommandList, getConversationId, getToolArgs, getToolName, isCodeProject, logGateEvent,
  matchesProjectVerifyCommand, prunePendingSubagents, resolveWorkspaceDir, resolveWorkspaceStatePath,
} from './post-tool.mjs';

const SHARED_FRONTEND_RE = /^(?:app\/src|src|frontend|client|ui|components|pages|views|web\/src)\//i;
const GLOBAL_HOOK_CONFIG_RE = /(?:^|[\\/])(?:\.gemini[\\/]config[\\/](?:hooks\.json|tools[\\/]studio-[^\\/]+\.mjs)|\.claude[\\/](?:settings\.json|tools[\\/]studio-[^\\/]+\.mjs)|\.cursor[\\/](?:hooks\.json|tools[\\/]studio-[^\\/]+\.mjs))$/i;
const DANGER_RULES = [
  { kind: 'git', re: /\bgit(?:\s+(?:-[A-Za-z]\s+(?:"[^"]*"|'[^']*'|\S+)|--[A-Za-z0-9-]+(?:=\S+)?))*\s+(?:push\b[^\r\n]*--force\b|reset\s+--hard\b)/i, reason: '大师工坊物理护栏：禁止未经老板明确授权执行破坏性 git push --force 或 git reset --hard' },
  { kind: 'rm', re: /\brm\s+-rf\s+(?:\/(?:\s|$)|"\$[A-Za-z_]\w*"(?:\s|\/\*|$))/i, reason: '大师工坊物理护栏：禁止根目录或无前缀锁定的裸变量递归 rm -rf，请使用受限清理器' },
];
const isTauriProject = (r) => Boolean(r && (existsSync(join(r, 'src-tauri', 'tauri.conf.json')) || existsSync(join(r, 'app', 'src-tauri', 'tauri.conf.json')) || existsSync(join(r, 'tauri.conf.json'))));

function isGitPushDryRun(cmd) {
  const segs = unwrapSubshellCommands(cmd);
  if (segs.length === 0) return false;
  let sawDryRunPush = false;
  for (const seg of segs) {
    const head = extractSegmentHead(seg);
    if (!head.firstWord || isSafeReadOnlySegment(head, seg)) continue;
    if (head.firstWord !== 'git') return false;
    const toks = tokenizeShellWords(head.argsRest);
    let idx = 0;
    while (idx < toks.length && toks[idx].startsWith('-')) {
      if (/^(?:-C|-c|--git-dir|--work-tree|--namespace)$/.test(toks[idx])) idx++;
      idx++;
    }
    const sub = (toks[idx] || '').toLowerCase();
    if (NON_BUILD_GIT_SUBCMDS.has(sub)) continue;
    if (sub === 'push' && toks.slice(idx + 1).some((t) => t === '--dry-run' || t === '-n')) {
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
  try { files = readdirSync(auditDir).filter((f) => /^contract-.+\.json$/i.test(f)).map((f) => { const full = join(auditDir, f); return { full, mtimeMs: statSync(full).mtimeMs }; }).sort((a, b) => b.mtimeMs - a.mtimeMs); }
  catch { return null; }
  for (const it of files) {
    const doc = safeReadJson(it.full, null);
    if (isPlainObject(doc) && typeof doc.taskId === 'string' && doc.taskId.trim()) return { auditDir, contractPath: it.full, mtimeMs: it.mtimeMs, contract: doc };
  }
  return null;
}

export function computeRequiredPlatforms(root, profile, state, fp, contract = null) {
  const realPlats = detectProjectRealPlatforms(root, profile);
  const req = new Set();
  for (const p of state?.builtPlatforms || []) if (realPlats.length > 0 ? realPlats.includes(p) : (state?.deliveredToDesktopAt || 0) > 0 && p === 'desktop') req.add(p);
  if ((state?.deliveredToDesktopAt || 0) > 0) {
    const tp = detectPlatformFromText((state.deliveredTargets || []).join(' '));
    req.add(tp.includes('android') && !tp.includes('desktop') ? 'android' : 'desktop');
  }
  const clientPlats = realPlats.filter((p) => p === 'desktop' || p === 'android' || p === 'web');
  for (const f of [...new Set([...(state?.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])].map(normRelPosix)) {
    if (classifyFileLayer(f, profile).layer !== 'product_code') continue;
    const plats = detectPlatformsFromPath(f);
    for (const p of plats) if (realPlats.includes(p)) req.add(p);
    if (SHARED_FRONTEND_RE.test(f) && plats.length === 0 && clientPlats.length >= 2) for (const cp of clientPlats) req.add(cp);
  }
  for (const rawP of [...(Array.isArray(contract?.affectedPlatforms) ? contract.affectedPlatforms : []), ...(Array.isArray(contract?.platforms) ? contract.platforms : [])]) {
    for (const p of detectPlatformFromText(rawP)) if (realPlats.includes(p)) req.add(p);
  }
  return [...req];
}

export function resolveFormalReleaseTargetPlatforms(buildCls, workspaceDir, profile, state, fp, realPlatforms = null) {
  if (buildCls?.scopedSinglePlatform) return [buildCls.scopedSinglePlatform];
  const actual = Array.isArray(realPlatforms) ? realPlatforms : detectProjectRealPlatforms(workspaceDir, profile);
  let plats = (Array.isArray(buildCls?.platforms) ? buildCls.platforms : []).filter((p) => actual.length === 0 || actual.includes(p));
  if (plats.length === 0) plats = computeRequiredPlatforms(workspaceDir, profile, state, fp);
  return plats.length > 0 ? plats : [...actual];
}

export function requiresRuntimeVerify(root, profile, state, requiredPlats = []) {
  if ((state.deliveredToDesktopAt || 0) > 0 || requiredPlats.length > 0) return true;
  if ((state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 && (state.builtPlatforms || []).some((p) => p === 'desktop' || p === 'android')) return true;
  const realPlats = detectProjectRealPlatforms(root, profile);
  if (realPlats.some((p) => p === 'desktop' || p === 'android') && (state.codeMutatedAt || 0) > 0) return true;
  if (collectRobotConfigEntries(profile).length > 0) return true;
  if ((profile?.commands?.fullAccept?.length || 0) > 0 || (profile?.commands?.accept?.length || 0) > 0 ||
    (isPlainObject(profile?.commands?.fullAcceptByPlatform) && Object.values(profile.commands.fullAcceptByPlatform).some((a) => Array.isArray(a) && a.length > 0))) return true;
  const sDir = join(root, 'scripts');
  if (existsSync(sDir)) try { if (readdirSync(sDir).some((f) => SCRIPTS_ROBOT_FILE_RE.test(f))) return true; } catch {}
  return Boolean(profile?.verifySkill?.name && realPlats.length > 0 && (profile?.commands?.verify || []).some((c) => /(?:ui|e2e|probe|real|smoke|android|desktop)/i.test(String(c))));
}

export function isZeroDiffVerifiedReleaseEligible(root, state, fp, profile, targetPlatforms = null) {
  const digest = fp?.productCodeDigest || fp?.digest;
  if (!fp?.isGit || !digest) return { eligible: false, reason: 'NO_GIT_TREE_DIGEST' };
  if ((state?.codeMutatedAt || 0) > 0) return { eligible: false, reason: 'CODE_MUTATED' };
  if ([...new Set([...(state?.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])].map(normRelPosix).some((f) => classifyFileLayer(f, profile).layer === 'product_code')) return { eligible: false, reason: 'SUBSTANTIVE_FILES_CHANGED' };
  if (state?.baselineTreeDigest && digest !== state.baselineTreeDigest) return { eligible: false, reason: 'BASELINE_TREE_DRIFT' };
  if ((state?.lastCandidateBuildAt || state?.lastBuildAt || 0) > 0) return { eligible: false, reason: 'CANDIDATE_BUILD_DIRTY' };
  if ((state?.invalidatedAt || 0) > 0) return { eligible: false, reason: 'INVALIDATED_WATERMARK' };
  if (readCircuitBreakerStatus(root, state).tripped) return { eligible: false, reason: 'CIRCUIT_BREAKER_TRIPPED' };
  if (state?.lastTestFailed || state?.lastRuntimeVerifyFailed) return { eligible: false, reason: 'RECENT_VERIFY_FAILED' };
  const realPlats = detectProjectRealPlatforms(root, profile);
  const reqPlats = Array.isArray(targetPlatforms) && targetPlatforms.length > 0 ? targetPlatforms : computeRequiredPlatforms(root, profile, state, fp);
  const r = resolveProjectRobotReadiness(root, profile, reqPlats, realPlats);
  if (r.status !== 'READY' || r.targets.length === 0) return { eligible: false, reason: 'ROBOT_NOT_READY' };
  const passMap = {};
  for (const tgt of r.targets) {
    const proof = inspectValidRuntimeProofOnDisk(root, { platform: tgt.key, sinceMs: 0, fp, currentTreeDigest: digest, invalidatedAt: state?.invalidatedAt || 0, profile });
    const docDig = proof.doc?.layeredDigests?.productCodeDigest || proof.doc?.treeDigest;
    if (!proof.ok || proof.source !== 'signed_receipt' || docDig !== digest) return { eligible: false, reason: proof.reason || `MISSING_MATCHING_RECEIPT:${tgt.key}` };
    const nk = normalizeEvidencePlatformToken(tgt.platform || tgt.key) || 'runtime';
    if (Number(proof.doc?.verifiedAtMs || 0) > 0) passMap[nk] = Math.max(passMap[nk] || 0, Number(proof.doc.verifiedAtMs));
  }
  const evFail = checkRecentEvidenceFailure(root, 0, { coveredPlatforms: reqPlats, latestPassAtByPlatform: passMap });
  if (evFail) return { eligible: false, reason: `RECENT_EVIDENCE_FAILURE:${evFail}` };
  return { eligible: true, treeDigest: digest, targets: r.targets.map((t) => t.key) };
}

function isProtectedWritePath(absOrRel, ws) {
  const norm = String(absOrRel || '').replace(/\\/g, '/');
  if (PROTECTED_GATE_FILE_RE.test(norm)) return { blocked: true, reason: `【大师工坊防篡改拦截】禁止 AI 直接编辑或伪造门禁证据/状态文件 (${basename(norm)})！必须通过正规 \`studio-engine.mjs\` 或 \`studio-delivery-gate-hook.mjs --run-verified\` 真实跑通生成。` };
  if (GLOBAL_HOOK_CONFIG_RE.test(norm)) {
    const isHostCopy = /(?:^|\/)(?:\.claude|\.cursor)\/(?:settings\.json|hooks\.json|tools\/studio-[^/]+\.mjs)$/i.test(norm);
    if (isHostCopy || !(ws && normalizePathKey(absOrRel).startsWith(normalizePathKey(ws) + '/'))) {
      return { blocked: true, reason: `【大师工坊自保护拦截】禁止直接修改全局监管钩子配置或门禁脚本 (${basename(norm)})！请使用正规安装/更新脚本维护，严禁自行关闭监管。` };
    }
  }
  return { blocked: false };
}

function violatesVerifySkillPreservation(args, targetInfo, ws) {
  const okObj = (v) => isPlainObject(v) && Object.values(v).some((x) => typeof x === 'string' && x.trim().length > 0);
  const okDoc = (t) => { try { return okObj(JSON.parse(String(t || '').replace(/^\uFEFF/, ''))?.verifySkill); } catch { return false; } };
  const okRep = (n) => {
    if (typeof n !== 'string' || !n.includes('verifySkill')) return false;
    if (/"?verifySkill"?\s*:\s*(?:null|false|""|''|\{\s*\}|\[\s*\])(?=\s*[,}\r\n]|$)/i.test(n)) return false;
    const m = n.match(/"?verifySkill"?\s*:\s*(\{[^{}]*\})/s);
    if (!m) return true;
    try { return okObj(JSON.parse(m[1])); } catch { return /"[^"]+"\s*:\s*"[^"\s][^"]*"/.test(m[1]); }
  };
  const badPair = (o, n) => typeof o === 'string' && o.includes('verifySkill') && !okRep(typeof n === 'string' ? n : '');
  for (const k of ['Content', 'content', 'CodeContent']) if (typeof args?.[k] === 'string' && !okDoc(args[k])) return true;
  if (badPair(args?.TargetContent, args?.ReplacementContent ?? args?.Replacement) || badPair(args?.Target, args?.Replacement) || badPair(args?.old_string, args?.new_string)) return true;
  for (const c of Array.isArray(args?.ReplacementChunks) ? args.ReplacementChunks : []) if (badPair(c?.TargetContent, c?.ReplacementContent ?? c?.Replacement)) return true;
  for (const e of Array.isArray(args?.edits) ? args.edits : []) {
    if (!isPlainObject(e)) continue;
    if (typeof e.path === 'string' && e.path.trim() && targetInfo) {
      const abs = isAbsolute(e.path.trim()) ? resolve(e.path.trim()) : resolve(ws || process.cwd(), e.path.trim());
      if (normalizePathKey(abs) !== normalizePathKey(targetInfo.abs)) continue;
    }
    if ((typeof e.create === 'string' && !okDoc(e.create)) || badPair(e.old_string, e.new_string) || badPair(e.target, e.replacement)) return true;
    for (const h of Array.isArray(e.hunks) ? e.hunks : []) if (badPair(h?.target, h?.replacement)) return true;
  }
  return false;
}

export function evaluatePreToolGate(payload) {
  const toolName = getToolName(payload);
  const ws = resolveWorkspaceDir(payload);
  const args = getToolArgs(payload);

  if (SUBAGENT_TOOL_NAMES.has(toolName)) {
    const sp = resolveWorkspaceStatePath(ws); const state = loadGateState(sp, ws); const now = Date.now();
    prunePendingSubagents(state, now);
    const cid = getConversationId(payload);
    if (cid && !state.knownSubagentConversationIds.includes(cid)) state.parentConversationId = cid;
    state.pendingSubagentCalls.push({ role: extractSubagentRoleFromArgs(args) || null, startedAt: now });
    state.pendingSubagentCalls = state.pendingSubagentCalls.slice(-30);
    saveGateState(sp, state);
    return { decision: 'allow' };
  }
  if (WRITE_TOOL_NAMES.has(toolName)) {
    for (const t of extractEditedPaths(args, ws)) {
      const chk = isProtectedWritePath(t.abs, ws);
      if (chk.blocked) { logGateEvent({ event: 'pre-tool-deny', rule: 'PROTECTED_FILE_TAMPER', toolName, target: t.rel }); return { decision: 'deny', reason: chk.reason }; }
      if (/(?:^|\/)\.agents\/studio-project\.json$/i.test(t.rel) && violatesVerifySkillPreservation(args, t, ws)) {
        logGateEvent({ event: 'pre-tool-deny', rule: 'STRIP_VERIFY_SKILL', target: t.rel });
        return { decision: 'deny', reason: '【大师工坊防篡改拦截】禁止清空或移除 .agents/studio-project.json 中的 verifySkill 配置！' };
      }
    }
    return { decision: 'allow' };
  }

  const cmds = getCommandList(args);
  if (cmds.length === 0) return { decision: 'allow' };
  const sp = resolveWorkspaceStatePath(ws); const state = loadGateState(sp, ws);
  const profile = loadProjectProfile(ws); const fp = captureLayeredGitFingerprint(ws, profile);
  let dirty = false;
  if (!state.baselineTreeDigest && fp.productCodeDigest) { state.baselineTreeDigest = fp.productCodeDigest; state.baselineCapturedAt = Date.now(); dirty = true; }
  const cbStatus = readCircuitBreakerStatus(ws, state);
  const crossRec = reconcileCrossSessionState({ workspaceDir: ws, state, fp, cbStatus, conversationId: getConversationId(payload) });
  if (crossRec.reconciled || crossRec.anchorUpdated) dirty = true;

  const suiteInfo = discoverFullAcceptSuitesByPlatform(ws, profile);
  const realPlats = detectProjectRealPlatforms(ws, profile);
  const cbTripped = cbStatus.tripped;
  const reqFresh = getRequiredFreshSince(state);
  const tauri = isTauriProject(ws);
  const deny = (reason, meta = null) => { if (dirty) saveGateState(sp, state); if (meta) logGateEvent({ event: 'pre-tool-deny', workspaceDir: ws, ...meta }); return { decision: 'deny', reason }; };
  const checkProof = (key, platHint = null) => inspectValidRuntimeProofOnDisk(ws, {
    platform: key, sinceMs: getRequiredFreshSince(state, platHint || key), fp, currentTreeDigest: fp.productCodeDigest, invalidatedAt: state.invalidatedAt || 0, profile,
  });

  for (const cmd of cmds) {
    for (const seg of unwrapSubshellCommands(cmd)) {
      const head = extractSegmentHead(seg);
      const uSeg = head.firstWord ? `${head.firstWord} ${stripQuotedText(head.argsRest)}`.trim() : stripQuotedText(seg);
      const safeGit = head.firstWord === 'git' && (() => { const s = stripQuotedText(head.argsRest).trim().split(/\s+/).find((t) => t && !t.startsWith('-')); return !s || NON_BUILD_GIT_SUBCMDS.has(s.toLowerCase()); })();
      if (isSafeReadOnlySegment(head, seg) || safeGit) continue;
      for (const r of DANGER_RULES) if ((r.kind === 'rm' ? (head.firstWord === 'rm' || head.firstWord === 'sudo') && r.re.test(seg) : r.re.test(uSeg))) return deny(r.reason);
      if (tauri && /\bcargo\s+(?:build|b|rustc)\b/i.test(uSeg) && /(?:--release\b|-r\b|--profile(?:=|\s+)release\b)/i.test(uSeg) && !/\btauri\s+build\b/i.test(uSeg) && !/--features(?:=|\s+)["']?[^\r\n"']*custom-protocol/i.test(seg) && !/\bcargo\s+test\b/i.test(uSeg)) {
        return deny('【大师工坊物理防呆拦截】检测到当前为 Tauri 桌面项目，禁止使用裸 `cargo build --release`！裸编译会漏掉 `custom-protocol` 嵌入式前端资源，请改用 `npx tauri build --no-bundle` 或项目正式构建脚本。', { rule: 'TAURI_BARE_CARGO_RELEASE' });
      }
    }

    const tamper = detectShellProtectedWriteTamper(cmd);
    if (tamper.tampered) {
      if (tamper.rule === 'SHELL_TAMPER_GATE_EVIDENCE') return deny('【大师工坊防篡改拦截】禁止通过 Shell 直接写入、伪造或删除门禁验证证据/熔断状态文件！请正规运行 `studio-engine.mjs` 或 `studio-delivery-gate-hook.mjs --run-verified`。', tamper);
      if (tamper.rule === 'SHELL_TAMPER_GLOBAL_HOOKS') return deny('【大师工坊自保护拦截】禁止通过 Shell 篡改或禁用全局监管钩子配置！请仅使用官方安装/升级脚本。', tamper);
      return deny('【大师工坊防篡改拦截】禁止删除 .agents/studio-project.json 逃避项目研发治理门禁！', tamper);
    }

    if (!isReadOnlyQueryCommand(cmd)) {
      const es = checkEarlyStopBeforeRun(state, cmd, fp, { profile, workspaceDir: ws });
      if (es.clearedStale) dirty = true;
      if (es.blocked) return deny(es.reason, { rule: 'EARLY_STOP_CONSECUTIVE_FAILURE', sig: es.sig, count: es.count });
    }

    if (cbTripped) {
      const cbGit = isCircuitBreakerBlockedGitOrGh(cmd);
      if (cbGit.blocked) return deny(`【大师工坊物理拦截 · 熔断红灯未解除】存在未闭环熔断（.audit/gate-circuit-breaker.json），严禁执行 ${cbGit.label}！请先重跑全功能检测机器人并通过全绿 Stop 终审解除熔断。`, { rule: cbGit.rule });
    }

    const buildCls = classifyBuildOrReleaseCommand(cmd, profile, ws);
    if (buildCls.kind === 'preprod_deploy') {
      if (cbStatus.corrupt) {
        return deny(`【大师工坊物理拦截 · 熔断文件损坏】.audit/gate-circuit-breaker.json 损坏或签名失效 (${cbStatus.corruptReason || 'CORRUPT'})，禁止执行任何部署操作！`, { rule: 'CIRCUIT_BREAKER_CORRUPT' });
      }
      appendDecisionTsv(ws, {
        agent: 'studio-delivery-gate',
        task: 'pre-tool:preprod-deploy',
        decision: `放行预发/热备部署 (${(buildCls.platforms || []).join(',') || 'server'})`,
        verificationCmd: cmd,
        result: 'ALLOW_PREPROD_DEPLOY',
      });
    }
    if (buildCls.kind === 'formal_release') {
      if (cbTripped) {
        const bp = evaluateCircuitBreakerServerBypass({ workspaceDir: ws, cmd, buildCls, profile, state, fp, cbStatus, realPlatforms: realPlats, requiredFreshSince: reqFresh });
        if (!bp.allowed) {
          if (bp.code === 'MISSING_FULL_ACCEPT_ROBOT') return deny(`【大师工坊物理拦截 · MISSING_FULL_ACCEPT_ROBOT】${bp.reason}！严禁在缺少有效全功能检测机器人的情况下执行正式构建/发版。`, { rule: bp.code });
          return deny(`【大师工坊物理拦截 · 熔断红灯未解除】上轮门禁触发熔断，严禁执行正式发版！（${bp.reason}）请先逐项补齐验收并通过全绿 Stop 终审。`, { rule: 'CIRCUIT_BREAKER_BLOCKS_FORMAL_RELEASE', code: bp.code });
        }
        appendDecisionTsv(ws, { agent: 'studio-delivery-gate', task: 'pre-tool:cb-server-layered-unblock', decision: `熔断期纯 server 单端分层放行 (${bp.targetKey})`, verificationCmd: cmd, result: 'ALLOW_LAYERED_SERVER' });
      } else if (isCodeProject(ws)) {
        const relPlats = resolveFormalReleaseTargetPlatforms(buildCls, ws, profile, state, fp, realPlats);
        const r = resolveProjectRobotReadiness(ws, profile, relPlats, realPlats);
        if (r.status === 'MISSING_ROBOT') return deny(`【大师工坊物理拦截 · MISSING_FULL_ACCEPT_ROBOT】${r.reason}！严禁在缺少有效全功能检测机器人的情况下执行正式构建/发版。请先建设全自动检测机器人并登记至 .agents/studio-project.json 后再跑通验收！`, { rule: 'MISSING_FULL_ACCEPT_ROBOT' });
        for (const tgt of r.targets) {
          const p = checkProof(tgt.key, tgt.platform);
          if (!p.ok) {
            const pa = tgt.platform ? ` --platform ${tgt.platform}` : '';
            const hint = buildCls.strictNoOverride ? `此为硬正式发版命令（\`STUDIO_TEST_BUILD=1\` 不可绕过），必须先经 \`--run-verified --scope full-accept${pa}\` 跑通全功能验收机器人 100% 全绿后再发版。` : `双路出口：① 测试/候选包请加 \`--test\`/\`--debug\` 或前置 \`STUDIO_TEST_BUILD=1\`；② 正式发版须先经 \`--run-verified --scope full-accept${pa}\` 跑通 100% 全绿！`;
            return deny(`【大师工坊物理拦截 · 未过全功能验收机器人禁止发布正式版】必须先由 AI 完整跑通本项目全功能验收机器人（${tgt.suites.join(' / ')}）并达到 100% 全绿（当前状态: ${p.reason}）！${hint}`, { rule: 'FORMAL_RELEASE_BEFORE_FULL_ACCEPT_ROBOT' });
          }
        }
      }
    }
    if (buildCls.gitPushOrRelease?.blocked && !cbTripped && isCodeProject(ws) && !isReadOnlyQueryCommand(cmd) && !isGitPushDryRun(cmd)) {
      if ((state.codeMutatedAt || 0) > 0 || (fp.codeChangedFiles || []).length > 0) {
        const trackDec = resolveDeliveryTrack({ root: ws, profile, state, fp, triggerCmd: cmd });
        const pushPlats = trackDec.targetPlatforms;
        const r = resolveProjectRobotReadiness(ws, profile, pushPlats, realPlats);
        if (r.status === 'MISSING_ROBOT') {
          return deny(`【大师工坊物理拦截 · MISSING_FULL_ACCEPT_ROBOT】${r.reason}！存在未验收的产品代码变更，严禁在缺少有效全功能检测机器人的情况下推送代码或打正式标签。请先建设并登记全自动验收机器人！`, { rule: 'MISSING_FULL_ACCEPT_ROBOT' });
        }
        const missing = [];
        for (const tgt of r.targets) {
          const p = checkProof(tgt.key, tgt.platform);
          const schemaOk = p.ok && p.source === 'signed_receipt' && Number(p.doc?.schema || 0) >= 5;
          if (!schemaOk) {
            const pa = tgt.platform ? ` --platform ${tgt.platform}` : '';
            const why = p.ok ? `RECEIPT_LEGACY_SCHEMA(${p.doc?.schema || 'unknown'})` : p.reason;
            missing.push(`${tgt.platform || tgt.key} (${why}) → \`--run-verified --scope full-accept${pa} --project "${ws}" -- ${tgt.suites[0]}\``);
          }
        }
        if (missing.length > 0) {
          return deny(`【大师工坊物理拦截 · Release 档全端验收未齐禁止 git push】存在未闭环的产品代码改动（受影响端: ${(pushPlats.length > 0 ? pushPlats : ['all']).join(', ')}），缺失或过期 schema:5 回执：${missing.join('；')}！请先跑通全部受影响端全功能验收机器人后再推送。`, { rule: 'GIT_PUSH_BEFORE_FULL_ACCEPT_ROBOT', missingPlatforms: missing });
        }
      }
    }

    if (isDesktopDeliveryCommand(cmd)) {
      if (cbTripped) return deny('【大师工坊物理拦截 · 熔断红灯未解除】存在未闭环熔断（.audit/gate-circuit-breaker.json），严禁向桌面复制交付测试版！', { rule: 'CIRCUIT_BREAKER_BLOCKS_DESKTOP_COPY' });
      const hasDrift = Boolean(fp.productCodeDigest && state.baselineTreeDigest && fp.productCodeDigest !== state.baselineTreeDigest);
      const cp = detectPlatformFromText(cmd);
      const targetPlat = cp.includes('android') && !cp.includes('desktop') ? 'android' : 'desktop';
      if (isCodeProject(ws)) {
        const r = resolveProjectRobotReadiness(ws, profile, [targetPlat], realPlats);
        if (r.status === 'MISSING_ROBOT') return deny(`【大师工坊物理拦截 · MISSING_FULL_ACCEPT_ROBOT】${r.reason}！严禁在缺少全功能检测机器人的情况下向桌面投放可执行产物。`, { rule: 'MISSING_FULL_ACCEPT_ROBOT' });
      }
      if (state.lastRuntimeVerifyFailed) return deny(`【大师工坊物理拦截】上一次真机/运行态验证已失败（${state.lastRuntimeVerifyFailure || '命令报错'}），严禁把可执行产物复制到桌面交付！`, { rule: 'DESKTOP_COPY_AFTER_VERIFY_FAIL' });
      if (getRequiredFreshSince(state, targetPlat) > 0 || hasDrift || requiresRuntimeVerify(ws, profile, state, [targetPlat])) {
        const dp = checkProof(targetPlat);
        if (!dp.ok) return deny(`【大师工坊物理拦截】禁止将未经本轮最终构建后真机验证的 ${targetPlat} 产物复制到桌面（原因: ${dp.reason}）！请先用 \`node "${join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs')}" --run-verified --platform ${targetPlat} --project "${ws}" --artifact "<产物路径>" -- <真机探针命令>\` 实测通过后再投放桌面。`, { rule: 'DESKTOP_COPY_BEFORE_RUNTIME_VERIFY' });
        for (const tgt of resolveProjectRobotReadiness(ws, profile, [targetPlat], realPlats).targets) {
          if (!checkProof(tgt.key, tgt.platform).ok) return deny(`【大师工坊物理拦截 · 严禁跳过全功能测试机器人】本项目已内置全功能自动验收套件（${tgt.suites.join(' / ')}），请先通过 \`--run-verified --scope full-accept\` 跑通 100% 全绿后再投放桌面！`, { rule: 'DESKTOP_COPY_BEFORE_FULL_ACCEPT_ROBOT' });
        }
      }
    }

    const live = isLiveInstallOrDeployCommand(cmd, ws);
    if (live.hit) {
      if (cbTripped) return deny(`【大师工坊物理拦截 · 熔断红灯未解除】存在未闭环熔断（.audit/gate-circuit-breaker.json），严禁执行本机/真机装机部署 (${live.kind})！`, { rule: 'CIRCUIT_BREAKER_BLOCKS_LIVE_INSTALL' });
      const targetPlats = live.platforms.length > 0 ? live.platforms : ['desktop'];
      if (isCodeProject(ws)) {
        const r = resolveProjectRobotReadiness(ws, profile, targetPlats, realPlats);
        if (r.status === 'MISSING_ROBOT') return deny(`【大师工坊物理拦截 · MISSING_FULL_ACCEPT_ROBOT】${r.reason}！严禁在缺少全功能检测机器人的情况下执行安装部署 (${live.kind})。`, { rule: 'MISSING_FULL_ACCEPT_ROBOT' });
        if (state.lastRuntimeVerifyFailed) return deny(`【大师工坊物理拦截】上一次真机/运行态验证已失败（${state.lastRuntimeVerifyFailure || '命令报错'}），严禁执行安装部署 (${live.kind})！`, { rule: 'LIVE_INSTALL_AFTER_VERIFY_FAIL' });
        for (const tgt of r.targets) {
          const p = checkProof(tgt.key, tgt.platform);
          if (!p.ok) {
            const pa = tgt.platform ? ` --platform ${tgt.platform}` : '';
            return deny(`【大师工坊物理拦截 · 未过全功能验收机器人禁止装机部署】执行 ${live.kind} (${live.detail || ''}) 前必须先通过 \`--run-verified --scope full-accept${pa}\` 跑通本项目全功能验收机器人（${tgt.suites.join(' / ')}）并取得 100% 全绿（当前状态: ${p.reason}）！`, { rule: 'LIVE_INSTALL_BEFORE_FULL_ACCEPT_ROBOT' });
          }
        }
      }
    }

    if (matchesProjectVerifyCommand(cmd, profile, ws) || commandMatchesFullAcceptSuite(cmd, suiteInfo.all, null, ws) || /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd)) {
      state.activeVerifyRun = { startedAt: Date.now(), cmd: cmd.slice(0, 200) };
      dirty = true;
    }
  }
  if (dirty) saveGateState(sp, state);
  return { decision: 'allow' };
}
