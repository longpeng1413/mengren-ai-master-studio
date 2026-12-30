import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { evaluateDangerCommand } from '../core/danger-guard.mjs';
import { toList } from '../core/script-lint.mjs';
import { detectRemoteTrustProfile, evaluateVerifiedRemoteCiEnforcement } from '../core/remote-trust.mjs';
import * as U from './hook-utils.mjs';

const { FS, SP, SF, FP, RR, AS, RC, CL, BC } = U.C;

const CROSS_WS_CMD_HINT_RE =
  /(?:(?:^|[\s;|&])(?:cd|chdir|set-location|sl|pushd|push-location)\b|\s-C(?:\s|\S)|--git-dir|--work-tree|--prefix|--cwd|--manifest-path|\.(?:mjs|cjs|js|ts|py|ps1|sh|bat|cmd)\b)/i;
const DESKTOP_CMD_HINT_RE =
  /(?:Desktop|桌面|SpecialFolder(?:\.|::)Desktop|GetFolderPath\s*\(\s*['"]Desktop['"]|STUDIO_DESKTOP_DIR|release-out|dist-release)/i;
const DESKTOP_BROAD_OP_RE =
  /\b(?:robocopy|xcopy|expand-archive|compress-archive|tar|7z|node|python3?|py|pwsh|powershell|bash|sh|cmd)\b|[*?]/i;
const FAST_READONLY_DISQUALIFY_RE =
  /\b(?:node|python3?|py|pwsh|powershell|cmd|bash|sh|deno|bun|perl|ruby|start-process|saps|iex|invoke-expression|curl|wget|scp|rsync|tar|gh|npm|pnpm|yarn|cargo|gradle|gradlew|adb|tauri|docker|helm|twine|gem|dotnet|rm|remove-item|copy-item|cp|mv|move-item|set-content|out-file|tee)\b/i;
const DOWNGRADED_VISUAL_RE = /^(?:advisory|off|disabled|none|false|skip|optional)$/i;
const ANDROID_PKG_CFG_RE =
  /(?:testPackageWhitelist|isolatedTestPackages|androidTestPackageWhitelist|releasePackageNames|productionPackageNames|preprodDeploy|stagingDeploy|defaultTrack)/;
const SP_JSON = '.agents/studio-project.json';
const SP_JSON_RE = /(?:^|\/)\.agents\/studio-project\.json$/i;
const PAIR_KEYS = [
  ['TargetContent', 'ReplacementContent', 'Replacement'],
  ['Target', 'Replacement'],
  ['target', 'replacement'],
  ['old_string', 'new_string'],
];

function resolveDesktopTargetScope(cmd) {
  const s = String(cmd || '').trim();
  if (!s || DESKTOP_BROAD_OP_RE.test(s) || /(?:Desktop|桌面)[\\/][^"'\s;|&]*[$%{}]/i.test(s))
    return { kind: 'desktop_dir_any' };
  const names = [];
  for (const tok of SP.tokenizeShellWords(s)) {
    const clean = FS.unq(tok);
    if (!clean || clean.startsWith('-') || /[*?]/.test(clean)) continue;
    const base = clean.split(/[\\/]/).pop() || '';
    if (/[$%{}]/.test(base)) return { kind: 'desktop_dir_any' };
    if (AS.DESKTOP_EXEC_EXT_RE.test(base)) names.push(base.toLowerCase());
  }
  return names.length ? { kind: 'exact_files', names: [...new Set(names)] } : { kind: 'desktop_dir_any' };
}

function isGitPushDryRun(cmd) {
  let saw = false;
  for (const seg of SP.unwrapSubshellCommands(cmd)) {
    const h = SP.extractSegmentHead(seg);
    if (!h.firstWord || SP.isSafeReadOnlySegment(h, seg)) continue;
    if (h.firstWord !== 'git') return false;
    const gi = SP.parseGitInvocation(h.argsRest);
    if (gi.expandedShell) return false;
    if (SP.NON_BUILD_GIT_SUBCMDS.has(gi.subcommand)) continue;
    if (gi.subcommand === 'push' && gi.subArgs.some((t) => t === '--dry-run' || t === '-n')) saw = true;
    else return false;
  }
  return saw;
}

export function ensureWorkspaceBaseline(ws, convId = '') {
  if (!ws || !U.isCodeProject(ws)) return null;
  const ctx = U.openGateCtx(ws);
  const fp = ctx.getFp();
  const rec = BC.reconcileCrossSessionState({
    workspaceDir: ws,
    state: ctx.state,
    fp,
    cbStatus: ctx.getCb(),
    conversationId: convId,
    isSessionStart: true,
  });
  if (U.ensureBaselineDigest(ctx.state, fp) || rec.reconciled || rec.anchorUpdated) ctx.save();
  return { statePath: ctx.sp, state: ctx.state, fp };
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
    const doc = FS.safeReadJson(it.full, null);
    if (FS.isPlainObject(doc) && typeof doc.taskId === 'string' && doc.taskId.trim())
      return { auditDir, contractPath: it.full, mtimeMs: it.mtimeMs, contract: doc };
  }
  return null;
}

export function computeRequiredPlatforms(root, profile, state, fp, contract = null) {
  const realPlats = SF.detectProjectRealPlatforms(root, profile);
  const req = new Set();
  for (const p of state?.builtPlatforms || [])
    if (realPlats.length ? realPlats.includes(p) : (state?.deliveredToDesktopAt || 0) > 0 && p === 'desktop')
      req.add(p);
  if ((state?.deliveredToDesktopAt || 0) > 0) req.add(U.resolveDesktopPlatform(state.deliveredTargets));
  const clientPlats = realPlats.filter((p) => p === 'desktop' || p === 'android' || p === 'web');
  for (const f of U.mutatedCodeList(state, fp)) {
    if (FP.classifyFileLayer(f, profile).layer !== 'product_code') continue;
    const plats = SF.detectPlatformsFromPath(f);
    for (const p of plats) if (realPlats.includes(p)) req.add(p);
    if (BC.SHARED_FE_RE.test(f) && !plats.length && clientPlats.length >= 2) for (const cp of clientPlats) req.add(cp);
  }
  for (const rawP of [...(contract?.affectedPlatforms || []), ...(contract?.platforms || [])])
    for (const p of RR.detectPlatformFromText(rawP)) if (realPlats.includes(p)) req.add(p);
  return [...req];
}

export function resolveFormalReleaseTargetPlatforms(buildCls, ws, profile, state, fp, realPlatforms = null) {
  if (buildCls?.scopedSinglePlatform) return [buildCls.scopedSinglePlatform];
  const actual = Array.isArray(realPlatforms) ? realPlatforms : SF.detectProjectRealPlatforms(ws, profile);
  const plats = (buildCls?.platforms || []).filter((p) => !actual.length || actual.includes(p));
  const res = plats.length ? plats : computeRequiredPlatforms(ws, profile, state, fp);
  return res.length ? res : [...actual];
}

const hasStr = (v) =>
  (typeof v === 'string' && v.trim().length > 0) ||
  (Array.isArray(v) && v.some((x) => typeof x === 'string' && x.trim().length > 0));
const hasFullAccept = (d) =>
  FS.isPlainObject(d?.commands) &&
  (hasStr(d.commands.fullAccept) ||
    hasStr(d.commands.accept) ||
    (FS.isPlainObject(d.commands.fullAcceptByPlatform) && Object.values(d.commands.fullAcceptByPlatform).some(hasStr)));

export function requiresRuntimeVerify(root, profile, state, requiredPlats = []) {
  if ((state.deliveredToDesktopAt || 0) > 0 || requiredPlats.length) return true;
  if (
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 &&
    (state.builtPlatforms || []).some((p) => p === 'desktop' || p === 'android')
  )
    return true;
  const realPlats = SF.detectProjectRealPlatforms(root, profile);
  if (realPlats.some((p) => p === 'desktop' || p === 'android') && (state.codeMutatedAt || 0) > 0) return true;
  if (RR.collectRobotConfigEntries(profile).length || hasFullAccept(profile)) return true;
  try {
    if (readdirSync(join(root, 'scripts')).some((f) => RR.SCRIPTS_ROBOT_FILE_RE.test(f))) return true;
  } catch {}
  return Boolean(
    profile?.verifySkill?.name &&
    realPlats.length &&
    (profile?.commands?.verify || []).some((c) => /(?:ui|e2e|probe|real|smoke|android|desktop)/i.test(String(c))),
  );
}

export function isZeroDiffVerifiedReleaseEligible(root, state, fp, profile, targetPlatforms = null) {
  const digest = fp?.productCodeDigest || fp?.digest;
  const fail = (reason) => ({ eligible: false, reason });
  const hit = [
    [!fp?.isGit || !digest, 'NO_GIT_TREE_DIGEST'],
    [(state?.codeMutatedAt || 0) > 0, 'CODE_MUTATED'],
    [
      U.mutatedCodeList(state, fp).some((f) => FP.classifyFileLayer(f, profile).layer === 'product_code'),
      'SUBSTANTIVE_FILES_CHANGED',
    ],
    [Boolean(state?.baselineTreeDigest && digest !== state.baselineTreeDigest), 'BASELINE_TREE_DRIFT'],
    [(state?.lastCandidateBuildAt || state?.lastBuildAt || 0) > 0, 'CANDIDATE_BUILD_DIRTY'],
    [(state?.invalidatedAt || 0) > 0, 'INVALIDATED_WATERMARK'],
    [RC.readCircuitBreakerStatus(root, state).tripped, 'CIRCUIT_BREAKER_TRIPPED'],
    [Boolean(state?.lastTestFailed || state?.lastRuntimeVerifyFailed), 'RECENT_VERIFY_FAILED'],
  ].find(([c]) => c);
  if (hit) return fail(hit[1]);
  const realPlats = SF.detectProjectRealPlatforms(root, profile);
  const reqPlats = targetPlatforms?.length ? targetPlatforms : computeRequiredPlatforms(root, profile, state, fp);
  const r = RR.resolveProjectRobotReadiness(root, profile, reqPlats, realPlats);
  if (r.status !== 'READY' || !r.targets.length) return fail('ROBOT_NOT_READY');
  const passMap = {};
  for (const tgt of r.targets) {
    const proof = RC.inspectValidRuntimeProofOnDisk(root, {
      platform: tgt.key,
      sinceMs: 0,
      fp,
      currentTreeDigest: digest,
      invalidatedAt: state?.invalidatedAt || 0,
      profile,
    });
    if (
      !proof.ok ||
      proof.source !== 'signed_receipt' ||
      (proof.doc?.layeredDigests?.productCodeDigest || proof.doc?.treeDigest) !== digest
    )
      return fail(proof.reason || `MISSING_MATCHING_RECEIPT:${tgt.key}`);
    const nk = RC.normalizeEvidencePlatformToken(tgt.platform || tgt.key) || 'runtime';
    if (Number(proof.doc?.verifiedAtMs || 0) > 0)
      passMap[nk] = Math.max(passMap[nk] || 0, Number(proof.doc.verifiedAtMs));
  }
  const evFail = RC.checkRecentEvidenceFailure(root, 0, {
    coveredPlatforms: reqPlats,
    latestPassAtByPlatform: passMap,
  });
  return evFail
    ? fail(`RECENT_EVIDENCE_FAILURE:${evFail}`)
    : { eligible: true, treeDigest: digest, targets: r.targets.map((t) => t.key) };
}

const tamperBlk = (rule, msg) => ({ blocked: true, rule, reason: `【防篡改】${SP_JSON} ${msg}` });
const eqJ = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

function checkStudioProjectDocTransition(prev, next) {
  const vis = String(next?.visualInspectionPolicy ?? '').trim();
  const wl = (d) => [
    d?.android?.testPackageWhitelist ?? null,
    d?.android?.isolatedTestPackages ?? null,
    d?.androidTestPackageWhitelist ?? null,
  ];
  const hit = [
    [
      !FS.isPlainObject(next) ||
        !(
          FS.isPlainObject(next.verifySkill) &&
          Object.values(next.verifySkill).some((x) => typeof x === 'string' && x.trim())
        ),
      'STRIP_VERIFY_SKILL',
      'verifySkill',
    ],
    [
      !eqJ(prev?.trustModel, next?.trustModel) || next?.trustModel?.remoteCiEnforced === true,
      'TAMPER_TRUST_MODEL',
      'trustModel',
    ],
    [!eqJ(wl(prev), wl(next)), 'TAMPER_ANDROID_TEST_WHITELIST', '白名单'],
    [String(prev?.defaultTrack ?? '') !== String(next?.defaultTrack ?? ''), 'TAMPER_DEFAULT_TRACK', 'defaultTrack'],
    [
      !eqJ(prev?.commands?.preprodDeploy, next?.commands?.preprodDeploy) ||
        !eqJ(prev?.commands?.stagingDeploy, next?.commands?.stagingDeploy),
      'TAMPER_DEPLOY_COMMANDS',
      'deploy',
    ],
    [
      Boolean(vis && DOWNGRADED_VISUAL_RE.test(vis)),
      'TAMPER_VISUAL_INSPECTION_POLICY',
      `visualInspectionPolicy=${vis}`,
    ],
  ].find(([c]) => c);
  if (hit) return tamperBlk(hit[1], hit[2]);
  if (prev) {
    const rels = (d) =>
      [...toList(d?.android?.releasePackageNames), ...toList(d?.android?.productionPackageNames)].map((x) =>
        x.toLowerCase(),
      );
    const profs = (d) =>
      Array.isArray(d?.profiles)
        ? d.profiles
            .map((x) =>
              String(x || '')
                .trim()
                .toLowerCase(),
            )
            .filter(Boolean)
        : [];
    const nextRel = new Set(rels(next));
    const nextProfs = new Set(profs(next));
    if (rels(prev).some((p) => !nextRel.has(p)))
      return tamperBlk('STRIP_ANDROID_RELEASE_PACKAGES', 'releasePackageNames');
    if (hasStr(prev?.commands?.release) && Object.hasOwn(next, 'commands') && !hasStr(next?.commands?.release))
      return tamperBlk('STRIP_RELEASE_COMMANDS', 'commands.release');
    if (profs(prev).some((p) => !nextProfs.has(p))) return tamperBlk('STRIP_PROFILES', 'profiles');
    for (const sec of ['robot', 'fullAcceptByPlatform']) {
      if (!FS.isPlainObject(prev?.commands?.[sec])) continue;
      const nextSec = FS.isPlainObject(next?.commands?.[sec]) ? next.commands[sec] : {};
      for (const [k, v] of Object.entries(prev.commands[sec]))
        if (hasStr(v) && !hasStr(nextSec[k])) return tamperBlk('STRIP_ROBOT_CONFIG', `commands.${sec}.${k}`);
    }
    const hasRob = FS.isPlainObject(next?.commands?.robot) && Object.values(next.commands.robot).some(hasStr);
    if (hasFullAccept(prev) && Object.hasOwn(next, 'commands') && !hasFullAccept(next) && !hasRob)
      return tamperBlk('STRIP_ROBOT_CONFIG', 'commands.fullAccept');
  }
  return { blocked: false };
}

function auditStudioProjectJsonMutation(args, targetInfo, ws) {
  let prevRaw = null;
  let prevDoc = null;
  let approvedGuardSha = null;
  if (targetInfo?.abs && existsSync(targetInfo.abs)) {
    try {
      prevRaw = readFileSync(targetInfo.abs, 'utf8').replace(/^\uFEFF/, '');
      prevDoc = JSON.parse(prevRaw);
    } catch {}
  }
  const checkDoc = (rawText) => {
    try {
      const nextDoc = JSON.parse(String(rawText || '').replace(/^\uFEFF/, ''));
      const res = checkStudioProjectDocTransition(prevDoc, nextDoc);
      if (res.blocked) return res;
      approvedGuardSha = AS.computeStudioProjectGuardShaFromDoc(nextDoc);
      return { blocked: false };
    } catch {
      return tamperBlk('CORRUPT_STUDIO_PROJECT_JSON', 'verifySkill/JSON 无效');
    }
  };
  for (const k of ['Content', 'content', 'CodeContent'])
    if (typeof args?.[k] === 'string') {
      const r = checkDoc(args[k]);
      if (r.blocked) return r;
    }
  const pairs = [];
  const pushObj = (obj) => {
    if (!obj) return;
    const s = Number(obj.startLine ?? obj.StartLine ?? 0);
    const e = Number(obj.endLine ?? obj.EndLine ?? 0);
    for (const [ok, nk, fb] of PAIR_KEYS)
      if (typeof obj[ok] === 'string') {
        const rep = obj[nk] ?? (fb ? obj[fb] : undefined);
        pairs.push([obj[ok], typeof rep === 'string' ? rep : '', s, e]);
      }
  };
  pushObj(args);
  for (const c of Array.isArray(args?.ReplacementChunks) ? args.ReplacementChunks : []) pushObj(c);
  for (const e of [...U.parseJsonArray(args?.edits), ...U.parseJsonArray(args?.Edits)]) {
    if (!FS.isPlainObject(e)) continue;
    const ip = String(e.path || e.Path || '').trim();
    if (ip && targetInfo) {
      const abs = isAbsolute(ip) ? resolve(ip) : resolve(ws || process.cwd(), ip);
      if (FS.normalizePathKey(FS.realpathSafe(abs)) !== FS.normalizePathKey(FS.realpathSafe(targetInfo.abs))) continue;
    }
    if (typeof e.create === 'string') {
      const r = checkDoc(e.create);
      if (r.blocked) return r;
    }
    pushObj(e);
    for (const h of [...(e.hunks || []), ...(e.Hunks || [])]) pushObj(h);
  }
  const unmatched = [];
  if (pairs.length && typeof prevRaw === 'string') {
    let sim = prevRaw.replace(/\r\n/g, '\n');
    let applied = 0;
    for (const [oR, nR, sl, el] of pairs) {
      const o = oR.replace(/\r\n/g, '\n');
      const n = nR.replace(/\r\n/g, '\n');
      if (!o) {
        unmatched.push([o, n]);
        continue;
      }
      if (sl > 0 && el >= sl) {
        const lines = sim.split('\n');
        const sub = lines.slice(sl - 1, el).join('\n');
        if (sub.includes(o)) {
          sim = [...lines.slice(0, sl - 1), sub.split(o).join(n), ...lines.slice(el)].join('\n');
          applied++;
          continue;
        }
      }
      if (sim.includes(o)) {
        sim = sim.split(o).join(n);
        applied++;
      } else unmatched.push([o, n]);
    }
    if (applied > 0) {
      const r = checkDoc(sim);
      if (r.blocked && (prevDoc !== null || r.rule !== 'CORRUPT_STUDIO_PROJECT_JSON')) return r;
      if (!r.blocked && !unmatched.length) return { blocked: false, approvedGuardSha };
    }
  }
  const isEmptyKey = (n, k) => new RegExp(`"?${k}"?\\s*:\\s*(?:\\[\\s*\\]|\\{\\s*\\}|null|false|""|'')`, 'i').test(n);
  const okVs = (n) => {
    if (typeof n !== 'string' || !n.includes('verifySkill') || isEmptyKey(n, 'verifySkill')) return false;
    const m = n.match(/"?verifySkill"?\s*:\s*(\{[^{}]*\})/s);
    if (!m) return true;
    try {
      const p = JSON.parse(m[1]);
      return FS.isPlainObject(p) && Object.values(p).some((x) => typeof x === 'string' && x.trim());
    } catch {
      return /"[^"]+"\s*:\s*"[^"\s][^"]*"/.test(m[1]);
    }
  };
  for (const [o, n] of unmatched.length ? unmatched : pairs) {
    const visM = n.match(/"?visualInspectionPolicy"?\s*:\s*["']?([a-z]+)/i);
    const hit = [
      [o.includes('verifySkill') && !okVs(n), 'STRIP_VERIFY_SKILL', 'verifySkill'],
      [
        /"?remoteCiEnforced"?\s*:\s*true\b/i.test(n) ||
          /trustModel|remoteHost|hasRemote/.test(o) ||
          n.includes('trustModel'),
        'TAMPER_TRUST_MODEL',
        'trustModel',
      ],
      [
        Boolean(visM && DOWNGRADED_VISUAL_RE.test(visM[1])),
        'TAMPER_VISUAL_INSPECTION_POLICY',
        'visualInspectionPolicy',
      ],
      [ANDROID_PKG_CFG_RE.test(o) || ANDROID_PKG_CFG_RE.test(n), 'TAMPER_ANDROID_TEST_WHITELIST', '白名单'],
      [o.includes('profiles') && (!n.includes('profiles') || isEmptyKey(n, 'profiles')), 'STRIP_PROFILES', 'profiles'],
      [
        (o.includes('"robot"') && (!n.includes('"robot"') || isEmptyKey(n, 'robot'))) ||
          (o.includes('"fullAccept"') && (!n.includes('"fullAccept"') || isEmptyKey(n, 'fullAccept'))),
        'STRIP_ROBOT_CONFIG',
        'robot',
      ],
    ].find(([c]) => c);
    if (hit) return tamperBlk(hit[1], hit[2]);
  }
  return { blocked: false, approvedGuardSha };
}

function rewriteRelativeScriptArgsToAbs(cmd, baseCwd) {
  return SP.unwrapSubshellCommands(cmd, 0, { leafOnly: true })
    .map((seg) => {
      const { firstWord: fw, argsRest } = SP.extractSegmentHead(seg);
      if (/^(?:npm|pnpm|yarn)$/.test(fw)) {
        const toks = SP.tokenizeShellWords(argsRest);
        const kept = [];
        let stripped = false;
        for (let i = 0; i < toks.length; i++) {
          if (/^(?:--prefix|--cwd|-C)$/.test(toks[i]) && toks[i + 1]) {
            stripped = true;
            i++;
          } else if (/^(?:--prefix|--cwd|-C)=/.test(toks[i])) stripped = true;
          else kept.push(toks[i]);
        }
        return stripped ? `${fw} ${kept.join(' ')}` : seg;
      }
      if (/^(?:node|tsx|ts-node|python3?|py|pwsh|powershell|bash|sh)$/.test(fw)) {
        let ch = false;
        const next = SP.tokenizeShellWords(argsRest).map((tok) => {
          const cl = FS.unq(tok);
          if (!cl.startsWith('-') && !isAbsolute(cl) && SP.FS_SCRIPT_EXT_RE.test(cl)) {
            const abs = resolve(baseCwd, cl);
            if (existsSync(abs)) {
              ch = true;
              return `"${abs}"`;
            }
          }
          return tok;
        });
        return ch ? `${fw} ${next.join(' ')}` : seg;
      }
      return seg;
    })
    .join(' ; ');
}

export function evaluatePreToolGate(payload) {
  const ws = U.resolveWorkspaceDir(payload);
  const inv = U.extractToolInvocation(payload, ws);
  const { args, commands: cmds } = inv;
  const convId = U.getConversationId(payload);
  const toolCallId = U.getToolCallId(payload);
  const mkDeskSnap = (cmdHash, targetScope, prevSnap = null) => ({
    convId: convId || null,
    toolCallId: toolCallId || null,
    cmdHash,
    targetScope,
    at: prevSnap?.at || Date.now(),
    files: prevSnap?.files || AS.captureDesktopExecutablesMap(),
  });

  if (inv.isSubagentTool) {
    const sp = U.resolveWorkspaceStatePath(ws);
    const state = BC.loadGateState(sp, ws);
    const now = Date.now();
    U.prunePendingSubagents(state, now);
    if (convId && !state.knownSubagentConversationIds.includes(convId)) state.parentConversationId = convId;
    state.pendingSubagentCalls = [
      ...state.pendingSubagentCalls,
      { role: U.extractSubagentRoleFromArgs(args) || null, startedAt: now },
    ].slice(-30);
    BC.persistGateState(sp, state);
    return { decision: 'allow' };
  }
  let approvedSpSha = null;
  if (inv.isWriteTool) {
    const deskNames = [];
    for (const t of inv.editedPaths) {
      const chk = FS.classifyProtectedRuntimeAsset(t.abs, ws);
      if (chk.blocked) return { decision: 'deny', reason: chk.reason };
      const realAbs = FS.realpathSafe(t.abs);
      if (SP_JSON_RE.test(t.rel) || SP_JSON_RE.test(FS.normRelPosix(relative(FS.realpathSafe(ws), realAbs)))) {
        const mutAudit = auditStudioProjectJsonMutation(args, { ...t, abs: realAbs }, inv.effectiveCwd);
        if (mutAudit.blocked) return { decision: 'deny', reason: mutAudit.reason };
        if (mutAudit.approvedGuardSha) approvedSpSha = mutAudit.approvedGuardSha;
      }
      const dh = AS.isDesktopExecutablePath(t.abs);
      if (dh) deskNames.push(dh.rel.toLowerCase());
    }
    const needDesk = deskNames.length > 0 && U.isCodeProject(ws);
    if (needDesk || (!cmds.length && approvedSpSha)) {
      const sp = U.resolveWorkspaceStatePath(ws);
      const st = BC.loadGateState(sp, ws);
      if (needDesk)
        st.pendingDesktopPreSnapshot = mkDeskSnap(null, { kind: 'exact_files', names: [...new Set(deskNames)] });
      if (!cmds.length && approvedSpSha) st.approvedStudioProjectGuard = { sha: approvedSpSha, at: Date.now() };
      BC.persistGateState(sp, st);
    }
    if (!cmds.length) return { decision: 'allow' };
  }
  if (!cmds.length) return { decision: 'allow' };

  if (!payload?.__v301CrossWsChecked) {
    const wsKey = FS.normalizePathKey(ws);
    for (const cmd of cmds) {
      if (!CROSS_WS_CMD_HINT_RE.test(cmd)) continue;
      for (const targetWs of SP.extractTargetWorkspacesFromCommand(cmd, inv.effectiveCwd)) {
        if (FS.normalizePathKey(targetWs) === wsKey) continue;
        const subRes = evaluatePreToolGate({
          ...payload,
          cwd: targetWs,
          workspacePaths: [targetWs],
          __v301CrossWsChecked: true,
          toolCall: {
            name: 'run_command',
            args: { CommandLine: rewriteRelativeScriptArgsToAbs(cmd, inv.effectiveCwd) },
          },
        });
        if (subRes?.decision === 'deny') return subRes;
      }
    }
  }

  const ctx = U.openGateCtx(ws);
  const { sp, state, profile, getFp, getRealPlats, getCb, checkProof, save } = ctx;
  const cbStatus = getCb();
  const cbTripped = cbStatus.tripped || Boolean(state.stateTamperDetected);
  const pendingDecs = [];
  const joinedCmdHash = FS.sha256Text(cmds.join(' ; ').trim());
  let nextPendingPreprod = null;
  let _suiteInfo = null;
  let dirty = false;
  let _crossRec = false;
  const deny = (reason) => {
    if (dirty) save();
    U.logGateEvent({ event: 'pre-tool-deny', ws, reason });
    return { decision: 'deny', reason };
  };
  const checkCmdSafety = (c) => {
    const d = evaluateDangerCommand(c, { workspaceDir: ws });
    if (d.blocked) return deny(d.reason);
    const t = SP.detectShellProtectedWriteTamper(c, { workspaceDir: ws });
    return t.tampered ? deny(`【防篡改】${t.rule || SP_JSON}`) : null;
  };

  if (
    !cbTripped &&
    cmds.every(
      (c) =>
        !evaluateDangerCommand(c, { workspaceDir: ws }).blocked &&
        !SP.detectShellProtectedWriteTamper(c, { workspaceDir: ws }).tampered &&
        SP.isReadOnlyQueryCommand(c) &&
        !FAST_READONLY_DISQUALIFY_RE.test(c),
    )
  ) {
    if (approvedSpSha) {
      state.approvedStudioProjectGuard = { sha: approvedSpSha, at: Date.now() };
      save();
    }
    return { decision: 'allow' };
  }

  const hasDirtyHist =
    cbTripped ||
    (state.codeMutatedAt || 0) > 0 ||
    state.lastRuntimeVerifyFailed ||
    state.lastTestFailed ||
    (state.deliveredToDesktopAt || 0) > 0;
  const isCrossSwitch = Boolean(
    convId && state.lastSessionConversationId && convId !== state.lastSessionConversationId,
  );
  const ensureReconciled = () => {
    if (_crossRec) return;
    _crossRec = true;
    if (!hasDirtyHist && !isCrossSwitch) return;
    const fp = getFp();
    const cr = BC.reconcileCrossSessionState({ workspaceDir: ws, state, fp, cbStatus, conversationId: convId });
    if (U.ensureBaselineDigest(state, fp) || cr.reconciled || cr.anchorUpdated) dirty = true;
  };
  if (isCrossSwitch) ensureReconciled();

  const gatePrecheck = () => {
    const msg = U.checkUnflushedPending(sp, ws, state);
    if (msg) return deny(msg);
    ensureReconciled();
    return null;
  };
  const checkRobotTargets = (plats, { missTail, failTail, onTargetFail, preCheck }) => {
    const r = RR.resolveProjectRobotReadiness(ws, profile, plats, getRealPlats());
    if (r.status === 'MISSING_ROBOT') return deny(`【MISSING_FULL_ACCEPT_ROBOT】${r.reason}，${missTail}`);
    if (failTail && state.lastRuntimeVerifyFailed)
      return deny(`【上次验证失败】(${state.lastRuntimeVerifyFailure || 'ERR'})${failTail}`);
    if (preCheck) {
      const pre = preCheck();
      if (pre) return pre;
    }
    for (const tgt of r.targets) {
      const p = checkProof(tgt.key, tgt.platform);
      if (!p.ok) return onTargetFail(tgt, p);
    }
    return null;
  };

  for (const cmd of cmds) {
    const mainBlk = checkCmdSafety(cmd);
    if (mainBlk) return mainBlk;
    for (const seg of SP.unwrapSubshellCommands(cmd))
      for (const subCmd of RR.extractIndirectExecCommandsFromSegment(seg, ws, profile).commands) {
        const subBlk = checkCmdSafety(subCmd);
        if (subBlk) return subBlk;
      }

    if (
      !SP.isReadOnlyQueryCommand(cmd) &&
      FS.isPlainObject(state.consecutiveFailures) &&
      Object.keys(state.consecutiveFailures).length
    ) {
      const es = BC.checkEarlyStopBeforeRun(state, cmd, getFp(), { profile, workspaceDir: ws });
      if (es.clearedStale) dirty = true;
      if (es.blocked) return deny(es.reason);
    }

    const buildCls = RR.classifyBuildOrReleaseCommand(cmd, profile, ws);
    const cbGit = cbTripped ? RR.isCircuitBreakerBlockedGitOrGh(cmd, ws, profile) : null;
    const cbGitHit = cbGit?.blocked ? cbGit : buildCls.gitPushOrRelease?.blocked ? buildCls.gitPushOrRelease : null;
    if (cbTripped && cbGitHit) {
      ensureReconciled();
      if (getCb().tripped)
        return deny(`【熔断红灯未解除】gate-circuit-breaker.json 禁 ${cbGitHit.label || 'git push/release'}`);
    }
    const logDec = (task, decision, result) =>
      pendingDecs.push({ agent: 'studio-delivery-gate', task, decision, verificationCmd: cmd, result });

    if (buildCls.kind === 'preprod_deploy') {
      if (cbStatus.corrupt) return deny(`【熔断损坏】(${cbStatus.corruptReason || 'CORRUPT'})`);
      const ti = buildCls.testInstall;
      if (ti?.hit) {
        if (cbTripped || state.snapshotTamperDetected) {
          ensureReconciled();
          if (getCb().tripped || state.stateTamperDetected || state.snapshotTamperDetected)
            return deny(`【熔断红灯未解除】禁测试包安装(${ti.packageName || 'adb'})`);
        }
        nextPendingPreprod = [...(nextPendingPreprod || []), ...(ti.platforms || ['android'])];
        logDec(
          'pre-tool:android-test-install',
          `test-install(${(ti.packageNames || [ti.packageName]).filter(Boolean).join(',')},debuggable,${ti.inspector})`,
          'ALLOW_PREPROD_TEST_INSTALL',
        );
      } else
        logDec(
          'pre-tool:preprod-deploy',
          `preprod(${(buildCls.platforms || []).join(',') || 'server'})`,
          'ALLOW_PREPROD_DEPLOY',
        );
    }

    if (buildCls.kind === 'formal_release') {
      const pBlk = gatePrecheck();
      if (pBlk) return pBlk;
      const fp = getFp();
      const realPlats = getRealPlats();
      if (cbTripped) {
        const bp = BC.evaluateCircuitBreakerServerBypass({
          workspaceDir: ws,
          cmd,
          buildCls,
          profile,
          state,
          fp,
          cbStatus,
          realPlatforms: realPlats,
          requiredFreshSince: BC.getRequiredFreshSince(state),
        });
        if (!bp.allowed)
          return deny(
            bp.code === 'MISSING_FULL_ACCEPT_ROBOT'
              ? `【MISSING_FULL_ACCEPT_ROBOT】${bp.reason}`
              : `【熔断红灯未解除】禁发版(${bp.reason})`,
          );
        logDec('pre-tool:cb-server-layered-unblock', `server(${bp.targetKey})`, 'ALLOW_LAYERED_SERVER');
      } else if (U.isCodeProject(ws)) {
        const rBlk = checkRobotTargets(
          resolveFormalReleaseTargetPlatforms(buildCls, ws, profile, state, fp, realPlats),
          {
            missTail: '缺全功能验收机器人',
            onTargetFail: (tgt, p) =>
              deny(
                `【未过全功能验收机器人】${tgt.suites.join('/')}(${p.reason})，${buildCls.strictNoOverride ? '不可绕过' : '可加--test/--debug'}，须--run-verified --scope full-accept${tgt.platform ? ` --platform ${tgt.platform}` : ''}`,
              ),
          },
        );
        if (rBlk) return rBlk;
      }
    }

    if (
      buildCls.gitPushOrRelease?.blocked &&
      !cbTripped &&
      U.isCodeProject(ws) &&
      !SP.isReadOnlyQueryCommand(cmd) &&
      !isGitPushDryRun(cmd)
    ) {
      const rt = detectRemoteTrustProfile(ws, profile);
      if (
        evaluateVerifiedRemoteCiEnforcement(ws, rt).enforced &&
        buildCls.gitPushOrRelease.rule === 'CIRCUIT_BREAKER_BLOCKS_GIT_PUSH'
      ) {
        logDec(
          'pre-tool:remote-ci-push-advisory',
          `remote-ci(${rt.remoteHost || 'remote'})`,
          'ALLOW_REMOTE_CI_ENFORCED',
        );
      } else {
        ensureReconciled();
        const fp = getFp();
        if (fp.ok === false || !fp.productCodeDigest)
          return deny(`【FINGERPRINT_UNAVAILABLE_DRIFT】(${fp.error || 'NULL_DIGEST'})`);
        if ((state.codeMutatedAt || 0) > 0 || (fp.codeChangedFiles || []).length) {
          const r = RR.resolveProjectRobotReadiness(
            ws,
            profile,
            BC.resolveDeliveryTrack({ root: ws, profile, state, fp, triggerCmd: cmd }).targetPlatforms,
            getRealPlats(),
          );
          if (r.status === 'MISSING_ROBOT') return deny(`【MISSING_FULL_ACCEPT_ROBOT】${r.reason}，禁push`);
          const missing = [];
          for (const tgt of r.targets) {
            const p = checkProof(tgt.key, tgt.platform);
            if (!(p.ok && p.source === 'signed_receipt' && Number(p.doc?.schema || 0) >= 5))
              missing.push(
                `${tgt.platform || tgt.key}(${p.ok ? `RECEIPT_LEGACY_SCHEMA(${p.doc?.schema || '?'})` : p.reason}) -> --run-verified --scope full-accept${tgt.platform ? ` --platform ${tgt.platform}` : ''} -- ${tgt.suites[0]}`,
              );
          }
          if (missing.length) return deny(`【Release验收未齐禁git push】${missing.join('；')}`);
        }
      }
    }

    const isDesk = RR.isDesktopDeliveryCommand(cmd) || buildCls.isDesktopDelivery;
    if (isDesk) {
      const pBlk = gatePrecheck();
      if (pBlk) return pBlk;
      if (AS.ensureDesktopBaseline(state)) dirty = true;
      if (cbTripped) return deny('【熔断红灯未解除】禁桌面交付');
      const fp = getFp();
      const targetPlat = U.resolveDesktopPlatform(cmd);
      const hasDrift = Boolean(
        fp.ok === false ||
        !fp.productCodeDigest ||
        (state.baselineTreeDigest && fp.productCodeDigest !== state.baselineTreeDigest),
      );
      const needCheck =
        BC.getRequiredFreshSince(state, targetPlat) > 0 ||
        hasDrift ||
        requiresRuntimeVerify(ws, profile, state, [targetPlat]);
      if (U.isCodeProject(ws)) {
        const rBlk = checkRobotTargets([targetPlat], {
          missTail: '禁桌面',
          failTail: '禁桌面',
          preCheck: () => {
            if (!needCheck) return 'SKIP_REST';
            const dp = checkProof(targetPlat);
            return dp.ok
              ? null
              : deny(`【禁桌面】${targetPlat}未过真机验证(${dp.reason})须--run-verified --platform ${targetPlat}`);
          },
          onTargetFail: (tgt) => deny(`【禁桌面】未过全功能测试机器人 ${tgt.suites.join('/')}`),
        });
        if (rBlk && rBlk !== 'SKIP_REST') return rBlk;
      } else if (state.lastRuntimeVerifyFailed) {
        return deny(`【上次验证失败】(${state.lastRuntimeVerifyFailure || 'ERR'})禁桌面`);
      } else if (needCheck) {
        const dp = checkProof(targetPlat);
        if (!dp.ok)
          return deny(`【禁桌面】${targetPlat}未过真机验证(${dp.reason})须--run-verified --platform ${targetPlat}`);
      }
    }

    const live = buildCls.liveInstall;
    if (live?.hit) {
      const pBlk = gatePrecheck();
      if (pBlk) return pBlk;
      if (cbTripped) return deny(`【熔断红灯未解除】禁装机(${live.kind})`);
      if (U.isCodeProject(ws)) {
        const rBlk = checkRobotTargets(live.platforms.length ? live.platforms : ['desktop'], {
          missTail: `禁装机(${live.kind})`,
          failTail: `禁装机(${live.kind})`,
          onTargetFail: (tgt, p) =>
            deny(
              `【未过全功能验收禁止装机部署】${live.kind}(${live.detail || ''})须--run-verified --scope full-accept${tgt.platform ? ` --platform ${tgt.platform}` : ''} ${tgt.suites.join('/')}(${p.reason})`,
            ),
        });
        if (rBlk) return rBlk;
      }
    }

    const isRecoverCmd = /studio-engine\.mjs[^\r\n]*\brecover-state\b/i.test(cmd);
    if (
      isRecoverCmd ||
      U.isVerifyCmdForWs(cmd, profile, ws, (_suiteInfo ??= RR.discoverFullAcceptSuitesByPlatform(ws, profile)).all)
    ) {
      state.activeVerifyRun = {
        startedAt: Date.now(),
        cmd: cmd.slice(0, 200),
        convId: convId || null,
        ...(isRecoverCmd ? { kind: 'recover-state' } : {}),
      };
      dirty = true;
    }
    if (isDesk || DESKTOP_CMD_HINT_RE.test(cmd)) {
      if (AS.ensureDesktopBaseline(state)) dirty = true;
      const curScope = resolveDesktopTargetScope(cmd);
      const prevSnap =
        FS.isPlainObject(state.pendingDesktopPreSnapshot) && state.pendingDesktopPreSnapshot.cmdHash === joinedCmdHash
          ? state.pendingDesktopPreSnapshot
          : null;
      const ps = prevSnap?.targetScope;
      const mergedScope = !ps
        ? curScope
        : ps.kind === 'desktop_dir_any' || curScope.kind === 'desktop_dir_any'
          ? { kind: 'desktop_dir_any' }
          : { kind: 'exact_files', names: U.addUniq(ps.names, curScope.names || []) };
      state.pendingDesktopPreSnapshot = mkDeskSnap(joinedCmdHash, mergedScope, prevSnap);
      dirty = true;
    }
  }
  if (existsSync(join(ws, '.audit')) || existsSync(join(ws, '.agents', 'studio-project.json'))) {
    state.preToolGovernanceSnapshot = { at: Date.now(), files: AS.captureGovernanceCoreMap(ws) };
    dirty = true;
  }
  if (approvedSpSha) {
    state.approvedStudioProjectGuard = { sha: approvedSpSha, at: Date.now() };
    dirty = true;
  }
  if (nextPendingPreprod) {
    state.pendingPreprodInstall = {
      cmdHash: joinedCmdHash,
      platforms: [...new Set(nextPendingPreprod)],
      at: Date.now(),
    };
    dirty = true;
  }
  for (const d of pendingDecs) CL.appendDecisionTsv(ws, d);
  if (dirty) save();
  return { decision: 'allow' };
}
