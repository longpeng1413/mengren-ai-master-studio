import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import * as FS from '../core/fs-safety.mjs';
import * as SP from '../core/shell-parse.mjs';
import * as SF from '../core/surface.mjs';
import * as FP from '../core/fingerprint.mjs';
import * as RR from '../core/robot-registry.mjs';
import * as AS from '../core/audit-snapshot.mjs';
import * as RC from '../core/receipt.mjs';
import * as CL from '../core/collab-ledger.mjs';
import * as BC from '../core/blocker-circuit.mjs';
import { recordAutoLessonOnRecovery } from '../core/lessons.mjs';

export const C = { FS, SP, SF, FP, RR, AS, RC, CL, BC };

export const GEMINI_DIR = process.env.STUDIO_GEMINI_DIR || join(homedir(), '.gemini');
export const GEMINI_CONFIG_DIR = process.env.STUDIO_GEMINI_CONFIG_DIR || join(GEMINI_DIR, 'config');
const DIAG_LOG = join(GEMINI_DIR, 'antigravity', 'scratch', 'studio-delivery-gate.log');
export const PENDING_TTL = 1800000;
export const WRITE_TOOL_NAMES = new Set(
  FS.sp(
    'edit_file write_file write_to_file replace_file_content multi_replace_file_content mcp_agy-fast_fast_apply_edits edit write multiedit notebookedit',
  ),
);
export const EXEC_TOOL_NAMES = new Set(FS.sp('run_command bash shell mcp_agy-fast_fast_run_checks'));
export const SUBAGENT_TOOL_NAMES = new Set(FS.sp('invoke_subagent agent task'));
export const READ_IMAGE_TOOL_NAMES = new Set(FS.sp('read_file view_file read'));
const PT_CODE_MARKERS = [
  ...FS.CODE_MARKERS,
  ...FS.sp('requirements.txt pom.xml build.gradle build.gradle.kts src-tauri manifest.json'),
];
const RUNTIME_VERIFY_RE =
  /\b(?:(?:verify|robot)-[a-z0-9_-]+|(?:full-accept|e2e(?:-robot)?)(?:-[a-z0-9_-]+)?)\.(?:mjs|js|ts|sh|ps1|py)\b|\b(?:ui-probe|playwright\s+test|cypress\s+run|npm\s+run\s+(?:verify:(?:ui|e2e|android|desktop|smoke|real|accept|full|all)(?::\S+)?|robot:\S+)|adb\s+shell\s+(?:am\s+instrument|monkey|dumpsys\s+gfxinfo)|gradle(?:w)?\b[^\r\n]*\bconnected[a-z0-9_]*androidtest\b|flutter\s+(?:drive\b|test\b[^\r\n]*integration_test)|pytest\b[^\r\n]*(?:e2e|robot|accept|ui[_-]probe|real))\b/i;
export const WEAK_NON_VERIFY_RE = /\b(?:doctor|--help|-h|--version|adb\s+(?:devices|forward\s+--list))\b/i;
export const TRANSCRIPT_MSG_RE =
  /\[Message\]\s+timestamp=([^\s]+)\s+sender=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=\s|\\n|$)/i;
const MCP_FAST = new Set(FS.sp('apply_edits run_checks batch_search read_slices quick_outline'));

export const addUniq = (arr, items, max = 0) => {
  const out = [...new Set([...(Array.isArray(arr) ? arr : []), ...items])];
  return max > 0 ? out.slice(-max) : out;
};

export const parseJsonArray = (v) => {
  if (Array.isArray(v)) return v;
  if (typeof v === 'string' && v.trim()) {
    try {
      const p = JSON.parse(v);
      if (Array.isArray(p)) return p;
    } catch {}
  }
  return [];
};

export const relOrAbs = (root, abs) => {
  const r = FS.normRelPosix(relative(root, abs));
  return r && !r.startsWith('..') ? r : abs;
};

export const mutatedCodeList = (state, fp) =>
  addUniq(state?.mutatedFiles, fp?.codeChangedFiles || [])
    .map(FS.normRelPosix)
    .filter(Boolean)
    .sort();

export const hasWorkFields = (s) =>
  (s.codeMutatedAt || 0) > 0 ||
  (s.lastCandidateBuildAt || s.lastBuildAt || 0) > 0 ||
  (s.lastPreprodDeployAt || 0) > 0 ||
  (s.deliveredToDesktopAt || 0) > 0 ||
  (s.lastLiveInstallAt || 0) > 0;

export const resolveDesktopPlatform = (targets) => {
  const tp = RR.detectPlatformFromText(Array.isArray(targets) ? targets.join(' ') : String(targets || ''));
  return tp.includes('android') && !tp.includes('desktop') ? 'android' : 'desktop';
};

export const logGateEvent = (entry) => {
  if (process.env.STUDIO_HOOK_DISABLE_LOG !== '1') {
    try {
      mkdirSync(dirname(DIAG_LOG), { recursive: true });
      appendFileSync(DIAG_LOG, `${JSON.stringify({ at: new Date().toISOString(), ...entry })}\n`, 'utf8');
    } catch {}
  }
};

export const safeRecordCollab = (label, fn) => {
  try {
    fn();
  } catch (e) {
    logGateEvent({ event: 'collab-err', label, error: e instanceof Error ? e.message : String(e) });
  }
};

export const mkPersistErr = (r) =>
  r.ok
    ? {}
    : {
        statePersistFailed: true,
        code: r.code || 'STATE_LOCK_BUSY',
        queuedPendingEvent: Boolean(r.queued),
        eventId: r.eventId || null,
      };

export const mkSubEntry = (count = 0) => ({
  lastOkAt: 0,
  count,
  mutatedFilesAtAudit: [],
  lastTreeDigest: null,
  lastErrorAt: 0,
});
export const isCodeProject = (dir) =>
  Boolean(dir && existsSync(dir) && PT_CODE_MARKERS.some((m) => existsSync(join(dir, m))));
export const resolveWorkspaceDir = (p) => {
  const c = [...(Array.isArray(p?.workspacePaths) ? p.workspacePaths : []), p?.cwd].filter(Boolean).map(String);
  return c.map((d) => resolve(d)).find((a) => existsSync(a)) || (c[0] ? resolve(c[0]) : process.cwd());
};
export const resolveWorkspaceStatePath = (ws) => BC.getGateStatePath(ws || process.cwd());
export const getToolName = (p) => String(p?.toolCall?.name || p?.tool_name || p?.toolName || '').toLowerCase();
export const getToolArgs = (p) => p?.toolCall?.args || p?.tool_input || p?.toolInput || {};
export const getConversationId = (p) => String(p?.conversationId || p?.session_id || '');
export const getToolCallId = (p) => String(p?.toolCall?.id || p?.tool_use_id || p?.toolCallId || p?.call_id || '');

export function getCommandList(a) {
  if (!FS.isPlainObject(a)) return [];
  const cmds = [];
  const push = (v) => {
    const s = String(v || '').trim();
    if (s) cmds.push(s);
  };
  if (Array.isArray(a.commands)) for (const c of a.commands) push(typeof c === 'string' ? c : c?.command);
  for (const k of ['CommandLine', 'commandLine', 'command', 'verify']) if (typeof a[k] === 'string') push(a[k]);
  if (String(a.Action || a.action || '').toLowerCase() === 'send_input') push(a.Input ?? a.input);
  return cmds;
}

const resolveArgsCwd = (args, fb, baseWs) => {
  const c = String(args?.cwd || args?.Cwd || '').trim();
  return c ? (isAbsolute(c) ? resolve(c) : resolve(baseWs || fb || process.cwd(), c)) : fb || process.cwd();
};

export function extractEditedPaths(args, effCwd, baseWs = null) {
  const base = resolveArgsCwd(args, effCwd, baseWs);
  const relRoot = baseWs || effCwd || '';
  const raw = ['Path', 'path', 'TargetFile', 'file_path']
    .map((k) => args?.[k])
    .filter((v) => typeof v === 'string' && v.trim());
  for (const e of [...parseJsonArray(args?.edits), ...parseJsonArray(args?.Edits)]) {
    const ep = String(e?.path || e?.Path || '').trim();
    if (ep) raw.push(ep);
  }
  return raw.map((p) => {
    const abs = isAbsolute(p) ? resolve(p) : resolve(base, p);
    const rel = relRoot ? FS.normRelPosix(relative(relRoot, abs)) : FS.normRelPosix(abs);
    return { raw: p, abs, rel, insideWorkspace: Boolean(relRoot && rel && !rel.startsWith('..') && !isAbsolute(rel)) };
  });
}

export function extractToolInvocation(payload, ws = '') {
  let toolName = getToolName(payload);
  let args = getToolArgs(payload);
  if (toolName === 'call_mcp_tool' && FS.isPlainObject(args)) {
    const rawIn = String(args.ToolName || args.toolName || args.tool_name || '')
      .trim()
      .toLowerCase();
    let inArgs = args.Arguments ?? args.arguments ?? {};
    if (typeof inArgs === 'string') {
      try {
        inArgs = JSON.parse(inArgs);
      } catch {
        inArgs = {};
      }
    }
    if (rawIn) {
      const bare = rawIn.replace(/^fast_/, '');
      toolName = MCP_FAST.has(bare) ? `mcp_agy-fast_fast_${bare}` : rawIn;
    }
    if (FS.isPlainObject(inArgs)) args = inArgs;
  }
  const baseWs = ws || resolveWorkspaceDir(payload);
  const effectiveCwd = resolveArgsCwd(args, baseWs, baseWs);
  const editedPaths = extractEditedPaths(args, effectiveCwd, baseWs);
  const commands = getCommandList(args);
  return {
    toolName,
    args,
    effectiveCwd,
    editedPaths,
    commands,
    isWriteTool: WRITE_TOOL_NAMES.has(toolName) || editedPaths.length > 0,
    isSubagentTool: SUBAGENT_TOOL_NAMES.has(toolName),
  };
}

export function extractExplicitOutputPathsFromCommand(root, cmdOrArgs) {
  const groups = Array.isArray(cmdOrArgs)
    ? cmdOrArgs.length === 1 && /\s/.test(String(cmdOrArgs[0] || ''))
      ? SP.splitShellSegments(cmdOrArgs[0]).map(SP.tokenizeShellWords)
      : [cmdOrArgs.map(FS.unq).filter(Boolean)]
    : typeof cmdOrArgs === 'string'
      ? SP.splitShellSegments(cmdOrArgs).map(SP.tokenizeShellWords)
      : [];
  const base = root ? resolve(root) : process.cwd();
  const out = [];
  const seen = new Set();
  const push = (v) => {
    const c = FS.unq(v);
    if (!c || c.startsWith('-')) return;
    const a = isAbsolute(c) ? resolve(c) : resolve(base, c);
    const k = FS.normalizePathKey(a);
    if (!seen.has(k)) {
      seen.add(k);
      out.push(a);
    }
  };
  for (const toks of groups)
    for (let i = 0; i < toks.length; i++) {
      const m = toks[i].match(/^(?:--out|--report|--output|--json-out|-o)(?:=(.+))?$/);
      if (m) m[1] ? push(m[1]) : i + 1 < toks.length && push(toks[++i]);
    }
  return out;
}

export function matchesProjectVerifyCommand(cmd, profile, ws = '') {
  if (WEAK_NON_VERIFY_RE.test(cmd)) return false;
  if (RUNTIME_VERIFY_RE.test(cmd)) return true;
  if (!profile) return false;
  const sn = String(profile?.verifySkill?.name || '').trim();
  if (
    (sn && cmd.toLowerCase().includes(sn.toLowerCase())) ||
    (profile?.commands?.verify || []).some((vc) => {
      const s = String(vc || '').trim();
      return s && !/\b(?:lint|typecheck|doctor)\b/i.test(s) && cmd.includes(s);
    })
  )
    return true;
  const rc = RR.collectRobotConfigEntries(profile).map((e) => e.cmd);
  return rc.length > 0 && RR.commandMatchesSuiteList(cmd, rc, null, ws);
}

export function normalizeSubagentRole(raw) {
  const s = FS.unq(raw).toLowerCase().replace(/^@/, '');
  if (CL.CANONICAL_SUBAGENT_ROLES.has(s)) return s;
  const m = s.match(/\b(pstack-(?:architect|builder|comment-sicko|qa-monkey))\b/);
  return m && CL.CANONICAL_SUBAGENT_ROLES.has(m[1]) ? m[1] : null;
}

export const extractSubagentRoleFromArgs = (args) =>
  FS.isPlainObject(args)
    ? FS.sp('TypeName SubagentType subagent_type subagentType agent role Role name')
        .map((k) => normalizeSubagentRole(args[k]))
        .find(Boolean) || null
    : null;

export function resolveTranscriptPath(p) {
  const ex = p?.transcriptPath || p?.transcript_path;
  if (typeof ex === 'string' && ex.trim() && existsSync(ex.trim())) return ex.trim();
  if (process.env.STUDIO_GATE_STATE_DIR) return null;
  const id = getConversationId(p);
  const fb =
    id && CL.LEDGER_UUID_RE.test(id)
      ? join(GEMINI_DIR, 'antigravity', 'brain', id, '.system_generated', 'logs', 'transcript.jsonl')
      : '';
  return fb && existsSync(fb) ? fb : null;
}

function sniffTranscript(p) {
  const tp = resolveTranscriptPath(p);
  if (!tp) return { ok: false, u: false, p: false };
  let chunk = '';
  let fd = -1;
  try {
    fd = openSync(tp, 'r');
    const b = Buffer.alloc(65536);
    chunk = b.subarray(0, readSync(fd, b, 0, 65536, 0)).toString('utf8');
  } catch {
    return { ok: false, u: false, p: false };
  } finally {
    if (fd !== -1) {
      try {
        closeSync(fd);
      } catch {}
    }
  }
  let u = false;
  let pm = false;
  for (const line of chunk
    .split(/\r?\n/)
    .filter((l) => l.trim())
    .slice(0, 16)) {
    try {
      const s = JSON.parse(line);
      if (FS.isPlainObject(s)) {
        if (s.source === 'USER_EXPLICIT' || s.type === 'USER_INPUT') u = true;
        if (
          s.source === 'SYSTEM' &&
          s.type === 'SYSTEM_MESSAGE' &&
          typeof s.content === 'string' &&
          TRANSCRIPT_MSG_RE.test(s.content)
        )
          pm = true;
        continue;
      }
    } catch {}
    const h = line.slice(0, 1200);
    if (/"source"\s*:\s*"USER_EXPLICIT"|"type"\s*:\s*"USER_INPUT"/.test(h)) u = true;
    if (/"source"\s*:\s*"SYSTEM"/.test(h) && /"type"\s*:\s*"SYSTEM_MESSAGE"/.test(h) && TRANSCRIPT_MSG_RE.test(h))
      pm = true;
  }
  return { ok: true, u, p: pm };
}

export const isSubagentMeta = (p) =>
  Boolean(p?.isSubagent === true || p?.parentConversationId || p?.subagentName || p?.subagentType);
export const isSubagentFromTranscript = (pl) => {
  const i = sniffTranscript(pl);
  return i.ok && !i.u && i.p;
};
export const isParentSessionFromTranscript = (pl) => {
  const i = sniffTranscript(pl);
  return i.ok && i.u;
};

export const markRuntimeVerifyPass = (state, at, cl) => {
  const prev =
    state.lastRuntimeVerifyFailed || cl.previousRecord
      ? cl.previousRecord?.lastErrorTail || state.lastRuntimeVerifyFailure || ''
      : '';
  Object.assign(state, {
    lastRuntimeVerifyFailed: false,
    lastRuntimeVerifyFailure: null,
    runtimeVerifyPassedAt: at,
    anyTestPassedAt: at,
    lastTestFailed: false,
    stopBlockCount: 0,
  });
  return prev;
};

export const ensureBaselineDigest = (state, fp, includeHead = false, now = Date.now()) => {
  let ch = false;
  if (!state.baselineTreeDigest && fp?.productCodeDigest) {
    state.baselineTreeDigest = fp.productCodeDigest;
    state.baselineCapturedAt = now;
    ch = true;
  }
  if (includeHead && !state.baselineHead && fp?.isGit && fp.head && fp.head !== 'UNBORN') {
    state.baselineHead = fp.head;
    ch = true;
  }
  return ch;
};

export function upsertSubagentRoleMap(st, entries) {
  if (!FS.isPlainObject(st.subagentRoleByConvId)) st.subagentRoleByConvId = {};
  let ch = false;
  for (const [cid, role] of entries) {
    if (cid && role && st.subagentRoleByConvId[cid] !== role) {
      st.subagentRoleByConvId[cid] = role;
      ch = true;
    }
  }
  const pairs = Object.entries(st.subagentRoleByConvId);
  if (pairs.length > 60) {
    st.subagentRoleByConvId = Object.fromEntries(pairs.slice(-60));
    ch = true;
  }
  return ch;
}

export const isVerifyCmdForWs = (cmd, profile, ws, suites) =>
  matchesProjectVerifyCommand(cmd, profile, ws) ||
  RR.commandMatchesFullAcceptSuite(cmd, suites, null, ws) ||
  /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd);

export const checkUnflushedPending = (sp, ws, state) => {
  if (!state.hasUnflushedPendingEvents) return null;
  const dr = BC.drainPendingGateEvents(sp, ws, { maxWaitMs: 30 });
  return dr.ok
    ? null
    : `【STATE_LOCK_BUSY_PENDING_EVENTS】锁忙(${dr.code || 'STATE_LOCK_BUSY'})，${dr.remaining}条事件未落盘`;
};

export const checkDiskProof = (ws, state, fp, profile, key, platHint = null) =>
  RC.inspectValidRuntimeProofOnDisk(ws, {
    platform: key,
    sinceMs: BC.getRequiredFreshSince(state, platHint || key),
    fp,
    currentTreeDigest: fp?.productCodeDigest,
    invalidatedAt: state?.invalidatedAt || 0,
    profile,
  });

export function openGateCtx(ws, { cacheProofs = false } = {}) {
  const sp = resolveWorkspaceStatePath(ws);
  const state = BC.loadGateState(sp, ws);
  const profile = FS.loadProjectProfile(ws);
  let _fp = null;
  let _real = null;
  const pCache = cacheProofs ? new Map() : null;
  const getFp = () => (_fp ??= FP.captureLayeredGitFingerprint(ws, profile));
  const getRealPlats = () => (_real ??= SF.detectProjectRealPlatforms(ws, profile));
  const getCb = () => RC.readCircuitBreakerStatus(ws, state);
  const checkProof = (key, platHint = null) => {
    if (!pCache) return checkDiskProof(ws, state, getFp(), profile, key, platHint);
    const ck = `${key}|${platHint || ''}`;
    if (!pCache.has(ck)) pCache.set(ck, checkDiskProof(ws, state, getFp(), profile, key, platHint));
    return pCache.get(ck);
  };
  const save = (pendingEvent = null) => BC.persistGateState(sp, state, pendingEvent ? { pendingEvent } : undefined);
  return { sp, state, profile, getFp, getRealPlats, getCb, checkProof, save };
}

export const prunePendingSubagents = (st, now = Date.now()) => {
  st.pendingSubagentCalls = (Array.isArray(st.pendingSubagentCalls) ? st.pendingSubagentCalls : []).filter(
    (x) => x && Number(x.startedAt || 0) > 0 && now - Number(x.startedAt || 0) <= PENDING_TTL,
  );
};

export function tryReconcileCb(ws, state, getFp, profile, host = 'antigravity', contract = null) {
  const cbStatus = RC.readCircuitBreakerStatus(ws, state);
  if (!cbStatus.tripped || cbStatus.corrupt) return '';
  const rec = BC.reconcileCircuitBreaker({
    workspaceDir: ws,
    state,
    fp: typeof getFp === 'function' ? getFp() : getFp,
    profile,
    host,
    contract,
  });
  if (rec.writeError) logGateEvent({ event: 'cb-io-err', ws, error: rec.writeError });
  return rec.action === 'cleared' ? rec.mode || 'reconciled' : '';
}

export const tryRecordAutoLesson = (ws, state, fp, plat, symptom, cmdStr) => {
  if (symptom && (state.mutatedFiles.length || (fp?.codeChangedFiles || []).length)) {
    try {
      recordAutoLessonOnRecovery({
        workspaceDir: ws,
        platform: plat,
        failureRecord: { symptom, cmdStr },
        mutatedFiles: [...state.mutatedFiles, ...(fp?.codeChangedFiles || [])],
      });
    } catch {}
  }
};

export const logCbCleared = (ws, title, message, state) =>
  CL.appendCollabLog(ws, {
    from: 'studio-delivery-gate',
    to: 'pstack-mode',
    badge: '🟢 熔断自动解除',
    title,
    message,
    conclusion: 'CLEARED',
    state,
  });

export function auditGovSnap(ws, state, now, toolName, tripCb = false) {
  const snap = AS.verifyGovernanceCoreSnapshot(ws);
  if (snap.ok || !snap.driftedFiles.length) return false;
  const sig = (list) =>
    (Array.isArray(list) ? list : [])
      .map((d) => `${d?.rel || ''}|${d?.kind || ''}|${d?.actualSha256 || ''}`)
      .sort()
      .join(';');
  const prevSig = sig(state.snapshotTamperDetected?.driftedFiles);
  const nextDrifted = snap.driftedFiles.slice(0, 10);
  const nextSig = sig(nextDrifted);
  const cbNow = tripCb ? RC.readCircuitBreakerStatus(ws, state) : null;
  if (tripCb && cbNow?.tripped && !cbNow.corrupt && prevSig && prevSig === nextSig) return false;
  state.snapshotTamperDetected = { at: now, toolName, driftedFiles: nextDrifted };
  if (tripCb) {
    try {
      RC.tripSignedCircuitBreaker(ws, {
        trippedAtMs: now,
        totalTrips: (state.circuitBreaker?.totalTrips || 0) + 1,
        blockingReasons: [
          `SNAPSHOT_TAMPER_DETECTED: (${toolName}) 改写受保护文件: ${snap.driftedFiles.map((d) => `${d.rel}(${d.kind})`).join(', ')}`,
        ],
      });
    } catch {}
  }
  return true;
}

export function resolveActorRole(payload, state, cid, fallbackPending = false) {
  const bySub =
    isSubagentFromTranscript(payload) ||
    isSubagentMeta(payload) ||
    Boolean(cid && state.knownSubagentConversationIds?.includes(cid));
  let role =
    normalizeSubagentRole(payload?.subagentName || payload?.subagentType || payload?.agent_type || '') ||
    (cid && state.subagentRoleByConvId?.[cid]) ||
    '';
  if (!role) {
    if (bySub && fallbackPending) {
      const roles = [
        ...new Set(
          (state.pendingSubagentCalls || [])
            .filter((p) => p?.role && Date.now() - Number(p.startedAt || 0) <= PENDING_TTL)
            .map((p) => p.role),
        ),
      ];
      role = roles.length === 1 ? roles[0] : 'subagent';
    } else role = bySub ? 'subagent' : 'pstack-mode';
  }
  return { role, bySub };
}
