import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readSync, statSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { isPlainObject, loadProjectProfile, normRelPosix, normalizePathKey, sha256File, sha256Text } from '../core/fs-safety.mjs';
import {
  extractEarlyStopIdentity, extractSegmentHead, isPassiveContextOrAssignSegment, splitShellSegments,
  stripInlineShellComment, tokenizeShellWords, unwrapSubshellCommands,
} from '../core/shell-parse.mjs';
import { captureLayeredGitFingerprint, classifyFileLayer } from '../core/fingerprint.mjs';
import { detectPlatformsFromPath, detectProjectRealPlatforms } from '../core/surface.mjs';
import {
  classifyBuildOrReleaseCommand, collectRobotConfigEntries, commandMatchesFullAcceptSuite, commandMatchesSuiteList,
  detectPlatformFromText, discoverFullAcceptSuitesByPlatform, isDesktopDeliveryCommand, isLiveInstallOrDeployCommand,
  resolveProjectRobotReadiness,
} from '../core/robot-registry.mjs';
import {
  checkRecentEvidenceFailure, inspectValidRuntimeProofOnDisk, normalizeEvidencePlatformToken, readCircuitBreakerStatus,
} from '../core/receipt.mjs';
import {
  TRUSTED_INSPECTORS, clearCommandFailureOnSuccess, getRequiredFreshSince, loadGateState, pruneTaskIdMap,
  reconcileCircuitBreaker, recordCommandFailure, saveGateState, updateSessionHealthAndMaybeWriteHandoff,
} from '../core/blocker-circuit.mjs';
import { isImageFilePath } from '../core/visual-audit.mjs';
import {
  CANONICAL_SUBAGENT_ROLES, ENGINE_SUBCMD_LABELS, appendCollabLog, appendDecisionTsv, recordGateDecisionEvent,
  recordSubagentCompletion, recordSubagentDispatch,
} from '../core/collab-ledger.mjs';
import { recordAutoLessonOnRecovery } from '../core/lessons.mjs';

export { CANONICAL_SUBAGENT_ROLES, TRUSTED_INSPECTORS, getRequiredFreshSince };
export const GEMINI_DIR = process.env.STUDIO_GEMINI_DIR || join(homedir(), '.gemini');
export const GEMINI_CONFIG_DIR = process.env.STUDIO_GEMINI_CONFIG_DIR || join(GEMINI_DIR, 'config');
const DIAG_LOG = join(GEMINI_DIR, 'antigravity', 'scratch', 'studio-delivery-gate.log');
const PENDING_TTL = 30 * 60 * 1000;
export const WRITE_TOOL_NAMES = new Set(['edit_file', 'write_file', 'write_to_file', 'replace_file_content', 'multi_replace_file_content', 'mcp_agy-fast_fast_apply_edits', 'edit', 'write', 'multiedit', 'notebookedit']);
export const EXEC_TOOL_NAMES = new Set(['run_command', 'bash', 'shell', 'mcp_agy-fast_fast_run_checks']);
export const SUBAGENT_TOOL_NAMES = new Set(['invoke_subagent', 'agent', 'task']);
export const READ_IMAGE_TOOL_NAMES = new Set(['read_file', 'view_file', 'read']);
const CODE_MARKERS = ['.git', 'package.json', 'Cargo.toml', 'pyproject.toml', 'requirements.txt', 'pubspec.yaml', 'go.mod', 'pom.xml', 'build.gradle', 'build.gradle.kts', 'src-tauri', 'manifest.json'];
const GENERIC_TEST_RE = /\b(?:npm\s+(?:run\s+)?test(?::\S+)?|node\s+[^\r\n]*--test\b|cargo\s+test|pytest\b|python(?:3)?\s+-m\s+unittest|go\s+test|flutter\s+test|vitest\b|jest\b|playwright\b|cypress\b|verify(?::|[-_])\S+|ui-probe\b|e2e\b)\b/i;
const RUNTIME_VERIFY_RE = /\b(?:verify-[a-z0-9_-]+\.(?:mjs|js|ts|sh|ps1|py)|robot-[a-z0-9_-]+\.(?:ps1|py|sh|mjs|js|ts)|full-accept(?:-[a-z0-9_-]+)?\.(?:ps1|py|sh|mjs|js|ts)|ui-probe|e2e(?:-robot)?(?:-[a-z0-9_-]+)?\.(?:mjs|js|ts|py|sh|ps1)|playwright\s+test|cypress\s+run|npm\s+run\s+(?:verify:(?:ui|e2e|android|desktop|smoke|real|accept|full|all)(?::\S+)?|robot:\S+)|adb\s+shell\s+(?:am\s+instrument|monkey|dumpsys\s+gfxinfo)|gradle(?:w)?\b[^\r\n]*\bconnected[a-z0-9_]*androidtest\b|flutter\s+drive\b|flutter\s+test\b[^\r\n]*integration_test|pytest\b[^\r\n]*(?:e2e|robot|accept|ui[_-]probe|real))\b/i;
const WEAK_NON_VERIFY_RE = /\b(?:doctor|--help|-h|--version|adb\s+devices|adb\s+forward\s+--list)\b/i;
const WEAK_FIRST_WORDS = new Set(['true', ':', 'echo', 'printf', 'write-output', 'select-string', 'get-content', 'cat', 'rg', 'grep', 'pwd', 'ls', 'dir', 'head', 'tail', 'whoami', 'hostname', 'date']);
const KILL_CMD_RE = /\b(?:taskkill|Stop-Process|kill\s+-9|kill\s+-SIGKILL|pkill|killall)\b/i;
const TEST_KILL_RE = /\b(?:playwright|vitest|jest|pytest|verify-[a-z0-9_-]*|e2e-robot|accept-robot|cargo\s+test|flutter\s+test)\b/i;
const ENGINE_SUBCMD_RE = /\b(intake|audit-verify-skill|freeze-and-verify|audit-qa-report|sync-regressions|backfill-lesson|verify-delivery|auto-cycle|verify-bundle|report-blocker)\b/i;
const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const SINGLE_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const TRANSCRIPT_MSG_RE = /\[Message\]\s+timestamp=([^\s]+)\s+sender=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=\s|\\n|$)/i;
const TIMER_TASK_PREFIX_RE = /^(?:timer|cron|sched|schedule)[-_]/i;

export const logGateEvent = (entry) => { if (process.env.STUDIO_HOOK_DISABLE_LOG !== '1') try { mkdirSync(dirname(DIAG_LOG), { recursive: true }); appendFileSync(DIAG_LOG, JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n', 'utf8'); } catch {} };
export const safeRecordCollab = (label, fn) => { try { fn(); } catch (e) { logGateEvent({ event: 'collab-ledger-error', label, error: e instanceof Error ? e.message : String(e) }); } };
export const isCodeProject = (dir) => Boolean(dir && existsSync(dir) && CODE_MARKERS.some((m) => existsSync(join(dir, m))));
export const resolveWorkspaceDir = (p) => { const c = [...(Array.isArray(p?.workspacePaths) ? p.workspacePaths : []), p?.cwd].filter(Boolean).map(String); return c.map((d) => resolve(d)).find((a) => existsSync(a)) || (c[0] ? resolve(c[0]) : process.cwd()); };
export function resolveWorkspaceStatePath(ws) {
  const dir = process.env.STUDIO_GATE_STATE_DIR || join(GEMINI_DIR, 'antigravity', 'scratch', 'studio-gate-states') || join(tmpdir(), 'studio-gate-states');
  mkdirSync(dir, { recursive: true });
  return join(dir, `ws-${sha256Text(normalizePathKey(ws || process.cwd())).slice(0, 16)}.json`);
}
export const getToolName = (p) => String(p?.toolCall?.name || p?.tool_name || p?.toolName || '').toLowerCase();
export const getToolArgs = (p) => p?.toolCall?.args || p?.tool_input || p?.toolInput || {};
export const getConversationId = (p) => String(p?.conversationId || p?.session_id || '');
export const getCommandList = (a) => !isPlainObject(a) ? [] : Array.isArray(a.commands) ? a.commands.map((c) => String(c?.command || '')).filter(Boolean) : [String(a.CommandLine || a.commandLine || a.command || '')].filter(Boolean);
export function extractEditedPaths(args, ws) {
  const raw = ['Path', 'path', 'TargetFile', 'file_path'].map((k) => args?.[k]).filter((v) => typeof v === 'string' && v.trim());
  for (const e of Array.isArray(args?.edits) ? args.edits : []) if (typeof e?.path === 'string' && e.path.trim()) raw.push(e.path.trim());
  return raw.map((p) => { const abs = isAbsolute(p) ? resolve(p) : resolve(ws || process.cwd(), p); return { raw: p, abs, rel: ws ? normRelPosix(relative(ws, abs)) : normRelPosix(abs) }; });
}
function extractTaskIdsFromPayload(payload) {
  const found = new Set();
  const walk = (val, d = 0) => {
    if (d > 4 || val == null) return;
    if (typeof val === 'string') {
      try { const p = JSON.parse(val); if (p && typeof p === 'object') walk(p, d + 1); } catch {}
      for (const m of val.matchAll(/\b(?:task[_-]?id|TaskId|timer[_-]?id|schedule[_-]?id)\s*[:=]\s*["'`]?([A-Za-z0-9._-]{2,80})/gi)) found.add(m[1]);
      for (const m of val.matchAll(/\b(task-\d+[A-Za-z0-9_-]*|timer-[A-Za-z0-9_-]+|cron-[A-Za-z0-9_-]+|sched(?:ule)?-[A-Za-z0-9_-]+)\b/gi)) found.add(m[1]);
    } else if (Array.isArray(val)) {
      for (const x of val.slice(0, 20)) walk(x, d + 1);
    } else if (typeof val === 'object') {
      for (const k of ['TaskId', 'taskId', 'task_id', 'timerId', 'scheduleId']) if (typeof val[k] === 'string' && val[k].trim()) found.add(val[k].trim());
      for (const n of ['data', 'result', 'output', 'content', 'response', 'metadata']) if (val[n] !== undefined) walk(val[n], d + 1);
    }
  };
  for (const src of [payload?.toolResponse, payload?.tool_response, payload?.toolResult, payload?.result, payload?.output, payload?.toolCall?.result, payload?.toolCall?.output]) walk(src);
  return [...found];
}
export function extractExplicitOutputPathsFromCommand(root, cmdOrArgs) {
  const groups = Array.isArray(cmdOrArgs)
    ? (cmdOrArgs.length === 1 && /\s/.test(String(cmdOrArgs[0] || '')) ? splitShellSegments(cmdOrArgs[0]).map(tokenizeShellWords) : [cmdOrArgs.map((a) => String(a || '').replace(/^["']|["']$/g, '')).filter(Boolean)])
    : typeof cmdOrArgs === 'string' ? splitShellSegments(cmdOrArgs).map(tokenizeShellWords) : [];
  const base = root ? resolve(root) : process.cwd(); const out = []; const seen = new Set();
  const push = (v) => { const c = String(v || '').trim().replace(/^["']|["']$/g, ''); if (!c || c.startsWith('-')) return; const a = isAbsolute(c) ? resolve(c) : resolve(base, c); const k = normalizePathKey(a); if (!seen.has(k)) { seen.add(k); out.push(a); } };
  for (const toks of groups) for (let i = 0; i < toks.length; i++) {
    const eq = toks[i].match(/^(?:--out|--report|--output|--json-out|-o)=(.+)$/);
    if (eq) push(eq[1]); else if (/^(?:--out|--report|--output|--json-out|-o)$/.test(toks[i]) && i + 1 < toks.length) push(toks[++i]);
  }
  return out;
}
export function matchesProjectVerifyCommand(cmd, profile, ws = '') {
  if (WEAK_NON_VERIFY_RE.test(cmd)) return false;
  if (RUNTIME_VERIFY_RE.test(cmd)) return true;
  if (!profile) return false;
  const sn = String(profile?.verifySkill?.name || '').trim();
  if ((sn && cmd.toLowerCase().includes(sn.toLowerCase())) || (profile?.commands?.verify || []).some((vc) => { const s = String(vc || '').trim(); return s && !/\b(?:lint|typecheck|doctor)\b/i.test(s) && cmd.includes(s); })) return true;
  const rc = collectRobotConfigEntries(profile).map((e) => e.cmd);
  return rc.length > 0 && commandMatchesSuiteList(cmd, rc, null, ws);
}
export function normalizeSubagentRole(raw) {
  const s = String(raw || '').trim().replace(/^"|"$/g, '').trim().toLowerCase().replace(/^@/, '');
  if (CANONICAL_SUBAGENT_ROLES.has(s)) return s;
  const m = s.match(/\b(pstack-(?:architect|builder|comment-sicko|qa-monkey))\b/);
  return m && CANONICAL_SUBAGENT_ROLES.has(m[1]) ? m[1] : null;
}
export const extractSubagentRoleFromArgs = (args) => isPlainObject(args) ? ['TypeName', 'SubagentType', 'subagent_type', 'subagentType', 'agent', 'role', 'Role', 'name'].map((k) => normalizeSubagentRole(args[k])).find(Boolean) || null : null;
export function resolveTranscriptPath(p) {
  const ex = p?.transcriptPath || p?.transcript_path;
  if (typeof ex === 'string' && ex.trim() && existsSync(ex.trim())) return ex.trim();
  if (process.env.STUDIO_GATE_STATE_DIR) return null;
  const id = getConversationId(p);
  const fb = id && SINGLE_UUID_RE.test(id) ? join(GEMINI_DIR, 'antigravity', 'brain', id, '.system_generated', 'logs', 'transcript.jsonl') : '';
  return fb && existsSync(fb) ? fb : null;
}
function sniffTranscript(p) {
  const tp = resolveTranscriptPath(p); if (!tp) return { ok: false, u: false, p: false };
  let chunk = ''; let fd = -1;
  try { fd = openSync(tp, 'r'); const b = Buffer.alloc(65536); chunk = b.subarray(0, readSync(fd, b, 0, 65536, 0)).toString('utf8'); }
  catch { return { ok: false, u: false, p: false }; } finally { if (fd !== -1) try { closeSync(fd); } catch {} }
  let u = false; let pm = false;
  for (const line of chunk.split(/\r?\n/).filter((l) => l.trim()).slice(0, 16)) {
    let s = null; try { s = JSON.parse(line); } catch {}
    if (isPlainObject(s)) { if (s.source === 'USER_EXPLICIT' || s.type === 'USER_INPUT') u = true; if (s.source === 'SYSTEM' && s.type === 'SYSTEM_MESSAGE' && typeof s.content === 'string' && TRANSCRIPT_MSG_RE.test(s.content)) pm = true; }
    else { const h = line.slice(0, 1200); if (/"source"\s*:\s*"USER_EXPLICIT"|"type"\s*:\s*"USER_INPUT"/.test(h)) u = true; if (/"source"\s*:\s*"SYSTEM"/.test(h) && /"type"\s*:\s*"SYSTEM_MESSAGE"/.test(h) && TRANSCRIPT_MSG_RE.test(h)) pm = true; }
  }
  return { ok: true, u, p: pm };
}
export const isSubagentFromTranscript = (pl) => { const i = sniffTranscript(pl); return i.ok && !i.u && i.p; };
export const isParentSessionFromTranscript = (pl) => { const i = sniffTranscript(pl); return i.ok && i.u; };
export function upsertSubagentRoleMap(st, entries) {
  if (!isPlainObject(st.subagentRoleByConvId)) st.subagentRoleByConvId = {};
  let ch = false;
  for (const [cid, role] of entries) if (cid && role && st.subagentRoleByConvId[cid] !== role) { st.subagentRoleByConvId[cid] = role; ch = true; }
  const pairs = Object.entries(st.subagentRoleByConvId);
  if (pairs.length > 60) { st.subagentRoleByConvId = Object.fromEntries(pairs.slice(-60)); ch = true; }
  return ch;
}
export const prunePendingSubagents = (st, now = Date.now()) => { st.pendingSubagentCalls = (Array.isArray(st.pendingSubagentCalls) ? st.pendingSubagentCalls : []).filter((x) => x && Number(x.startedAt || 0) > 0 && now - Number(x.startedAt || 0) <= PENDING_TTL); };
export const invalidateByKill = (st, now) => Object.assign(st, { invalidatedAt: Math.max(now, (st.runtimeVerifyPassedAt || 0) + 1, (st.invalidatedAt || 0) + 1), lastRuntimeVerifyFailed: true, lastRuntimeVerifyFailure: 'VERIFY_ABORTED_BY_KILL', runtimeVerifyPassedAt: 0, runtimeVerifyPlatforms: {}, activeVerifyRun: null });
function collectIds(val, set, d = 0) {
  if (d > 4 || val == null) return;
  if (typeof val === 'string') {
    try { const p = JSON.parse(val); if (p && typeof p === 'object') collectIds(p, set, d + 1); } catch {}
    for (const m of val.matchAll(/(?:conversation[_-]?id|subagentConversationId|agent[_-]?id)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{6,})/gi)) set.add(m[1]);
    for (const u of val.match(UUID_RE) || []) set.add(u);
  } else if (Array.isArray(val)) for (const x of val.slice(0, 20)) collectIds(x, set, d + 1);
  else if (typeof val === 'object') {
    for (const k of ['conversationId', 'conversation_id', 'subagentConversationId', 'agentId', 'agent_id', 'childConversationId']) if (typeof val[k] === 'string' && val[k].trim()) set.add(val[k].trim());
    for (const n of ['data', 'result', 'output', 'content', 'response', 'metadata']) if (val[n] !== undefined) collectIds(val[n], set, d + 1);
  }
}
function recordWriter(st, convId, payload, now) {
  if (!convId) return;
  const id = String(convId);
  if (payload && isSubagentFromTranscript(payload)) { st.knownSubagentConversationIds = [...new Set([...st.knownSubagentConversationIds, id])].slice(-60); return; }
  if (st.knownSubagentConversationIds.includes(id)) return;
  prunePendingSubagents(st, now);
  if (st.parentConversationId && id !== st.parentConversationId && st.pendingSubagentCalls.length > 0) { st.knownSubagentConversationIds = [...new Set([...st.knownSubagentConversationIds, id])].slice(-60); return; }
  if (payload && isParentSessionFromTranscript(payload)) { st.parentConversationId = id; st.knownSubagentConversationIds = st.knownSubagentConversationIds.filter((x) => x !== id); }
  if (!st.writerConversationIds.includes(id)) st.writerConversationIds = [...st.writerConversationIds, id].slice(-20);
}
function recordProductMutation(st, files, now, convId, realPlats, profile, payload) {
  if (!st.cycleStartAt) st.cycleStartAt = now;
  if (!st.firstCodeMutatedAt) st.firstCodeMutatedAt = now;
  Object.assign(st, { codeMutatedAt: now, mutatedFiles: [...new Set([...(st.mutatedFiles || []), ...files])].slice(-80), freezePassedAt: 0, deliveryPassedAt: 0, anyTestPassedAt: 0, runtimeVerifyPassedAt: 0, runtimeVerifyPlatforms: {}, stopBlockCount: 0 });
  recordWriter(st, convId, payload, now);
  for (const f of files) {
    const cls = classifyFileLayer(f, profile);
    const plats = cls.platform === 'sharedCore' ? (realPlats.length > 0 ? realPlats : detectPlatformsFromPath(f)) : cls.platform ? [cls.platform] : detectPlatformsFromPath(f);
    for (const p of plats) if (realPlats.length === 0 || realPlats.includes(p)) {
      if (!st.changedProductPlatforms.includes(p)) st.changedProductPlatforms.push(p);
      if (!st.builtPlatforms.includes(p)) st.builtPlatforms.push(p);
    }
  }
}
const isWeakCmd = (cmd) => !cmd || WEAK_NON_VERIFY_RE.test(cmd) || (() => { const s = unwrapSubshellCommands(cmd); return s.length === 0 || s.every((x) => { const h = extractSegmentHead(x); return !h.firstWord || WEAK_FIRST_WORDS.has(h.firstWord); }); })();

export function evaluatePostToolGate(payload) {
  const toolName = getToolName(payload); const ws = resolveWorkspaceDir(payload); const args = getToolArgs(payload);
  const hasErr = Boolean(payload?.error && String(payload.error).trim());

  if (READ_IMAGE_TOOL_NAMES.has(toolName)) {
    if (hasErr) return {};
    const raw = String(args?.Path ?? args?.path ?? args?.file_path ?? args?.AbsolutePath ?? args?.filePath ?? '').trim();
    if (!raw || !isImageFilePath(raw)) return {};
    const abs = isAbsolute(raw) ? resolve(raw) : resolve(ws, raw);
    let st; try { st = statSync(abs); } catch { return {}; }
    if (!st.isFile() || st.size <= 0 || st.size > 25 * 1024 * 1024) return {};
    const sha = sha256File(abs)?.toLowerCase(); if (!sha) return {};
    const sp = resolveWorkspaceStatePath(ws); const state = loadGateState(sp, ws); const now = Date.now(); const cid = getConversationId(payload);
    const bySub = isSubagentFromTranscript(payload) || Boolean(payload?.isSubagent === true || payload?.parentConversationId || payload?.subagentName || payload?.subagentType || (cid && state.knownSubagentConversationIds?.includes(cid)));
    const role = normalizeSubagentRole(payload?.subagentName || payload?.subagentType || payload?.agent_type || '') || (cid && state.subagentRoleByConvId?.[cid]) || (bySub ? 'subagent' : 'pstack-mode');
    const prev = state.visualInspections[sha];
    if (!(prev && TRUSTED_INSPECTORS.has(String(prev.role || '').toLowerCase()) && !TRUSTED_INSPECTORS.has(String(role || '').toLowerCase()))) {
      const rel = normRelPosix(relative(ws, abs));
      state.visualInspections[sha] = { path: rel && !rel.startsWith('..') ? rel : abs, sha256: sha, inspectedAt: now, bySubagent: bySub, role };
    }
    const ents = Object.entries(state.visualInspections);
    if (ents.length > 64) state.visualInspections = Object.fromEntries(ents.sort((a, b) => Number(a[1]?.inspectedAt || 0) - Number(b[1]?.inspectedAt || 0)).slice(-64));
    let cbClearedMode = '';
    const cbStatus = readCircuitBreakerStatus(ws, state);
    if (cbStatus.tripped && !cbStatus.corrupt) {
      const profile = loadProjectProfile(ws);
      const fp = captureLayeredGitFingerprint(ws, profile);
      const rec = reconcileCircuitBreaker({ workspaceDir: ws, state, fp, profile, host: 'antigravity', contract: null });
      if (rec.writeError) logGateEvent({ event: 'circuit-breaker-io-error', workspaceDir: ws, error: rec.writeError });
      if (rec.action === 'cleared') cbClearedMode = rec.mode || 'reconciled';
    }
    updateSessionHealthAndMaybeWriteHandoff({ workspaceDir: ws, state, toolName, isImageRead: true, transcriptPath: resolveTranscriptPath(payload) || '' });
    saveGateState(sp, state);
    safeRecordCollab('visual-inspection', () => {
      appendCollabLog(ws, { from: role, to: 'all', badge: '👁️ 视觉目检', message: `已目检通过态截图 ${basename(abs)} (sha256=${sha.slice(0, 12)})`, diff: '-', conclusion: 'OK', state });
      if (cbClearedMode) appendCollabLog(ws, { from: 'studio-delivery-gate', to: 'pstack-mode', badge: '🟢 熔断自动解除', title: `视觉目检达标自动清零熔断 (${cbClearedMode})`, message: `通过态截图 ${basename(abs)} 目检入账后满足全部条件，已自动清除 .audit/gate-circuit-breaker.json`, diff: '-', conclusion: 'CLEARED', state });
    });
    return {};
  }
  if (toolName === 'send_message' || toolName === 'sendmessage') {
    safeRecordCollab('send-message', () => {
      const st = loadGateState(resolveWorkspaceStatePath(ws), ws); const cid = getConversationId(payload);
      const isSub = isSubagentFromTranscript(payload) || Boolean(cid && st.knownSubagentConversationIds?.includes(cid));
      let from = normalizeSubagentRole(payload?.subagentName || payload?.subagentType || payload?.agent_type || '') || (cid && st.subagentRoleByConvId?.[cid]) || '';
      if (!from) from = isSub ? (() => { const a = [...new Set((st.pendingSubagentCalls || []).filter((p) => p?.role && Date.now() - Number(p.startedAt || 0) <= PENDING_TTL).map((p) => p.role))]; return a.length === 1 ? a[0] : 'subagent'; })() : 'pstack-mode';
      recordSubagentCompletion(ws, { fromRole: from, toRole: String(args?.Recipient || args?.recipient || args?.to || 'peer').trim() || 'peer', message: String(args?.Message || args?.message || args?.content || '').trim() || `(${toolName})`, hasError: hasErr, error: payload?.error || '', state: st });
    });
    return {};
  }
  if (toolName === 'swarm' || toolName === 'run_workflow') {
    safeRecordCollab('workflow-swarm', () => {
      const title = String(args?.title || args?.name || args?.workflow || args?.action || toolName).trim() || toolName;
      const body = String(args?.brief || args?.Description || args?.description || args?.prompt || args?.task || '').trim();
      recordGateDecisionEvent(ws, { from: 'pstack-mode', to: toolName, agent: 'pstack-mode', task: title, badge: hasErr ? '❌ 并发编排失败' : '🐝 并发编排', title, message: body && body !== title ? body : '', decision: body && body !== title ? `执行并发编排: ${title} — ${body}` : `执行并发编排: ${title}`, diff: hasErr ? String(payload.error) : '-', verificationCmd: toolName, result: hasErr ? 'FAILED' : 'OK' });
    });
    return {};
  }

  const isWrite = WRITE_TOOL_NAMES.has(toolName); const isExec = EXEC_TOOL_NAMES.has(toolName);
  const isSubagent = SUBAGENT_TOOL_NAMES.has(toolName); const isManage = toolName === 'manage_task';
  const isSchedule = toolName === 'schedule';
  if (!isWrite && !isExec && !isSubagent && !isManage && !isSchedule) return {};

  const sp = resolveWorkspaceStatePath(ws); const state = loadGateState(sp, ws); state.workspaceDir = ws;
  const now = Date.now(); const profile = loadProjectProfile(ws); const fp = captureLayeredGitFingerprint(ws, profile);
  let changed = false;
  if (!state.baselineTreeDigest && fp.productCodeDigest) { state.baselineTreeDigest = fp.productCodeDigest; state.baselineCapturedAt = now; changed = true; }
  if (!state.baselineHead && fp.isGit && fp.head && fp.head !== 'UNBORN') { state.baselineHead = fp.head; changed = true; }
  if ((state.bgSuspend?.count || 0) > 0) changed = true;
  state.bgSuspend = { count: 0, firstAt: 0, lastAt: 0, lastToolAt: now };

  if (isSchedule) {
    if (!hasErr) {
      const tids = extractTaskIdsFromPayload(payload);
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
      if (tid && isPlainObject(state.activeVerifyTaskIds) && state.activeVerifyTaskIds[tid]) {
        delete state.activeVerifyTaskIds[tid];
        invalidateByKill(state, now);
        changed = true;
      } else if (tid && ((isPlainObject(state.nonVerifyTaskIds) && state.nonVerifyTaskIds[tid]) || TIMER_TASK_PREFIX_RE.test(tid))) {
        if (isPlainObject(state.nonVerifyTaskIds) && state.nonVerifyTaskIds[tid]) {
          delete state.nonVerifyTaskIds[tid];
          changed = true;
        }
      } else if (state.activeVerifyRun !== null) {
        invalidateByKill(state, now);
        changed = true;
      } else {
        const hasDirtyWork =
          (state.codeMutatedAt || 0) > 0 ||
          (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
          (state.lastPreprodDeployAt || 0) > 0 ||
          (state.runtimeVerifyPassedAt || 0) > 0 ||
          Object.keys(state.runtimeVerifyPlatforms || {}).length > 0 ||
          (fp.codeChangedFiles || []).length > 0;
        if (hasDirtyWork) {
          invalidateByKill(state, now);
          changed = true;
        }
      }
    }
    if (changed) saveGateState(sp, state);
    return {};
  }
  if (isSubagent) {
    const cid = getConversationId(payload);
    if (cid && !state.knownSubagentConversationIds.includes(cid)) state.parentConversationId = cid;
    const idSet = new Set();
    for (const s of [payload?.toolResponse, payload?.tool_response, payload?.toolResult, payload?.result, payload?.output, payload?.toolCall?.result, payload?.toolCall?.output]) collectIds(s, idSet);
    if (cid) idSet.delete(cid);
    const childIds = [...idSet]; const role = extractSubagentRoleFromArgs(args);
    if (childIds.length > 0) { state.knownSubagentConversationIds = [...new Set([...state.knownSubagentConversationIds, ...childIds])].slice(-60); if (role) upsertSubagentRoleMap(state, childIds.map((c) => [c, role])); }
    prunePendingSubagents(state, now);
    if (state.pendingSubagentCalls.length > 0) state.pendingSubagentCalls.splice(Math.max(0, role ? state.pendingSubagentCalls.findIndex((p) => p.role === role) : 0), 1);
    const subErr = hasErr || [payload?.toolResponse, payload?.tool_response, payload?.toolResult, payload?.result, payload?.toolCall?.result].some((s) => isPlainObject(s) && (s.ok === false || s.isError === true));
    let cbClearedMode = '';
    if (role) {
      if (!state.cycleStartAt) state.cycleStartAt = now;
      const e = state.subagents[role] || { lastOkAt: 0, count: 0, mutatedFilesAtAudit: [], lastTreeDigest: null, lastErrorAt: 0 };
      if (subErr) e.lastErrorAt = now;
      else {
        Object.assign(e, { lastOkAt: now, count: (e.count || 0) + 1, lastTreeDigest: fp.productCodeDigest || null });
        if (role === 'pstack-comment-sicko') e.mutatedFilesAtAudit = [...new Set([...(state.mutatedFiles || []), ...(fp.codeChangedFiles || [])])].map(normRelPosix).filter(Boolean).sort();
        state.dispatchedRoles[role] = now;
      }
      state.subagents[role] = e;
      if (!subErr) {
        const cbStatus = readCircuitBreakerStatus(ws, state);
        if (cbStatus.tripped && !cbStatus.corrupt) {
          const rec = reconcileCircuitBreaker({ workspaceDir: ws, state, fp, profile, host: 'antigravity', contract: null });
          if (rec.writeError) logGateEvent({ event: 'circuit-breaker-io-error', workspaceDir: ws, error: rec.writeError });
          if (rec.action === 'cleared') cbClearedMode = rec.mode || 'reconciled';
        }
      }
    }
    updateSessionHealthAndMaybeWriteHandoff({ workspaceDir: ws, state, fp, toolName, transcriptPath: resolveTranscriptPath(payload) || '' });
    saveGateState(sp, state);
    safeRecordCollab('subagent', () => {
      recordSubagentDispatch(ws, {
        role: role || String(args?.TypeName || args?.SubagentType || args?.subagent_type || args?.Role || args?.role || args?.agent || args?.name || 'subagent'),
        title: String(args?.Role || args?.TaskName || args?.Description || args?.description || '').trim(),
        prompt: String(args?.Prompt ?? args?.prompt ?? args?.Task ?? args?.task ?? '').trim(),
        toolName, hasError: subErr, error: payload?.error || '', state,
      });
      if (cbClearedMode) appendCollabLog(ws, { from: 'studio-delivery-gate', to: 'pstack-mode', badge: '🟢 熔断自动解除', title: `角色闭环自动清零熔断 (${cbClearedMode})`, message: `角色 ${role} 入账后满足全部条件，已自动清除 .audit/gate-circuit-breaker.json`, diff: '-', conclusion: 'CLEARED', state });
    });
    return {};
  }

  const realPlats = detectProjectRealPlatforms(ws, profile); const convId = getConversationId(payload);
  if (isWrite && !hasErr) {
    const prod = [];
    for (const e of extractEditedPaths(args, ws)) {
      const cls = classifyFileLayer(e.rel, profile);
      if (cls.layer === 'product_code') prod.push(e.rel);
      else if (cls.layer === 'test_script') { const tp = cls.platform || 'general'; if (!state.changedTestPlatforms.includes(tp)) { state.changedTestPlatforms.push(tp); changed = true; } }
    }
    if (prod.length > 0) { recordProductMutation(state, prod, now, convId, realPlats, profile, payload); changed = true; }
    updateSessionHealthAndMaybeWriteHandoff({ workspaceDir: ws, state, fp, toolName, transcriptPath: resolveTranscriptPath(payload) || '' });
    if (changed) saveGateState(sp, state);
    return {};
  }

  const cmds = getCommandList(args);
  if (cmds.length === 0) { if (changed) saveGateState(sp, state); return {}; }
  const cmd = cmds.join(' ; '); const suiteInfo = discoverFullAcceptSuitesByPlatform(ws, profile);
  const isVerifyCmd = matchesProjectVerifyCommand(cmd, profile, ws) || commandMatchesFullAcceptSuite(cmd, suiteInfo.all, null, ws) || /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd);
  const bgTaskIds = extractTaskIdsFromPayload(payload);
  if (bgTaskIds.length > 0 && !hasErr) {
    const isVerifyBg = isVerifyCmd || (GENERIC_TEST_RE.test(cmd) && !isWeakCmd(cmd));
    const mapKey = isVerifyBg ? 'activeVerifyTaskIds' : 'nonVerifyTaskIds';
    if (!isPlainObject(state[mapKey])) state[mapKey] = {};
    for (const tid of bgTaskIds) state[mapKey][tid] = isVerifyBg ? { startedAt: now, cmd: cmd.slice(0, 160) } : { startedAt: now, tool: toolName };
    state[mapKey] = pruneTaskIdMap(state[mapKey], now);
    changed = true;
  }
  if (KILL_CMD_RE.test(cmd) && (state.activeVerifyRun !== null || TEST_KILL_RE.test(cmd))) { invalidateByKill(state, now); changed = true; }
  if (state.activeVerifyRun && isVerifyCmd) { state.activeVerifyRun = null; changed = true; }
  if (fp.productCodeDigest && state.baselineTreeDigest && fp.productCodeDigest !== state.baselineTreeDigest && fp.productCodeDigest !== (state.lastObservedTreeDigest || state.baselineTreeDigest) && (fp.codeChangedFiles || []).length > 0) {
    state.lastObservedTreeDigest = fp.productCodeDigest; recordProductMutation(state, fp.codeChangedFiles, now, convId, realPlats, profile, payload); changed = true;
  }
  if (/studio-engine\.mjs/i.test(cmd)) {
    changed = true;
    if (/\bintake\b/i.test(cmd) && !hasErr) { if (!state.cycleStartAt) state.cycleStartAt = now; state.intakeAt = now; }
    if (/\bfreeze-and-verify\b/i.test(cmd)) Object.assign(state, hasErr ? { freezePassedAt: 0, lastTestFailed: true, lastTestFailureReason: String(payload.error).slice(0, 200) } : { freezePassedAt: now, anyTestPassedAt: now, lastTestFailed: false, lastTestFailureReason: null, stopBlockCount: 0 });
    if (/\b(?:verify-delivery|auto-cycle)\b/i.test(cmd)) Object.assign(state, hasErr ? { deliveryPassedAt: 0 } : { deliveryPassedAt: now, stopBlockCount: 0 });
    if (/\breport-blocker\b/i.test(cmd) && !hasErr) state.lastBlockerReportAt = now;
  }
  const buildCls = classifyBuildOrReleaseCommand(cmd, profile, ws);
  if (buildCls.kind === 'formal_release' || buildCls.kind === 'candidate_build' || buildCls.kind === 'preprod_deploy') {
    changed = true;
    if (hasErr) recordCommandFailure(state, { cmdStr: cmd, exitCode: 1, errorTail: String(payload.error || 'BUILD_FAILED'), fp, profile, workspaceDir: ws });
    else {
      clearCommandFailureOnSuccess(state, cmd, { profile, workspaceDir: ws }); if (!state.cycleStartAt) state.cycleStartAt = now; recordWriter(state, convId, payload, now);
      const vPlats = buildCls.platforms.filter((p) => realPlats.length === 0 || realPlats.includes(p));
      if (buildCls.kind === 'preprod_deploy') {
        Object.assign(state, { lastPreprodDeployAt: now, lastCandidateBuildAt: now, lastBuildAt: now, stopBlockCount: 0 });
        if (!isPlainObject(state.lastPreprodDeployAtByPlatform)) state.lastPreprodDeployAtByPlatform = {};
        if (!isPlainObject(state.lastCandidateBuildAtByPlatform)) state.lastCandidateBuildAtByPlatform = {};
        const pPlats = vPlats.length > 0 ? vPlats : (realPlats.includes('server') ? ['server'] : []);
        for (const p of pPlats) {
          if (!state.builtPlatforms.includes(p)) state.builtPlatforms.push(p);
          state.lastPreprodDeployAtByPlatform[p] = now;
          state.lastCandidateBuildAtByPlatform[p] = now;
          delete state.runtimeVerifyPlatforms[p];
        }
        if (pPlats.length === 0) Object.assign(state, { lastUnscopedCandidateBuildAt: now, runtimeVerifyPassedAt: 0, runtimeVerifyPlatforms: {} });
      } else {
        let approved = false;
        if (buildCls.kind === 'formal_release') {
          const r = resolveProjectRobotReadiness(ws, profile, buildCls.scopedSinglePlatform ? [buildCls.scopedSinglePlatform] : (vPlats.length > 0 ? vPlats : realPlats), realPlats);
          if (r.status === 'READY' && r.targets.length > 0) approved = r.targets.every((t) => inspectValidRuntimeProofOnDisk(ws, { platform: t.key, sinceMs: getRequiredFreshSince(state, t.platform || t.key), fp, currentTreeDigest: fp.productCodeDigest, invalidatedAt: state.invalidatedAt || 0, profile }).ok);
        }
        if (approved) Object.assign(state, { lastFormalReleaseAt: now, formalReleaseTreeDigest: fp.productCodeDigest || null, stopBlockCount: 0 });
        else {
          Object.assign(state, { lastCandidateBuildAt: now, lastBuildAt: now, stopBlockCount: 0 });
          if (!isPlainObject(state.lastCandidateBuildAtByPlatform)) state.lastCandidateBuildAtByPlatform = {};
          for (const p of vPlats) { if (!state.builtPlatforms.includes(p)) state.builtPlatforms.push(p); state.lastCandidateBuildAtByPlatform[p] = now; delete state.runtimeVerifyPlatforms[p]; }
          if (vPlats.length === 0) Object.assign(state, { lastUnscopedCandidateBuildAt: now, runtimeVerifyPassedAt: 0, runtimeVerifyPlatforms: {} });
        }
      }
    }
  }
  if (isDesktopDeliveryCommand(cmd) && !hasErr) { changed = true; if (!state.cycleStartAt) state.cycleStartAt = now; state.deliveredToDesktopAt = now; state.deliveredTargets = [...new Set([...(state.deliveredTargets || []), cmd.slice(0, 512)])].slice(-10); recordWriter(state, convId, payload, now); }
  if (isLiveInstallOrDeployCommand(cmd, ws).hit && !hasErr) { changed = true; if (!state.cycleStartAt) state.cycleStartAt = now; state.lastLiveInstallAt = now; recordWriter(state, convId, payload, now); }

  const isProjVerify = matchesProjectVerifyCommand(cmd, profile, ws);
  const isGenTest = !isProjVerify && GENERIC_TEST_RE.test(cmd) && !isWeakCmd(cmd);
  const cmdIdent = extractEarlyStopIdentity(cmd, profile, ws);
  const activeLeafSegs = unwrapSubshellCommands(cmd, 0, { leafOnly: true })
    .map(stripInlineShellComment)
    .filter((s) => s && !isPassiveContextOrAssignSegment(s));
  const isSingleRunVerified =
    activeLeafSegs.length === 1 && /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(activeLeafSegs[0]);
  const skipDupEarlyStop = Boolean(
    isSingleRunVerified &&
    state.lastRunVerifiedEvent &&
    now - Number(state.lastRunVerifiedEvent.finishedAt || 0) <= 15000 &&
    state.lastRunVerifiedEvent.sig === cmdIdent.key,
  );
  if (skipDupEarlyStop) {
    state.lastRunVerifiedEvent = null;
    changed = true;
  }
  const tryLesson = (plat, reason) => { if (reason && (state.mutatedFiles.length > 0 || (fp.codeChangedFiles || []).length > 0)) try { recordAutoLessonOnRecovery({ workspaceDir: ws, platform: plat, failureRecord: { symptom: reason, cmdStr: cmd }, mutatedFiles: [...state.mutatedFiles, ...(fp.codeChangedFiles || [])] }); } catch {} };
  if (isProjVerify) {
    changed = true;
    const em = cmd.match(/--platform(?:=|\s+)["']?([a-z0-9_-]+)["']?/i);
    const tPlats = em ? [normalizeEvidencePlatformToken(em[1])].filter(Boolean) : detectPlatformFromText(cmd);
    const evFail = checkRecentEvidenceFailure(ws, now - 60000, { coveredPlatforms: tPlats, explicitOutputPaths: extractExplicitOutputPathsFromCommand(ws, cmd) });
    if (hasErr || evFail) {
      const m = evFail || String(payload.error || 'EXIT_NON_ZERO').slice(0, 200);
      Object.assign(state, { lastRuntimeVerifyFailed: true, lastRuntimeVerifyFailure: m, runtimeVerifyPassedAt: 0 });
      for (const p of tPlats) delete state.runtimeVerifyPlatforms[p];
      if (!skipDupEarlyStop) recordCommandFailure(state, { cmdStr: cmd, exitCode: 1, errorTail: m, fp, profile, workspaceDir: ws });
    } else {
      const cl = skipDupEarlyStop ? { cleared: false, previousRecord: null } : clearCommandFailureOnSuccess(state, cmd, { profile, workspaceDir: ws });
      for (const plat of tPlats.length > 0 ? tPlats : ['runtime']) {
        const proof = inspectValidRuntimeProofOnDisk(ws, { platform: plat, sinceMs: getRequiredFreshSince(state, plat), fp, currentTreeDigest: fp.productCodeDigest, invalidatedAt: state.invalidatedAt || 0, profile });
        if (proof.ok) {
          const prev = (state.lastRuntimeVerifyFailed || cl.previousRecord) ? (cl.previousRecord?.lastErrorTail || state.lastRuntimeVerifyFailure || '') : '';
          Object.assign(state, { lastRuntimeVerifyFailed: false, lastRuntimeVerifyFailure: null, runtimeVerifyPassedAt: now, anyTestPassedAt: now, lastTestFailed: false, stopBlockCount: 0 });
          state.runtimeVerifyPlatforms[plat] = { at: now, source: proof.source, path: proof.path };
          tryLesson(plat, prev);
        }
      }
    }
  } else if (isGenTest) {
    changed = true;
    if (hasErr) { const m = String(payload.error || 'TEST_FAILED').slice(0, 200); Object.assign(state, { lastTestFailed: true, lastTestFailureReason: m }); if (!skipDupEarlyStop) recordCommandFailure(state, { cmdStr: cmd, exitCode: 1, errorTail: m, fp, profile, workspaceDir: ws }); }
    else { const cl = skipDupEarlyStop ? { cleared: false, previousRecord: null } : clearCommandFailureOnSuccess(state, cmd, { profile, workspaceDir: ws }); const prev = (state.lastTestFailed || cl.previousRecord) ? (cl.previousRecord?.lastErrorTail || state.lastTestFailureReason || '') : ''; Object.assign(state, { anyTestPassedAt: now, lastTestFailed: false, lastTestFailureReason: null }); tryLesson('all', prev); }
  }
  updateSessionHealthAndMaybeWriteHandoff({ workspaceDir: ws, state, fp, toolName, transcriptPath: resolveTranscriptPath(payload) || '' });
  if (changed) saveGateState(sp, state);

  safeRecordCollab('exec', () => {
    if (/\blog-decision\.mjs\b/i.test(cmd) || /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd)) return;
    const em = /studio-engine\.mjs/i.test(cmd) ? cmd.match(ENGINE_SUBCMD_RE) : null;
    if (em) {
      const sub = em[1].toLowerCase(); const label = ENGINE_SUBCMD_LABELS[sub] || sub;
      recordGateDecisionEvent(ws, { from: 'pstack-mode', to: 'studio-engine.mjs', agent: 'studio-engine.mjs', task: sub, badge: hasErr ? '❌ 治理门禁失败' : '⚙️ 治理引擎', title: `治理引擎 ${sub}（${label}）`, message: cmd, decision: `执行治理引擎 ${sub}（${label}）`, diff: hasErr ? String(payload.error) : '-', verificationCmd: cmd, result: hasErr ? 'FAILED' : 'OK' });
    } else if (isProjVerify || isGenTest) {
      const failed = hasErr || (isProjVerify && state.lastRuntimeVerifyFailed); const role = isProjVerify ? 'pstack-qa-monkey' : 'pstack-builder';
      appendDecisionTsv(ws, { agent: role, task: isProjVerify ? 'project-verify' : 'automated-test', decision: isProjVerify ? '执行项目验证命令' : '执行自动化测试', verificationCmd: cmd, result: failed ? 'FAILED' : 'PASS' });
      if (isProjVerify || failed) appendCollabLog(ws, { from: role, to: 'pstack-mode', badge: failed ? '❌ 验证失败' : '✅ 验证通过', title: isProjVerify ? '项目验证' : '自动化测试', message: cmd, diff: failed ? String(payload.error || state.lastRuntimeVerifyFailure || 'EXIT_NON_ZERO') : '-', conclusion: failed ? 'FAILED' : 'PASS' });
    }
  });
  return {};
}
