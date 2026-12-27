import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { isPlainObject, normRelPosix, normalizePathKey } from '../core/fs-safety.mjs';
import { splitShellSegments, tokenizeShellWords } from '../core/shell-parse.mjs';
import { collectRobotConfigEntries, commandMatchesSuiteList } from '../core/robot-registry.mjs';
import { TRUSTED_INSPECTORS, getGateStatePath, getRequiredFreshSince } from '../core/blocker-circuit.mjs';
import { CANONICAL_SUBAGENT_ROLES } from '../core/collab-ledger.mjs';

export { CANONICAL_SUBAGENT_ROLES, TRUSTED_INSPECTORS, getRequiredFreshSince };
export const GEMINI_DIR = process.env.STUDIO_GEMINI_DIR || join(homedir(), '.gemini');
export const GEMINI_CONFIG_DIR = process.env.STUDIO_GEMINI_CONFIG_DIR || join(GEMINI_DIR, 'config');
const DIAG_LOG = join(GEMINI_DIR, 'antigravity', 'scratch', 'studio-delivery-gate.log');
export const PENDING_TTL = 30 * 60 * 1000;
export const WRITE_TOOL_NAMES = new Set([
  'edit_file',
  'write_file',
  'write_to_file',
  'replace_file_content',
  'multi_replace_file_content',
  'mcp_agy-fast_fast_apply_edits',
  'edit',
  'write',
  'multiedit',
  'notebookedit',
]);
export const EXEC_TOOL_NAMES = new Set(['run_command', 'bash', 'shell', 'mcp_agy-fast_fast_run_checks']);
export const SUBAGENT_TOOL_NAMES = new Set(['invoke_subagent', 'agent', 'task']);
export const READ_IMAGE_TOOL_NAMES = new Set(['read_file', 'view_file', 'read']);
const CODE_MARKERS = [
  '.git',
  'package.json',
  'Cargo.toml',
  'pyproject.toml',
  'requirements.txt',
  'pubspec.yaml',
  'go.mod',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'src-tauri',
  'manifest.json',
];
const RUNTIME_VERIFY_RE =
  /\b(?:verify-[a-z0-9_-]+\.(?:mjs|js|ts|sh|ps1|py)|robot-[a-z0-9_-]+\.(?:ps1|py|sh|mjs|js|ts)|full-accept(?:-[a-z0-9_-]+)?\.(?:ps1|py|sh|mjs|js|ts)|ui-probe|e2e(?:-robot)?(?:-[a-z0-9_-]+)?\.(?:mjs|js|ts|py|sh|ps1)|playwright\s+test|cypress\s+run|npm\s+run\s+(?:verify:(?:ui|e2e|android|desktop|smoke|real|accept|full|all)(?::\S+)?|robot:\S+)|adb\s+shell\s+(?:am\s+instrument|monkey|dumpsys\s+gfxinfo)|gradle(?:w)?\b[^\r\n]*\bconnected[a-z0-9_]*androidtest\b|flutter\s+drive\b|flutter\s+test\b[^\r\n]*integration_test|pytest\b[^\r\n]*(?:e2e|robot|accept|ui[_-]probe|real))\b/i;
export const WEAK_NON_VERIFY_RE = /\b(?:doctor|--help|-h|--version|adb\s+devices|adb\s+forward\s+--list)\b/i;
const SINGLE_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const TRANSCRIPT_MSG_RE =
  /\[Message\]\s+timestamp=([^\s]+)\s+sender=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=\s|\\n|$)/i;

export const logGateEvent = (entry) => {
  if (process.env.STUDIO_HOOK_DISABLE_LOG !== '1')
    try {
      mkdirSync(dirname(DIAG_LOG), { recursive: true });
      appendFileSync(DIAG_LOG, JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n', 'utf8');
    } catch {}
};
export const safeRecordCollab = (label, fn) => {
  try {
    fn();
  } catch (e) {
    logGateEvent({ event: 'collab-ledger-error', label, error: e instanceof Error ? e.message : String(e) });
  }
};
export const isCodeProject = (dir) =>
  Boolean(dir && existsSync(dir) && CODE_MARKERS.some((m) => existsSync(join(dir, m))));
export const resolveWorkspaceDir = (p) => {
  const c = [...(Array.isArray(p?.workspacePaths) ? p.workspacePaths : []), p?.cwd].filter(Boolean).map(String);
  return c.map((d) => resolve(d)).find((a) => existsSync(a)) || (c[0] ? resolve(c[0]) : process.cwd());
};
export function resolveWorkspaceStatePath(ws) {
  return getGateStatePath(ws || process.cwd());
}
export const getToolName = (p) => String(p?.toolCall?.name || p?.tool_name || p?.toolName || '').toLowerCase();
export const getToolArgs = (p) => p?.toolCall?.args || p?.tool_input || p?.toolInput || {};
export const getConversationId = (p) => String(p?.conversationId || p?.session_id || '');

const MCP_INNER_TOOL_ALIASES = new Map([
  ['apply_edits', 'mcp_agy-fast_fast_apply_edits'],
  ['fast_apply_edits', 'mcp_agy-fast_fast_apply_edits'],
  ['run_checks', 'mcp_agy-fast_fast_run_checks'],
  ['fast_run_checks', 'mcp_agy-fast_fast_run_checks'],
  ['batch_search', 'mcp_agy-fast_fast_batch_search'],
  ['read_slices', 'mcp_agy-fast_fast_read_slices'],
  ['quick_outline', 'mcp_agy-fast_fast_quick_outline'],
]);

function normalizeUnwrappedToolName(raw) {
  const s = String(raw || '')
    .trim()
    .toLowerCase();
  return MCP_INNER_TOOL_ALIASES.get(s) || s;
}

export function getCommandList(a, toolName = '') {
  if (!isPlainObject(a)) return [];
  const cmds = [];
  if (Array.isArray(a.commands)) {
    for (const c of a.commands) {
      const s = typeof c === 'string' ? c : String(c?.command || '');
      if (s.trim()) cmds.push(s.trim());
    }
  }
  for (const k of ['CommandLine', 'commandLine', 'command']) {
    if (typeof a[k] === 'string' && a[k].trim()) cmds.push(a[k].trim());
  }
  if (typeof a.verify === 'string' && a.verify.trim()) cmds.push(a.verify.trim());
  const act = String(a.Action || a.action || '').toLowerCase();
  if ((toolName === 'manage_task' || act === 'send_input') && act === 'send_input') {
    const inp = String(a.Input ?? a.input ?? '').trim();
    if (inp) cmds.push(inp);
  }
  return cmds;
}

export function extractEditedPaths(args, effectiveCwdOrWs, baseWs = null) {
  const baseForResolve = (() => {
    const rawCwd =
      typeof args?.cwd === 'string' && args.cwd.trim()
        ? args.cwd.trim()
        : typeof args?.Cwd === 'string' && args.Cwd.trim()
          ? args.Cwd.trim()
          : '';
    if (rawCwd) {
      return isAbsolute(rawCwd) ? resolve(rawCwd) : resolve(baseWs || effectiveCwdOrWs || process.cwd(), rawCwd);
    }
    return effectiveCwdOrWs || process.cwd();
  })();
  const relRoot = baseWs || effectiveCwdOrWs || '';
  const raw = ['Path', 'path', 'TargetFile', 'file_path']
    .map((k) => args?.[k])
    .filter((v) => typeof v === 'string' && v.trim());
  const collectEdits = (val) => {
    if (Array.isArray(val)) return val;
    if (typeof val === 'string' && val.trim()) {
      try {
        const parsed = JSON.parse(val);
        if (Array.isArray(parsed)) return parsed;
      } catch {}
    }
    return [];
  };
  for (const e of [...collectEdits(args?.edits), ...collectEdits(args?.Edits)]) {
    const ep =
      typeof e?.path === 'string' && e.path.trim()
        ? e.path.trim()
        : typeof e?.Path === 'string' && e.Path.trim()
          ? e.Path.trim()
          : '';
    if (ep) raw.push(ep);
  }
  return raw.map((p) => {
    const abs = isAbsolute(p) ? resolve(p) : resolve(baseForResolve, p);
    const rel = relRoot ? normRelPosix(relative(relRoot, abs)) : normRelPosix(abs);
    const insideWorkspace = Boolean(relRoot && rel && !rel.startsWith('..') && !isAbsolute(rel));
    return { raw: p, abs, rel, insideWorkspace };
  });
}

export function extractToolInvocation(payload, ws = '') {
  const rawToolName = getToolName(payload);
  let toolName = rawToolName;
  let args = getToolArgs(payload);

  if (rawToolName === 'call_mcp_tool' && isPlainObject(args)) {
    const innerName = normalizeUnwrappedToolName(args.ToolName || args.toolName || args.tool_name || '');
    let innerArgs = args.Arguments ?? args.arguments ?? {};
    if (typeof innerArgs === 'string') {
      try {
        innerArgs = JSON.parse(innerArgs);
      } catch {
        innerArgs = {};
      }
    }
    if (innerName) toolName = innerName;
    if (isPlainObject(innerArgs)) args = innerArgs;
  }

  const baseWs = ws || resolveWorkspaceDir(payload);
  const rawCwd =
    typeof args?.cwd === 'string' && args.cwd.trim()
      ? args.cwd.trim()
      : typeof args?.Cwd === 'string' && args.Cwd.trim()
        ? args.Cwd.trim()
        : '';
  const effectiveCwd = rawCwd
    ? isAbsolute(rawCwd)
      ? resolve(rawCwd)
      : resolve(baseWs || process.cwd(), rawCwd)
    : baseWs || process.cwd();

  const editedPaths = extractEditedPaths(args, effectiveCwd, baseWs);
  const commands = getCommandList(args, toolName);

  return {
    rawToolName,
    toolName,
    args,
    effectiveCwd,
    editedPaths,
    commands,
    isWriteTool: WRITE_TOOL_NAMES.has(toolName) || editedPaths.length > 0,
    isExecTool: EXEC_TOOL_NAMES.has(toolName) || commands.length > 0,
    isSubagentTool: SUBAGENT_TOOL_NAMES.has(toolName),
    isReadImageTool: READ_IMAGE_TOOL_NAMES.has(toolName),
    isManageTask: toolName === 'manage_task',
  };
}

export function extractExplicitOutputPathsFromCommand(root, cmdOrArgs) {
  const groups = Array.isArray(cmdOrArgs)
    ? cmdOrArgs.length === 1 && /\s/.test(String(cmdOrArgs[0] || ''))
      ? splitShellSegments(cmdOrArgs[0]).map(tokenizeShellWords)
      : [cmdOrArgs.map((a) => String(a || '').replace(/^["']|["']$/g, '')).filter(Boolean)]
    : typeof cmdOrArgs === 'string'
      ? splitShellSegments(cmdOrArgs).map(tokenizeShellWords)
      : [];
  const base = root ? resolve(root) : process.cwd();
  const out = [];
  const seen = new Set();
  const push = (v) => {
    const c = String(v || '')
      .trim()
      .replace(/^["']|["']$/g, '');
    if (!c || c.startsWith('-')) return;
    const a = isAbsolute(c) ? resolve(c) : resolve(base, c);
    const k = normalizePathKey(a);
    if (!seen.has(k)) {
      seen.add(k);
      out.push(a);
    }
  };
  for (const toks of groups)
    for (let i = 0; i < toks.length; i++) {
      const eq = toks[i].match(/^(?:--out|--report|--output|--json-out|-o)=(.+)$/);
      if (eq) push(eq[1]);
      else if (/^(?:--out|--report|--output|--json-out|-o)$/.test(toks[i]) && i + 1 < toks.length) push(toks[++i]);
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
  const rc = collectRobotConfigEntries(profile).map((e) => e.cmd);
  return rc.length > 0 && commandMatchesSuiteList(cmd, rc, null, ws);
}

export function normalizeSubagentRole(raw) {
  const s = String(raw || '')
    .trim()
    .replace(/^"|"$/g, '')
    .trim()
    .toLowerCase()
    .replace(/^@/, '');
  if (CANONICAL_SUBAGENT_ROLES.has(s)) return s;
  const m = s.match(/\b(pstack-(?:architect|builder|comment-sicko|qa-monkey))\b/);
  return m && CANONICAL_SUBAGENT_ROLES.has(m[1]) ? m[1] : null;
}

export const extractSubagentRoleFromArgs = (args) =>
  isPlainObject(args)
    ? ['TypeName', 'SubagentType', 'subagent_type', 'subagentType', 'agent', 'role', 'Role', 'name']
        .map((k) => normalizeSubagentRole(args[k]))
        .find(Boolean) || null
    : null;

export function resolveTranscriptPath(p) {
  const ex = p?.transcriptPath || p?.transcript_path;
  if (typeof ex === 'string' && ex.trim() && existsSync(ex.trim())) return ex.trim();
  if (process.env.STUDIO_GATE_STATE_DIR) return null;
  const id = getConversationId(p);
  const fb =
    id && SINGLE_UUID_RE.test(id)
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
    if (fd !== -1)
      try {
        closeSync(fd);
      } catch {}
  }
  let u = false;
  let pm = false;
  for (const line of chunk
    .split(/\r?\n/)
    .filter((l) => l.trim())
    .slice(0, 16)) {
    let s = null;
    try {
      s = JSON.parse(line);
    } catch {}
    if (isPlainObject(s)) {
      if (s.source === 'USER_EXPLICIT' || s.type === 'USER_INPUT') u = true;
      if (
        s.source === 'SYSTEM' &&
        s.type === 'SYSTEM_MESSAGE' &&
        typeof s.content === 'string' &&
        TRANSCRIPT_MSG_RE.test(s.content)
      )
        pm = true;
    } else {
      const h = line.slice(0, 1200);
      if (/"source"\s*:\s*"USER_EXPLICIT"|"type"\s*:\s*"USER_INPUT"/.test(h)) u = true;
      if (/"source"\s*:\s*"SYSTEM"/.test(h) && /"type"\s*:\s*"SYSTEM_MESSAGE"/.test(h) && TRANSCRIPT_MSG_RE.test(h))
        pm = true;
    }
  }
  return { ok: true, u, p: pm };
}

export const isSubagentFromTranscript = (pl) => {
  const i = sniffTranscript(pl);
  return i.ok && !i.u && i.p;
};
export const isParentSessionFromTranscript = (pl) => {
  const i = sniffTranscript(pl);
  return i.ok && i.u;
};

export function upsertSubagentRoleMap(st, entries) {
  if (!isPlainObject(st.subagentRoleByConvId)) st.subagentRoleByConvId = {};
  let ch = false;
  for (const [cid, role] of entries)
    if (cid && role && st.subagentRoleByConvId[cid] !== role) {
      st.subagentRoleByConvId[cid] = role;
      ch = true;
    }
  const pairs = Object.entries(st.subagentRoleByConvId);
  if (pairs.length > 60) {
    st.subagentRoleByConvId = Object.fromEntries(pairs.slice(-60));
    ch = true;
  }
  return ch;
}

export const prunePendingSubagents = (st, now = Date.now()) => {
  st.pendingSubagentCalls = (Array.isArray(st.pendingSubagentCalls) ? st.pendingSubagentCalls : []).filter(
    (x) => x && Number(x.startedAt || 0) > 0 && now - Number(x.startedAt || 0) <= PENDING_TTL,
  );
};
