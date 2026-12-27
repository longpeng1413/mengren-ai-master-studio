import { appendFileSync, closeSync, existsSync, lstatSync, mkdirSync, openSync, readSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { isSensitivePath, scrubText } from './fs-safety.mjs';

export const COLLAB_LOG_HEADER = '# 💬 AI 大师团队实时群聊直播（自动维护）\n\n---\n';
export const DECISIONS_TSV_HEADER = 'timestamp\tagent\ttask\tdecision\tverification_cmd\tresult\n';

const ENG = '⚙️ 确定性治理引擎 (studio-engine.mjs)';
const SW = '🐝 并发编排集群 (swarm)';
const SUB = '🤖 协作子智能体';

export const ROLE_DISPLAY_MAP = {
  'pstack-mode': '👔 研发总管 (pstack-mode)',
  'pstack-architect': '🏗️ 首席架构师 (pstack-architect)',
  'pstack-builder': '🛠️ 主力研发大师 (pstack-builder)',
  'pstack-qa-monkey': '🐒 真机混乱猴子 (pstack-qa-monkey)',
  'pstack-comment-sicko': '🌿 代码除草园丁 (pstack-comment-sicko)',
  'studio-engine.mjs': ENG,
  'studio-engine': ENG,
  'studio-delivery-gate': '🛡️ 交付终审门禁 (studio-delivery-gate)',
  swarm: SW,
  run_workflow: SW,
  all: '📢 全员群',
  subagent: SUB,
  peer: SUB,
};

export const ENGINE_SUBCMD_LABELS = {
  intake: '建单立合同',
  'audit-verify-skill': '审技能',
  'freeze-and-verify': '冻结验',
  'audit-qa-report': '反假绿',
  'sync-regressions': '回归',
  'backfill-lesson': '回填',
  'verify-delivery': '终审',
  'verify-bundle': '打包',
  'report-blocker': '阻塞',
};

export const COLLAB_DIVERGENCE_RE = /分歧|驳回|否决|反对|退回|冲突|风险|警告|阻塞|拒绝|拦截|不建议|不认可/;
export const CANONICAL_SUBAGENT_ROLES = new Set(
  Object.keys(ROLE_DISPLAY_MAP).filter((k) => k.startsWith('pstack-') && k !== 'pstack-mode'),
);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MARKERS = '.git,package.json,Cargo.toml,pyproject.toml,go.mod,pubspec.yaml,.agents/studio-project.json'.split(
  ',',
);
const tr = (v) => String(v ?? '').trim();
const isoSec = (d = new Date()) => d.toISOString().slice(0, 19).replace('T', ' ');
const clip = (s, n, te) => {
  if (!(n > 0 && s.length > n)) return s;
  const p = s.slice(0, Math.max(1, n - 1));
  return `${te ? p.trimEnd() : p}…`;
};

export const redactSensitiveText = (raw) => scrubText(raw).replace(/(--passwd(?:=|\s+)["']?)([^\s"']+)/gi, '$1***');

const cleanLine = (raw, n, te, re, rep) => {
  const s = redactSensitiveText(raw).replace(/[\t\r\n]+/g, ' ');
  return clip((re ? s.replace(re, rep) : s).trim(), n, te);
};
export const scrubCollabText = (raw, maxLen = 240) => cleanLine(raw, maxLen, false, /\|/g, '｜');
const scrubIn = (raw, n = 200) => cleanLine(raw, n, true, /```/g, "'''");

export function sanitizeTsvCell(raw, maxLen = 240) {
  const s = cleanLine(raw, maxLen, false);
  return /^[=+\-@]/.test(s) ? `'${s}` : s;
}

export function formatRoleDisplay(rawRole, state = null) {
  const raw = tr(rawRole);
  const mode = ROLE_DISPLAY_MAP['pstack-mode'];
  if (!raw) return mode;
  if (state?.parentConversationId === raw) return '👔 研发总管（主会话） (pstack-mode)';
  const m = state?.subagentRoleByConvId?.[raw];
  if (typeof m === 'string' && m.trim()) return formatRoleDisplay(m);
  const k = raw.toLowerCase().replace(/^@/, '');
  const tok = k.match(/\bpstack-[a-z-]+\b/)?.[0];
  return (
    ROLE_DISPLAY_MAP[k] ||
    (CANONICAL_SUBAGENT_ROLES.has(tok) && ROLE_DISPLAY_MAP[tok]) ||
    (UUID_RE.test(raw) ? `${SUB} (${raw.slice(0, 8)})` : scrubIn(raw, 60) || mode)
  );
}

export function formatCollabBody(raw, maxLen = 600) {
  const s = clip(
    redactSensitiveText(raw)
      .replace(/\r\n|\r/g, '\n')
      .replace(/```/g, "'''")
      .replace(/\n{3,}/g, '\n\n')
      .trim(),
    maxLen,
    true,
  );
  return s ? s.replace(/^/gm, '> ').replace(/^> $/gm, '>') : '';
}

export function formatCollabMessageBlock(e = {}, state = null) {
  const st = state || e.state || null;
  const t = tr(e.timestamp);
  const tm = t.match(/^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})/);
  const d = t && !tm ? new Date(t) : null;
  const ts = tm ? `${tm[1]} ${tm[2]}` : d && !Number.isNaN(d.getTime()) ? isoSec(d) : (t && scrubIn(t, 64)) || isoSec();
  const [ti, ms] = [tr(e.title), tr(e.message)];
  const q =
    ti || ms
      ? [ti && `> **${scrubIn(ti, 160)}**`, ms && formatCollabBody(ms, 600)].filter(Boolean).join('\n')
      : formatCollabBody(tr(e.action) || '-', 600);
  const diff = scrubIn(e.diff ?? '', 200);
  const head = `### [${ts}] ${formatRoleDisplay(e.from, st)} → ${formatRoleDisplay(e.to || 'all', st)} · ${scrubIn(e.badge || '💬 协作', 48) || '💬 协作'}`;
  const warn = diff && diff !== '-' ? `- ⚠️ **分歧 / 风险**：${diff}\n` : '';
  return `\n${head}\n\n${q || '> -'}\n\n${warn}- 📌 **结论**：${scrubIn(e.conclusion || '-', 160) || '-'}\n`;
}

const okStat = (p, dir) => {
  try {
    const st = lstatSync(p);
    return !st.isSymbolicLink() && (dir ? st.isDirectory() : st.isFile());
  } catch (err) {
    return !dir && err?.code === 'ENOENT';
  }
};

export function canWriteAuditLedgers(ws) {
  if (process.env.STUDIO_DISABLE_COLLAB_LOG === '1' || typeof ws !== 'string' || !ws) return false;
  const root = resolve(ws);
  if (
    !existsSync(root) ||
    /(?:^|[\\/])private(?:$|[\\/])/i.test(root) ||
    isSensitivePath(root) ||
    !MARKERS.some((m) => existsSync(join(root, m)))
  )
    return false;
  const dir = join(root, '.audit');
  const hasD = existsSync(dir);
  if ((!existsSync(join(root, '.agents', 'studio-project.json')) && !hasD) || (hasD && !okStat(dir, true)))
    return false;
  return okStat(join(dir, 'agent_collab_log.md'), false) && okStat(join(dir, 'decisions.tsv'), false);
}

function writeLedger(ws, file, header, content, ensureNl = false) {
  try {
    if (!canWriteAuditLedgers(ws)) return false;
    const dir = join(resolve(ws), '.audit');
    mkdirSync(dir, { recursive: true });
    const p = join(dir, file);
    let pre = '';
    try {
      const st = lstatSync(p);
      if (st.isSymbolicLink() || !st.isFile()) return false;
      if (ensureNl && st.size > 0) {
        const b = Buffer.alloc(1);
        const fd = openSync(p, 'r');
        try {
          if (readSync(fd, b, 0, 1, st.size - 1) > 0 && b[0] !== 0x0a) pre = '\n';
        } finally {
          closeSync(fd);
        }
      }
    } catch {
      appendFileSync(p, header, 'utf8');
    }
    appendFileSync(p, pre + content, 'utf8');
    return true;
  } catch {
    return false;
  }
}

export const appendCollabLogEntry = (ws, e = {}) =>
  writeLedger(ws, 'agent_collab_log.md', COLLAB_LOG_HEADER, formatCollabMessageBlock(e, e.state || null), true);

export function appendDecisionLedgerRow(ws, e = {}) {
  const now = new Date().toISOString();
  const c = (v, n, d = '-') => sanitizeTsvCell(v || d, n) || d;
  return writeLedger(
    ws,
    'decisions.tsv',
    DECISIONS_TSV_HEADER,
    `${[
      c(e.timestamp, 64, now),
      c(e.agent, 64, 'pstack-mode'),
      c(e.task, 160),
      c(e.decision, 240),
      c(e.verificationCmd ?? e.verification_cmd, 220),
      c(e.result, 120),
    ].join('\t')}\n`,
  );
}

export const appendCollabLog = appendCollabLogEntry;
export const appendDecisionTsv = appendDecisionLedgerRow;

export function recordSubagentDispatch(ws, o = {}) {
  const to = tr(o.role) || 'subagent';
  const [t, p, tn] = [tr(o.title), tr(o.prompt), o.toolName || 'invoke_subagent'];
  return recordGateDecisionEvent(ws, {
    from: 'pstack-mode',
    to,
    agent: to,
    task: t || p || tn,
    badge: o.hasError ? '❌ 派单失败' : '📋 派单',
    title: t !== p ? t : '',
    message: p || t || tn,
    decision: `子智能体 (${to})`,
    diff: o.hasError ? String(o.error || 'ERR') : '-',
    verificationCmd: tn,
    result: o.hasError ? 'FAILED' : 'OK',
    state: o.state,
  });
}

export function recordSubagentCompletion(ws, o = {}) {
  const text = tr(o.message);
  const div = COLLAB_DIVERGENCE_RE.test(text);
  return {
    okCollab: appendCollabLogEntry(ws, {
      from: o.fromRole || 'subagent',
      to: o.toRole || 'pstack-mode',
      badge: o.hasError ? '❌ 失败' : div ? '⚠️ 含分歧/风险' : '💬 消息',
      message: text || '-',
      diff: o.hasError ? String(o.error || 'ERR') : '-',
      conclusion: o.hasError ? 'ERROR' : div ? '已标分歧/风险' : 'OK',
      state: o.state,
    }),
  };
}

export function recordGateDecisionEvent(ws, o = {}) {
  const from = o.from || 'studio-delivery-gate';
  const res = o.result || 'OK';
  return {
    okCollab: appendCollabLogEntry(ws, {
      from,
      to: o.to || 'pstack-mode',
      badge: o.badge || '🛡️ 门禁',
      title: o.title || '',
      message: o.message || '',
      diff: o.diff ?? '-',
      conclusion: o.conclusion || res,
      state: o.state || null,
    }),
    okTsv: appendDecisionLedgerRow(ws, {
      agent: o.agent || from,
      task: o.task || 'stop-gate',
      decision: o.decision || o.title || o.message || '-',
      verificationCmd: o.verificationCmd || 'Stop',
      result: res,
    }),
  };
}
