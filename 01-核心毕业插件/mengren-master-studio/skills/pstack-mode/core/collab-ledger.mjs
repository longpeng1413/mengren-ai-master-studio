import { appendFileSync, closeSync, existsSync, lstatSync, mkdirSync, openSync, readSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { isSensitivePath } from './fs-safety.mjs';

export const COLLAB_LOG_HEADER =
  '# 💬 AI 大师团队实时群聊直播（自动维护）\n\n' +
  '> 编辑器右侧分屏打开本文件，即可零打扰实时围观五岗大师派单原话、分歧交锋与门禁实测结论。\n\n' +
  '---\n';

export const DECISIONS_TSV_HEADER = 'timestamp\tagent\ttask\tdecision\tverification_cmd\tresult\n';

export const ROLE_DISPLAY_MAP = {
  'pstack-mode': '👔 研发总管 (pstack-mode)',
  'pstack-architect': '🏗️ 首席架构师 (pstack-architect)',
  'pstack-builder': '🛠️ 主力研发大师 (pstack-builder)',
  'pstack-qa-monkey': '🐒 真机混乱猴子 (pstack-qa-monkey)',
  'pstack-comment-sicko': '🌿 代码除草园丁 (pstack-comment-sicko)',
  'studio-engine.mjs': '⚙️ 确定性治理引擎 (studio-engine.mjs)',
  'studio-engine': '⚙️ 确定性治理引擎 (studio-engine.mjs)',
  'studio-delivery-gate': '🛡️ 交付终审门禁 (studio-delivery-gate)',
  swarm: '🐝 并发编排集群 (swarm)',
  run_workflow: '🐝 并发编排集群 (swarm)',
  all: '📢 全员群',
  subagent: '🤖 协作子智能体',
  peer: '🤖 协作子智能体',
};

export const ENGINE_SUBCMD_LABELS = {
  intake: '建单立合同',
  'audit-verify-skill': '审计验证技能',
  'freeze-and-verify': '冻结代码并真实验证',
  'audit-qa-report': '机械反假绿审计',
  'sync-regressions': '固化回归门禁',
  'backfill-lesson': '反事实经验回填',
  'verify-delivery': '整单交付终审',
  'auto-cycle': '全自动闭环巡检',
  'verify-bundle': '交付打包校验',
  'report-blocker': '登记结构化阻塞',
};

export const COLLAB_DIVERGENCE_RE = /(?:分歧|驳回|否决|反对|退回|冲突|风险|警告|阻塞|拒绝|拦截|不建议|不认可)/;

export const CANONICAL_SUBAGENT_ROLES = new Set([
  'pstack-architect',
  'pstack-builder',
  'pstack-comment-sicko',
  'pstack-qa-monkey',
]);

const SINGLE_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FORBIDDEN_PRIVATE_PATH_RE = /(?:^|[\\/])(?:private|private-signing|secrets|\.ssh|\.gnupg)(?:$|[\\/])/i;

function isCodeProjectDir(dir) {
  if (!dir || !existsSync(dir)) return false;
  return (
    existsSync(join(dir, '.git')) ||
    existsSync(join(dir, 'package.json')) ||
    existsSync(join(dir, 'Cargo.toml')) ||
    existsSync(join(dir, 'pyproject.toml')) ||
    existsSync(join(dir, 'go.mod')) ||
    existsSync(join(dir, 'pubspec.yaml')) ||
    existsSync(join(dir, '.agents', 'studio-project.json'))
  );
}

function normalizeSubagentRoleLocal(raw) {
  const s = String(raw ?? '').trim().replace(/^["']|["']$/g, '').toLowerCase().replace(/^@/, '');
  if (CANONICAL_SUBAGENT_ROLES.has(s)) return s;
  const m = s.match(/\b(pstack-(?:architect|builder|comment-sicko|qa-monkey))\b/);
  if (m && CANONICAL_SUBAGENT_ROLES.has(m[1])) return m[1];
  return null;
}

export function redactSensitiveText(raw) {
  return String(raw ?? '')
    .replace(/-----BEGIN [A-Z0-9 _-]+-----[\s\S]*?-----END [A-Z0-9 _-]+-----/g, '[REDACTED_PEM]')
    .replace(/-----BEGIN [A-Z0-9 _-]+-----[^\r\n]*/g, '[REDACTED_PEM]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{6,}/gi, 'Bearer ***')
    .replace(/\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{16,})\b/g, '***')
    .replace(
      /(["']?\b(?:api[_-]?key|secret|passphrase|lease[_-]?token|token|password|passwd|signature|private[_-]?key)\b["']?\s*[:=]\s*["']?)([^\s"',;}\])&]+)/gi,
      '$1***',
    )
    .replace(
      /(--(?:api[_-]?key|secret|passphrase|lease[_-]?token|token|password|signature|private[_-]?key)(?:=|\s+)["']?)([^\s"']+)/gi,
      '$1***',
    )
    .replace(/(?:[A-Za-z]:[\\/]Users[\\/][^\\/\s"'`<>|]+|\/Users\/[^/\s"'`<>|]+|\/home\/[^/\s"'`<>|]+)/g, '<USER_HOME>');
}

export function scrubCollabText(raw, maxLen = 240) {
  let clean = redactSensitiveText(raw).replace(/[\t\r\n]+/g, ' ').replace(/\|/g, '｜').trim();
  if (maxLen > 0 && clean.length > maxLen) {
    clean = `${clean.slice(0, Math.max(1, maxLen - 1))}…`;
  }
  return clean;
}

function scrubCollabInline(raw, maxLen = 200) {
  let clean = redactSensitiveText(raw)
    .replace(/```/g, "'''")
    .replace(/[\t\r\n]+/g, ' ')
    .trim();
  if (maxLen > 0 && clean.length > maxLen) {
    clean = `${clean.slice(0, Math.max(1, maxLen - 1)).trimEnd()}…`;
  }
  return clean;
}

export function formatRoleDisplay(rawRole, state = null) {
  const raw = String(rawRole ?? '').trim();
  if (!raw) return ROLE_DISPLAY_MAP['pstack-mode'];
  if (state && typeof state === 'object') {
    if (state.parentConversationId && raw === state.parentConversationId) {
      return '👔 研发总管（主会话） (pstack-mode)';
    }
    const mappedRole = state.subagentRoleByConvId?.[raw];
    if (typeof mappedRole === 'string' && mappedRole.trim()) {
      return formatRoleDisplay(mappedRole, null);
    }
  }
  const key = raw.toLowerCase().replace(/^@/, '');
  if (ROLE_DISPLAY_MAP[key]) return ROLE_DISPLAY_MAP[key];
  const canon = normalizeSubagentRoleLocal(raw);
  if (canon && ROLE_DISPLAY_MAP[canon]) return ROLE_DISPLAY_MAP[canon];
  if (SINGLE_UUID_RE.test(raw)) {
    return `🤖 协作子智能体 (${raw.slice(0, 8)})`;
  }
  return scrubCollabInline(raw, 60) || ROLE_DISPLAY_MAP['pstack-mode'];
}

export function formatCollabBody(raw, maxLen = 600) {
  let clean = redactSensitiveText(raw)
    .replace(/\r\n|\r/g, '\n')
    .replace(/```/g, "'''")
    .replace(/\n{3,}/g, '\n\n')
    .trim();
  if (!clean) return '';
  if (maxLen > 0 && clean.length > maxLen) {
    clean = `${clean.slice(0, Math.max(1, maxLen - 1)).trimEnd()}…`;
  }
  return clean
    .split('\n')
    .map((line) => (line.trim() === '' ? '>' : `> ${line}`))
    .join('\n');
}

function formatCollabTimestamp(raw) {
  const text = String(raw ?? '').trim();
  if (!text) return new Date().toISOString().slice(0, 19).replace('T', ' ');
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(text)) return text;
  const isoMatch = text.match(/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})/);
  if (isoMatch) return `${isoMatch[1]} ${isoMatch[2]}`;
  const parsed = new Date(text);
  if (!Number.isNaN(parsed.getTime())) {
    return parsed.toISOString().slice(0, 19).replace('T', ' ');
  }
  return scrubCollabInline(text, 64) || new Date().toISOString().slice(0, 19).replace('T', ' ');
}

export function formatCollabMessageBlock(entry = {}, state = null) {
  const effectiveState = state || entry.state || null;
  const ts = formatCollabTimestamp(entry.timestamp);
  const fromDisplay = formatRoleDisplay(entry.from || 'pstack-mode', effectiveState);
  const toDisplay = formatRoleDisplay(entry.to || 'all', effectiveState);
  const badge = scrubCollabInline(entry.badge || '💬 协作', 48) || '💬 协作';

  const rawTitle = entry.title != null ? String(entry.title).trim() : '';
  const rawMessage = entry.message != null ? String(entry.message).trim() : '';
  const rawAction = entry.action != null ? String(entry.action).trim() : '';

  const quoteLines = [];
  if (rawTitle || rawMessage) {
    const cleanTitle = rawTitle ? scrubCollabInline(rawTitle, 160) : '';
    const cleanBody = rawMessage ? formatCollabBody(rawMessage, 600) : '';
    if (cleanTitle) quoteLines.push(`> **${cleanTitle}**`);
    if (cleanBody) quoteLines.push(cleanBody);
  } else {
    const fallbackBody = formatCollabBody(rawAction || '-', 600);
    quoteLines.push(fallbackBody || '> -');
  }
  const quoteBlock = quoteLines.length > 0 ? quoteLines.join('\n') : '> -';

  const cleanDiff = scrubCollabInline(entry.diff ?? '', 200);
  const cleanConclusion = scrubCollabInline(entry.conclusion || '-', 160) || '-';

  const lines = [
    '',
    `### [${ts}] ${fromDisplay} → ${toDisplay} · ${badge}`,
    '',
    quoteBlock,
    '',
  ];
  if (cleanDiff && cleanDiff !== '-') {
    lines.push(`- ⚠️ **分歧 / 风险**：${cleanDiff}`);
  }
  lines.push(`- 📌 **结论**：${cleanConclusion}`);
  return `${lines.join('\n')}\n`;
}

export function sanitizeTsvCell(raw, maxLen = 240) {
  let clean = redactSensitiveText(raw).replace(/[\t\r\n]+/g, ' ').trim();
  if (maxLen > 0 && clean.length > maxLen) {
    clean = `${clean.slice(0, Math.max(1, maxLen - 1))}…`;
  }
  return /^[=+\-@]/.test(clean) ? `'${clean}` : clean;
}

export function canWriteAuditLedgers(workspaceDir) {
  if (process.env.STUDIO_DISABLE_COLLAB_LOG === '1') return false;
  if (!workspaceDir) return false;
  let root;
  try {
    root = resolve(workspaceDir);
  } catch {
    return false;
  }
  if (!existsSync(root) || FORBIDDEN_PRIVATE_PATH_RE.test(root)) return false;
  if (!isCodeProjectDir(root)) return false;
  const hasProfile = existsSync(join(root, '.agents', 'studio-project.json'));
  const auditDir = join(root, '.audit');
  const hasAuditDir = existsSync(auditDir);
  if (!hasProfile && !hasAuditDir) return false;
  if (isSensitivePath('.audit')) return false;

  if (hasAuditDir) {
    try {
      const st = lstatSync(auditDir);
      if (st.isSymbolicLink() || !st.isDirectory()) return false;
    } catch {
      return false;
    }
  }
  for (const name of ['agent_collab_log.md', 'decisions.tsv']) {
    const filePath = join(auditDir, name);
    try {
      const st = lstatSync(filePath);
      if (st.isSymbolicLink() || !st.isFile()) return false;
    } catch (err) {
      if (!err || err.code !== 'ENOENT') return false;
    }
  }
  return true;
}

export function appendCollabLogEntry(workspaceDir, entry = {}) {
  try {
    if (!canWriteAuditLedgers(workspaceDir)) return false;
    const root = resolve(workspaceDir);
    const auditDir = join(root, '.audit');
    mkdirSync(auditDir, { recursive: true });
    const filePath = join(auditDir, 'agent_collab_log.md');
    let needsLeadingNewline = false;
    if (existsSync(filePath)) {
      const st = lstatSync(filePath);
      if (st.isSymbolicLink() || !st.isFile()) return false;
      if (st.size > 0) {
        const buf = Buffer.alloc(1);
        const fd = openSync(filePath, 'r');
        try {
          const bytesRead = readSync(fd, buf, 0, 1, st.size - 1);
          if (bytesRead > 0 && buf[0] !== 0x0a) needsLeadingNewline = true;
        } finally {
          closeSync(fd);
        }
      }
    } else {
      appendFileSync(filePath, COLLAB_LOG_HEADER, 'utf8');
    }
    const block = formatCollabMessageBlock(entry, entry.state || null);
    appendFileSync(filePath, (needsLeadingNewline ? '\n' : '') + block, 'utf8');
    return true;
  } catch {
    return false;
  }
}

export const appendCollabLog = appendCollabLogEntry;

export function appendDecisionLedgerRow(workspaceDir, entry = {}) {
  try {
    if (!canWriteAuditLedgers(workspaceDir)) return false;
    const root = resolve(workspaceDir);
    const auditDir = join(root, '.audit');
    mkdirSync(auditDir, { recursive: true });
    const filePath = join(auditDir, 'decisions.tsv');
    if (existsSync(filePath)) {
      const st = lstatSync(filePath);
      if (st.isSymbolicLink() || !st.isFile()) return false;
    } else {
      appendFileSync(filePath, DECISIONS_TSV_HEADER, 'utf8');
    }
    const ts = sanitizeTsvCell(entry.timestamp || new Date().toISOString(), 64) || new Date().toISOString();
    const agent = sanitizeTsvCell(entry.agent || 'pstack-mode', 64) || 'pstack-mode';
    const task = sanitizeTsvCell(entry.task || '-', 160) || '-';
    const decision = sanitizeTsvCell(entry.decision || '-', 240) || '-';
    const verifyCmd = sanitizeTsvCell(entry.verificationCmd ?? entry.verification_cmd ?? '-', 220) || '-';
    const result = sanitizeTsvCell(entry.result || '-', 120) || '-';
    appendFileSync(filePath, [ts, agent, task, decision, verifyCmd, result].join('\t') + '\n', 'utf8');
    return true;
  } catch {
    return false;
  }
}

export const appendDecisionTsv = appendDecisionLedgerRow;

export function recordSubagentDispatch(
  workspaceDir,
  { role, title = '', prompt = '', toolName = 'invoke_subagent', hasError = false, error = '', state = null } = {},
) {
  const targetRole = String(role || 'subagent').trim() || 'subagent';
  const shortTitle = String(title || '').trim();
  const promptText = String(prompt || '').trim();
  const okCollab = appendCollabLogEntry(workspaceDir, {
    from: 'pstack-mode',
    to: targetRole,
    badge: hasError ? '❌ 派单失败' : '📋 派单',
    title: shortTitle && shortTitle !== promptText ? shortTitle : '',
    message: promptText || shortTitle || toolName,
    diff: hasError ? String(error || '子智能体执行异常') : '-',
    conclusion: hasError ? 'FAILED' : 'OK',
    state,
  });
  const okTsv = appendDecisionLedgerRow(workspaceDir, {
    agent: targetRole,
    task: shortTitle || promptText || toolName,
    decision: `子智能体执行 (${targetRole})`,
    verificationCmd: toolName,
    result: hasError ? 'FAILED' : 'OK',
  });
  return { okCollab, okTsv };
}

export function recordSubagentCompletion(
  workspaceDir,
  { fromRole = 'subagent', toRole = 'pstack-mode', message = '', hasError = false, error = '', state = null } = {},
) {
  const text = String(message || '').trim();
  const hasDiv = COLLAB_DIVERGENCE_RE.test(text);
  const okCollab = appendCollabLogEntry(workspaceDir, {
    from: fromRole,
    to: toRole,
    badge: hasError ? '❌ 发送失败' : hasDiv ? '⚠️ 含分歧/风险' : '💬 消息',
    message: text || '(completed)',
    diff: hasError ? String(error || '执行异常') : '-',
    conclusion: hasError ? 'ERROR' : hasDiv ? '已标分歧/风险' : '已送达',
    state,
  });
  return { okCollab };
}

export function recordGateDecisionEvent(
  workspaceDir,
  {
    from = 'studio-delivery-gate',
    to = 'pstack-mode',
    agent = from,
    task = 'stop-gate',
    badge = '🛡️ 门禁裁决',
    title = '',
    message = '',
    decision = title || message || '-',
    diff = '-',
    verificationCmd = 'Stop',
    result = 'OK',
    conclusion = result,
    state = null,
  } = {},
) {
  const okCollab = appendCollabLogEntry(workspaceDir, {
    from,
    to,
    badge,
    title,
    message,
    diff,
    conclusion,
    state,
  });
  const okTsv = appendDecisionLedgerRow(workspaceDir, {
    agent,
    task,
    decision,
    verificationCmd,
    result,
  });
  return { okCollab, okTsv };
}
