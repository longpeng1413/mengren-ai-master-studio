import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

const COLLAB_HEADER =
  '# 💬 AI 大师团队实时群聊直播（自动维护）\n\n' +
  '> 编辑器右侧分屏打开本文件，即可零打扰实时围观五岗大师派单原话、分歧交锋与门禁实测结论。\n\n' +
  '---\n';

const DECISION_HEADER = 'timestamp\tagent\ttask\tdecision\tverification_cmd\tresult\n';
const LEGACY_HEADER = 'ts\tphase\tdecision\twhy\tevidence\tresult\n';

const SINGLE_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const ROLE_DISPLAY_MAP = {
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

const argv = process.argv.slice(2);
const getArg = (flag) => {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === flag && argv[i + 1] !== undefined) return argv[i + 1];
    if (argv[i].startsWith(`${flag}=`)) return argv[i].slice(flag.length + 1);
  }
  return '';
};

const redactSensitive = (val) =>
  String(val ?? '')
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

const sanitizeTsv = (val) => {
  const clean = redactSensitive(val).replace(/[\t\r\n]+/g, ' ').trim();
  return /^[=+\-@]/.test(clean) ? `'${clean}` : clean;
};

const scrubInline = (val, maxLen = 200) => {
  let clean = redactSensitive(val)
    .replace(/```/g, "'''")
    .replace(/[\t\r\n]+/g, ' ')
    .trim();
  if (maxLen > 0 && clean.length > maxLen) {
    clean = `${clean.slice(0, Math.max(1, maxLen - 1)).trimEnd()}…`;
  }
  return clean;
};

const formatRoleDisplay = (rawRole) => {
  const raw = String(rawRole ?? '').trim();
  if (!raw) return ROLE_DISPLAY_MAP['pstack-mode'];
  const key = raw.toLowerCase().replace(/^@/, '');
  if (ROLE_DISPLAY_MAP[key]) return ROLE_DISPLAY_MAP[key];
  if (SINGLE_UUID_RE.test(raw)) return `🤖 协作子智能体 (${raw.slice(0, 8)})`;
  return scrubInline(raw, 60) || ROLE_DISPLAY_MAP['pstack-mode'];
};

const formatCollabBody = (val, maxLen = 600) => {
  let clean = redactSensitive(val)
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
};

const formatCollabTimestamp = (iso) => String(iso).slice(0, 19).replace('T', ' ');

const formatCollabBlock = ({ timestamp, from, to, badge, action, message, diff, conclusion }) => {
  const tsText = formatCollabTimestamp(timestamp);
  const fromDisplay = formatRoleDisplay(from || 'pstack-mode');
  const toDisplay = formatRoleDisplay(to || 'all');
  const cleanDiff = scrubInline(diff ?? '', 200);
  const cleanConclusion = scrubInline(conclusion || '-', 160) || '-';
  const defaultBadge = cleanDiff && cleanDiff !== '-' ? '⚠️ 分歧/风险' : '💬 协作';
  const badgeText = scrubInline(badge || defaultBadge, 48) || defaultBadge;

  const rawAction = String(action || '').trim();
  const rawMessage = String(message || '').trim();
  const quoteLines = [];
  if (rawAction && rawMessage) {
    const cleanTitle = scrubInline(rawAction, 160);
    const cleanBody = formatCollabBody(rawMessage, 600);
    if (cleanTitle) quoteLines.push(`> **${cleanTitle}**`);
    if (cleanBody) quoteLines.push(cleanBody);
  } else {
    const cleanBody = formatCollabBody(rawMessage || rawAction || '-', 600);
    quoteLines.push(cleanBody || '> -');
  }

  const lines = [
    '',
    `### [${tsText}] ${fromDisplay} → ${toDisplay} · ${badgeText}`,
    '',
    quoteLines.join('\n'),
    '',
  ];
  if (cleanDiff && cleanDiff !== '-') {
    lines.push(`- ⚠️ **分歧 / 风险**：${cleanDiff}`);
  }
  lines.push(`- 📌 **结论**：${cleanConclusion}`);
  return `${lines.join('\n')}\n`;
};

const mode = (getArg('--mode') || 'legacy').toLowerCase();
const ts = new Date().toISOString();

if (mode === 'decision') {
  const project = getArg('--project');
  const overrideFile = getArg('--file');
  const agent = getArg('--agent') || 'pstack-mode';
  const task = getArg('--task') || '-';
  const decision = getArg('--decision');
  const verifyCmd = getArg('--verify-cmd') || '-';
  const result = getArg('--result') || 'recorded';

  if ((!project && !overrideFile) || !decision) {
    console.error('Usage: node log-decision.mjs --mode decision --project <dir> [--file <override.tsv>] --agent <role> --task <task> --decision <what> [--verify-cmd <cmd>] [--result <res>]');
    process.exit(1);
  }

  const outPath = overrideFile ? resolve(overrideFile) : resolve(project, '.audit', 'decisions.tsv');
  mkdirSync(dirname(outPath), { recursive: true });
  if (!existsSync(outPath)) {
    appendFileSync(outPath, DECISION_HEADER, 'utf8');
  }
  const row = [ts, sanitizeTsv(agent), sanitizeTsv(task), sanitizeTsv(decision), sanitizeTsv(verifyCmd), sanitizeTsv(result)].join('\t') + '\n';
  appendFileSync(outPath, row, 'utf8');
  console.log(`[audit-log] decision -> ${outPath} (${agent}: ${result})`);
} else if (mode === 'collab') {
  const project = getArg('--project');
  const overrideFile = getArg('--file');
  const from = getArg('--from') || 'pstack-mode';
  const to = getArg('--to') || 'all';
  const badge = getArg('--badge');
  const action = getArg('--action');
  const message = getArg('--message');
  const diff = getArg('--diff') || '-';
  const conclusion = getArg('--conclusion') || '-';

  if ((!project && !overrideFile) || (!action && !message)) {
    console.error('Usage: node log-decision.mjs --mode collab --project <dir> [--file <override.md>] --from <role> --to <role> (--action <title> | --message <body...>) [--badge <label>] [--diff <divergence>] [--conclusion <verdict>]');
    process.exit(1);
  }

  const outPath = overrideFile ? resolve(overrideFile) : resolve(project, '.audit', 'agent_collab_log.md');
  mkdirSync(dirname(outPath), { recursive: true });
  let needsLeadingNewline = false;
  if (!existsSync(outPath)) {
    appendFileSync(outPath, COLLAB_HEADER, 'utf8');
  } else {
    const existing = readFileSync(outPath, 'utf8');
    if (existing.length > 0 && !existing.endsWith('\n')) needsLeadingNewline = true;
  }
  const block = formatCollabBlock({ timestamp: ts, from, to, badge, action, message, diff, conclusion });
  appendFileSync(outPath, (needsLeadingNewline ? '\n' : '') + block, 'utf8');
  console.log(`[audit-log] collab -> ${outPath} (${from} -> ${to})`);
} else if (mode === 'legacy') {
  const file = getArg('--file');
  const phase = getArg('--phase') || 'work';
  const decision = getArg('--decision');
  const why = getArg('--why');
  const evidence = getArg('--evidence') || '-';
  const result = getArg('--result') || 'open';

  if (!file || !decision || !why) {
    console.error('Usage: node log-decision.mjs --file <path.tsv> --phase <phase> --decision <what> --why <reason> --evidence <ptr> --result <outcome>');
    process.exit(1);
  }

  const outPath = resolve(file);
  mkdirSync(dirname(outPath), { recursive: true });
  if (!existsSync(outPath)) {
    appendFileSync(outPath, LEGACY_HEADER, 'utf8');
  }

  const row = [ts, sanitizeTsv(phase), sanitizeTsv(decision), sanitizeTsv(why), sanitizeTsv(evidence), sanitizeTsv(result)].join('\t') + '\n';
  appendFileSync(outPath, row, 'utf8');
  console.log(`[audit-log] recorded -> ${outPath} (${phase}: ${result})`);
} else {
  console.error(`Unknown --mode "${mode}". Supported: legacy | decision | collab`);
  process.exit(1);
}
