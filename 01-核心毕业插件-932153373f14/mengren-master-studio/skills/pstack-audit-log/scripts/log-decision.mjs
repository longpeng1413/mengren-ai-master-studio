import { appendFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const COLLAB_HEADER =
  '# AI 大师团队实时协作群聊直播（自动维护）\n\n' +
  '> 编辑器右侧分屏打开本文件，即可零打扰实时围观五岗大师派单、分歧讨论与验证结论。\n\n' +
  '| 时间 | 发起岗 | 接收岗 | 动作 / 议题 | 分歧 / 风险点 | 结论 |\n' +
  '| :--- | :--- | :--- | :--- | :--- | :--- |\n';

const DECISION_HEADER = 'timestamp\tagent\ttask\tdecision\tverification_cmd\tresult\n';
const LEGACY_HEADER = 'ts\tphase\tdecision\twhy\tevidence\tresult\n';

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

const sanitizeMd = (val) =>
  redactSensitive(val)
    .replace(/[\t\r\n]+/g, ' ')
    .replace(/\|/g, '｜')
    .trim();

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
  const action = getArg('--action');
  const diff = getArg('--diff') || '-';
  const conclusion = getArg('--conclusion') || '-';

  if ((!project && !overrideFile) || !action) {
    console.error('Usage: node log-decision.mjs --mode collab --project <dir> [--file <override.md>] --from <role> --to <role> --action <what> [--diff <divergence>] [--conclusion <verdict>]');
    process.exit(1);
  }

  const outPath = overrideFile ? resolve(overrideFile) : resolve(project, '.audit', 'agent_collab_log.md');
  mkdirSync(dirname(outPath), { recursive: true });
  if (!existsSync(outPath)) {
    appendFileSync(outPath, COLLAB_HEADER, 'utf8');
  }
  const row = `| ${ts} | ${sanitizeMd(from)} | ${sanitizeMd(to)} | ${sanitizeMd(action)} | ${sanitizeMd(diff)} | ${sanitizeMd(conclusion)} |\n`;
  appendFileSync(outPath, row, 'utf8');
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
