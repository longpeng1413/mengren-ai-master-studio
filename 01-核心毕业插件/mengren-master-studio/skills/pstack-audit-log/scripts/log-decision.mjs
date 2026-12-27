import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import {
  COLLAB_LOG_HEADER,
  DECISIONS_TSV_HEADER,
  formatCollabMessageBlock,
  sanitizeTsvCell,
} from '../../pstack-mode/core/collab-ledger.mjs';

const LEGACY_HEADER = 'ts\tphase\tdecision\twhy\tevidence\tresult\n';

const argv = process.argv.slice(2);
const getArg = (flag) => {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === flag && argv[i + 1] !== undefined) return argv[i + 1];
    if (argv[i].startsWith(`${flag}=`)) return argv[i].slice(flag.length + 1);
  }
  return '';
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
  if (!existsSync(outPath)) appendFileSync(outPath, DECISIONS_TSV_HEADER, 'utf8');
  const row = [ts, sanitizeTsvCell(agent), sanitizeTsvCell(task), sanitizeTsvCell(decision), sanitizeTsvCell(verifyCmd), sanitizeTsvCell(result)].join('\t') + '\n';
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
    appendFileSync(outPath, COLLAB_LOG_HEADER, 'utf8');
  } else {
    const existing = readFileSync(outPath, 'utf8');
    if (existing.length > 0 && !existing.endsWith('\n')) needsLeadingNewline = true;
  }
  const hasBoth = Boolean(action && message);
  const block = formatCollabMessageBlock({
    timestamp: ts,
    from,
    to,
    badge: badge || (diff && diff !== '-' ? '⚠️ 分歧/风险' : '💬 协作'),
    ...(hasBoth ? { title: action, message } : { action: message || action }),
    diff,
    conclusion,
  });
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
  if (!existsSync(outPath)) appendFileSync(outPath, LEGACY_HEADER, 'utf8');
  const row = [ts, sanitizeTsvCell(phase), sanitizeTsvCell(decision), sanitizeTsvCell(why), sanitizeTsvCell(evidence), sanitizeTsvCell(result)].join('\t') + '\n';
  appendFileSync(outPath, row, 'utf8');
  console.log(`[audit-log] recorded -> ${outPath} (${phase}: ${result})`);
} else {
  console.error(`Unknown --mode "${mode}". Supported: legacy | decision | collab`);
  process.exit(1);
}
