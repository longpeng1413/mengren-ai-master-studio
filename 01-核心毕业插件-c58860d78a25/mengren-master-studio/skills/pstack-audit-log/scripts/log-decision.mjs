import { appendFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

const argv = process.argv.slice(2);
const getArg = (flag) => {
  const idx = argv.indexOf(flag);
  return idx >= 0 && argv[idx + 1] ? argv[idx + 1] : '';
};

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

const sanitize = (val) => {
  const clean = String(val).replace(/[\t\r\n]+/g, ' ').trim();
  return /^[=+\-@]/.test(clean) ? `'${clean}` : clean;
};

const outPath = resolve(file);
mkdirSync(dirname(outPath), { recursive: true });

if (!existsSync(outPath)) {
  appendFileSync(outPath, 'ts\tphase\tdecision\twhy\tevidence\tresult\n', 'utf8');
}

const ts = new Date().toISOString();
const row = [ts, sanitize(phase), sanitize(decision), sanitize(why), sanitize(evidence), sanitize(result)].join('\t') + '\n';
appendFileSync(outPath, row, 'utf8');
console.log(`[audit-log] recorded -> ${outPath} (${phase}: ${result})`);
