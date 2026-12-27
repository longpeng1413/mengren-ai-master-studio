import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { realpathSafe, resolveModeRoot as resolveModeRootShared } from './studio-resolve-root.mjs';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const guardMod = await import(
  pathToFileURL(join(resolveModeRootShared(THIS_DIR, join('core', 'danger-guard.mjs')), 'core', 'danger-guard.mjs'))
    .href
);

export const { SHELL_EXPLICIT_WRITE_RE, evaluateDangerCommand, evaluateStudioGuard, formatHostGuardOutput } = guardMod;

function parseHostArg(argv) {
  const idx = argv.indexOf('--host');
  if (idx !== -1 && argv[idx + 1]) return argv[idx + 1];
  const eq = argv.find((a) => a.startsWith('--host='));
  return eq ? eq.slice('--host='.length) : 'antigravity';
}

function isMainEntry(metaUrl) {
  if (!process.argv[1]) return false;
  const norm = (p) => {
    const r = realpathSafe(p);
    return process.platform === 'win32' ? r.toLowerCase() : r;
  };
  return norm(process.argv[1]) === norm(fileURLToPath(metaUrl));
}

if (isMainEntry(import.meta.url)) {
  if (process.env.STUDIO_HOOK_SIMULATE_FAILURE === '1') {
    process.exit(2);
  }
  let raw = '';
  try {
    raw = readFileSync(0, 'utf8');
  } catch {}
  let parsed = {};
  try {
    parsed = raw.trim() ? JSON.parse(raw) : {};
  } catch {}
  const host = parseHostArg(process.argv.slice(2));
  const out = formatHostGuardOutput(evaluateStudioGuard(parsed), host);
  process.stdout.write(JSON.stringify(out) + '\n');
  process.exit(0);
}
