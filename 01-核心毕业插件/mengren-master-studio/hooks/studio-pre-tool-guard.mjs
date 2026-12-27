import { readFileSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { evaluateStudioGuard } from '../skills/pstack-mode/core/danger-guard.mjs';

export { evaluateStudioGuard };

function normalizeEntryPath(p) {
  let resolved = resolve(p);
  try { resolved = realpathSync(resolved); } catch {}
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function isMainEntry(metaUrl) {
  return Boolean(process.argv[1]) && normalizeEntryPath(process.argv[1]) === normalizeEntryPath(fileURLToPath(metaUrl));
}

if (isMainEntry(import.meta.url)) {
  if (process.env.STUDIO_HOOK_SIMULATE_FAILURE === '1') {
    process.exit(2);
  }
  let raw = '';
  try { raw = readFileSync(0, 'utf8'); } catch {}
  let parsed = {};
  try { parsed = raw.trim() ? JSON.parse(raw) : {}; } catch {}
  process.stdout.write(JSON.stringify(evaluateStudioGuard(parsed)) + '\n');
  process.exit(0);
}
