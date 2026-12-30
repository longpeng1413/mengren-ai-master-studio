import { existsSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

export function realpathSafe(p) {
  try {
    return realpathSync.native ? realpathSync.native(p) : realpathSync(p);
  } catch {
    return resolve(p);
  }
}

export function resolveModeRoot(thisDir, markerRel = join('hooks', 'gate-entry.mjs')) {
  const hasMarker = (dir) => Boolean(dir && existsSync(join(dir, markerRel)));
  const fromEnv = String(process.env.STUDIO_MODE_ROOT || '').trim();
  if (fromEnv && hasMarker(resolve(fromEnv))) return resolve(fromEnv);

  const roots = [...new Set([resolve(thisDir), realpathSafe(thisDir)])];
  for (const base of roots) {
    for (const rel of [
      join('..', 'plugins', 'mengren-master-studio', 'skills', 'pstack-mode'),
      join('..', 'skills', 'pstack-mode'),
    ]) {
      const cand = resolve(base, rel);
      if (hasMarker(cand)) return cand;
    }
  }
  for (const base of roots) {
    let cur = base;
    for (let d = 0; d < 6; d++) {
      try {
        const ents = readdirSync(cur, { withFileTypes: true })
          .filter((e) => e.isDirectory() && /^01-核心毕业插件(?:-[0-9a-f]{12})?$/i.test(e.name))
          .sort((a, b) => b.name.localeCompare(a.name));
        for (const e of ents) {
          const cand = join(cur, e.name, 'mengren-master-studio', 'skills', 'pstack-mode');
          if (hasMarker(cand)) return cand;
        }
      } catch {}
      const parent = dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  }
  const home = homedir();
  for (const fb of [
    join(home, '.gemini', 'config', 'plugins', 'mengren-master-studio', 'skills', 'pstack-mode'),
    join(home, '.claude', 'skills', 'pstack-mode'),
  ]) {
    if (hasMarker(fb)) return fb;
  }
  throw new Error(`STUDIO_MODE_ROOT_NOT_FOUND: unable to resolve skills/pstack-mode from ${thisDir}`);
}

export function resolveStudioVersionLabel(thisDir) {
  try {
    const modeRoot = resolveModeRoot(thisDir, join('hooks', 'gate-entry.mjs'));
    const pluginJson = resolve(modeRoot, '..', '..', 'plugin.json');
    if (existsSync(pluginJson)) {
      const doc = JSON.parse(readFileSync(pluginJson, 'utf8'));
      if (doc?.version) return `v${doc.version}`;
    }
  } catch {}
  try {
    let cur = resolve(thisDir);
    for (let d = 0; d < 5; d++) {
      const pkg = join(cur, 'package.json');
      if (existsSync(pkg)) {
        const doc = JSON.parse(readFileSync(pkg, 'utf8'));
        if (doc?.name === 'mengren-ai-master-studio' && doc?.version) return `v${doc.version}`;
      }
      const p = dirname(cur);
      if (p === cur) break;
      cur = p;
    }
  } catch {}
  return 'v3.0.4';
}
