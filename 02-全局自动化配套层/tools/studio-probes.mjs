import { existsSync, readdirSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const realpathSafe = (p) => { try { return realpathSync.native ? realpathSync.native(p) : realpathSync(p); } catch { return resolve(p); } };
const hasProbe = (d) => Boolean(d && existsSync(join(d, 'probes', 'gui-evidence.mjs')));

export function resolveModeRoot(thisDir = THIS_DIR) {
  const env = String(process.env.STUDIO_MODE_ROOT || '').trim();
  if (env && hasProbe(resolve(env))) return resolve(env);
  for (const base of [...new Set([resolve(thisDir), realpathSafe(thisDir)])]) {
    for (const rel of [join('..', 'plugins', 'mengren-master-studio', 'skills', 'pstack-mode'), join('..', 'skills', 'pstack-mode')]) {
      const c = resolve(base, rel); if (hasProbe(c)) return c;
    }
    let cur = base;
    for (let d = 0; d < 6; d++) {
      try {
        for (const e of readdirSync(cur, { withFileTypes: true }).filter((x) => x.isDirectory() && /^01-核心毕业插件-/i.test(x.name)).sort((a, b) => b.name.localeCompare(a.name))) {
          const c = join(cur, e.name, 'mengren-master-studio', 'skills', 'pstack-mode');
          if (hasProbe(c)) return c;
        }
      } catch {}
      const parent = dirname(cur); if (parent === cur) break; cur = parent;
    }
  }
  const h = homedir();
  for (const fb of [join(h, '.gemini', 'config', 'plugins', 'mengren-master-studio', 'skills', 'pstack-mode'), join(h, '.claude', 'skills', 'pstack-mode')]) if (hasProbe(fb)) return fb;
  throw new Error(`STUDIO_PROBES_MODE_ROOT_NOT_FOUND: unable to resolve probes/gui-evidence.mjs from ${thisDir}`);
}

const probe = await import(pathToFileURL(join(resolveModeRoot(THIS_DIR), 'probes', 'gui-evidence.mjs')).href);
export const {
  VISIBLE_TEXT_TREE_WALKER_EXPR, verifyGuiSnapshotSync, captureCdpSnapshot, captureAdbSnapshot, captureAndVerifyGuiEvidence,
} = probe;

const norm = (p) => (process.platform === 'win32' ? realpathSafe(p).toLowerCase() : realpathSafe(p));
if (process.argv[1] && norm(process.argv[1]) === norm(fileURLToPath(import.meta.url))) {
  const argv = process.argv.slice(2);
  const o = { projectDir: process.cwd(), platform: 'desktop', mode: 'file', screenshots: [], renderedTexts: [], textFile: '', cdpUrl: 'http://127.0.0.1:9222', adbSerial: '', reportOutPath: '', screenshotOutPath: '', printMarker: true };
  const map = { '--project': 'projectDir', '--platform': 'platform', '--mode': 'mode', '--text-file': 'textFile', '--cdp': 'cdpUrl', '--adb-serial': 'adbSerial', '--out': 'reportOutPath', '--shot-out': 'screenshotOutPath' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--screenshot' && argv[i + 1]) o.screenshots.push(argv[++i]);
    else if (a === '--text' && argv[i + 1]) o.renderedTexts.push(argv[++i]);
    else if (a === '--no-marker') o.printMarker = false;
    else if (map[a] && argv[i + 1]) o[map[a]] = argv[++i];
  }
  const res = await captureAndVerifyGuiEvidence({ projectDir: o.projectDir, platform: o.platform, target: { mode: o.mode, screenshots: o.screenshots, renderedTexts: o.renderedTexts, textFile: o.textFile, cdpUrl: o.cdpUrl, adbSerial: o.adbSerial }, reportOutPath: o.reportOutPath, screenshotOutPath: o.screenshotOutPath, printMarker: o.printMarker });
  process.stdout.write(`${JSON.stringify({ ok: res.ok, reportPath: res.reportPath, violationCount: res.selfAudit.violationCount, violations: res.selfAudit.violations }, null, 2)}\n`);
  process.exit(res.ok ? 0 : 1);
}
