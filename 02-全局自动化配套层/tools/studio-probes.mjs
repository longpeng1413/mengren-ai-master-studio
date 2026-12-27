import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { realpathSafe, resolveModeRoot as resolveModeRootShared } from './studio-resolve-root.mjs';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));

export function resolveModeRoot(thisDir = THIS_DIR) {
  return resolveModeRootShared(thisDir, join('probes', 'gui-evidence.mjs'));
}

const probe = await import(pathToFileURL(join(resolveModeRoot(THIS_DIR), 'probes', 'gui-evidence.mjs')).href);
export const {
  VISIBLE_TEXT_TREE_WALKER_EXPR,
  verifyGuiSnapshotSync,
  captureCdpSnapshot,
  captureAdbSnapshot,
  captureAndVerifyGuiEvidence,
} = probe;

const norm = (p) => (process.platform === 'win32' ? realpathSafe(p).toLowerCase() : realpathSafe(p));
if (process.argv[1] && norm(process.argv[1]) === norm(fileURLToPath(import.meta.url))) {
  const argv = process.argv.slice(2);
  const o = {
    projectDir: process.cwd(),
    platform: 'desktop',
    mode: 'file',
    screenshots: [],
    renderedTexts: [],
    textFile: '',
    cdpUrl: 'http://127.0.0.1:9222',
    adbSerial: '',
    reportOutPath: '',
    screenshotOutPath: '',
    printMarker: true,
  };
  const map = {
    '--project': 'projectDir',
    '--platform': 'platform',
    '--mode': 'mode',
    '--text-file': 'textFile',
    '--cdp': 'cdpUrl',
    '--adb-serial': 'adbSerial',
    '--out': 'reportOutPath',
    '--shot-out': 'screenshotOutPath',
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--screenshot' && argv[i + 1]) o.screenshots.push(argv[++i]);
    else if (a === '--text' && argv[i + 1]) o.renderedTexts.push(argv[++i]);
    else if (a === '--no-marker') o.printMarker = false;
    else if (map[a] && argv[i + 1]) o[map[a]] = argv[++i];
  }
  const res = await captureAndVerifyGuiEvidence({
    projectDir: o.projectDir,
    platform: o.platform,
    target: {
      mode: o.mode,
      screenshots: o.screenshots,
      renderedTexts: o.renderedTexts,
      textFile: o.textFile,
      cdpUrl: o.cdpUrl,
      adbSerial: o.adbSerial,
    },
    reportOutPath: o.reportOutPath,
    screenshotOutPath: o.screenshotOutPath,
    printMarker: o.printMarker,
  });
  process.stdout.write(
    `${JSON.stringify({ ok: res.ok, reportPath: res.reportPath, violationCount: res.selfAudit.violationCount, violations: res.selfAudit.violations }, null, 2)}\n`,
  );
  process.exit(res.ok ? 0 : 1);
}
