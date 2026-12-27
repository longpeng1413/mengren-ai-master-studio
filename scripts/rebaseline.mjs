import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  APPROVED_MANIFEST_NAME,
  KIT_ROOT_DIR,
  MANIFEST_DIR_NAME,
  PLUGIN_BASELINE_SUMS_NAME,
  PLUGIN_DIR_NAME,
  computeTreeSha,
  isMainEntry,
  sha256File,
  walkOfficialFiles,
} from './lib/kit-utils.mjs';
import { syncCorePluginVersion, syncOuterVersionAndCounts } from './sync-version-and-counts.mjs';

const PACKAGE_SUMS_NAME = 'PACKAGE-SHA256SUMS.txt';
const ENGINE_REL = 'skills/pstack-mode/scripts/studio-engine.mjs';

function writeLf(path, text) {
  writeFileSync(path, text.replace(/\r\n/g, '\n'), 'utf8');
}

function countOfficialTests(pluginDir) {
  const testDir = join(pluginDir, 'tests');
  const files = readdirSync(testDir)
    .filter((f) => f.endsWith('.test.mjs'))
    .map((f) => join('tests', f));
  const run = spawnSync(process.execPath, ['--test', '--test-reporter=tap', ...files], {
    cwd: pluginDir,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    timeout: 600_000,
  });
  const out = `${run.stdout || ''}\n${run.stderr || ''}`;
  const lastNum = (key) => {
    let val = 0;
    for (const m of out.matchAll(new RegExp(`^# ${key} (\\d+)`, 'gm'))) val = Number(m[1]);
    return val;
  };
  const tests = lastNum('tests');
  const pass = lastNum('pass');
  if (run.status !== 0 || tests === 0 || tests !== pass) {
    throw new Error(`OFFICIAL_TESTS_NOT_GREEN:status=${run.status},tests=${tests},pass=${pass}`);
  }
  return tests;
}

function walkTrackableFallback(dir, base = dir, out = []) {
  for (const ent of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (ent.name === '.git' || ent.name === '.audit' || ent.name === '.agents' || ent.name === 'node_modules') continue;
    if (ent.isSymbolicLink()) continue;
    const full = join(dir, ent.name);
    if (ent.isDirectory()) walkTrackableFallback(full, base, out);
    else if (ent.isFile()) out.push(relative(base, full).replace(/\\/g, '/'));
  }
  return out;
}

function listPackageFiles(kitRoot = KIT_ROOT_DIR) {
  const root = resolve(kitRoot);
  const run = spawnSync('git', ['-c', 'core.quotepath=false', 'ls-files', '-co', '--exclude-standard'], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  const rawList =
    run.status === 0
      ? run.stdout
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean)
      : walkTrackableFallback(root);
  return rawList
    .filter((rel) => rel !== `${MANIFEST_DIR_NAME}/${PACKAGE_SUMS_NAME}` && existsSync(join(root, rel)))
    .sort();
}

function writePackageSums(baseline, kitRoot = KIT_ROOT_DIR) {
  const root = resolve(kitRoot);
  const files = listPackageFiles(root);
  const lines = [
    `# mengren-ai-master-studio package SHA-256 (v${baseline.version} / core ${baseline.shortId})`,
    `# Core Plugin Tree SHA-256: ${baseline.pluginTreeSha256}`,
    `# Core Engine SHA-256: ${baseline.engineSha256}`,
    `# Total Tracked Files (excluding self): ${files.length}`,
    '',
    ...files.map((rel) => `${sha256File(join(root, rel))}  ${rel}`),
    '',
  ];
  writeLf(join(root, MANIFEST_DIR_NAME, PACKAGE_SUMS_NAME), lines.join('\n'));
  return files.length;
}

export function rebaseline({ kitRoot = KIT_ROOT_DIR, countTests = true, packageOnly = false, syncRefs = true } = {}) {
  const root = resolve(kitRoot);
  const manifestDir = join(root, MANIFEST_DIR_NAME);
  const manifestPath = join(manifestDir, APPROVED_MANIFEST_NAME);
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  const prev = existsSync(manifestPath) ? JSON.parse(readFileSync(manifestPath, 'utf8')) : {};
  if (packageOnly) {
    return { baseline: prev, packageFiles: writePackageSums(prev, root) };
  }
  const pluginDir = join(root, PLUGIN_DIR_NAME, 'mengren-master-studio');
  const coreSync = syncCorePluginVersion({
    kitRoot: root,
    version: pkg.version,
    prevVersion: prev.version || '',
  });
  const files = walkOfficialFiles(pluginDir, pluginDir, {}, true);
  const pluginTreeSha256 = computeTreeSha(files);
  const baseline = {
    schema: 2,
    version: pkg.version,
    frozenAt: new Date().toISOString(),
    shortId: pluginTreeSha256.slice(0, 12),
    pluginTreeSha256,
    engineSha256: files[ENGINE_REL],
    fileCount: Object.keys(files).length,
    officialTestCount: countTests ? countOfficialTests(pluginDir) : Number(prev.officialTestCount || 0),
    files,
  };
  writeLf(manifestPath, JSON.stringify(baseline, null, 2) + '\n');
  const sums = [
    `# Core plugin SHA-256 (v${baseline.version} / baseline ${baseline.shortId})`,
    `# Plugin Tree SHA-256: ${baseline.pluginTreeSha256}`,
    `# Engine (studio-engine.mjs) SHA-256: ${baseline.engineSha256}`,
    `# File Count: ${baseline.fileCount} (Pure LF)`,
    '',
    ...Object.entries(files).map(([rel, sha]) => `${sha}  ${PLUGIN_DIR_NAME}/mengren-master-studio/${rel}`),
    '',
  ];
  writeLf(join(manifestDir, PLUGIN_BASELINE_SUMS_NAME), sums.join('\n'));
  for (const name of readdirSync(manifestDir)) {
    if (
      /^(?:approved-plugin-files-sha256-[0-9a-f]{12}\.json|PLUGIN-BASELINE-[0-9a-f]{12}-SHA256SUMS\.txt)$/i.test(name)
    ) {
      rmSync(join(manifestDir, name), { force: true });
    }
  }
  let syncedRefs = null;
  if (syncRefs) {
    syncedRefs = syncOuterVersionAndCounts({
      kitRoot: root,
      version: baseline.version,
      prevVersion: prev.version || '',
      shortId: baseline.shortId,
      prevShortId: prev.shortId || '',
      pluginTreeSha256: baseline.pluginTreeSha256,
      prevTreeSha: prev.pluginTreeSha256 || '',
      engineSha256: baseline.engineSha256,
      prevEngineSha: prev.engineSha256 || '',
      fileCount: baseline.fileCount,
      officialTestCount: baseline.officialTestCount,
    });
  }
  return { baseline, coreSync, syncedRefs, packageFiles: writePackageSums(baseline, root) };
}

if (isMainEntry(import.meta.url)) {
  const argv = process.argv.slice(2);
  const res = rebaseline({
    countTests: !argv.includes('--skip-test-count'),
    packageOnly: argv.includes('--package-only'),
    syncRefs: !argv.includes('--no-sync-refs'),
  });
  const { files, ...summary } = res.baseline;
  process.stdout.write(
    JSON.stringify(
      {
        ...summary,
        packageFiles: res.packageFiles,
        coreSynced: res.coreSync?.updated || [],
        refsSynced: res.syncedRefs?.updated || [],
      },
      null,
      2,
    ) + '\n',
  );
}
