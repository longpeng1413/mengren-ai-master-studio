import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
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

const PACKAGE_SUMS_NAME = 'PACKAGE-SHA256SUMS.txt';
const ENGINE_REL = 'skills/pstack-mode/scripts/studio-engine.mjs';

function writeLf(path, text) {
  writeFileSync(path, text.replace(/\r\n/g, '\n'), 'utf8');
}

function stampPluginVersion(pluginDir, version) {
  const p = join(pluginDir, 'plugin.json');
  const doc = JSON.parse(readFileSync(p, 'utf8'));
  if (doc.version === version) return false;
  doc.version = version;
  writeLf(p, JSON.stringify(doc, null, 2) + '\n');
  return true;
}

function countOfficialTests(pluginDir) {
  const testDir = join(pluginDir, 'tests');
  const files = readdirSync(testDir).filter((f) => f.endsWith('.test.mjs')).map((f) => join('tests', f));
  const run = spawnSync(process.execPath, ['--test', '--test-reporter=tap', ...files], {
    cwd: pluginDir,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    timeout: 600_000,
  });
  const out = `${run.stdout || ''}\n${run.stderr || ''}`;
  const tests = Number((out.match(/^# tests (\d+)/m) || [])[1] || 0);
  const pass = Number((out.match(/^# pass (\d+)/m) || [])[1] || 0);
  if (run.status !== 0 || tests === 0 || tests !== pass) {
    throw new Error(`OFFICIAL_TESTS_NOT_GREEN:status=${run.status},tests=${tests},pass=${pass}`);
  }
  return tests;
}

function listPackageFiles() {
  const run = spawnSync('git', ['-c', 'core.quotepath=false', 'ls-files', '-co', '--exclude-standard'], {
    cwd: KIT_ROOT_DIR,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (run.status !== 0) throw new Error(`GIT_LS_FILES_FAILED:${run.stderr}`);
  return run.stdout
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
    .filter((rel) => rel !== `${MANIFEST_DIR_NAME}/${PACKAGE_SUMS_NAME}` && existsSync(join(KIT_ROOT_DIR, rel)))
    .sort();
}

export function writePackageSums(baseline) {
  const files = listPackageFiles();
  const lines = [
    `# mengren-ai-master-studio package SHA-256 (v${baseline.version} / core ${baseline.shortId})`,
    `# Core Plugin Tree SHA-256: ${baseline.pluginTreeSha256}`,
    `# Core Engine SHA-256: ${baseline.engineSha256}`,
    `# Total Tracked Files (excluding self): ${files.length}`,
    '',
    ...files.map((rel) => `${sha256File(join(KIT_ROOT_DIR, rel))}  ${rel}`),
    '',
  ];
  writeLf(join(KIT_ROOT_DIR, MANIFEST_DIR_NAME, PACKAGE_SUMS_NAME), lines.join('\n'));
  return files.length;
}

export function rebaseline({ countTests = true, packageOnly = false } = {}) {
  const manifestDir = join(KIT_ROOT_DIR, MANIFEST_DIR_NAME);
  const manifestPath = join(manifestDir, APPROVED_MANIFEST_NAME);
  const pkg = JSON.parse(readFileSync(join(KIT_ROOT_DIR, 'package.json'), 'utf8'));
  const prev = existsSync(manifestPath) ? JSON.parse(readFileSync(manifestPath, 'utf8')) : {};
  if (packageOnly) {
    return { baseline: prev, packageFiles: writePackageSums(prev) };
  }
  const pluginDir = join(KIT_ROOT_DIR, PLUGIN_DIR_NAME, 'mengren-master-studio');
  stampPluginVersion(pluginDir, pkg.version);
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
    if (/^(?:approved-plugin-files-sha256-[0-9a-f]{12}\.json|PLUGIN-BASELINE-[0-9a-f]{12}-SHA256SUMS\.txt)$/i.test(name)) {
      rmSync(join(manifestDir, name), { force: true });
    }
  }
  return { baseline, packageFiles: writePackageSums(baseline) };
}

if (isMainEntry(import.meta.url)) {
  const argv = process.argv.slice(2);
  const res = rebaseline({ countTests: !argv.includes('--skip-test-count'), packageOnly: argv.includes('--package-only') });
  const { files, ...summary } = res.baseline;
  process.stdout.write(JSON.stringify({ ...summary, packageFiles: res.packageFiles }, null, 2) + '\n');
}
