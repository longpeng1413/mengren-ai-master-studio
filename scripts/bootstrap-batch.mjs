import { existsSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { isCliArgError, isMainEntry, parseCliArgs, resolveKitPaths } from './lib/kit-utils.mjs';

const THIS_FILE = fileURLToPath(import.meta.url);
const KIT_ROOT = resolve(dirname(THIS_FILE), '..');

const PROJECT_MARKERS = [
  '.git',
  'package.json',
  'Cargo.toml',
  'pyproject.toml',
  'requirements.txt',
  'pubspec.yaml',
  'go.mod',
  'pom.xml',
  'build.gradle',
  'manifest.json',
];

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.audit',
  '.agents',
  'dist',
  'build',
  'target',
  'venv',
  '.venv',
  '__pycache__',
  'private',
  'private-signing',
  'secrets',
  'backup',
  'backups',
]);

function isProjectRoot(dir) {
  return PROJECT_MARKERS.some((m) => existsSync(join(dir, m)));
}

function discoverProjects(rootDir, maxDepth = 2) {
  const found = [];
  const root = resolve(rootDir);
  if (!existsSync(root)) return found;

  function scan(dir, depth) {
    if (isProjectRoot(dir)) {
      found.push(dir);
      return;
    }
    if (depth >= maxDepth) return;
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      if (ent.name.startsWith('.') || SKIP_DIRS.has(ent.name.toLowerCase())) continue;
      scan(join(dir, ent.name), depth + 1);
    }
  }

  scan(root, 0);
  return found.sort();
}

export async function runBatchBootstrap({ scanRoots = [], targetHome, dryRun = false, kitRoot = KIT_ROOT } = {}) {
  const paths = resolveKitPaths({ kitRoot, targetHome });
  const installedBootstrap = join(paths.toolsDir, 'studio-project-bootstrap.mjs');
  const fallbackBootstrap = join(paths.srcGlobalDir, 'tools', 'studio-project-bootstrap.mjs');
  const modPath = existsSync(installedBootstrap) ? installedBootstrap : fallbackBootstrap;
  const { bootstrapProject, inspectProject, verifyProjectSetup } = await import(pathToFileURL(modPath).href);

  const uniqueDirs = new Set();
  for (const r of scanRoots) {
    for (const p of discoverProjects(r, 2)) uniqueDirs.add(p);
  }

  const results = [];
  for (const projectDir of uniqueDirs) {
    if (dryRun) {
      const info = inspectProject(projectDir);
      results.push({
        projectDir,
        projectName: info.projectName,
        techStack: info.techStack,
        initialized: info.initialized,
        mode: 'dry-run',
      });
    } else {
      const initRes = bootstrapProject(projectDir);
      const verifyRes = verifyProjectSetup(projectDir);
      results.push({
        projectDir,
        projectName: initRes.projectName,
        slug: initRes.slug,
        actions: initRes.actions,
        verified: verifyRes.ok,
        issues: verifyRes.issues,
      });
    }
  }

  const allOk = dryRun || results.every((r) => r.verified);
  return { ok: allOk, discoveredCount: results.length, dryRun, results };
}

const BATCH_ALLOWED_FLAGS = ['target-home', 'home', 'dry-run'];

if (isMainEntry(import.meta.url)) {
  try {
    const { flags, positional, targetHome } = parseCliArgs(process.argv.slice(2), BATCH_ALLOWED_FLAGS);
    if (positional.length === 0) {
      console.error('用法: node scripts/bootstrap-batch.mjs [--dry-run] [--home <dir> | --target-home <dir>] <目录1> [目录2 ...]');
      process.exit(2);
    }
    runBatchBootstrap({
      scanRoots: positional,
      targetHome: targetHome || flags['target-home'],
      dryRun: Boolean(flags['dry-run']),
    })
      .then((res) => {
        console.log(JSON.stringify(res, null, 2));
        if (!res.ok) process.exit(1);
      })
      .catch((err) => {
        console.error(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }, null, 2));
        process.exit(1);
      });
  } catch (err) {
    const code = isCliArgError(err) ? err.code : undefined;
    console.error(JSON.stringify({ ok: false, ...(code ? { code } : {}), error: err instanceof Error ? err.message : String(err) }, null, 2));
    process.exit(isCliArgError(err) ? 2 : 1);
  }
}
