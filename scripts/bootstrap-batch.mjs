import { existsSync, lstatSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { isCliArgError, isMainEntry, parseCliArgs, resolveKitPaths } from './lib/kit-utils.mjs';
import { discoverManagedProjects, isForbiddenOrSymlinkPath } from './audit-projects.mjs';

const THIS_FILE = fileURLToPath(import.meta.url);
const KIT_ROOT = resolve(dirname(THIS_FILE), '..');

function readExistingProfileSafe(projectDir) {
  if (isForbiddenOrSymlinkPath(projectDir)) return null;
  const agentsDir = join(projectDir, '.agents');
  const profilePath = join(agentsDir, 'studio-project.json');
  try {
    if (lstatSync(agentsDir).isSymbolicLink()) return null;
    const lst = lstatSync(profilePath);
    if (lst.isSymbolicLink() || !lst.isFile()) return null;
    const parsed = JSON.parse(readFileSync(profilePath, 'utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export async function runBatchBootstrap({ scanRoots = [], targetHome, dryRun = false, kitRoot = KIT_ROOT } = {}) {
  const paths = resolveKitPaths({ kitRoot, targetHome });
  const installedBootstrap = join(paths.toolsDir, 'studio-project-bootstrap.mjs');
  const repoBootstrap = join(paths.srcGlobalDir, 'tools', 'studio-project-bootstrap.mjs');
  const installedGate = join(paths.toolsDir, 'studio-delivery-gate-hook.mjs');
  const repoGate = join(paths.srcGlobalDir, 'tools', 'studio-delivery-gate-hook.mjs');

  const preferInstalled = Boolean(targetHome);
  const bootPath =
    preferInstalled && existsSync(installedBootstrap)
      ? installedBootstrap
      : existsSync(repoBootstrap)
        ? repoBootstrap
        : installedBootstrap;
  const gatePath =
    preferInstalled && existsSync(installedGate) ? installedGate : existsSync(repoGate) ? repoGate : installedGate;

  let bootMod = await import(pathToFileURL(bootPath).href);
  if (typeof bootMod.upgradeProject !== 'function' && existsSync(repoBootstrap) && bootPath !== repoBootstrap) {
    bootMod = await import(pathToFileURL(repoBootstrap).href);
  }
  let gateMod = await import(pathToFileURL(gatePath).href);
  if (typeof gateMod.resolveProjectRobotReadiness !== 'function' && existsSync(repoGate) && gatePath !== repoGate) {
    gateMod = await import(pathToFileURL(repoGate).href);
  }
  const { bootstrapProject, inspectProject, resolveCurrentStudioBaselineId, upgradeProject, verifyProjectSetup } =
    bootMod;
  const { detectProjectRealPlatforms, resolveProjectRobotReadiness } = gateMod;

  const discovered = discoverManagedProjects(scanRoots, { maxDepth: 2 });
  const activeDirs = discovered.filter((d) => d.classification === 'active_code_project').map((d) => d.projectDir);
  const skippedEntries = discovered.filter((d) => d.classification !== 'active_code_project');
  const currentBaseline = resolveCurrentStudioBaselineId();

  const results = [];
  for (const projectDir of activeDirs) {
    if (dryRun) {
      const profile = readExistingProfileSafe(projectDir);
      const info = inspectProject(projectDir);
      const realPlatforms = detectProjectRealPlatforms(projectDir, profile);
      const rr = resolveProjectRobotReadiness(projectDir, profile, [], realPlatforms);
      results.push({
        projectDir,
        projectName: profile?.projectName || info.projectName,
        techStack: info.techStack,
        initialized: info.initialized,
        currentBaseline,
        robotReadiness: {
          status: rr.status,
          validEntries: rr.validEntries || [],
          invalidEntries: rr.invalidEntries || [],
          missingPlatforms: rr.missingPlatforms || [],
          releaseBlocked: rr.status === 'MISSING_ROBOT',
        },
        mode: 'dry-run',
      });
    } else {
      const initRes =
        typeof upgradeProject === 'function'
          ? upgradeProject(projectDir)
          : bootstrapProject(projectDir, { mode: 'upgrade' });
      const verifyRes = verifyProjectSetup(projectDir);
      const rr = verifyRes.robotReadiness || {};
      results.push({
        projectDir,
        projectName: initRes.projectName,
        slug: initRes.slug,
        studioVersion: initRes.studioVersion,
        upgraded: initRes.upgraded,
        actions: initRes.actions,
        verified: verifyRes.ok,
        issues: verifyRes.issues,
        robotReadiness: {
          status: rr.status || 'NOT_REQUIRED',
          validEntries: rr.validEntries || [],
          invalidEntries: rr.invalidEntries || [],
          missingPlatforms: rr.missingPlatforms || [],
          releaseBlocked: rr.status === 'MISSING_ROBOT',
        },
      });
    }
  }

  const allOk = dryRun || results.every((r) => r.verified);
  return {
    ok: allOk,
    discoveredCount: results.length,
    skippedCount: skippedEntries.length,
    skippedEntries,
    dryRun,
    results,
  };
}

const BATCH_ALLOWED_FLAGS = ['target-home', 'home', 'dry-run'];

if (isMainEntry(import.meta.url)) {
  try {
    const { flags, positional, targetHome } = parseCliArgs(process.argv.slice(2), BATCH_ALLOWED_FLAGS);
    if (positional.length === 0) {
      console.error(
        '用法: node scripts/bootstrap-batch.mjs [--dry-run] [--home <dir> | --target-home <dir>] <目录1> [目录2 ...]',
      );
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
    console.error(
      JSON.stringify(
        { ok: false, ...(code ? { code } : {}), error: err instanceof Error ? err.message : String(err) },
        null,
        2,
      ),
    );
    process.exit(isCliArgError(err) ? 2 : 1);
  }
}
