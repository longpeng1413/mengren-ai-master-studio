import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { isCliArgError, isMainEntry, parseCliArgs, resolveKitPaths } from './lib/kit-utils.mjs';
import { runInstall } from './install.mjs';

const THIS_FILE = fileURLToPath(import.meta.url);
const KIT_ROOT = resolve(dirname(THIS_FILE), '..');

function runGit(args) {
  return spawnSync('git', ['-C', KIT_ROOT, ...args], {
    encoding: 'utf8',
    timeout: 60000,
  });
}

const UPDATE_CLI_CONFIG = {
  allowedFlags: [
    'target-home',
    'home',
    'skip-pull',
    'with-recommended-rules',
    'core-only',
    'yes',
    'sync-multi-ai',
    'dry-run',
    'skip-tests',
    'upgrade-projects',
  ],
  valueFlags: ['target-home', 'home', 'upgrade-projects'],
};

async function main() {
  const { flags, targetHome } = parseCliArgs(process.argv.slice(2), UPDATE_CLI_CONFIG);
  const skipPull = Boolean(flags['skip-pull']);
  const dryRun = Boolean(flags['dry-run']);
  let headSha = null;

  if (!skipPull) {
    const dirtyCheck = runGit(['status', '--porcelain', '--untracked-files=no']);
    if (dirtyCheck.status !== 0) {
      throw new Error(`GIT_NOT_AVAILABLE_OR_NOT_REPO: ${dirtyCheck.stderr || dirtyCheck.stdout}`);
    }
    const headRes = runGit(['rev-parse', 'HEAD']);
    if (headRes.status === 0) headSha = (headRes.stdout || '').trim() || null;
    if ((dirtyCheck.stdout || '').trim()) {
      throw new Error(
        'LOCAL_TRACKED_CHANGES_EXIST: 检测到本地有未提交修改，为防覆盖已中止自动更新，请先处理本地改动后再更新。',
      );
    }
    if (dryRun) {
      process.stderr.write('[update 1/2] dry-run 预览模式：已跳过 git pull，不改动 HEAD 或工作区...\n');
    } else {
      process.stderr.write('[update 1/2] 正在从 GitHub 拉取最新版本 (git pull --ff-only)...\n');
      const pullRes = runGit(['pull', '--ff-only']);
      if (pullRes.status !== 0) {
        throw new Error(`GIT_PULL_FAILED: ${pullRes.stderr || pullRes.stdout}`);
      }
      if (pullRes.stdout?.trim()) {
        process.stderr.write(pullRes.stdout.trim() + '\n');
      }
    }
  }

  process.stderr.write('[update 2/2] 正在自动备份当前环境并重新部署与自检...\n');
  const resolvedHome = targetHome || flags['target-home'];
  let withRecommendedRules = false;
  let coreOnly = false;
  if (flags['with-recommended-rules']) {
    withRecommendedRules = true;
    coreOnly = false;
  } else if (flags['core-only']) {
    withRecommendedRules = false;
    coreOnly = true;
  } else {
    const paths = resolveKitPaths({ kitRoot: KIT_ROOT, targetHome: resolvedHome });
    if (existsSync(paths.installStatePath)) {
      try {
        const prev = JSON.parse(readFileSync(paths.installStatePath, 'utf8'));
        withRecommendedRules = Boolean(prev?.withRecommendedRules);
        coreOnly = prev?.coreOnly === true;
      } catch {}
    }
  }
  const installRes = await runInstall({
    kitRoot: KIT_ROOT,
    targetHome: resolvedHome,
    withRecommendedRules,
    coreOnly,
    syncMultiAi: Boolean(flags['sync-multi-ai']),
    dryRun,
    skipTests: Boolean(flags['skip-tests']),
    upgradeProjectsDir: flags['upgrade-projects'] || null,
  });
  console.log(
    JSON.stringify(
      {
        updatedFromGit: !skipPull && !dryRun,
        ...(dryRun ? { wouldPull: !skipPull, headSha } : {}),
        ...installRes,
      },
      null,
      2,
    ),
  );
  if (!installRes.ok) process.exit(1);
}

if (isMainEntry(import.meta.url)) {
  main().catch((err) => {
    const code = isCliArgError(err) ? err.code : undefined;
    console.error(
      JSON.stringify(
        { ok: false, ...(code ? { code } : {}), error: err instanceof Error ? err.message : String(err) },
        null,
        2,
      ),
    );
    process.exit(isCliArgError(err) ? 2 : 1);
  });
}
