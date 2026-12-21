import { dirname, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseCliArgs } from './lib/kit-utils.mjs';
import { runInstall } from './install.mjs';

const THIS_FILE = fileURLToPath(import.meta.url);
const KIT_ROOT = resolve(dirname(THIS_FILE), '..');

function runGit(args) {
  return spawnSync('git', ['-C', KIT_ROOT, ...args], {
    encoding: 'utf8',
    timeout: 60000,
  });
}

async function main() {
  const { flags } = parseCliArgs(process.argv.slice(2));
  const skipPull = Boolean(flags['skip-pull']);

  if (!skipPull) {
    process.stderr.write('[update 1/2] 正在从 GitHub 拉取最新版本 (git pull --ff-only)...\n');
    const dirtyCheck = runGit(['status', '--porcelain', '--untracked-files=no']);
    if (dirtyCheck.status !== 0) {
      throw new Error(`GIT_NOT_AVAILABLE_OR_NOT_REPO: ${dirtyCheck.stderr || dirtyCheck.stdout}`);
    }
    if ((dirtyCheck.stdout || '').trim()) {
      throw new Error('LOCAL_TRACKED_CHANGES_EXIST: 检测到本地有未提交修改，为防覆盖已中止自动更新，请先处理本地改动后再更新。');
    }
    const pullRes = runGit(['pull', '--ff-only']);
    if (pullRes.status !== 0) {
      throw new Error(`GIT_PULL_FAILED: ${pullRes.stderr || pullRes.stdout}`);
    }
    if (pullRes.stdout?.trim()) {
      process.stderr.write(pullRes.stdout.trim() + '\n');
    }
  }

  process.stderr.write('[update 2/2] 正在自动备份当前环境并重新部署与自检...\n');
  const withRecommendedRules = !flags['core-only'];
  const installRes = await runInstall({
    kitRoot: KIT_ROOT,
    targetHome: flags['target-home'],
    withRecommendedRules,
    dryRun: Boolean(flags['dry-run']),
    skipTests: Boolean(flags['skip-tests']),
  });
  console.log(JSON.stringify({ updatedFromGit: !skipPull, ...installRes }, null, 2));
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(THIS_FILE)) {
  main().catch((err) => {
    console.error(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }, null, 2));
    process.exit(1);
  });
}
