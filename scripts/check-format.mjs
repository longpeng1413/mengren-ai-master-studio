import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = resolve(THIS_DIR, '..');

const TARGET_GLOBS = [
  '01-核心毕业插件/mengren-master-studio/skills/pstack-mode/**/*.mjs',
  '02-全局自动化配套层/tools/**/*.mjs',
  'scripts/**/*.mjs',
];

const isWrite = process.argv.includes('--write');
const modeFlag = isWrite ? '--write' : '--check';
const npxBin = process.platform === 'win32' ? 'npx.cmd' : 'npx';

function runPrettier(extraArgs) {
  const args = [...extraArgs, modeFlag, '--log-level', 'warn', ...TARGET_GLOBS];
  return spawnSync(npxBin, args, {
    cwd: KIT_ROOT,
    stdio: 'inherit',
    shell: process.platform === 'win32',
    windowsHide: true,
  });
}

const probe = spawnSync(npxBin, ['--no-install', 'prettier', '--version'], {
  cwd: KIT_ROOT,
  encoding: 'utf8',
  shell: process.platform === 'win32',
  windowsHide: true,
});

let res;
if (probe.status === 0) {
  res = runPrettier(['--no-install', 'prettier']);
} else {
  res = runPrettier(['-y', 'prettier@3.10.3']);
}

if (res.error) {
  console.error(`[format] prettier 启动失败: ${res.error.message}`);
  process.exit(1);
}
process.exit(res.status ?? 1);
