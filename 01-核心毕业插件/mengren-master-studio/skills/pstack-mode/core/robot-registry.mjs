import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, extname, isAbsolute, join, relative, resolve } from 'node:path';
import { BUILT_IN_PRIVATE_DIR_NAMES, escapeRegExp, isPlainObject, isSensitivePath, loadProjectProfile, normRelPosix, realpathSafe, safeReadJson } from './fs-safety.mjs';
import {
  NODE_VALUED_FLAGS,
  NON_BUILD_GIT_SUBCMDS,
  SHELL_PASSIVE_CONTEXT_FIRST_WORDS,
  collectShellAssignments,
  evalSimpleShellExpr,
  extractSegmentHead,
  formatCommandArgsForClassify,
  isReadOnlyQueryCommand,
  parseGitInvocation,
  quoteCommandArgs,
  resolveShellVars,
  stripQuotedText,
  tokenizeShellWords,
  unwrapSubshellCommands,
} from './shell-parse.mjs';
import { detectProjectRealPlatforms } from './surface.mjs';
import { classifyAcceptanceCommand, detectCliSkipFilter } from './qa-auditor.mjs';

export { BUILT_IN_PRIVATE_DIR_NAMES };
export const ROBOT_SCAN_SAFE_DIRS = ['scripts', 'tools', 'tests', 'e2e', 'qa', 'automation'];
export const ROBOT_EXCLUDED_FILE_RE = /(?:\.(?:test|spec)\.[a-z0-9]+$|^verify-install\.|^probe-|^mock-|^fixture)/i;
export const SCRIPTS_ROBOT_FILE_RE =
  /^(?:(?:e2e-robot|full-e2e|accept-robot|full-accept|acceptance-robot|qa-robot)(?:-(?:desktop|android|mobile|web|server|windows|all|full))?|verify-(?:accept|full|all|robot|desktop|android|windows|web|server|e2e)[a-z0-9_-]*|robot-[a-z0-9_-]+|[a-z0-9_-]+-robot)\.(?:mjs|js|ts|py|sh|ps1)$/i;

const FORBIDDEN_PRIVATE_PATH_RE = /(?:^|[\\/])(?:private|private-signing|secrets|\.ssh|\.gnupg)(?:$|[\\/])/i;
const SERVER_PLATFORM_TOKEN_RE =
  /(?:^|[^a-z0-9])(?:server|backend|systemd|deploy[_-]api|api[_-]deploy|api[_-]server|api[_-]test|api[_-]service)(?=$|[^a-z0-9])/i;
const MULTI_PLATFORM_RELEASE_RE = /(?:^|[^a-z0-9])(?:all|multi|full|monorepo|workspace)(?=$|[^a-z0-9])/i;
const PROD_OVERRIDE_LOCK_RE =
  /(?:--prod\b|--release\b|--publish\b|--production\b|(?:^|[^a-z0-9_-])(?:prod|production|primary)(?=$|[^a-z0-9_-]))/i;
const NEVER_PREPROD_RE =
  /(?:(?:^|[\s"'\\/])(?:release(?:[_-][a-z0-9._-]+)?\.(?:sh|ps1|py|mjs|js|cjs|ts|bat|cmd)|(?:server|backend|api|desktop|android|web|windows|mobile|client|all)[_-]release(?:[_-][a-z0-9._-]+)?\.(?:sh|ps1|py|mjs|js|cjs|ts|bat|cmd)|(?:package|pack|bundle)[_-][a-z0-9._-]+\.(?:sh|ps1|py|mjs|js|cjs|ts|bat|cmd)|installer[\\/]build(?:[_-][a-z0-9._-]+)?\.(?:ps1|sh|py|bat|cmd|mjs|js))(?=$|[\s"'&|;])|\b(?:publish-release|(?:npm|pnpm|yarn|bun|cargo|poetry|flit|uv|hatch|pdm|vsce|ovsx|jsr)\s+publish\b|twine\s+upload\b|gem\s+push\b|dotnet\s+nuget\s+push\b|docker\s+push\b|helm\s+push\b|gh\s+release\s+create|build-release(?:[-_.a-z0-9]*)?|(?:npm|pnpm|yarn)\s+(?:run\s+)?build:release|iscc(?:\.exe)?\b|makensis(?:\.exe)?\b|msiexec(?:\.exe)?\b[^\r\n]*\s\/[ipx]\b|tauri\s+build(?![^\r\n]*(?:--no-bundle|--debug))\b|gradle(?:w)?\b[^\r\n]*\b(?:assembleRelease|bundleRelease)\b|flutter\s+build\s+(?:apk|appbundle|windows|macos|linux)\b[^\r\n]*--release\b))/i;
const PREPROD_ENV_WORD =
  '(?:standby|staging|stage|preview|canary|observe|preprod|pre-prod|sandbox|shadow|gray|grey|hot-?standby)';
const PREPROD_DEPLOY_SCRIPT_RE = new RegExp(
  `^(?:(?:.+[\\\\/])?(?:[a-z0-9._-]*${PREPROD_ENV_WORD}[a-z0-9._-]*(?:deploy|rollout)[a-z0-9._-]*|[a-z0-9._-]*(?:deploy|rollout)[a-z0-9._-]*${PREPROD_ENV_WORD}[a-z0-9._-]*)\\.(?:sh|ps1|py|mjs|js|cjs|ts|bat|cmd)|(?:deploy|rollout)[-:._](?:[a-z0-9._-]*[-:._])?${PREPROD_ENV_WORD})$`,
  'i',
);
const DEPLOY_ROLLOUT_SCRIPT_RE =
  /^(?:.+[\\/])?(?:deploy|rollout|(?:server|backend|api|desktop|android|web|windows|mobile|client|all)[_-](?:deploy|rollout))(?:[_-][a-z0-9._-]+)?\.(?:sh|ps1|py|mjs|js|cjs|ts|bat|cmd)$/i;
const EXPLICIT_PREPROD_FLAG_RE =
  /(?:^|\s)(?:--(?:staging|standby|canary|preprod|pre-prod|preview|sandbox)|--(?:env|target|stage|mode|profile)(?:=|\s+)(?:staging|standby|canary|preprod|pre-prod|preview|sandbox))(?=$|\s)/i;
const PREPROD_SERVER_FALLBACK_RE =
  /(?:^|[^a-z0-9])(?:standby|staging|canary|observe|server|backend|systemd|ssh|scp|rsync)(?=$|[^a-z0-9])/i;
const HARD_FORMAL_RELEASE_RE =
  /(?:(?:^|[\s"'\\/])(?:release(?:[_-][a-z0-9._-]+)?\.(?:sh|ps1|py|mjs|js|cjs|ts|bat|cmd)|deploy(?:[_-][a-z0-9._-]+)?\.(?:sh|ps1|py|mjs|js|cjs|ts|bat|cmd)|(?:server|backend|api|desktop|android|web|windows|mobile|client|all)[_-](?:deploy|release)(?:[_-][a-z0-9._-]+)?\.(?:sh|ps1|py|mjs|js|cjs|ts|bat|cmd)|(?:package|pack|bundle)[_-][a-z0-9._-]+\.(?:sh|ps1|py|mjs|js|cjs|ts|bat|cmd)|installer[\\/]build(?:[_-][a-z0-9._-]+)?\.(?:ps1|sh|py|bat|cmd|mjs|js))(?=$|[\s"'&|;])|\b(?:publish-release|(?:npm|pnpm|yarn|bun|cargo|poetry|flit|uv|hatch|pdm|vsce|ovsx|jsr)\s+publish\b|twine\s+upload\b|gem\s+push\b|dotnet\s+nuget\s+push\b|docker\s+push\b|helm\s+push\b|gh\s+release\s+create|build-release(?:[-_.a-z0-9]*)?|(?:npm|pnpm|yarn)\s+(?:run\s+)?build:release|iscc(?:\.exe)?\b|makensis(?:\.exe)?\b|msiexec(?:\.exe)?\b[^\r\n]*\s\/[ipx]\b|tauri\s+build(?![^\r\n]*(?:--no-bundle|--debug))\b|gradle(?:w)?\b[^\r\n]*\b(?:assembleRelease|bundleRelease)\b|flutter\s+build\s+(?:apk|appbundle|windows|macos|linux)\b[^\r\n]*--release\b))/i;
const GRAY_BUILD_SCRIPT_RE =
  /(?:^|[\s"'\\/])(?:android-build|windows-build|desktop-build|build-all|build)\.(?:sh|ps1|py|bat|cmd|mjs|js|cjs)(?=$|[\s"'&|;])/i;
const CANDIDATE_FLAG_RE = /(?:--test\b|--debug\b|--candidate\b|--no-release\b|--no-bundle\b|\bSTUDIO_TEST_BUILD=1\b)/i;
const RELEASE_FLAG_RE = /(?:--release\b|--prod\b|--publish\b)/i;
const CANDIDATE_BUILD_RE =
  /\b(?:tauri\s+build\b[^\r\n]*(?:--no-bundle|--debug)|cargo\s+(?:build|b|rustc)\b|(?:npm|pnpm|yarn)\s+(?:run\s+)?build(?::(?!release\b)\S+)?\b|vite\s+build|tsc\b|gradle(?:w)?\b[^\r\n]*(?:assembleDebug|assemble|bundle|build)\b|flutter\s+build\b|go\s+build\b|pyinstaller\b|electron-builder\b)/i;

const DOC_SCRIPT_TOKEN_RE =
  /(?:^|[\\/._-])(?:docs?|notes?|changelog|readme|manual|guide|handbook|wiki|markdown)(?:[\\/._-]|\.[a-z0-9]+$|$)/i;
const INTERPRETER_FIRST_WORDS = new Set(['bash', 'sh', 'zsh', 'pwsh', 'powershell', 'node', 'python', 'python3', 'py', 'cmd']);
const DESKTOP_COPY_TARGET_RE =
  /(?:Desktop|桌面|USERPROFILE[\\/]+Desktop|GetFolderPath\s*\(\s*['"]Desktop['"]\s*\)|SpecialFolder(?:\.|::)Desktop|~[\\/]Desktop|%USERPROFILE%[\\/]Desktop|release-out|dist-release)/i;
const BINARY_ARTIFACT_RE = /\.(?:exe|dll|so|dylib|apk|aab|msi|msix|dmg|pkg|appimage|deb|rpm|zip|7z|tar\.gz|tgz|ime)\b/i;
const DOC_ONLY_COPY_RE = /\.(?:md|html?|pdf|png|jpe?g|webp|svg|txt|csv|tsv|json|log)\b/i;
const BUILD_DIR_HINT_RE =
  /(?:^|[\s"'\\/])(?:target[\\/]release|src-tauri|dist(?:-web|-obf)?|release-out|(?:out|bundle)(?=[\\/]))(?:[\\/]|$|[\s"'&|;])/i;
const SHELL_COPY_FIRST_WORDS = new Set([
  'copy-item', 'move-item', 'cp', 'mv', 'cpi', 'mi', 'robocopy', 'xcopy',
  'expand-archive', 'compress-archive', 'copy', 'move',
]);
const SUBSHELL_COPY_VERB_RE =
  /(?:^|[\s;|&(])(?:Copy-Item|Move-Item|Compress-Archive|Expand-Archive|robocopy|xcopy|cpi|mi|cp|mv)\s+/i;
const SCRIPT_COPY_CALL_RE =
  /(?:\b(?:copyFileSync|cpSync|renameSync|shutil\.copy(?:2|file|tree)?|shutil\.move)\b|\bfs\.promises\.(?:copyFile|rename)\b|\[(?:System\.)?IO\.File\]::(?:Copy|Move)\b)/i;
const SYSTEM_INSTALL_PATH_RE =
  /(?:Program Files(?: \(x86\))?|ProgramData|AppData(?:[\\/](?:Local|Roaming))?|%LOCALAPPDATA%|%APPDATA%|\$env:(?:LOCALAPPDATA|APPDATA|ProgramFiles)|\/Applications\/|\/opt\/|\/usr\/local\/bin|\/usr\/bin)/i;
const TEMP_DIR_PATH_RE =
  /(?:^|[\\/])(?:tmp|temp|appdata[\\/]local[\\/]temp|\.gemini)(?:$|[\\/])|%TEMP%|%TMP%|\$env:(?:TEMP|TMP)\b/i;
const INSTALLER_EXEC_NAME_RE =
  /(?:^|[\\/])(?:[^\\/]*-setup\.exe|[^\\/]*installer[^\\/]*\.exe|setup[^\\/]*\.exe|[^\\/]+\.msix?)$/i;

const FULL_ACCEPT_SCRIPT_NAME_RE =
  /^(?:verify:(?:accept|full|all|e2e|robot)(?::(?:desktop|android|mobile|web|server))?|robot:(?:desktop|android|mobile|web|server|all|full)|test:(?:e2e|accept|full|all)(?::(?:desktop|android|mobile|web|server))?|accept(?::(?:desktop|android|mobile|web|server))?|e2e(?::full|:all|:robot|:desktop|:android|:web|:server)?)$/i;
const FULL_ACCEPT_CMD_MARKER_RE =
  /\b(?:verify:(?:accept|full|all|e2e|robot)(?::\S+)?|robot:(?:desktop|android|mobile|web|server|all|full)|test:(?:e2e|accept|full|all)(?::\S+)?|e2e-robot(?:-[a-z0-9_-]+)?(?:\.[a-z0-9]+)?|full-e2e(?:-[a-z0-9_-]+)?(?:\.[a-z0-9]+)?|accept-robot(?:-[a-z0-9_-]+)?(?:\.[a-z0-9]+)?|robot-[a-z0-9_-]+(?:\.(?:ps1|py|sh|mjs|js|ts))?|full-accept(?:-[a-z0-9_-]+)?(?:\.(?:ps1|py|sh|mjs|js|ts))?|verify-(?:accept|full|all|robot|desktop|android|windows|web|server|e2e)[a-z0-9_-]*\.(?:ps1|py|sh|mjs|js|ts)|verify-[a-z0-9_-]+\.(?:mjs|js|ts|sh|ps1|py)\s+(?:accept|full|all|robot))\b/i;
export const AD_HOC_LOCAL_PROBE_RE =
  /(?:^|[\\/\s"'])(?:\.audit[\\/])?probe-[a-z0-9_-]+(?:\.(?:mjs|js|ts|py|ps1|json))?\b/i;
const WEAK_HEAD_FIRST_WORDS = new Set([
  'true', ':', 'echo', 'printf', 'write-output', 'select-string', 'get-content', 'cat',
  'rg', 'grep', 'pwd', 'ls', 'dir', 'head', 'tail', 'whoami', 'hostname', 'date',
]);
const WEAK_NON_VERIFY_RE = /\b(?:doctor|--help|-h|--version|adb\s+devices|adb\s+forward\s+--list)\b/i;

const SKIP_FILTER_TOKEN_RE =
  /^(?:--?skip|--skip-tests|--test-skip-pattern|--testpathignorepatterns|--ignore|--ignore-glob|--exclude-test|--deselect|--grep-invert)(?:=|$)/i;
const BANNED_UNIT_RUNNERS = new Set([
  'vitest', 'jest', 'mocha', 'ava', 'tsc', 'eslint', 'biome', 'ruff', 'mypy', 'flake8', 'ktlint', 'detekt',
]);
const PY_E2E_HINT_RE = /(?:e2e|robot|accept|ui[_-]probe|integration)/i;
const ROBOT_SCRIPT_INTERPRETERS = new Set(['node', 'tsx', 'ts-node', 'python', 'python3', 'py', 'bash', 'sh', 'zsh', 'pwsh', 'powershell']);
const CARGO_VALUED_FLAGS = new Set(['--manifest-path', '--target-dir', '--config', '--color', '-C', '-Z', '--target', '-p', '--package']);
const GO_VALUED_FLAGS = new Set(['-C']);
const FLUTTER_VALUED_FLAGS = new Set(['-d', '--device-id', '--flavor', '-t', '--target']);
const PY_VALUED_FLAGS = new Set(['-W', '-X', '--check-hash-based-pycs']);
const SHELL_SCRIPT_EXTS = new Set(['.sh', '.ps1', '.bat', '.cmd']);
const SHELL_BOILERPLATE_HEAD_RE =
  /^(?:set|export|cd|pushd|popd|mkdir|new-item|exit|return|if|then|else|elif|fi|for|do|done|while|try|catch|finally|param|function|setlocal|endlocal|chcp|\$[A-Za-z_]\w*|[A-Za-z_]\w*=)/i;
const ROBOT_SCRIPT_EXT_RE = /\.(?:mjs|js|cjs|ts|py|ps1|sh|bat|cmd)$/i;
const APP_PLATFORM_ALIAS = {
  desktop: 'desktop',
  windows: 'desktop',
  'windows-desktop': 'desktop',
  win32: 'desktop',
  macos: 'desktop',
  linux: 'desktop',
  android: 'android',
  mobile: 'android',
  ios: 'android',
  web: 'web',
  browser: 'web',
  server: 'server',
  backend: 'server',
};

function normalizePathKey(p) {
  return resolve(String(p || '')).replace(/\\/g, '/').toLowerCase();
}

function isCodeProject(dir) {
  if (!dir || !existsSync(dir)) return false;
  return (
    existsSync(join(dir, '.git')) ||
    existsSync(join(dir, 'package.json')) ||
    existsSync(join(dir, 'Cargo.toml')) ||
    existsSync(join(dir, 'pyproject.toml')) ||
    existsSync(join(dir, 'go.mod')) ||
    existsSync(join(dir, 'pubspec.yaml')) ||
    existsSync(join(dir, '.agents', 'studio-project.json'))
  );
}

function getUnwrappedSegments(cmd) {
  const segs = unwrapSubshellCommands(String(cmd || ''));
  return Array.isArray(segs) && segs.length > 0 ? segs : [];
}

function tokenizeCommandArgs(argStr) {
  const words = tokenizeShellWords(String(argStr || ''));
  return Array.isArray(words) ? words : [];
}

function loadPackageScripts(root) {
  if (!root) return {};
  const pkgPath = join(root, 'package.json');
  if (!existsSync(pkgPath)) return {};
  const pkg = safeReadJson(pkgPath, null);
  return isPlainObject(pkg?.scripts) ? pkg.scripts : {};
}

export function detectPlatformFromText(text) {
  const s = String(text || '');
  const plats = new Set();
  if (/(?:android|apk|aab|adb\b|gradle|mobile|autotest|手机)/i.test(s)) plats.add('android');
  if (/(?:tauri\s+build|cargo\s+(?:build|b|rustc)|\.exe\b|ui-probe|webview2|desktop|windows|src-tauri|桌面)/i.test(s)) plats.add('desktop');
  if (/(?:(?:^|[^a-z0-9])web(?=$|[^a-z0-9])|playwright|cypress|browser|localhost:\d+)/i.test(s)) plats.add('web');
  if (SERVER_PLATFORM_TOKEN_RE.test(s)) plats.add('server');
  return [...plats];
}

export function classifySuiteTargetPlatforms(entryText) {
  const s = String(entryText || '').toLowerCase();
  const matched = [];
  if (/(?:android|mobile|apk|adb)/.test(s)) matched.push('android');
  if (/(?:desktop|windows|tauri|electron|win32)/.test(s)) matched.push('desktop');
  if (/(?:(?:^|[^a-z0-9])web(?=$|[^a-z0-9])|browser)/.test(s)) matched.push('web');
  if (SERVER_PLATFORM_TOKEN_RE.test(s)) matched.push('server');
  return matched;
}

export function collectRobotConfigEntries(profile) {
  const robotCfg = profile?.commands?.robot;
  const entries = [];
  if (!robotCfg) return entries;
  const pushVal = (val, explicitPlat = null) => {
    if (typeof val === 'string' && val.trim()) {
      entries.push({ cmd: val.trim(), platform: explicitPlat });
    } else if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === 'string' && item.trim()) {
          entries.push({ cmd: item.trim(), platform: explicitPlat });
        }
      }
    }
  };
  if (typeof robotCfg === 'string' || Array.isArray(robotCfg)) {
    pushVal(robotCfg, null);
    return entries;
  }
  if (isPlainObject(robotCfg)) {
    const platAlias = {
      all: null,
      general: null,
      desktop: 'desktop',
      windows: 'desktop',
      android: 'android',
      mobile: 'android',
      web: 'web',
      server: 'server',
    };
    for (const [k, v] of Object.entries(robotCfg)) {
      const lk = String(k || '').toLowerCase();
      if (Object.prototype.hasOwnProperty.call(platAlias, lk)) {
        pushVal(v, platAlias[lk]);
      }
    }
  }
  return entries;
}

export function isExcludedOrPrivatePath(root, relOrAbs, excludedSensitivePaths = []) {
  const raw = String(relOrAbs || '');
  if (!raw) return false;
  if (FORBIDDEN_PRIVATE_PATH_RE.test(raw)) return true;
  const rel = root && isAbsolute(raw) ? relative(root, raw) : raw;
  const relPosix = normRelPosix(rel);
  if (isSensitivePath(relPosix, excludedSensitivePaths)) return true;
  const relLower = relPosix.toLowerCase();
  const segs = relLower.split('/').filter(Boolean);
  if (segs.some((s) => BUILT_IN_PRIVATE_DIR_NAMES.has(s))) return true;
  for (const ex of Array.isArray(excludedSensitivePaths) ? excludedSensitivePaths : []) {
    const normEx = normRelPosix(ex).toLowerCase();
    if (!normEx) continue;
    if (relLower === normEx || relLower.startsWith(`${normEx}/`) || segs.includes(normEx)) {
      return true;
    }
  }
  if (root && relPosix && !relPosix.startsWith('..') && !isAbsolute(relPosix)) {
    const rawSegs = relPosix.split('/').filter(Boolean);
    let cur = resolve(root);
    for (const seg of rawSegs) {
      cur = join(cur, seg);
      try {
        if (lstatSync(cur).isSymbolicLink()) return true;
      } catch {
        break;
      }
    }
  }
  return false;
}

export function scanRobotScriptsInDir(root, relDir, excludedSensitivePaths, out, depth = 0) {
  if (depth > 2) return;
  if (isExcludedOrPrivatePath(root, relDir, excludedSensitivePaths)) return;
  const absDir = join(root, ...relDir.split('/'));
  if (!existsSync(absDir)) return;
  let lst;
  try {
    lst = lstatSync(absDir);
  } catch {
    return;
  }
  if (lst.isSymbolicLink() || !lst.isDirectory()) return;
  let entries = [];
  try {
    entries = readdirSync(absDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    return;
  }
  for (const ent of entries) {
    const childRel = `${relDir}/${ent.name}`;
    if (ent.isSymbolicLink() || isExcludedOrPrivatePath(root, childRel, excludedSensitivePaths)) continue;
    if (ent.isDirectory()) {
      if (depth < 2 && !/^(?:node_modules|\.git|\.audit|target|dist|build|out|fixtures?|mocks?)$/i.test(ent.name)) {
        scanRobotScriptsInDir(root, childRel, excludedSensitivePaths, out, depth + 1);
      }
      continue;
    }
    if (!ent.isFile()) continue;
    if (ROBOT_EXCLUDED_FILE_RE.test(ent.name)) continue;
    if (SCRIPTS_ROBOT_FILE_RE.test(ent.name)) {
      out.push(childRel);
    }
  }
}

function stripScriptComments(content, ext = '') {
  let text = String(content || '');
  if (ext === '.py') {
    text = text.replace(/^[ \t]*(?:"""[\s\S]*?"""|'''[\s\S]*?''')[ \t]*$/gm, '');
  }
  text = text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/<#[\s\S]*?#>/g, '');
  return text
    .split(/\r?\n/)
    .map((line) => {
      let trimmed = line.trim();
      if (!trimmed) return '';
      if (/^@?echo\s+off$/i.test(trimmed)) return '';
      if (/^(?:::|REM\b)/i.test(trimmed)) return '';
      trimmed = trimmed.replace(/(?:\/\/|#).*$/, '').trim();
      return trimmed;
    })
    .filter(Boolean)
    .join('\n');
}

function extractNpmLikeScriptName(firstWord, argsRest) {
  if (!['npm', 'pnpm', 'yarn'].includes(firstWord)) return null;
  const tokens = tokenizeCommandArgs(argsRest);
  const nonFlag = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok === '--') break;
    if (tok.startsWith('-')) {
      if (/^(?:--prefix|--cwd|-C|--workspace|-w|--filter|--dir)$/.test(tok)) i++;
      continue;
    }
    nonFlag.push(tok);
  }
  if (nonFlag.length === 0) return null;
  const first = nonFlag[0].toLowerCase();
  if (first === 'run' || first === 'run-script') return nonFlag[1] || null;
  if (first === 'test' || first === 't') return 'test';
  if (
    (firstWord === 'pnpm' || firstWord === 'yarn') &&
    !['exec', 'dlx', 'x', 'install', 'add', 'remove', 'ci', 'init', 'publish', 'pack', 'link', 'unlink', 'info', 'list', 'why'].includes(first)
  ) {
    return nonFlag[0];
  }
  return null;
}

function unwrapCommandRunner(firstWord, rawHead, tokens) {
  let toolWord = firstWord;
  let rawToolHead = rawHead;
  let toolTokens = [...tokens];
  let wasWrapped = false;

  const advanceTo = (idx) => {
    if (idx >= toolTokens.length) return false;
    rawToolHead = toolTokens[idx];
    toolWord = basename(String(rawToolHead || '').replace(/\\/g, '/')).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, '');
    toolTokens = toolTokens.slice(idx + 1);
    wasWrapped = true;
    return true;
  };

  for (let depth = 0; depth < 6; depth++) {
    if (['env', 'command', 'sudo', 'time'].includes(toolWord)) {
      let idx = 0;
      while (idx < toolTokens.length) {
        const tok = toolTokens[idx];
        if (tok === '--') { idx++; break; }
        if (tok.startsWith('-')) { if (/^(?:-u|--unset|-C|--chdir|-S)$/.test(tok)) idx++; idx++; continue; }
        if (/^[A-Za-z_]\w*=/.test(tok)) { idx++; continue; }
        break;
      }
      if (advanceTo(idx)) continue;
      break;
    }

    if (['npx', 'pnpx', 'bunx'].includes(toolWord)) {
      let idx = 0;
      while (idx < toolTokens.length) {
        const tok = toolTokens[idx];
        if (tok === '--') { idx++; break; }
        if (tok.startsWith('-')) { if (/^(?:-p|--package|-c|--call|--prefix|--workspace|-w)$/.test(tok)) idx++; idx++; continue; }
        break;
      }
      if (advanceTo(idx)) continue;
      break;
    }

    if (['npm', 'pnpm', 'yarn'].includes(toolWord)) {
      let idx = 0;
      while (idx < toolTokens.length && toolTokens[idx].startsWith('-')) {
        if (/^(?:--prefix|--cwd|-C|--workspace|-w|--filter|--dir)$/.test(toolTokens[idx])) idx++;
        idx++;
      }
      const sub = (toolTokens[idx] || '').toLowerCase();
      if (sub === 'exec' || sub === 'dlx' || (toolWord === 'pnpm' && sub === 'x')) {
        let nextIdx = idx + 1;
        while (nextIdx < toolTokens.length && toolTokens[nextIdx] === '--') nextIdx++;
        if (nextIdx < toolTokens.length) {
          rawToolHead = toolTokens[nextIdx];
          toolWord = basename(String(rawToolHead || '').replace(/\\/g, '/')).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, '');
          toolTokens = toolTokens.slice(nextIdx + 1);
          wasWrapped = true;
          continue;
        }
      }
    }
    break;
  }

  return { toolWord, rawToolHead, toolTokens, wasWrapped };
}

function findFirstSubcommand(tokens, valuedFlags, skipPlusToolchain = false) {
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (!tok) continue;
    if (tok === '--') return '';
    if (skipPlusToolchain && tok.startsWith('+')) continue;
    if (tok.startsWith('-')) {
      if (valuedFlags.has(tok) && !tok.includes('=')) i++;
      continue;
    }
    return tok;
  }
  return '';
}

function collectGradleTasksExcludingSkipped(tokens) {
  const active = [];
  const excluded = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok === '-x' || tok === '--exclude-task') {
      if (tokens[i + 1]) excluded.push(tokens[++i]);
      continue;
    }
    if (tok.startsWith('--exclude-task=')) {
      excluded.push(tok.slice('--exclude-task='.length));
      continue;
    }
    if (tok.startsWith('-')) continue;
    active.push(tok);
  }
  return { active, excluded };
}

function isDirectValidE2eRunner(toolWord, toolTokens, segText) {
  if (toolWord === 'playwright') {
    const sub = findFirstSubcommand(toolTokens, new Set(['-c', '--config', '--project']));
    return sub.toLowerCase() === 'test';
  }
  if (toolWord === 'cypress') {
    const sub = findFirstSubcommand(toolTokens, new Set(['-C', '--config-file', '-P', '--project']));
    return sub.toLowerCase() === 'run';
  }
  if (toolWord === 'adb') {
    const nonFlags = [];
    for (let i = 0; i < toolTokens.length; i++) {
      const tok = toolTokens[i];
      if (/^(?:-s|-t|-H|-P|-L)$/.test(tok)) {
        i++;
        continue;
      }
      if (tok.startsWith('-')) continue;
      nonFlags.push(tok.toLowerCase());
    }
    return nonFlags[0] === 'shell' && nonFlags[1] === 'am' && nonFlags[2] === 'instrument';
  }
  if (toolWord === 'gradle' || toolWord === 'gradlew') {
    const { active } = collectGradleTasksExcludingSkipped(toolTokens);
    return active.some((t) => /^(?:[:a-z0-9_-]*:)?connected[a-z0-9_]*androidtest$/i.test(t));
  }
  if (toolWord === 'flutter') {
    const sub = findFirstSubcommand(toolTokens, FLUTTER_VALUED_FLAGS).toLowerCase();
    return sub === 'drive' || (sub === 'test' && /integration_test/i.test(segText));
  }
  if (toolWord === 'pytest') return PY_E2E_HINT_RE.test(segText);
  if (['python', 'python3', 'py'].includes(toolWord)) {
    for (let i = 0; i < toolTokens.length; i++) {
      const tok = toolTokens[i];
      if (PY_VALUED_FLAGS.has(tok)) {
        i++;
        continue;
      }
      if (tok === '-m' && toolTokens[i + 1]?.toLowerCase() === 'pytest') {
        return PY_E2E_HINT_RE.test(segText);
      }
      if (!tok.startsWith('-')) break;
    }
  }
  return false;
}

export function classifyVerifyCommand(cmdStr, argv = [], root = '', profile = null, _depth = 0) {
  const hasArgv = Array.isArray(argv) && argv.length > 0;
  const formattedArgv = hasArgv ? formatCommandArgsForClassify(argv, root) : '';
  const trimmedCmd = String(cmdStr || '').trim();
  const raw = (
    !trimmedCmd || (hasArgv && trimmedCmd === argv.join(' ').trim())
      ? formattedArgv
      : trimmedCmd
  ).trim();
  if (!raw) {
    return {
      ok: false,
      code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
      reason: '验证命令为空，无法作为有效真机/运行态验收命令',
    };
  }

  const pkgScripts = root ? loadPackageScripts(root) : {};
  const segments = getUnwrappedSegments(raw);

  for (const seg of segments) {
    const head = extractSegmentHead(seg);
    if (!head.firstWord) continue;
    const rawTokens = tokenizeCommandArgs(head.argsRest);

    for (let i = 0; i < rawTokens.length; i++) {
      const tok = rawTokens[i];
      if (SKIP_FILTER_TOKEN_RE.test(tok)) {
        return {
          ok: false,
          code: 'CLI_SKIP_FILTER_REJECTED',
          reason: `禁止在验证命令中附带临时跳过过滤参数 (${tok})，严禁跳过测试项伪造全绿！`,
        };
      }
      if ((tok === '-x' || tok === '--exclude-task') && rawTokens[i + 1]) {
        const excludedTask = rawTokens[i + 1];
        if (/(?:^|:)(?:test[a-z0-9_]*|[a-z0-9_]*test|check|lint[a-z0-9_]*)$/i.test(excludedTask)) {
          return {
            ok: false,
            code: 'CLI_SKIP_FILTER_REJECTED',
            reason: `禁止使用 ${tok} ${excludedTask} 跳过测试执行！`,
          };
        }
      }
      if (tok.startsWith('--exclude-task=')) {
        const excludedTask = tok.slice('--exclude-task='.length);
        if (/(?:^|:)(?:test[a-z0-9_]*|[a-z0-9_]*test|check|lint[a-z0-9_]*)$/i.test(excludedTask)) {
          return {
            ok: false,
            code: 'CLI_SKIP_FILTER_REJECTED',
            reason: `禁止使用 ${tok} 跳过测试执行！`,
          };
        }
      }
      if ((tok === '-k' || tok === '-m') && rawTokens[i + 1] && /(?:^|[\s(])not(?:\s|$)/i.test(rawTokens[i + 1])) {
        return {
          ok: false,
          code: 'CLI_SKIP_FILTER_REJECTED',
          reason: `禁止使用 ${tok} "${rawTokens[i + 1]}" 临时排除测试用例！`,
        };
      }
    }

    const { toolWord, toolTokens } = unwrapCommandRunner(head.firstWord, head.rawHead, rawTokens);

    if (['npm', 'pnpm', 'yarn'].includes(toolWord)) {
      const scriptName = extractNpmLikeScriptName(toolWord, quoteCommandArgs(toolTokens));
      if (scriptName) {
        if (scriptName === 'test' || scriptName === 't' || /^test:unit$/i.test(scriptName)) {
          return {
            ok: false,
            code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
            reason: `禁止使用 ${toolWord} ${scriptName} 单元测试命令冒充真机/运行态验收！`,
          };
        }
        const underlying = pkgScripts[scriptName];
        if (typeof underlying === 'string' && underlying.trim() && _depth < 4) {
          const subRes = classifyVerifyCommand(underlying, [], root, profile, _depth + 1);
          if (!subRes.ok) {
            return {
              ...subRes,
              reason: `脚本 ${toolWord} run ${scriptName} 底层命令 (${underlying}) 未通过校验：${subRes.reason}`,
            };
          }
        }
      }
    }

    if (toolWord === 'node') {
      for (let i = 0; i < toolTokens.length; i++) {
        const tok = toolTokens[i];
        if (tok === '--') break;
        if (tok === '-e' || tok === '--eval' || tok === '-p' || tok === '--print') {
          return {
            ok: false,
            code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
            subcode: 'INLINE_EVAL_REJECTED',
            reason: '禁止使用 node -e/--eval/-p 内联一行代码冒充真机运行验收，必须执行受管机器人脚本文件！',
          };
        }
        if (tok === '--test') {
          return {
            ok: false,
            code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
            reason: '禁止使用 node --test 纯单元测试冒充真机/运行态验收！',
          };
        }
        if (NODE_VALUED_FLAGS.has(tok) && !tok.includes('=')) {
          i++;
          continue;
        }
        if (!tok.startsWith('-')) break;
      }
    }

    if (['python', 'python3', 'py'].includes(toolWord)) {
      for (let i = 0; i < toolTokens.length; i++) {
        const tok = toolTokens[i];
        if (tok === '-c') {
          return {
            ok: false,
            code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
            subcode: 'INLINE_EVAL_REJECTED',
            reason: '禁止使用 python -c 内联代码冒充真机运行验收！',
          };
        }
        if (PY_VALUED_FLAGS.has(tok) && !tok.includes('=')) {
          i++;
          continue;
        }
        if (tok === '-m' && toolTokens[i + 1]) {
          const mod = toolTokens[i + 1].toLowerCase();
          if (['unittest', 'ruff', 'mypy', 'flake8'].includes(mod)) {
            return {
              ok: false,
              code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
              reason: `禁止使用 python -m ${mod} 纯单测或静态检查冒充真机运行验收！`,
            };
          }
          if (mod === 'pytest' && !PY_E2E_HINT_RE.test(seg)) {
            return {
              ok: false,
              code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
              reason: '禁止使用普通 pytest 单元测试冒充真机运行验收（需显式执行 e2e/robot/accept/ui_probe 套件）！',
            };
          }
          break;
        }
        if (!tok.startsWith('-')) break;
      }
    }

    if (toolWord === 'pwsh' || toolWord === 'powershell') {
      for (let i = 0; i < toolTokens.length; i++) {
        const tok = toolTokens[i];
        if (/^(?:-command|-c|-encodedcommand|-enc|-ec|-e)$/i.test(tok)) {
          return {
            ok: false,
            code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
            subcode: 'INLINE_EVAL_REJECTED',
            reason: `禁止使用 PowerShell ${tok} 内联/编码命令冒充真机运行验收，请使用 -File 执行真实机器人脚本！`,
          };
        }
        if (/^(?:-executionpolicy|-ep|-windowstyle|-w|-inputformat|-outputformat)$/i.test(tok)) {
          i++;
          continue;
        }
        if (/^-file$/i.test(tok)) break;
      }
    }

    if (['bash', 'sh', 'zsh'].includes(toolWord)) {
      for (let i = 0; i < toolTokens.length; i++) {
        const tok = toolTokens[i];
        if (tok === '-o' || tok === '+o') {
          i++;
          continue;
        }
        if (/^-[A-Za-z]*c$/.test(tok)) {
          return {
            ok: false,
            code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
            subcode: 'INLINE_EVAL_REJECTED',
            reason: `禁止使用 ${toolWord} ${tok} 内联一行命令冒充真机运行验收！`,
          };
        }
        if (!tok.startsWith('-')) break;
      }
    }

    if (toolWord === 'cmd' && segments.length === 1) {
      for (const tok of toolTokens) {
        if (/^\/(?:c|k)$/i.test(tok)) {
          return {
            ok: false,
            code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
            subcode: 'INLINE_EVAL_REJECTED',
            reason: `禁止使用 cmd ${tok} 内联命令冒充真机运行验收，请直接执行受管机器人脚本！`,
          };
        }
      }
    }

    if (toolWord === 'cargo') {
      const cargoSub = findFirstSubcommand(toolTokens, CARGO_VALUED_FLAGS, true).toLowerCase();
      if (['test', 't', 'check', 'c', 'clippy', 'fmt'].includes(cargoSub)) {
        return {
          ok: false,
          code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
          reason: `禁止使用 cargo ${cargoSub} 纯编译/单元测试冒充真机运行验收！`,
        };
      }
    }

    if (toolWord === 'gradle' || toolWord === 'gradlew') {
      const { active } = collectGradleTasksExcludingSkipped(toolTokens);
      const hasConnected = active.some((t) => /connected[a-z0-9_]*androidtest/i.test(t));
      const badTask = active.find((t) => /^(?:[:a-z0-9_-]*:)?(?:test[a-z0-9_]*unittest|test|check|lint[a-z0-9_]*)$/i.test(t));
      if (badTask && !hasConnected) {
        return {
          ok: false,
          code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
          reason: `禁止使用 gradlew ${badTask} 纯单测/静态检查冒充真机运行验收！`,
        };
      }
    }

    if (BANNED_UNIT_RUNNERS.has(toolWord)) {
      return {
        ok: false,
        code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
        reason: `禁止使用 ${toolWord} 纯单测/静态检查工具冒充真机运行验收！`,
      };
    }

    if (toolWord === 'go') {
      const goSub = findFirstSubcommand(toolTokens, GO_VALUED_FLAGS).toLowerCase();
      if (['test', 'vet'].includes(goSub)) {
        return {
          ok: false,
          code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
          reason: `禁止使用 go ${goSub} 纯单测/静态检查冒充真机运行验收！`,
        };
      }
    }

    if (toolWord === 'flutter') {
      const flSub = findFirstSubcommand(toolTokens, FLUTTER_VALUED_FLAGS).toLowerCase();
      if (flSub === 'analyze') {
        return {
          ok: false,
          code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
          reason: '禁止使用 flutter analyze 静态检查冒充真机运行验收！',
        };
      }
      if (flSub === 'test' && !/integration_test/i.test(seg)) {
        return {
          ok: false,
          code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
          reason: '禁止使用普通 flutter test（不含 integration_test）冒充真机运行验收！',
        };
      }
    }

    if (toolWord === 'pytest' && !PY_E2E_HINT_RE.test(seg)) {
      return {
        ok: false,
        code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
        reason: '禁止使用普通 pytest 单元测试冒充真机运行验收（需执行 e2e/robot/accept/ui_probe 套件）！',
      };
    }

    if (WEAK_HEAD_FIRST_WORDS.has(toolWord)) {
      return {
        ok: false,
        code: 'WEAK_COMMAND_REJECTED',
        reason: `禁止使用无实际验收能力的命令 (${toolWord}) 冒充真机运行验收！`,
      };
    }

    if (toolWord === 'adb') {
      const adbSub = findFirstSubcommand(toolTokens, new Set(['-s', '-t', '-H', '-P', '-L'])).toLowerCase();
      if (adbSub === 'devices' || adbSub === 'version' || (adbSub === 'forward' && toolTokens.includes('--list'))) {
        return {
          ok: false,
          code: 'WEAK_COMMAND_REJECTED',
          reason: `禁止使用 adb ${adbSub} 弱命令冒充真机运行验收！`,
        };
      }
    }

    const hasHelpOrVersion =
      toolTokens.some((t) => /^(?:--help|-h|--version)$/i.test(t)) ||
      (toolTokens.length === 1 && toolTokens[0] === '-v') ||
      toolTokens.some((t) => /^doctor$/i.test(t));
    if (hasHelpOrVersion) {
      return {
        ok: false,
        code: 'WEAK_COMMAND_REJECTED',
        reason: '禁止用 doctor / --help / --version 等弱命令冒充真机运行验收！',
      };
    }
  }

  return { ok: true };
}

function extractFileExtensionsFromPaths(text) {
  const exts = [];
  const raw = String(text || '');
  const candidates = [];
  for (const m of raw.matchAll(/"([^"\r\n]+)"|'([^'\r\n]+)'/g)) {
    candidates.push(m[1] ?? m[2] ?? '');
  }
  for (const seg of getUnwrappedSegments(raw)) {
    const head = extractSegmentHead(seg);
    for (const tok of tokenizeCommandArgs(head.argsRest)) {
      if (!tok || tok.startsWith('-')) continue;
      candidates.push(tok);
    }
  }
  for (const cand of candidates) {
    const cleaned = String(cand || '').trim().replace(/^[(]+|[),;]+$/g, '');
    if (!cleaned || cleaned.startsWith('[') || cleaned.includes('::') || cleaned.startsWith('$')) continue;
    const base = basename(cleaned);
    if (!base || /^v?\d+(?:\.\d+)+$/i.test(base)) continue;
    const extMatch = base.match(/(\.[a-z][a-z0-9]{0,7})$/i);
    if (extMatch) exts.push(extMatch[1].toLowerCase());
  }
  return exts;
}

function isPureDocOnlyScript(text) {
  if (BINARY_ARTIFACT_RE.test(text)) return false;
  const exts = extractFileExtensionsFromPaths(text);
  if (exts.length === 0) return false;
  return exts.some((e) => DOC_ONLY_COPY_RE.test(e)) && exts.every((e) => DOC_ONLY_COPY_RE.test(e));
}

function isPassiveShellContextSegment(head, seg) {
  const text = String(seg || '');
  if (/\$\(|`|[<>]/.test(text)) return false;
  if (!head.firstWord) return true;
  if (SHELL_PASSIVE_CONTEXT_FIRST_WORDS.has(head.firstWord)) return true;
  if (head.firstWord === 'set' && !/[|&;<>]/.test(text)) return true;
  if (/^[A-Za-z_]\w*=\S*$/.test(head.rawHead) && !head.argsRest.trim()) return true;
  if (/^\$env:[A-Za-z_]\w*$/i.test(head.rawHead) && /^\s*=/.test(head.argsRest)) return true;
  return false;
}

function buildInspectableCommandText(head) {
  const { envPart, rawHead, firstWord, argsRest } = head;
  let inspectedArgs = argsRest;
  if (INTERPRETER_FIRST_WORDS.has(firstWord) || firstWord === 'start-process' || firstWord === 'msiexec') {
    inspectedArgs = argsRest.replace(
      /(["'])([^"'\r\n]+\.(?:ps1|sh|py|mjs|js|cjs|ts|bat|cmd|exe|msi|msix|iss|nsi|apk|aab))\1/gi,
      '$2',
    );
  }
  return `${envPart} ${rawHead} ${stripQuotedText(inspectedArgs)}`.trim();
}

export function isDesktopDeliveryCommand(cmd) {
  const raw = String(cmd || '').trim();
  if (!raw) return false;
  const segments = getUnwrappedSegments(raw);
  const vars = collectShellAssignments(segments);
  const activeSegments = [];
  let anyCopyVerb = false;

  for (const seg of segments) {
    const head = extractSegmentHead(seg);
    const { rawHead, firstWord, argsRest, rest } = head;
    if (!firstWord) continue;
    if (isReadOnlyQueryCommand(seg)) continue;
    if (firstWord === 'git') {
      const gitSub = stripQuotedText(argsRest).trim().split(/\s+/).find((tok) => tok && !tok.startsWith('-'));
      if (!gitSub || NON_BUILD_GIT_SUBCMDS.has(gitSub.toLowerCase())) continue;
    }

    const hasScriptCopy = SCRIPT_COPY_CALL_RE.test(rest);
    if (firstWord === 'node' && !hasScriptCopy) {
      const unquotedNode = stripQuotedText(argsRest);
      if (/(?:^|\s)--test(?:\s|$)/.test(unquotedNode)) continue;
    }

    const expandedSeg = resolveShellVars(seg, vars);
    activeSegments.push(expandedSeg);

    const hasGnuInstall =
      firstWord === 'install' &&
      !rawHead.includes('.') &&
      argsRest.trim().split(/\s+/).filter((tok) => tok && !tok.startsWith('-')).length >= 2;
    const hasWriteOut = /\b(?:Out-File|Set-Content)\b|\[(?:System\.)?IO\.File\]::WriteAllBytes\b/i.test(rest);
    const hasCopyVerb =
      SHELL_COPY_FIRST_WORDS.has(firstWord) ||
      hasGnuInstall ||
      hasScriptCopy ||
      SUBSHELL_COPY_VERB_RE.test(stripQuotedText(rest)) ||
      hasWriteOut;
    if (hasCopyVerb) anyCopyVerb = true;

    if (!hasCopyVerb) continue;
    const inspect = `${rest}\n${expandedSeg}`;
    if (!DESKTOP_COPY_TARGET_RE.test(inspect)) continue;
    if (DOC_ONLY_COPY_RE.test(inspect) && !BINARY_ARTIFACT_RE.test(inspect) && !BUILD_DIR_HINT_RE.test(inspect)) {
      continue;
    }
    if (BINARY_ARTIFACT_RE.test(inspect) || BUILD_DIR_HINT_RE.test(inspect)) {
      if (isPureDocOnlyScript(expandedSeg)) continue;
      return true;
    }
  }

  if (activeSegments.length > 1 && anyCopyVerb) {
    const activeScript = activeSegments.join('\n');
    if (
      DESKTOP_COPY_TARGET_RE.test(activeScript) &&
      (BINARY_ARTIFACT_RE.test(activeScript) || BUILD_DIR_HINT_RE.test(activeScript))
    ) {
      if (isPureDocOnlyScript(activeScript)) return false;
      return true;
    }
  }

  return false;
}

function extractCopyDestinationToken(head, rest, vars) {
  const scriptCallMatch = rest.match(
    /(?:copyFileSync|cpSync|renameSync|fs\.promises\.(?:copyFile|rename)|shutil\.copy(?:2|file|tree)?|shutil\.move|\[(?:System\.)?IO\.File\]::(?:Copy|Move))\s*\(\s*[^,]+,\s*([^,)]+)/i,
  );
  if (scriptCallMatch) {
    return resolveShellVars(scriptCallMatch[1].trim().replace(/^["']|["']$/g, ''), vars);
  }
  const expandedArgsRest = head.argsRest.replace(
    /\((?:\s*)(Join-Path\s+[^()\r\n]+)\)/gi,
    (_, inner) => `"${evalSimpleShellExpr(inner, vars).replace(/"/g, '\\"')}"`,
  );
  const tokens = tokenizeCommandArgs(expandedArgsRest);
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (/^(?:-Destination|-DestinationPath|-Dest|-t|--target-directory)$/i.test(tok) && tokens[i + 1]) {
      return resolveShellVars(tokens[i + 1], vars);
    }
    const eq = tok.match(/^(?:--target-directory|-Destination|-DestinationPath)=(.+)$/i);
    if (eq) return resolveShellVars(eq[1], vars);
  }
  const positionals = [];
  let hasExplicitSource = false;
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (/^(?:-Path|-LiteralPath|-Source)$/i.test(tok)) {
      hasExplicitSource = true;
      i++;
      continue;
    }
    if (/^(?:-Filter|-Include|-Exclude)$/i.test(tok)) {
      i++;
      continue;
    }
    if (tok.startsWith('-') || ((head.firstWord === 'robocopy' || head.firstWord === 'xcopy') && tok.startsWith('/'))) {
      continue;
    }
    positionals.push(tok);
  }
  if (positionals.length < 2) {
    if (hasExplicitSource && positionals.length === 1) return resolveShellVars(positionals[0], vars);
    return '';
  }
  const rawDest = head.firstWord === 'robocopy' ? positionals[1] : positionals[positionals.length - 1];
  return resolveShellVars(rawDest, vars);
}

function isDestinationExternalToWorkspace(destToken, workspaceDir) {
  const dest = String(destToken || '').trim();
  if (!dest) return false;
  if (DESKTOP_COPY_TARGET_RE.test(dest)) return false;
  if (TEMP_DIR_PATH_RE.test(dest)) return false;

  const sysTmpNorm = normalizePathKey(tmpdir());
  const looksAbsWin = /^[A-Za-z]:[\\/]/.test(dest) || /^\\\\/.test(dest);
  const looksAbsPosix = dest.startsWith('/') || dest.startsWith('~/') || dest.startsWith('~\\');

  if (SYSTEM_INSTALL_PATH_RE.test(dest)) return true;
  if (!looksAbsWin && !looksAbsPosix && !dest.startsWith('..')) return false;

  if (looksAbsWin || looksAbsPosix) {
    const expanded = dest.startsWith('~') ? join(homedir(), dest.slice(2)) : dest;
    const destKey = normalizePathKey(expanded);
    if (destKey === sysTmpNorm || destKey.startsWith(`${sysTmpNorm}/`)) return false;
    if (workspaceDir) {
      const wsKey = normalizePathKey(workspaceDir);
      if (destKey === wsKey || destKey.startsWith(`${wsKey}/`)) return false;
    }
    return true;
  }

  if (workspaceDir) {
    const resolvedDest = resolve(workspaceDir, dest);
    const destKey = normalizePathKey(resolvedDest);
    if (destKey === sysTmpNorm || destKey.startsWith(`${sysTmpNorm}/`)) return false;
    const wsKey = normalizePathKey(workspaceDir);
    if (destKey === wsKey || destKey.startsWith(`${wsKey}/`)) return false;
    return true;
  }
  return false;
}

export function isLiveInstallOrDeployCommand(cmd, workspaceDir = '', _depth = 0) {
  const raw = String(cmd || '').trim();
  if (!raw || _depth > 3) return { hit: false, kind: null, platforms: [] };

  const segments = getUnwrappedSegments(raw);
  const vars = collectShellAssignments(segments);

  for (const seg of segments) {
    const head = extractSegmentHead(seg);
    const { rawHead, firstWord, argsRest, rest } = head;
    if (!firstWord) continue;
    if (isReadOnlyQueryCommand(seg)) continue;
    if (firstWord === 'git') {
      const gitSub = stripQuotedText(argsRest).trim().split(/\s+/).find((tok) => tok && !tok.startsWith('-'));
      if (!gitSub || NON_BUILD_GIT_SUBCMDS.has(gitSub.toLowerCase())) continue;
    }
    if (firstWord === 'node' && !SCRIPT_COPY_CALL_RE.test(rest)) {
      const unquotedNode = stripQuotedText(argsRest);
      if (/(?:^|\s)--test(?:\s|$)/.test(unquotedNode)) continue;
    }

    const expandedRest = resolveShellVars(rest, vars);
    const inspectText = buildInspectableCommandText(head);
    const expandedHead = resolveShellVars(rawHead, vars);

    if (
      firstWord === 'adb' &&
      /\badb(?:\.exe)?(?:\s+(?:-[A-Za-z]\s+\S+|-[A-Za-z]))*\s+install(?:-(?:multiple|multi-package))?\b/i.test(inspectText)
    ) {
      return { hit: true, kind: 'adb_install', platforms: ['android'], detail: 'adb install' };
    }
    if (firstWord === 'msiexec' && /(?:^|\s)\/[ip]\b/i.test(inspectText)) {
      return { hit: true, kind: 'installer_exec', platforms: ['desktop'], detail: 'msiexec' };
    }
    if (INSTALLER_EXEC_NAME_RE.test(expandedHead)) {
      return { hit: true, kind: 'installer_exec', platforms: ['desktop'], detail: basename(expandedHead) };
    }
    if (firstWord === 'start-process' || firstWord === 'start' || firstWord === 'saps') {
      const tokens = tokenizeCommandArgs(argsRest);
      let filePath = '';
      const argParts = [];
      for (let i = 0; i < tokens.length; i++) {
        const tok = tokens[i];
        if (/^-FilePath$/i.test(tok) && tokens[i + 1]) {
          filePath = resolveShellVars(tokens[++i], vars);
          continue;
        }
        if (/^(?:-ArgumentList|-Args)$/i.test(tok) && tokens[i + 1]) {
          argParts.push(resolveShellVars(tokens[++i], vars).replace(/,\s*/g, ' '));
          continue;
        }
        if (tok.startsWith('-')) {
          if (/^(?:-WorkingDirectory|-Verb|-WindowStyle)$/i.test(tok)) i++;
          continue;
        }
        if (!filePath) filePath = resolveShellVars(tok, vars);
        else argParts.push(resolveShellVars(tok, vars));
      }
      if (filePath) {
        if (INSTALLER_EXEC_NAME_RE.test(filePath)) {
          return { hit: true, kind: 'installer_exec', platforms: ['desktop'], detail: basename(filePath) };
        }
        const synthetic = `${filePath} ${argParts.join(' ')}`.trim();
        const nested = isLiveInstallOrDeployCommand(synthetic, workspaceDir, _depth + 1);
        if (nested.hit) return nested;
      }
    }

    const hasScriptCopy = SCRIPT_COPY_CALL_RE.test(rest);
    const hasGnuInstall =
      firstWord === 'install' &&
      !rawHead.includes('.') &&
      argsRest.trim().split(/\s+/).filter((tok) => tok && !tok.startsWith('-')).length >= 2;
    const hasCopyVerb =
      SHELL_COPY_FIRST_WORDS.has(firstWord) ||
      hasGnuInstall ||
      hasScriptCopy ||
      SUBSHELL_COPY_VERB_RE.test(stripQuotedText(rest));
    if (!hasCopyVerb) continue;
    if (!BINARY_ARTIFACT_RE.test(expandedRest) && !BUILD_DIR_HINT_RE.test(expandedRest)) continue;
    if (isPureDocOnlyScript(expandedRest)) continue;

    const destToken = extractCopyDestinationToken(head, rest, vars);
    if (!destToken) continue;
    if (isDestinationExternalToWorkspace(destToken, workspaceDir)) {
      const plats = /\.(?:apk|aab)\b/i.test(expandedRest) ? ['android'] : ['desktop'];
      return { hit: true, kind: 'external_binary_overwrite', platforms: plats, detail: destToken };
    }
  }

  return { hit: false, kind: null, platforms: [] };
}

export function isCircuitBreakerBlockedGitOrGh(cmd, workspaceDir = '', profile = null, _depth = 0) {
  if (_depth > 2) return { blocked: false };
  for (const seg of getUnwrappedSegments(cmd)) {
    const head = extractSegmentHead(seg);
    if (!head.firstWord) continue;
    if (isReadOnlyQueryCommand(seg)) continue;

    if (head.firstWord === 'git') {
      const gi = parseGitInvocation(head.argsRest);
      const sub = gi.subcommand;
      const subArgs = gi.subArgs;
      if (sub === 'push') {
        return { blocked: true, rule: 'CIRCUIT_BREAKER_BLOCKS_GIT_PUSH', label: 'git push' };
      }
      if (sub === 'tag') {
        if (subArgs.length === 0) continue;
        const hasWriteFlag = subArgs.some((t) =>
          /^(?:-a|--annotate|-s|--sign|-u|--local-user|-d|--delete|-f|--force|-m|--message|-F|--file)$/i.test(t),
        );
        const hasReadOnlyFlag = subArgs.some((t) =>
          /^(?:-l|--list|-v|--verify|--contains|--no-contains|--merged|--no-merged|--points-at|-n\d*)$/i.test(t),
        );
        if (!hasWriteFlag && hasReadOnlyFlag) continue;
        return { blocked: true, rule: 'CIRCUIT_BREAKER_BLOCKS_GIT_TAG', label: 'git tag' };
      }
    }

    if (head.firstWord === 'gh') {
      const tokens = tokenizeCommandArgs(head.argsRest);
      const nonFlag = [];
      for (let i = 0; i < tokens.length; i++) {
        const tok = tokens[i];
        if (tok.startsWith('-')) {
          if (/^(?:-R|--repo|--hostname|-H|-q|--jq|-t|--template)$/.test(tok) && !tok.includes('=')) i++;
          continue;
        }
        nonFlag.push(tok.toLowerCase());
      }
      if (nonFlag[0] === 'release' && ['create', 'upload', 'edit', 'delete'].includes(nonFlag[1])) {
        return { blocked: true, rule: 'CIRCUIT_BREAKER_BLOCKS_GH_RELEASE', label: `gh release ${nonFlag[1]}` };
      }
    }

    const indirect = extractIndirectExecCommandsFromSegment(seg, workspaceDir, profile);
    for (const subCmd of indirect.commands) {
      const nested = isCircuitBreakerBlockedGitOrGh(subCmd, workspaceDir, profile, _depth + 1);
      if (nested.blocked) return nested;
    }
  }
  return { blocked: false };
}

function toCommandConfigList(val) {
  if (typeof val === 'string') return val.trim() ? [val.trim().toLowerCase()] : [];
  if (Array.isArray(val)) return val.map((c) => String(c || '').trim().toLowerCase()).filter(Boolean);
  return [];
}

function extractDeployTargetToken(head) {
  const { firstWord, rawHead, argsRest } = head || {};
  if (!firstWord) return '';
  if (firstWord === 'npm' || firstWord === 'pnpm' || firstWord === 'yarn') {
    return extractNpmLikeScriptName(firstWord, argsRest) || '';
  }
  if (INTERPRETER_FIRST_WORDS.has(firstWord)) {
    const toks = tokenizeShellWords(argsRest);
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i];
      if (!t) continue;
      if (t === '--') return toks[i + 1] || '';
      if (/^(?:-f|--file|-file|-script)$/i.test(t)) return toks[i + 1] || '';
      if (/^(?:-executionpolicy|-ep|-m|-c|-command|-e|--eval|-p|--print|-o)$/i.test(t)) {
        i++;
        continue;
      }
      if (t.startsWith('-') || (firstWord === 'cmd' && t.startsWith('/'))) continue;
      return t;
    }
    return '';
  }
  return rawHead || '';
}

const INLINE_EXEC_PRIMITIVE_RE =
  /\b(?:execSync|execFileSync|spawnSync|execFile|exec|spawn|fork|child_process|subprocess\.(?:run|Popen|call|check_call|check_output)|os\.(?:system|popen)|Popen)\b/i;

function extractStringArrayCommands(code) {
  const cmds = [];
  const callRe = /\b(?:spawnSync|spawn|execFileSync|execFile|subprocess\.(?:run|Popen|call|check_call|check_output))\s*\(([^)]{1,600})\)/gi;
  let m;
  while ((m = callRe.exec(code)) !== null) {
    const argBody = m[1];
    const parts = [];
    for (const sm of argBody.matchAll(/(['"`])((?:\\.|(?!\1)[^\\])*)\1/g)) {
      if (sm[2].trim()) parts.push(sm[2].trim());
    }
    if (parts.length > 0) cmds.push(parts.join(' '));
  }
  const strExecRe = /\b(?:execSync|exec|os\.system|os\.popen)\s*\(\s*(['"`])((?:\\.|(?!\1)[^\\])*)\1/gi;
  while ((m = strExecRe.exec(code)) !== null) {
    if (m[2].trim()) cmds.push(m[2].trim());
  }
  return [...new Set(cmds)];
}

export function extractIndirectExecCommandsFromSegment(seg, workspaceDir = '', profile = null) {
  const head = extractSegmentHead(seg);
  const fw = head.firstWord;
  if (!fw) return { commands: [], scriptPath: null };

  if (fw === 'node' || fw === 'python' || fw === 'python3' || fw === 'py') {
    const toks = tokenizeCommandArgs(head.argsRest);
    const inlineParts = [];
    let isNodeTest = false;
    for (let i = 0; i < toks.length; i++) {
      if (toks[i] === '--test') isNodeTest = true;
      if ((toks[i] === '-e' || toks[i] === '--eval' || toks[i] === '-p' || toks[i] === '--print' || toks[i] === '-c') && toks[i + 1]) {
        inlineParts.push(toks[++i]);
      }
    }
    if (inlineParts.length > 0) {
      const code = inlineParts.join('\n');
      if (!INLINE_EXEC_PRIMITIVE_RE.test(code)) return { commands: [], scriptPath: null };
      return { commands: extractStringArrayCommands(code), scriptPath: null, hasExecPrimitive: true };
    }
    if (isNodeTest) return { commands: [], scriptPath: null };
  }

  const scriptRel = extractScriptPathFromSingleSegment(seg);
  if (!scriptRel) return { commands: [], scriptPath: null };

  const normBase = basename(scriptRel).toLowerCase();
  if (
    /^(?:studio-engine|studio-delivery-gate-hook|studio-session-start-hook|studio-pre-tool-guard|studio-universal-guard|verify-install|install|install-universal|update|uninstall|audit-projects|bootstrap-batch|sync-docs-manual|rebaseline)\.mjs$/i.test(normBase)
  ) {
    return { commands: [], scriptPath: null };
  }

  const baseDir = workspaceDir ? resolve(workspaceDir) : process.cwd();
  const absPath = isAbsolute(scriptRel) ? resolve(scriptRel) : resolve(baseDir, scriptRel);
  if (isExcludedOrPrivatePath(baseDir, absPath, profile?.excludedSensitivePaths || [])) {
    return { commands: [], scriptPath: null };
  }
  const registeredRobots = collectRobotConfigEntries(profile).map((e) => e.cmd.toLowerCase());
  if (registeredRobots.some((r) => r.includes(normBase))) return { commands: [], scriptPath: null };
  if (SCRIPTS_ROBOT_FILE_RE.test(normBase)) return { commands: [], scriptPath: null };

  let st;
  try {
    st = lstatSync(absPath);
  } catch {
    return { commands: [], scriptPath: null };
  }
  if (st.isSymbolicLink() || !st.isFile() || st.size === 0 || st.size > 128 * 1024) {
    return { commands: [], scriptPath: null };
  }

  let body = '';
  try {
    body = readFileSync(absPath, 'utf8');
  } catch {
    return { commands: [], scriptPath: null };
  }
  const ext = extname(absPath).toLowerCase();
  if (SHELL_SCRIPT_EXTS.has(ext)) {
    const cleaned = stripScriptComments(body, ext);
    const lines = cleaned
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !/^@?echo\s+(?:off|on)$/i.test(l) && !/^rem\b/i.test(l));
    return { commands: lines, scriptPath: absPath, hasExecPrimitive: lines.length > 0 };
  }
  if (!INLINE_EXEC_PRIMITIVE_RE.test(body)) {
    return { commands: [], scriptPath: absPath, hasExecPrimitive: false };
  }
  return { commands: extractStringArrayCommands(body), scriptPath: absPath, hasExecPrimitive: true };
}

const BUILD_KIND_RANK = { none: 0, candidate_build: 1, preprod_deploy: 2, formal_release: 3 };

export function classifyBuildOrReleaseCommand(cmdStr, profile = null, workspaceDir = '', _depth = 0) {
  const raw = String(cmdStr || '').trim();
  if (!raw || _depth > 2) {
    return {
      kind: 'none',
      deployTier: 'none',
      isPreprodDeploy: false,
      strictNoOverride: false,
      platforms: [],
      scopedSinglePlatform: null,
      hasUnscopedReleaseSegment: false,
      executableSegmentCount: 0,
      isDesktopDelivery: false,
      liveInstall: { hit: false, kind: null, platforms: [] },
      gitPushOrRelease: { blocked: false },
    };
  }

  const releaseCfg = toCommandConfigList(profile?.commands?.release);
  const preprodCfg = [
    ...toCommandConfigList(profile?.commands?.preprodDeploy),
    ...toCommandConfigList(profile?.commands?.stagingDeploy),
  ];
  const candidateCfg = toCommandConfigList(profile?.commands?.candidateBuild);

  let best = { kind: 'none', strictNoOverride: false, platforms: [] };
  const allPlats = new Set();
  let hasUnscopedReleaseSegment = false;
  let hasUnsafeScopedSyntax = /\$\(|`/.test(raw) || /[<>]/.test(stripQuotedText(raw));
  let executableSegmentCount = 0;
  let indirectGitPush = { blocked: false };
  let indirectDesktopDeliv = false;
  let indirectLiveInstall = { hit: false, kind: null, platforms: [] };

  for (const seg of getUnwrappedSegments(raw)) {
    if (/\$\(|`/.test(seg) || /[<>]/.test(stripQuotedText(seg))) hasUnsafeScopedSyntax = true;
    const head = extractSegmentHead(seg);
    const { firstWord, argsRest } = head;
    if (isPassiveShellContextSegment(head, seg)) continue;
    executableSegmentCount++;

    if (isReadOnlyQueryCommand(seg)) continue;
    if (firstWord === 'git') {
      const gi = parseGitInvocation(argsRest);
      if (!gi.expandedShell && (!gi.subcommand || NON_BUILD_GIT_SUBCMDS.has(gi.subcommand))) continue;
    }

    const indirect = extractIndirectExecCommandsFromSegment(seg, workspaceDir, profile);
    if (indirect.commands.length > 0) {
      for (const subCmd of indirect.commands) {
        const subCls = classifyBuildOrReleaseCommand(subCmd, profile, workspaceDir, _depth + 1);
        if (subCls.gitPushOrRelease?.blocked) indirectGitPush = subCls.gitPushOrRelease;
        if (subCls.isDesktopDelivery) indirectDesktopDeliv = true;
        if (subCls.liveInstall?.hit) indirectLiveInstall = subCls.liveInstall;
        for (const p of subCls.platforms || []) allPlats.add(p);
        const subKind = ['formal_release', 'preprod_deploy', 'candidate_build'].includes(subCls.kind) ? subCls.kind : 'none';
        if (subKind !== 'none') {
          const nextRank = BUILD_KIND_RANK[subKind] || 0;
          const curRank = BUILD_KIND_RANK[best.kind] || 0;
          if (nextRank > curRank || (subKind === 'formal_release' && subCls.strictNoOverride && !best.strictNoOverride)) {
            best = { kind: subKind, strictNoOverride: subCls.strictNoOverride, platforms: [...allPlats] };
          }
        }
      }
    }

    if (firstWord === 'node') {
      const unquotedNode = stripQuotedText(argsRest);
      if (/(?:^|\s)(?:--test|-e|--eval|-p|--print)(?:\s|$)/.test(unquotedNode)) continue;
    }

    const inspectText = buildInspectableCommandText(head);
    const inspectLower = inspectText.toLowerCase();
    const targetToken = extractDeployTargetToken(head);
    const segPlats = [...new Set([...detectPlatformFromText(inspectText), ...detectPlatformFromText(seg)])];
    const matchesCfgRelease = releaseCfg.some((rc) => inspectLower.includes(rc));
    const matchesCfgPreprod = preprodCfg.some((pc) => inspectLower.includes(pc));
    const matchesCfgCandidate = candidateCfg.some((cc) => inspectLower.includes(cc));
    const hasProdLock = PROD_OVERRIDE_LOCK_RE.test(inspectText) || PROD_OVERRIDE_LOCK_RE.test(seg);
    const hasMultiPlat = MULTI_PLATFORM_RELEASE_RE.test(inspectText) || MULTI_PLATFORM_RELEASE_RE.test(seg);
    const isPreprodTargetScript = Boolean(targetToken) && PREPROD_DEPLOY_SCRIPT_RE.test(targetToken);
    const isGenericDeployWithExplicitPreprod =
      Boolean(targetToken) && DEPLOY_ROLLOUT_SCRIPT_RE.test(targetToken) && EXPLICIT_PREPROD_FLAG_RE.test(inspectText);

    let segKind = 'none';
    let strictNoOverride = false;
    const isDocHelperScript = Boolean(targetToken) && DOC_SCRIPT_TOKEN_RE.test(targetToken);

    if (!isDocHelperScript && (matchesCfgRelease || NEVER_PREPROD_RE.test(inspectText))) {
      segKind = 'formal_release';
      strictNoOverride = true;
    } else if (matchesCfgPreprod && !hasProdLock && !hasMultiPlat && !hasUnsafeScopedSyntax) {
      segKind = 'preprod_deploy';
    } else if (
      !isDocHelperScript &&
      (isPreprodTargetScript || isGenericDeployWithExplicitPreprod) &&
      !hasProdLock &&
      !hasMultiPlat &&
      !hasUnsafeScopedSyntax
    ) {
      segKind = 'preprod_deploy';
    } else if (!isDocHelperScript && HARD_FORMAL_RELEASE_RE.test(inspectText)) {
      segKind = 'formal_release';
      strictNoOverride = true;
    } else if (!isDocHelperScript && GRAY_BUILD_SCRIPT_RE.test(inspectText)) {
      if (matchesCfgCandidate || (CANDIDATE_FLAG_RE.test(inspectText) && !RELEASE_FLAG_RE.test(inspectText))) {
        segKind = 'candidate_build';
      } else {
        segKind = 'formal_release';
        strictNoOverride = false;
      }
    } else if (matchesCfgCandidate || CANDIDATE_BUILD_RE.test(inspectText)) {
      segKind = 'candidate_build';
    }

    if (segKind !== 'none') {
      for (const p of segPlats) allPlats.add(p);
      if (segKind === 'formal_release' && (segPlats.length === 0 || hasMultiPlat)) {
        hasUnscopedReleaseSegment = true;
      }
      const nextRank = BUILD_KIND_RANK[segKind] || 0;
      const curRank = BUILD_KIND_RANK[best.kind] || 0;
      if (
        nextRank > curRank ||
        (segKind === 'formal_release' && best.kind === 'formal_release' && strictNoOverride && !best.strictNoOverride)
      ) {
        best = { kind: segKind, strictNoOverride, platforms: [...allPlats] };
      }
    }
  }

  const desktopDeliv = isDesktopDeliveryCommand(raw) || indirectDesktopDeliv;
  const liveInstall = isLiveInstallOrDeployCommand(raw, workspaceDir).hit ? isLiveInstallOrDeployCommand(raw, workspaceDir) : indirectLiveInstall;
  const directGitPush = isCircuitBreakerBlockedGitOrGh(raw);
  const gitPushOrRelease = directGitPush.blocked ? directGitPush : indirectGitPush;

  if (best.kind === 'preprod_deploy' && (desktopDeliv || liveInstall.hit || gitPushOrRelease.blocked)) {
    best = { kind: 'formal_release', strictNoOverride: true, platforms: [...allPlats] };
    hasUnscopedReleaseSegment = true;
  }

  let finalKind = best.kind;
  if (finalKind === 'none') {
    if (desktopDeliv) {
      finalKind = 'desktop_delivery';
      for (const p of detectPlatformFromText(raw)) allPlats.add(p);
      if (allPlats.size === 0) allPlats.add('desktop');
    } else if (liveInstall.hit) {
      finalKind = 'live_install';
      for (const p of liveInstall.platforms || []) allPlats.add(p);
    } else if (gitPushOrRelease.blocked) {
      finalKind = 'git_push';
    }
  }

  if (finalKind === 'preprod_deploy' && !allPlats.has('desktop') && !allPlats.has('android') && !allPlats.has('web')) {
    const realPlats = workspaceDir ? detectProjectRealPlatforms(workspaceDir, profile) : [];
    if (realPlats.includes('server') || PREPROD_SERVER_FALLBACK_RE.test(raw)) {
      allPlats.add('server');
    }
  }

  const platforms = [...allPlats];
  const scopedSinglePlatform =
    best.kind === 'formal_release' &&
    !hasUnscopedReleaseSegment &&
    !hasUnsafeScopedSyntax &&
    platforms.length === 1 &&
    executableSegmentCount === 1
      ? platforms[0]
      : null;

  const deployTier =
    finalKind === 'formal_release' ||
    finalKind === 'desktop_delivery' ||
    finalKind === 'live_install' ||
    finalKind === 'git_push'
      ? 'prod_release'
      : finalKind === 'preprod_deploy'
        ? 'preprod_deploy'
        : finalKind === 'candidate_build'
          ? 'candidate_build'
          : 'none';

  return {
    kind: finalKind,
    deployTier,
    isPreprodDeploy: finalKind === 'preprod_deploy',
    strictNoOverride: best.strictNoOverride,
    platforms,
    scopedSinglePlatform,
    hasUnscopedReleaseSegment,
    executableSegmentCount,
    isDesktopDelivery: desktopDeliv,
    liveInstall,
    gitPushOrRelease,
  };
}

function extractScriptPathFromSingleSegment(seg) {
  const head = extractSegmentHead(seg);
  if (!head.firstWord) return null;
  const rawTokens = tokenizeCommandArgs(head.argsRest);
  const { toolWord, rawToolHead, toolTokens } = unwrapCommandRunner(head.firstWord, head.rawHead, rawTokens);

  if (ROBOT_SCRIPT_EXT_RE.test(rawToolHead)) return rawToolHead;
  if (!ROBOT_SCRIPT_INTERPRETERS.has(toolWord)) return null;
  for (let i = 0; i < toolTokens.length; i++) {
    const tok = toolTokens[i];
    if (/^(?:-File|-f)$/i.test(tok) && toolTokens[i + 1]) return toolTokens[i + 1];
    if (tok.startsWith('-')) {
      if (
        NODE_VALUED_FLAGS.has(tok) ||
        PY_VALUED_FLAGS.has(tok) ||
        /^(?:-ExecutionPolicy|-ep|-WindowStyle|--project|--config|--out|--report|--output|-o)$/i.test(tok)
      ) {
        i++;
      }
      continue;
    }
    if (ROBOT_SCRIPT_EXT_RE.test(tok)) return tok;
    break;
  }
  return null;
}

function auditShellWrapperScriptBody(absPath, body, root, profile) {
  const ext = extname(absPath).toLowerCase();
  if (!SHELL_SCRIPT_EXTS.has(ext)) return { ok: true };
  const lines = body
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !SHELL_BOILERPLATE_HEAD_RE.test(l));
  if (lines.length === 0) {
    return { ok: false, code: 'EMPTY_ROBOT_SCRIPT', reason: `壳脚本无有效执行语句: ${basename(absPath)}` };
  }
  let validRuntimeLines = 0;
  let firstBannedRes = null;
  for (const line of lines) {
    const res = classifyVerifyCommand(line, [], root, profile);
    if (!res.ok) {
      if (res.code === 'CLI_SKIP_FILTER_REJECTED') return res;
      if (res.code === 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY' && !firstBannedRes) firstBannedRes = res;
      continue;
    }
    validRuntimeLines++;
  }
  if (firstBannedRes && validRuntimeLines === 0) {
    return {
      ok: false,
      code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
      reason: `壳脚本 ${basename(absPath)} 主体仅执行单元测试/受限命令，禁止套壳冒充真机机器人（${firstBannedRes.reason}）`,
    };
  }
  return { ok: true };
}

export function validateRobotSuiteEntry(projectDir, entryCmd, platformOrPkgScripts = null, profile = null, _depth = 0) {
  const root = projectDir ? resolve(projectDir) : '';
  const entry = String(entryCmd || '').trim();
  const explicitPlatform = typeof platformOrPkgScripts === 'string' ? platformOrPkgScripts.trim().toLowerCase() : null;
  const pkgScripts = isPlainObject(platformOrPkgScripts) ? platformOrPkgScripts : null;

  if (!entry) {
    return { ok: false, entry, code: 'INVALID_ROBOT_ENTRY', reason: '机器人配置条目为空' };
  }
  if (_depth > 4) {
    return { ok: false, entry, code: 'INVALID_ROBOT_ENTRY', reason: '机器人脚本嵌套展开过深' };
  }

  const cls = classifyVerifyCommand(entry, [], root, profile);
  if (!cls.ok) {
    return { ok: false, entry, code: cls.code, subcode: cls.subcode || null, reason: cls.reason };
  }

  const scripts = pkgScripts || loadPackageScripts(root);
  const segs = getUnwrappedSegments(entry);
  if (segs.length === 0) {
    return { ok: false, entry, code: 'INVALID_ROBOT_ENTRY', reason: '机器人配置条目无可解析命令' };
  }

  let validatedAny = false;
  let lastScriptPath = null;
  let lastResolvedCmd = null;

  for (const seg of segs) {
    const head = extractSegmentHead(seg);
    if (!head.firstWord) continue;
    const rawTokens = tokenizeCommandArgs(head.argsRest);

    if (['npm', 'pnpm', 'yarn'].includes(head.firstWord)) {
      const scriptName = extractNpmLikeScriptName(head.firstWord, head.argsRest);
      if (scriptName !== null) {
        if (!scriptName || typeof scripts[scriptName] !== 'string' || !scripts[scriptName].trim()) {
          return {
            ok: false,
            entry,
            code: 'SCRIPT_NOT_FOUND',
            reason: `package.json 中不存在脚本 "${scriptName || entry}"`,
          };
        }
        const sub = validateRobotSuiteEntry(root, scripts[scriptName], scripts, profile, _depth + 1);
        if (!sub.ok) return { ...sub, entry, resolvedCmd: scripts[scriptName] };
        validatedAny = true;
        lastScriptPath = sub.scriptPath || null;
        lastResolvedCmd = scripts[scriptName];
        continue;
      }
    }

    const { toolWord, toolTokens } = unwrapCommandRunner(head.firstWord, head.rawHead, rawTokens);
    if (isDirectValidE2eRunner(toolWord, toolTokens, seg)) {
      const maybeFile = extractScriptPathFromSingleSegment(seg);
      if (maybeFile && root) {
        const absMaybe = isAbsolute(maybeFile) ? resolve(maybeFile) : resolve(root, maybeFile);
        if (existsSync(absMaybe) && !lstatSync(absMaybe).isSymbolicLink() && statSync(absMaybe).isFile()) {
          lastScriptPath = absMaybe;
        }
      }
      validatedAny = true;
      continue;
    }

    const scriptRel = extractScriptPathFromSingleSegment(seg);
    if (!scriptRel) {
      return {
        ok: false,
        entry,
        code: 'INVALID_ROBOT_ENTRY',
        reason: `机器人条目 "${entry}" 中的命令段 (${seg}) 既非合法 E2E 运行器，也未通过受控解释器执行脚本文件`,
      };
    }

    const fileName = basename(scriptRel);
    if (ROBOT_EXCLUDED_FILE_RE.test(fileName)) {
      return {
        ok: false,
        entry,
        code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
        reason: `禁止将单测/临时探针文件 (${fileName}) 登记为全功能验收机器人`,
      };
    }

    if (!root) {
      return { ok: false, entry, code: 'SCRIPT_NOT_FOUND', reason: '缺少项目根目录无法核验机器人脚本' };
    }

    const excludedPaths = Array.isArray(profile?.excludedSensitivePaths) ? profile.excludedSensitivePaths : [];
    if (isExcludedOrPrivatePath(root, scriptRel, excludedPaths)) {
      return {
        ok: false,
        entry,
        code: 'FORBIDDEN_ROBOT_PATH',
        reason: `机器人脚本路径 (${scriptRel}) 落在受保护私密目录或符号链接中`,
      };
    }

    const absPath = isAbsolute(scriptRel) ? resolve(scriptRel) : resolve(root, scriptRel);
    const relFromRoot = relative(root, absPath);
    if (relFromRoot.startsWith('..') || isAbsolute(relFromRoot)) {
      return {
        ok: false,
        entry,
        code: 'FORBIDDEN_ROBOT_PATH',
        reason: `机器人脚本越界位于项目目录之外: ${scriptRel}`,
      };
    }

    let lst;
    try {
      lst = lstatSync(absPath);
    } catch {
      return { ok: false, entry, code: 'SCRIPT_NOT_FOUND', reason: `机器人脚本文件不存在: ${scriptRel}` };
    }
    if (lst.isSymbolicLink() || !lst.isFile()) {
      return { ok: false, entry, code: 'SCRIPT_NOT_FOUND', reason: `机器人脚本不是普通可执行文件: ${scriptRel}` };
    }

    const body = stripScriptComments(readFileSync(absPath, 'utf8'), extname(absPath).toLowerCase());
    if (!body) {
      return {
        ok: false,
        entry,
        code: 'EMPTY_ROBOT_SCRIPT',
        reason: `机器人脚本文件为空壳（去注释/空白后无有效代码）: ${scriptRel}`,
      };
    }

    const shellAudit = auditShellWrapperScriptBody(absPath, body, root, profile);
    if (!shellAudit.ok) return { ok: false, entry, code: shellAudit.code, reason: shellAudit.reason };

    validatedAny = true;
    lastScriptPath = absPath;
  }

  if (!validatedAny) {
    return { ok: false, entry, code: 'INVALID_ROBOT_ENTRY', reason: `机器人条目 "${entry}" 未包含有效可执行验收入口` };
  }
  return {
    ok: true,
    entry,
    ...(explicitPlatform ? { platform: explicitPlatform } : {}),
    ...(lastResolvedCmd ? { resolvedCmd: lastResolvedCmd } : {}),
    scriptPath: lastScriptPath,
  };
}

export function discoverFullAcceptSuitesByPlatform(projectDir, profile = null) {
  const result = {
    all: [],
    general: [],
    byPlatform: { desktop: [], android: [], web: [], server: [] },
  };
  if (!projectDir || !existsSync(projectDir)) return result;
  const root = resolve(projectDir);
  const resolvedProfile = isPlainObject(profile) ? profile : loadProjectProfile(root);

  const pushUnique = (arr, item) => {
    const s = String(item || '').trim();
    if (s && !arr.includes(s)) arr.push(s);
  };

  const registerEntry = (entry, explicitPlat = null) => {
    const s = String(entry || '').trim();
    if (!s) return;
    pushUnique(result.all, s);
    if (explicitPlat && result.byPlatform[explicitPlat]) {
      pushUnique(result.byPlatform[explicitPlat], s);
      return;
    }
    const inferred = classifySuiteTargetPlatforms(s);
    if (inferred.length === 1 && result.byPlatform[inferred[0]]) {
      pushUnique(result.byPlatform[inferred[0]], s);
    } else {
      pushUnique(result.general, s);
    }
  };

  const byPlatCfg = resolvedProfile?.commands?.fullAcceptByPlatform;
  if (isPlainObject(byPlatCfg)) {
    for (const plat of ['desktop', 'android', 'web', 'server']) {
      const val = byPlatCfg[plat];
      const list = typeof val === 'string' ? [val] : Array.isArray(val) ? val : [];
      for (const item of list) registerEntry(item, plat);
    }
  }

  for (const item of collectRobotConfigEntries(resolvedProfile)) {
    registerEntry(item.cmd, item.platform);
  }

  const explicit = [
    ...(typeof resolvedProfile?.commands?.fullAccept === 'string' ? [resolvedProfile.commands.fullAccept] : []),
    ...(Array.isArray(resolvedProfile?.commands?.fullAccept) ? resolvedProfile.commands.fullAccept : []),
    ...(typeof resolvedProfile?.commands?.accept === 'string' ? [resolvedProfile.commands.accept] : []),
    ...(Array.isArray(resolvedProfile?.commands?.accept) ? resolvedProfile.commands.accept : []),
  ];
  for (const item of explicit) registerEntry(item);

  const pkgScripts = loadPackageScripts(root);
  for (const [name, cmdVal] of Object.entries(pkgScripts)) {
    if (FULL_ACCEPT_SCRIPT_NAME_RE.test(name) || /e2e-robot|accept-robot|full-accept/i.test(String(cmdVal || ''))) {
      const inferred = classifySuiteTargetPlatforms(`${name} ${cmdVal}`);
      registerEntry(`npm run ${name}`, inferred.length === 1 ? inferred[0] : null);
    }
  }

  const excludedPaths = Array.isArray(resolvedProfile?.excludedSensitivePaths) ? resolvedProfile.excludedSensitivePaths : [];
  const discoveredFiles = [];
  for (const dirName of ROBOT_SCAN_SAFE_DIRS) {
    scanRobotScriptsInDir(root, dirName, excludedPaths, discoveredFiles, 0);
  }
  for (const relFile of discoveredFiles) registerEntry(relFile);

  return result;
}

export function discoverFullAcceptSuites(projectDir, profile = null) {
  return discoverFullAcceptSuitesByPlatform(projectDir, profile).all;
}

export function getFullAcceptCheckTargets(suiteInfo, requiredPlats, realPlatforms = []) {
  const targets = [];
  if (Array.isArray(requiredPlats) && requiredPlats.length > 0) {
    let hasUncoveredPlat = false;
    for (const plat of requiredPlats) {
      if (suiteInfo.byPlatform[plat]?.length > 0) {
        targets.push({ key: `full-accept-${plat}`, suites: suiteInfo.byPlatform[plat], platform: plat });
      } else {
        hasUncoveredPlat = true;
      }
    }
    if ((hasUncoveredPlat || targets.length === 0) && suiteInfo.general.length > 0) {
      targets.push({ key: 'full-accept', suites: suiteInfo.general, platform: null });
    }
    return targets;
  }

  if (suiteInfo.general.length > 0) {
    targets.push({ key: 'full-accept', suites: suiteInfo.general, platform: null });
    return targets;
  }
  for (const [plat, suites] of Object.entries(suiteInfo.byPlatform || {})) {
    if (suites.length > 0 && (realPlatforms.length === 0 || realPlatforms.includes(plat))) {
      targets.push({ key: `full-accept-${plat}`, suites, platform: plat });
    }
  }
  return targets;
}

export function resolveProjectRobotReadiness(projectDir, profile = null, requiredPlats = [], realPlatforms = null) {
  const emptySuite = {
    all: [],
    general: [],
    byPlatform: { desktop: [], android: [], web: [], server: [] },
  };
  if (!projectDir || !isCodeProject(projectDir)) {
    return {
      status: 'NOT_REQUIRED',
      missingPlatforms: [],
      invalidEntries: [],
      validEntries: [],
      suiteInfo: emptySuite,
      targets: [],
      reason: 'NOT_CODE_PROJECT',
    };
  }

  const root = resolve(projectDir);
  const resolvedProfile = isPlainObject(profile) ? profile : loadProjectProfile(root);
  const actualRealPlatforms = Array.isArray(realPlatforms) ? realPlatforms : detectProjectRealPlatforms(root, resolvedProfile);
  const rawSuiteInfo = discoverFullAcceptSuitesByPlatform(root, resolvedProfile);
  const pkgScripts = loadPackageScripts(root);
  const validSuiteInfo = {
    all: [],
    general: [],
    byPlatform: { desktop: [], android: [], web: [], server: [] },
  };
  const invalidEntries = [];
  const validationCache = new Map();

  const checkEntry = (entry) => {
    if (validationCache.has(entry)) return validationCache.get(entry);
    const res = validateRobotSuiteEntry(root, entry, pkgScripts, resolvedProfile);
    validationCache.set(entry, res);
    if (!res.ok) invalidEntries.push({ entry, code: res.code, reason: res.reason });
    return res;
  };

  const pushUnique = (arr, v) => {
    if (v && !arr.includes(v)) arr.push(v);
  };

  for (const g of rawSuiteInfo.general) {
    if (checkEntry(g).ok) {
      pushUnique(validSuiteInfo.general, g);
      pushUnique(validSuiteInfo.all, g);
    }
  }
  for (const plat of ['desktop', 'android', 'web', 'server']) {
    for (const item of rawSuiteInfo.byPlatform[plat] || []) {
      if (checkEntry(item).ok) {
        pushUnique(validSuiteInfo.byPlatform[plat], item);
        pushUnique(validSuiteInfo.all, item);
      }
    }
  }

  const normReqPlats = (Array.isArray(requiredPlats) ? requiredPlats : []).filter((p) =>
    ['desktop', 'android', 'web', 'server'].includes(p),
  );
  const effectivePlats = normReqPlats.length > 0 ? normReqPlats : actualRealPlatforms;
  const targets = getFullAcceptCheckTargets(validSuiteInfo, normReqPlats, actualRealPlatforms);

  if (validSuiteInfo.all.length === 0) {
    const missingPlatforms = effectivePlats.length > 0 ? [...effectivePlats] : ['all'];
    const invalidHint =
      invalidEntries.length > 0
        ? `；无效条目(${invalidEntries.map((x) => `${x.entry}:${x.code}`).join(', ')})`
        : '';
    return {
      status: 'MISSING_ROBOT',
      code: 'MISSING_FULL_ACCEPT_ROBOT',
      missingPlatforms,
      invalidEntries,
      validEntries: [],
      suiteInfo: validSuiteInfo,
      targets: [],
      reason: `缺少有效的全功能检测机器人（缺失端: ${missingPlatforms.join(', ')}${invalidHint}）`,
    };
  }

  if (effectivePlats.length > 0 && validSuiteInfo.general.length === 0) {
    const missingPlatforms = effectivePlats.filter((p) => (validSuiteInfo.byPlatform[p] || []).length === 0);
    if (missingPlatforms.length > 0) {
      return {
        status: 'MISSING_ROBOT',
        code: 'MISSING_FULL_ACCEPT_ROBOT',
        missingPlatforms,
        invalidEntries,
        validEntries: [...validSuiteInfo.all],
        suiteInfo: validSuiteInfo,
        targets,
        reason: `以下平台缺少有效的全功能检测机器人：${missingPlatforms.join(', ')}`,
      };
    }
  }

  return {
    status: 'READY',
    missingPlatforms: [],
    invalidEntries,
    validEntries: [...validSuiteInfo.all],
    suiteInfo: validSuiteInfo,
    targets,
  };
}

export function normalizeCommandPathsForProject(cmdStr, projectDir = '') {
  const raw = String(cmdStr || '').trim();
  if (!raw || !projectDir) return raw;
  const rootAbs = resolve(projectDir);
  const rootReal = realpathSafe(rootAbs);
  const isWin = process.platform === 'win32';
  const cmp = (s) => (isWin ? s.toLowerCase() : s);
  const rootAbsPosix = rootAbs.replace(/\\/g, '/').replace(/\/+$/, '');
  const rootRealPosix = rootReal.replace(/\\/g, '/').replace(/\/+$/, '');
  const rootKeys = [...new Set([rootAbsPosix, rootRealPosix])].filter(Boolean);

  const toRelIfInside = (rawTok) => {
    const clean = String(rawTok || '').trim().replace(/^["']|["']$/g, '');
    if (!clean || (!isAbsolute(clean) && !/^[A-Za-z]:[\\/]/.test(clean))) return null;
    const absTok = resolve(clean);
    const absPosix = absTok.replace(/\\/g, '/');
    const inAbs = cmp(absPosix).startsWith(`${cmp(rootAbsPosix)}/`);
    const realTok = existsSync(absTok) ? realpathSafe(absTok) : absTok;
    const realPosix = realTok.replace(/\\/g, '/');
    const inReal = cmp(realPosix).startsWith(`${cmp(rootRealPosix)}/`);
    if (!inAbs && !inReal) return null;
    if (existsSync(absTok) && !inReal) return null;
    const rel = inReal
      ? normRelPosix(realPosix.slice(rootRealPosix.length + 1))
      : normRelPosix(absPosix.slice(rootAbsPosix.length + 1));
    if (!rel || rel.startsWith('..') || isAbsolute(rel)) return null;
    return rel;
  };

  let changed = false;
  const toks = tokenizeShellWords(raw);
  const mapped = toks.map((t) => {
    const rel = toRelIfInside(t);
    if (rel) {
      changed = true;
      return rel;
    }
    return t;
  });
  if (changed) return quoteCommandArgs(mapped);

  const posixRaw = raw.replace(/\\/g, '/');
  for (const rk of rootKeys) {
    const re = new RegExp(`(^|[\\s"'=])${escapeRegExp(rk)}/([^"'\\r\\n]+)`, isWin ? 'gi' : 'g');
    let hit = false;
    const replaced = posixRaw.replace(re, (m, pre, rest) => {
      const flagIdx = rest.search(/\s+--?[A-Za-z]/);
      const pathPart = (flagIdx === -1 ? rest : rest.slice(0, flagIdx)).trim();
      const tailPart = flagIdx === -1 ? '' : rest.slice(flagIdx);
      const rel = pathPart ? toRelIfInside(resolve(rk, pathPart)) : null;
      if (!rel) return m;
      hit = true;
      return `${pre}${rel}${tailPart}`;
    });
    if (hit) return replaced;
  }
  return raw;
}

function expandCommandForSuiteMatch(cmd, pkgScripts, depth = 0, projectDir = '') {
  const out = [];
  const raw = String(cmd || '').trim();
  if (!raw) return out;
  out.push(raw);
  if (projectDir) {
    const normalized = normalizeCommandPathsForProject(raw, projectDir);
    if (normalized && normalized !== raw) out.push(normalized);
  }
  if (depth >= 3 || !isPlainObject(pkgScripts)) return out;
  const head = extractSegmentHead(raw);
  if (['npm', 'pnpm', 'yarn'].includes(head.firstWord)) {
    const scriptName = extractNpmLikeScriptName(head.firstWord, head.argsRest);
    const underlying = scriptName ? pkgScripts[scriptName] : null;
    if (typeof underlying === 'string' && underlying.trim()) {
      out.push(...expandCommandForSuiteMatch(underlying, pkgScripts, depth + 1, projectDir));
    }
  }
  return out;
}

export function commandMatchesSuiteList(cmdStr, suites, pkgScripts = null, projectDir = '') {
  const cmdVariants = expandCommandForSuiteMatch(cmdStr, pkgScripts, 0, projectDir)
    .map((c) => c.replace(/\\/g, '/').toLowerCase())
    .filter(Boolean);
  if (cmdVariants.length === 0) return false;
  for (const s of suites || []) {
    const suiteVariants = expandCommandForSuiteMatch(s, pkgScripts, 0, projectDir);
    for (const sv of suiteVariants) {
      const token = sv.replace(/\\/g, '/').toLowerCase();
      if (!token) continue;
      const tokenRe = new RegExp(`(?:^|[\\s"'=])${escapeRegExp(token)}(?:$|[\\s"'])`, 'i');
      for (const lower of cmdVariants) {
        if (tokenRe.test(lower)) return true;
        if (token.startsWith('npm run ')) {
          const scriptName = token.slice('npm run '.length).trim();
          if (scriptName && new RegExp(`(?:^|[\\s"'=])${escapeRegExp(scriptName)}(?:$|[\\s"'])`, 'i').test(lower)) {
            return true;
          }
        }
      }
    }
  }
  return false;
}

export function commandMatchesFullAcceptSuite(cmdStr, fullSuites, pkgScripts = null, projectDir = '') {
  if (!cmdStr || AD_HOC_LOCAL_PROBE_RE.test(cmdStr) || WEAK_NON_VERIFY_RE.test(cmdStr)) return false;
  if (FULL_ACCEPT_CMD_MARKER_RE.test(cmdStr)) return true;
  return commandMatchesSuiteList(cmdStr, fullSuites, pkgScripts, projectDir);
}

function normalizeAppPlatformName(raw) {
  const k = String(raw || '').trim().toLowerCase();
  return APP_PLATFORM_ALIAS[k] || null;
}

function inferRobotCommandPlatform(cmdStr) {
  const s = String(cmdStr || '').toLowerCase();
  const hits = [];
  if (/(?:android|mobile|apk|adb)/.test(s)) hits.push('android');
  if (/(?:desktop|windows|tauri|electron|win32)/.test(s)) hits.push('desktop');
  if (/(?:\bweb\b|browser)/.test(s)) hits.push('web');
  if (/(?:\bserver\b|backend)/.test(s)) hits.push('server');
  return hits.length === 1 ? hits[0] : 'all';
}

export function inspectProjectFullAcceptRobot(projectDir, profile = null) {
  const root = resolve(projectDir);
  const resolvedProfile = isPlainObject(profile) ? profile : loadProjectProfile(root);
  const rawEntries = [];
  const seenKey = new Set();

  const pushRaw = (cmd, platform, source) => {
    const text = typeof cmd === 'string' ? cmd.trim() : '';
    const plat = platform || inferRobotCommandPlatform(text);
    const key = `${plat}::${text}`;
    if (seenKey.has(key)) return;
    seenKey.add(key);
    rawEntries.push({ command: text, platform: plat, source });
  };

  if (isPlainObject(resolvedProfile?.commands)) {
    const robotCfg = resolvedProfile.commands.robot;
    if (typeof robotCfg === 'string') pushRaw(robotCfg, null, 'commands.robot');
    else if (Array.isArray(robotCfg)) {
      for (const item of robotCfg) pushRaw(item, null, 'commands.robot');
    } else if (isPlainObject(robotCfg)) {
      for (const [k, v] of Object.entries(robotCfg)) {
        const lk = String(k || '').toLowerCase();
        const plat = lk === 'all' || lk === 'general' ? 'all' : normalizeAppPlatformName(lk);
        if (!plat) continue;
        if (typeof v === 'string') pushRaw(v, plat, `commands.robot.${k}`);
        else if (Array.isArray(v)) {
          for (const item of v) pushRaw(item, plat, `commands.robot.${k}`);
        }
      }
    }

    for (const [cfgKey, srcLabel] of [
      ['fullAccept', 'commands.fullAccept'],
      ['accept', 'commands.accept'],
    ]) {
      const v = resolvedProfile.commands[cfgKey];
      if (typeof v === 'string') pushRaw(v, null, srcLabel);
      else if (Array.isArray(v)) {
        for (const item of v) pushRaw(item, null, srcLabel);
      }
    }

    const byPlatCfg = resolvedProfile.commands.fullAcceptByPlatform;
    if (isPlainObject(byPlatCfg)) {
      for (const [k, v] of Object.entries(byPlatCfg)) {
        const plat = normalizeAppPlatformName(k);
        if (!plat) continue;
        if (typeof v === 'string') pushRaw(v, plat, `commands.fullAcceptByPlatform.${k}`);
        else if (Array.isArray(v)) {
          for (const item of v) pushRaw(item, plat, `commands.fullAcceptByPlatform.${k}`);
        }
      }
    }
  }

  const pkgScripts = loadPackageScripts(root);
  const validEntries = [];
  const invalidEntries = [];
  const byPlatform = { all: [], desktop: [], android: [], web: [], server: [] };

  for (const entry of rawEntries) {
    const skipHit = detectCliSkipFilter(entry.command);
    let check;
    if (skipHit) {
      check = { ok: false, reason: `CONTAINS_CLI_SKIP_FILTER:${skipHit.matched}` };
    } else if (classifyAcceptanceCommand(entry.command) === 'STATIC_OR_UNIT') {
      check = { ok: false, reason: 'STATIC_OR_UNIT_COMMAND_NOT_ROBOT' };
    } else {
      const v = validateRobotSuiteEntry(root, entry.command, pkgScripts, resolvedProfile);
      check = v.ok
        ? {
            ok: true,
            resolvedScriptPath: v.scriptPath ? normRelPosix(relative(root, v.scriptPath)) : null,
            expandedCommand: v.resolvedCmd || null,
          }
        : { ok: false, reason: v.code || v.reason || 'INVALID_ROBOT_ENTRY' };
    }

    if (check.ok) {
      const validItem = {
        ...entry,
        ...(check.resolvedScriptPath ? { scriptPath: check.resolvedScriptPath } : {}),
        ...(check.expandedCommand ? { expandedCommand: check.expandedCommand } : {}),
      };
      validEntries.push(validItem);
      const bucket = byPlatform[entry.platform] || byPlatform.all;
      bucket.push(validItem);
    } else {
      invalidEntries.push({ ...entry, reason: check.reason });
    }
  }

  return {
    configured: rawEntries.length > 0,
    totalConfigured: rawEntries.length,
    validEntries,
    invalidEntries,
    byPlatform,
  };
}
