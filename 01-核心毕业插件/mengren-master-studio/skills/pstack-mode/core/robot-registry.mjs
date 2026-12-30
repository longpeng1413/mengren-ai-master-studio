import { spawnSync } from 'node:child_process';
import {
  closeSync,
  existsSync,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  statSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, extname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateRawSync } from 'node:zlib';
import {
  BUILT_IN_PRIVATE_DIR_NAMES,
  CODE_MARKERS,
  escapeRegExp,
  isInsideDir,
  isPlainObject,
  isSensitivePath,
  loadProjectProfile,
  normRelPosix,
  px,
  realpathSafe,
  safeReadJson,
  toSet,
} from './fs-safety.mjs';
import {
  NODE_VALUED_FLAGS,
  NON_BUILD_GIT_SUBCMDS,
  SHELL_PASSIVE_CONTEXT_FIRST_WORDS,
  collectShellAssignments,
  evalSimpleShellExpr,
  extractSegmentHead,
  formatCommandArgsForClassify,
  hasShellCommandSubstitution,
  isReadOnlyQueryCommand,
  parseGitInvocation,
  quoteCommandArgs,
  resolveShellVars,
  stripQuotedText,
  tokenizeShellWords,
  unwrapCommandWrappers,
  unwrapSubshellCommands,
} from './shell-parse.mjs';
import { SERVER_TOK_RE, detectProjectRealPlatforms } from './surface.mjs';
import { classifyAcceptanceCommand, detectCliSkipFilter } from './qa-auditor.mjs';
import { toList } from './script-lint.mjs';

const pushU = (a, v) => {
  if (v && !a.includes(v)) a.push(v);
};

export const ROBOT_SCAN_SAFE_DIRS = ['scripts', 'tools', 'tests', 'e2e', 'qa', 'automation'];

export const ROBOT_EXCLUDED_FILE_RE = /(?:\.(?:test|spec)\.[a-z0-9]+$|^verify-install\.|^probe-|^mock-|^fixture)/i;

const PLAT_ALT = 'desktop|android|mobile|web|server';

export const SCRIPTS_ROBOT_FILE_RE = new RegExp(
  `^(?:(?:e2e-robot|full-e2e|accept-robot|full-accept|acceptance-robot|qa-robot)(?:-(?:${PLAT_ALT}|windows|all|full))?|verify-(?:accept|full|all|robot|${PLAT_ALT}|windows|e2e)[a-z0-9_-]*|robot-[a-z0-9_-]+|[a-z0-9_-]+-robot)\\.(?:mjs|js|ts|py|sh|ps1)$`,
  'i',
);

export const AD_HOC_LOCAL_PROBE_RE =
  /(?:^|[\\/\s"'])(?:\.audit[\\/])?probe-[a-z0-9_-]+(?:\.(?:mjs|js|ts|py|ps1|json))?\b/i;

const PRIV_RE = /(?:^|[\\/])(?:private(?:-signing)?|secrets|\.ssh|\.gnupg)(?:$|[\\/])/i;

const SRV_RE = SERVER_TOK_RE;

const MULTI_RE = /(?:^|[^a-z0-9])(?:all|multi|full|monorepo|workspace)(?=$|[^a-z0-9])/i;

const PROD_LOCK_RE =
  /(?:--(?:prod|release|publish|production)\b|(?:^|[^a-z0-9_-])(?:prod|production|primary)(?=$|[^a-z0-9_-]))/i;

const S_EXT = '(?:sh|ps1|py|mjs|js|cjs|ts|bat|cmd)';

const P_PRE = '(?:server|backend|api|desktop|android|web|windows|mobile|client|all)';

const REL_CLI = `\\b(?:${[
  'publish-release',
  '(?:npm|pnpm|yarn|bun|cargo|poetry|flit|uv|hatch|pdm|vsce|ovsx|jsr)\\s+publish\\b',
  'twine\\s+upload\\b',
  'gem\\s+push\\b',
  'dotnet\\s+nuget\\s+push\\b',
  '(?:docker|helm)\\s+push\\b',
  'gh\\s+release\\s+create',
  'build-release(?:[-_.a-z0-9]*)?',
  '(?:npm|pnpm|yarn)\\s+(?:run\\s+)?build:release',
  '(?:iscc|makensis)(?:\\.exe)?\\b',
  'msiexec(?:\\.exe)?\\b[^\\r\\n]*\\s\\/[ipx]\\b',
  'tauri\\s+build(?![^\\r\\n]*(?:--no-bundle|--debug))\\b',
  'gradle(?:w)?\\b[^\\r\\n]*\\b(?:assemble|bundle|install[a-z0-9_]*)Release\\b',
  'flutter\\s+build\\s+(?:apk|appbundle|windows|macos|linux)\\b[^\\r\\n]*--release\\b',
  'flutter\\s+install\\b',
].join('|')})`;

const mkRelRe = (v) =>
  new RegExp(
    `(?:(?:^|[\\s"'\\\\/])(?:(?:${P_PRE}[_-])?${v}(?:[_-][a-z0-9._-]+)?\\.${S_EXT}|(?:package|pack|bundle)[_-][a-z0-9._-]+\\.${S_EXT}|installer[\\\\/]build(?:[_-][a-z0-9._-]+)?\\.${S_EXT})(?=$|[\\s"'&|;])|${REL_CLI})`,
    'i',
  );

const NEVER_PRE_RE = mkRelRe('release');

const HARD_REL_RE = mkRelRe('(?:deploy|release)');

const PRE_ENV =
  '(?:standby|staging|stage|preview|canary|observe|preprod|pre-prod|sandbox|shadow|gray|grey|hot-?standby)';

const PRE_SCRIPT_RE = new RegExp(
  `^(?:(?:.+[\\\\/])?(?:[a-z0-9._-]*${PRE_ENV}[a-z0-9._-]*(?:deploy|rollout)[a-z0-9._-]*|[a-z0-9._-]*(?:deploy|rollout)[a-z0-9._-]*${PRE_ENV}[a-z0-9._-]*)\\.${S_EXT}|(?:deploy|rollout)[-:._](?:[a-z0-9._-]*[-:._])?${PRE_ENV})$`,
  'i',
);

const DEPLOY_RE = new RegExp(
  `^(?:.+[\\\\/])?(?:${P_PRE}[_-])?(?:deploy|rollout)(?:[_-][a-z0-9._-]+)?\\.${S_EXT}$`,
  'i',
);

const PRE_FLAG_RE =
  /(?:^|\s)(?:--(?:staging|standby|canary|preprod|pre-prod|preview|sandbox)|--(?:env|target|stage|mode|profile)(?:=|\s+)(?:staging|standby|canary|preprod|pre-prod|preview|sandbox))(?=$|\s)/i;

const PRE_SRV_RE =
  /(?:^|[^a-z0-9])(?:standby|staging|canary|observe|server|backend|systemd|ssh|scp|rsync)(?=$|[^a-z0-9])/i;

const GRAY_BLD_RE =
  /(?:^|[\s"'\\/])(?:android-build|windows-build|desktop-build|build-all|build)\.(?:sh|ps1|py|bat|cmd|mjs|js|cjs)(?=$|[\s"'&|;])/i;

const CAND_FLAG_RE = /(?:--(?:test|debug|candidate|no-release|no-bundle)\b|\bSTUDIO_TEST_BUILD=1\b)/i;

const CAND_BLD_RE =
  /\b(?:tauri\s+build\b[^\r\n]*(?:--no-bundle|--debug)|cargo\s+(?:build|b|rustc)\b|(?:npm|pnpm|yarn)\s+(?:run\s+)?build(?::(?!release\b)\S+)?\b|vite\s+build|tsc\b|gradle(?:w)?\b[^\r\n]*(?:assembleDebug|assemble|bundle|build)\b|(?:flutter|go)\s+build\b|pyinstaller\b|electron-builder\b)/i;

const REL_CLI_RE = new RegExp(REL_CLI, 'i');

const DOC_TOK_RE =
  /(?:^|[\\/._-])(?:docs?|notes?|changelog|readme|manual|guide|handbook|wiki|markdown|preflight|check|audit|status|verify|lint)(?:[\\/._-]|\.[a-z0-9]+$|$)/i;

const INTERP = toSet('bash sh zsh pwsh powershell node python python3 py cmd');

const DESK_TGT_RE =
  /(?:Desktop|桌面|USERPROFILE[\\/]+Desktop|GetFolderPath\s*\(\s*['"]Desktop['"]\s*\)|SpecialFolder(?:\.|::)Desktop|~[\\/]Desktop|%USERPROFILE%[\\/]Desktop|release-out|dist-release)/i;

const BIN_ART_RE = /\.(?:exe|dll|so|dylib|apk|aab|msi|msix|dmg|pkg|appimage|deb|rpm|zip|7z|tar\.gz|tgz|ime)\b/i;

const RR_DOC_EXT_RE = /\.(?:md|html?|pdf|png|jpe?g|webp|svg|txt|csv|tsv|json|log)\b/i;

const BLD_DIR_RE =
  /(?:^|[\s"'\\/])(?:target[\\/]release|src-tauri|dist(?:-web|-obf)?|release-out|(?:out|bundle)(?=[\\/]))(?:[\\/]|$|[\s"'&|;])/i;

const CP_HEADS = toSet('copy-item move-item cp mv cpi mi robocopy xcopy expand-archive compress-archive copy move');

const SUB_CP_RE =
  /(?:^|[\s;|&(])(?:Copy-Item|Move-Item|Compress-Archive|Expand-Archive|robocopy|xcopy|cpi|mi|cp|mv)\s+/i;

const SC_CP_RE =
  /(?:\b(?:copyFileSync|cpSync|renameSync|shutil\.(?:copy(?:2|file|tree)?|move))\b|\bfs\.promises\.(?:copyFile|rename)\b|\[(?:System\.)?IO\.File\]::(?:Copy|Move)\b)/i;

const SYS_INST_RE =
  /(?:Program Files(?: \(x86\))?|ProgramData|AppData(?:[\\/](?:Local|Roaming))?|%(?:LOCAL)?APPDATA%|\$env:(?:LOCALAPPDATA|APPDATA|ProgramFiles)|\/Applications\/|\/opt\/|\/usr\/(?:local\/)?bin)/i;

const TMP_PATH_RE =
  /(?:^|[\\/])(?:tmp|temp|appdata[\\/]local[\\/]temp|\.gemini)(?:$|[\\/])|%(?:TEMP|TMP)%|\$env:(?:TEMP|TMP)\b/i;

const INST_EXE_RE = /(?:^|[\\/])(?:[^\\/]*-setup\.exe|[^\\/]*installer[^\\/]*\.exe|setup[^\\/]*\.exe|[^\\/]+\.msix?)$/i;

const FA_NAME_RE = new RegExp(
  `^(?:(?:verify|test):(?:accept|full|all|e2e|robot)(?::(?:${PLAT_ALT}))?|robot:(?:${PLAT_ALT}|all|full)|accept(?::(?:${PLAT_ALT}))?|e2e(?::(?:full|all|robot|desktop|android|web|server))?)$`,
  'i',
);

const FA_MARK_RE = new RegExp(
  `\\b(?:${[
    '(?:verify|test):(?:accept|full|all|e2e|robot)(?::\\S+)?',
    `robot:(?:${PLAT_ALT}|all|full)`,
    '(?:e2e-robot|full-e2e|accept-robot|full-accept)(?:-[a-z0-9_-]+)?(?:\\.[a-z0-9]+)?',
    'robot-[a-z0-9_-]+(?:\\.(?:ps1|py|sh|mjs|js|ts))?',
    `verify-(?:accept|full|all|robot|${PLAT_ALT}|windows|e2e)[a-z0-9_-]*\\.(?:ps1|py|sh|mjs|js|ts)`,
    'verify-[a-z0-9_-]+\\.(?:mjs|js|ts|sh|ps1|py)\\s+(?:accept|full|all|robot)',
  ].join('|')})\\b`,
  'i',
);

export const WEAK_WORDS = toSet(
  'true : echo printf write-output select-string get-content cat rg grep pwd ls dir head tail whoami hostname date',
);

const WEAK_RE = /\b(?:doctor|--help|-h|--version|adb\s+(?:devices|forward\s+--list))\b/i;

const SKIP_TOK_RE =
  /^(?:--?skip|--skip-tests|--test-skip-pattern|--testpathignorepatterns|--ignore(?:-glob)?|--exclude-test|--deselect|--grep-invert)(?:=|$)/i;

const BANNED_UNIT = toSet('vitest jest mocha ava tsc eslint biome ruff mypy flake8 ktlint detekt');

const PY_E2E_RE = /(?:e2e|robot|accept|ui[_-]probe|integration)/i;

const ROBOT_INTERP = toSet('node tsx ts-node python python3 py bash sh zsh pwsh powershell');

const CARGO_VF = toSet('--manifest-path --target-dir --config --color -C -Z --target -p --package');

const FLUTTER_VF = toSet('-d --device-id --flavor -t --target');

const PY_VF = toSet('-W -X --check-hash-based-pycs');

const SH_EXTS = toSet('.sh .ps1 .bat .cmd');

const SH_BOIL_RE =
  /^(?:set|export|cd|pushd|popd|mkdir|new-item|exit|return|if|then|else|elif|fi|for|do|done|while|try|catch|finally|param|function|setlocal|endlocal|chcp|\$[A-Za-z_]\w*|[A-Za-z_]\w*=)/i;

const SCR_EXT_RE = /\.(?:mjs|js|cjs|ts|py|ps1|sh|bat|cmd)$/i;

const PLAT_KEYS = ['desktop', 'android', 'web', 'server'];

const PLAT_MAP = {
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

const isCodeProj = (d) => Boolean(d && existsSync(d) && CODE_MARKERS.some((m) => existsSync(join(d, m))));

const pkgScriptsOf = (root) => {
  const p = root ? safeReadJson(join(root, 'package.json'), null) : null;
  return isPlainObject(p?.scripts) ? p.scripts : {};
};

const mkSuite = () => ({ all: [], general: [], byPlatform: { desktop: [], android: [], web: [], server: [] } });

const PLAT_RULES = [
  ['android', /(?:android|apk|aab|adb\b|gradle|mobile|autotest|手机)/i, /(?:android|mobile|apk|adb)/],
  [
    'desktop',
    /(?:tauri\s+build|cargo\s+(?:build|b|rustc)|\.exe\b|ui-probe|webview2|desktop|windows|src-tauri|桌面)/i,
    /(?:desktop|windows|tauri|electron|win32)/,
  ],
  [
    'web',
    /(?:(?:^|[^a-z0-9])web(?=$|[^a-z0-9])|playwright|cypress|browser|localhost:\d+)/i,
    /(?:(?:^|[^a-z0-9])web(?=$|[^a-z0-9])|browser)/,
  ],
  ['server', SRV_RE, SRV_RE],
];

export const detectPlatformFromText = (text) => {
  const s = String(text || '');
  return PLAT_RULES.filter(([, re]) => re.test(s)).map(([k]) => k);
};

export const classifySuiteTargetPlatforms = (entryText) => {
  const s = String(entryText || '').toLowerCase();
  return PLAT_RULES.filter(([, , re]) => re.test(s)).map(([k]) => k);
};

function iterProfileEntries(profile, { allAsNull = true, includeAllKeys = false } = {}) {
  const out = [];
  const cmds = profile?.commands;
  if (!isPlainObject(cmds)) return out;
  const push = (val, plat, source) => {
    const arr = typeof val === 'string' ? [val] : Array.isArray(val) ? val : [];
    for (const x of arr) {
      const s = typeof x === 'string' ? x.trim() : '';
      if (s || includeAllKeys) out.push({ cmd: s, platform: plat, source });
    }
  };
  const rc = cmds.robot;
  if (typeof rc === 'string' || Array.isArray(rc)) push(rc, null, 'commands.robot');
  else if (isPlainObject(rc)) {
    for (const [k, v] of Object.entries(rc)) {
      const lk = String(k || '').toLowerCase();
      const plat = lk === 'all' || lk === 'general' ? (allAsNull ? null : 'all') : PLAT_MAP[lk];
      if (plat !== undefined) push(v, plat, `commands.robot.${k}`);
    }
  }
  if (includeAllKeys) {
    for (const k of ['fullAccept', 'accept']) if (cmds[k] !== undefined) push(cmds[k], null, `commands.${k}`);
    if (isPlainObject(cmds.fullAcceptByPlatform)) {
      for (const [k, v] of Object.entries(cmds.fullAcceptByPlatform)) {
        const plat =
          PLAT_MAP[
            String(k || '')
              .trim()
              .toLowerCase()
          ];
        if (plat) push(v, plat, `commands.fullAcceptByPlatform.${k}`);
      }
    }
  }
  return out;
}

export const collectRobotConfigEntries = (profile) =>
  iterProfileEntries(profile, { allAsNull: true })
    .filter((e) => e.cmd)
    .map(({ cmd, platform }) => ({ cmd, platform }));

export function isExcludedOrPrivatePath(root, relOrAbs, excluded = []) {
  const raw = String(relOrAbs || '');
  if (!raw) return false;
  if (PRIV_RE.test(raw)) return true;
  const relP = normRelPosix(root && isAbsolute(raw) ? relative(root, raw) : raw);
  if (isSensitivePath(relP, excluded)) return true;
  const low = relP.toLowerCase();
  const segs = low.split('/').filter(Boolean);
  if (segs.some((s) => BUILT_IN_PRIVATE_DIR_NAMES.has(s))) return true;
  for (const ex of Array.isArray(excluded) ? excluded : []) {
    const ne = normRelPosix(ex).toLowerCase();
    if (ne && (low === ne || low.startsWith(`${ne}/`) || segs.includes(ne))) return true;
  }
  if (root && relP && !relP.startsWith('..') && !isAbsolute(relP)) {
    for (let cur = resolve(root), i = 0, ss = relP.split('/').filter(Boolean); i < ss.length; i++) {
      cur = join(cur, ss[i]);
      try {
        if (lstatSync(cur).isSymbolicLink()) return true;
      } catch {
        break;
      }
    }
  }
  return false;
}

export function scanRobotScriptsInDir(root, relDir, excluded, out, depth = 0) {
  if (depth > 2 || isExcludedOrPrivatePath(root, relDir, excluded)) return;
  const absDir = join(root, ...relDir.split('/'));
  if (!existsSync(absDir)) return;
  let ents;
  try {
    const lst = lstatSync(absDir);
    if (lst.isSymbolicLink() || !lst.isDirectory()) return;
    ents = readdirSync(absDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    return;
  }
  for (const e of ents) {
    const rel = `${relDir}/${e.name}`;
    if (e.isSymbolicLink() || isExcludedOrPrivatePath(root, rel, excluded)) continue;
    if (e.isDirectory()) {
      if (depth < 2 && !/^(?:node_modules|\.git|\.audit|target|dist|build|out|fixtures?|mocks?)$/i.test(e.name)) {
        scanRobotScriptsInDir(root, rel, excluded, out, depth + 1);
      }
    } else if (e.isFile() && !ROBOT_EXCLUDED_FILE_RE.test(e.name) && SCRIPTS_ROBOT_FILE_RE.test(e.name)) out.push(rel);
  }
}

function stripComments(content, ext = '') {
  let t = String(content || '');
  if (ext === '.py') t = t.replace(/^[ \t]*(?:"""[\s\S]*?"""|'''[\s\S]*?''')[ \t]*$/gm, '');
  return t
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/<#[\s\S]*?#>/g, '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !/^@?echo\s+off$/i.test(l) && !/^(?:::|REM\b)/i.test(l))
    .map((l) => l.replace(/(?:\/\/|#).*$/, '').trim())
    .filter(Boolean)
    .join('\n');
}

function npmScriptName(fw, argsRest) {
  if (!/^(?:npm|pnpm|yarn)$/.test(fw)) return null;
  const toks = tokenizeShellWords(argsRest);
  const nf = [];
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (t === '--') break;
    if (t.startsWith('-')) {
      if (/^(?:--prefix|--cwd|-C|--workspace|-w|--filter|--dir)$/.test(t)) i++;
    } else nf.push(t);
  }
  const f = (nf[0] || '').toLowerCase();
  if (!f) return null;
  if (f === 'run' || f === 'run-script') return nf[1] || null;
  if (f === 'test' || f === 't') return 'test';
  return fw !== 'npm' && !/^(?:exec|dlx|x|install|add|remove|ci|init|publish|pack|link|unlink|info|list|why)$/.test(f)
    ? nf[0]
    : null;
}

function firstSubcmd(toks, vf, skipPlus = false) {
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (!t || (skipPlus && t.startsWith('+'))) continue;
    if (t === '--') return '';
    if (t.startsWith('-')) {
      if (vf?.has(t) && !t.includes('=')) i++;
      continue;
    }
    return t;
  }
  return '';
}

function gradleActiveTasks(toks) {
  const active = [];
  for (let i = 0; i < toks.length; i++) {
    if (toks[i] === '-x' || toks[i] === '--exclude-task') i++;
    else if (!toks[i].startsWith('-')) active.push(toks[i]);
  }
  return active;
}

function isDirectE2e(tw, tt, seg) {
  if (tw === 'playwright') return firstSubcmd(tt, toSet('-c --config --project')).toLowerCase() === 'test';
  if (tw === 'cypress') return firstSubcmd(tt, toSet('-C --config-file -P --project')).toLowerCase() === 'run';
  if (tw === 'adb') {
    const nf = [];
    for (let i = 0; i < tt.length; i++) {
      if (/^-[stHPL]$/.test(tt[i])) i++;
      else if (!tt[i].startsWith('-')) nf.push(tt[i].toLowerCase());
    }
    return nf[0] === 'shell' && nf[1] === 'am' && nf[2] === 'instrument';
  }
  if (tw === 'gradle' || tw === 'gradlew')
    return gradleActiveTasks(tt).some((t) => /^(?:[:a-z0-9_-]*:)?connected[a-z0-9_]*androidtest$/i.test(t));
  if (tw === 'flutter') {
    const sub = firstSubcmd(tt, FLUTTER_VF).toLowerCase();
    return sub === 'drive' || (sub === 'test' && /integration_test/i.test(seg));
  }
  if (tw === 'pytest') return PY_E2E_RE.test(seg);
  if (/^(?:python3?|py)$/.test(tw)) {
    for (let i = 0; i < tt.length; i++) {
      if (PY_VF.has(tt[i])) i++;
      else if (tt[i] === '-m' && tt[i + 1]?.toLowerCase() === 'pytest') return PY_E2E_RE.test(seg);
      else if (!tt[i].startsWith('-')) break;
    }
  }
  return false;
}

export function classifyVerifyCommand(cmdStr, argv = [], root = '', profile = null, _depth = 0) {
  const uFail = (w, sc = null) => ({
    ok: false,
    code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
    ...(sc ? { subcode: sc } : {}),
    reason: `禁用 ${w} 充真机验收`,
  });
  const sFail = (w) => ({ ok: false, code: 'CLI_SKIP_FILTER_REJECTED', reason: `禁跳过过滤 (${w})` });
  const wFail = (w) => ({ ok: false, code: 'WEAK_COMMAND_REJECTED', reason: `禁弱命令 (${w})` });

  const hasArgv = Array.isArray(argv) && argv.length > 0;
  const trimmed = String(cmdStr || '').trim();
  const raw = (
    !trimmed || (hasArgv && trimmed === argv.join(' ').trim()) ? formatCommandArgsForClassify(argv, root) : trimmed
  ).trim();
  if (!raw) return uFail('空命令');

  const pkgScripts = root ? pkgScriptsOf(root) : {};
  const segs = unwrapSubshellCommands(raw);

  for (const seg of segs) {
    const h = extractSegmentHead(seg);
    if (!h.firstWord) continue;
    const rawToks = tokenizeShellWords(h.argsRest);

    for (let i = 0; i < rawToks.length; i++) {
      const t = rawToks[i];
      if (SKIP_TOK_RE.test(t)) return sFail(t);
      const ex =
        (t === '-x' || t === '--exclude-task') && rawToks[i + 1]
          ? rawToks[i + 1]
          : t.startsWith('--exclude-task=')
            ? t.slice(15)
            : '';
      if (ex && /(?:^|:)(?:test[a-z0-9_]*|[a-z0-9_]*test|check|lint[a-z0-9_]*)$/i.test(ex)) return sFail(`${t} ${ex}`);
      if ((t === '-k' || t === '-m') && rawToks[i + 1] && /(?:^|[\s(])not(?:\s|$)/i.test(rawToks[i + 1]))
        return sFail(`${t} "${rawToks[i + 1]}"`);
    }

    const { tw, tt } = unwrapCommandWrappers(h.firstWord, h.rawHead, rawToks);
    if (/^(?:npm|pnpm|yarn)$/.test(tw)) {
      const sn = npmScriptName(tw, quoteCommandArgs(tt));
      if (sn) {
        if (sn === 'test' || sn === 't' || /^test:unit$/i.test(sn)) return uFail(`${tw} ${sn}`);
        const under = pkgScripts[sn];
        if (typeof under === 'string' && under.trim() && _depth < 4) {
          const sub = classifyVerifyCommand(under, [], root, profile, _depth + 1);
          if (!sub.ok) return { ...sub, reason: `${tw} run ${sn}: ${sub.reason}` };
        }
      }
    }

    if (tw === 'node') {
      for (let i = 0; i < tt.length; i++) {
        if (tt[i] === '--') break;
        if (/^(?:-e|--eval|-p|--print)$/.test(tt[i])) return uFail(`node ${tt[i]}`, 'INLINE_EVAL_REJECTED');
        if (tt[i] === '--test') return uFail('node --test');
        if (NODE_VALUED_FLAGS.has(tt[i]) && !tt[i].includes('=')) i++;
        else if (!tt[i].startsWith('-')) break;
      }
    } else if (/^(?:python3?|py)$/.test(tw)) {
      for (let i = 0; i < tt.length; i++) {
        if (tt[i] === '-c') return uFail('python -c', 'INLINE_EVAL_REJECTED');
        if (PY_VF.has(tt[i]) && !tt[i].includes('=')) i++;
        else if (tt[i] === '-m' && tt[i + 1]) {
          const mod = tt[i + 1].toLowerCase();
          if (/^(?:unittest|ruff|mypy|flake8)$/.test(mod)) return uFail(`python -m ${mod}`);
          if (mod === 'pytest' && !PY_E2E_RE.test(seg)) return uFail('pytest');
          break;
        } else if (!tt[i].startsWith('-')) break;
      }
    } else if (tw === 'pwsh' || tw === 'powershell') {
      for (let i = 0; i < tt.length; i++) {
        if (/^(?:-command|-c|-encodedcommand|-enc|-ec|-e)$/i.test(tt[i]))
          return uFail(`PS ${tt[i]}`, 'INLINE_EVAL_REJECTED');
        if (/^(?:-executionpolicy|-ep|-windowstyle|-w|-inputformat|-outputformat)$/i.test(tt[i])) i++;
        else if (/^-file$/i.test(tt[i])) break;
      }
    } else if (/^(?:bash|sh|zsh)$/.test(tw)) {
      for (let i = 0; i < tt.length; i++) {
        if (tt[i] === '-o' || tt[i] === '+o') i++;
        else if (/^-[A-Za-z]*c$/.test(tt[i])) return uFail(`${tw} ${tt[i]}`, 'INLINE_EVAL_REJECTED');
        else if (!tt[i].startsWith('-')) break;
      }
    } else if (tw === 'cmd' && segs.length === 1 && tt.some((t) => /^\/[ck]$/i.test(t))) {
      return uFail('cmd /c', 'INLINE_EVAL_REJECTED');
    } else if (tw === 'cargo') {
      const sub = firstSubcmd(tt, CARGO_VF, true).toLowerCase();
      if (/^(?:test|t|check|c|clippy|fmt)$/.test(sub)) return uFail(`cargo ${sub}`);
    } else if (tw === 'gradle' || tw === 'gradlew') {
      const act = gradleActiveTasks(tt);
      const bad = act.find((t) => /^(?:[:a-z0-9_-]*:)?(?:test[a-z0-9_]*unittest|test|check|lint[a-z0-9_]*)$/i.test(t));
      if (bad && !act.some((t) => /connected[a-z0-9_]*androidtest/i.test(t))) return uFail(`gradlew ${bad}`);
    } else if (BANNED_UNIT.has(tw)) return uFail(tw);
    else if (tw === 'go') {
      const sub = firstSubcmd(tt, toSet('-C')).toLowerCase();
      if (sub === 'test' || sub === 'vet') return uFail(`go ${sub}`);
    } else if (tw === 'flutter') {
      const sub = firstSubcmd(tt, FLUTTER_VF).toLowerCase();
      if (sub === 'analyze' || (sub === 'test' && !/integration_test/i.test(seg))) return uFail(`flutter ${sub}`);
    } else if (tw === 'pytest' && !PY_E2E_RE.test(seg)) return uFail('pytest');
    else if (WEAK_WORDS.has(tw)) return wFail(tw);
    else if (tw === 'adb') {
      const sub = firstSubcmd(tt, toSet('-s -t -H -P -L')).toLowerCase();
      if (sub === 'devices' || sub === 'version' || (sub === 'forward' && tt.includes('--list')))
        return wFail(`adb ${sub}`);
    }
    if (tt.some((t) => /^(?:--help|-h|--version|doctor)$/i.test(t)) || (tt.length === 1 && tt[0] === '-v'))
      return wFail('doctor/--help/--version');
  }
  return { ok: true };
}

function isPureDocOnly(text) {
  if (BIN_ART_RE.test(text)) return false;
  const raw = String(text || '');
  const cands = [...raw.matchAll(/"([^"\r\n]+)"|'([^'\r\n]+)'/g)].map((m) => m[1] ?? m[2] ?? '');
  for (const seg of unwrapSubshellCommands(raw))
    for (const t of tokenizeShellWords(extractSegmentHead(seg).argsRest)) if (t && !t.startsWith('-')) cands.push(t);
  const exts = [];
  for (const c of cands) {
    const cl = String(c || '')
      .trim()
      .replace(/^[(]+|[),;]+$/g, '');
    if (!cl || cl.startsWith('[') || cl.includes('::') || cl.startsWith('$')) continue;
    const base = basename(cl);
    const m = base && !/^v?\d+(?:\.\d+)+$/i.test(base) ? base.match(/(\.[a-z][a-z0-9]{0,7})$/i) : null;
    if (m) exts.push(m[1].toLowerCase());
  }
  return exts.length > 0 && exts.every((e) => RR_DOC_EXT_RE.test(e));
}

function inspectTextOf(h) {
  let a = h.argsRest;
  if (INTERP.has(h.firstWord) || h.firstWord === 'start-process' || h.firstWord === 'msiexec') {
    a = a.replace(/(["'])([^"'\r\n]+\.(?:ps1|sh|py|mjs|js|cjs|ts|bat|cmd|exe|msi|msix|iss|nsi|apk|aab))\1/gi, '$2');
  }
  return `${h.envPart} ${h.rawHead} ${stripQuotedText(a)}`.trim();
}

function skipCopySeg(seg, h) {
  if (!h.firstWord || isReadOnlyQueryCommand(seg)) return true;
  if (h.firstWord === 'git') {
    const sub = stripQuotedText(h.argsRest)
      .trim()
      .split(/\s+/)
      .find((t) => t && !t.startsWith('-'));
    if (!sub || NON_BUILD_GIT_SUBCMDS.has(sub.toLowerCase())) return true;
  }
  return h.firstWord === 'node' && !SC_CP_RE.test(h.rest) && /(?:^|\s)--test(?:\s|$)/.test(stripQuotedText(h.argsRest));
}

const hasCopyVerb = (h, incWrite) =>
  CP_HEADS.has(h.firstWord) ||
  (h.firstWord === 'install' &&
    !h.rawHead.includes('.') &&
    h.argsRest
      .trim()
      .split(/\s+/)
      .filter((t) => t && !t.startsWith('-')).length >= 2) ||
  SC_CP_RE.test(h.rest) ||
  SUB_CP_RE.test(stripQuotedText(h.rest)) ||
  (incWrite && /\b(?:Out-File|Set-Content)\b|\[(?:System\.)?IO\.File\]::WriteAllBytes\b/i.test(h.rest));

export function isDesktopDeliveryCommand(cmd) {
  const raw = String(cmd || '').trim();
  if (!raw) return false;
  const segs = unwrapSubshellCommands(raw);
  const vars = collectShellAssignments(segs);
  const active = [];
  let anyCopy = false;
  for (const seg of segs) {
    const h = extractSegmentHead(seg);
    if (skipCopySeg(seg, h)) continue;
    const exp = resolveShellVars(seg, vars);
    active.push(exp);
    if (!hasCopyVerb(h, true)) continue;
    anyCopy = true;
    const ins = `${h.rest}\n${exp}`;
    if (DESK_TGT_RE.test(ins) && (BIN_ART_RE.test(ins) || BLD_DIR_RE.test(ins)) && !isPureDocOnly(exp)) return true;
  }
  if (active.length > 1 && anyCopy) {
    const all = active.join('\n');
    if (DESK_TGT_RE.test(all) && (BIN_ART_RE.test(all) || BLD_DIR_RE.test(all)) && !isPureDocOnly(all)) return true;
  }
  return false;
}

function copyDestOf(h, vars) {
  const scm = h.rest.match(
    /(?:copyFileSync|cpSync|renameSync|fs\.promises\.(?:copyFile|rename)|shutil\.(?:copy(?:2|file|tree)?|move)|\[(?:System\.)?IO\.File\]::(?:Copy|Move))\s*\(\s*[^,]+,\s*([^,)]+)/i,
  );
  if (scm) return resolveShellVars(scm[1].trim().replace(/^["']|["']$/g, ''), vars);
  const toks = tokenizeShellWords(
    h.argsRest.replace(
      /\((?:\s*)(Join-Path\s+[^()\r\n]+)\)/gi,
      (_, inner) => `"${evalSimpleShellExpr(inner, vars).replace(/"/g, '\\"')}"`,
    ),
  );
  const pos = [];
  let hasSrc = false;
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (/^(?:-Destination(?:Path)?|-Dest|-t|--target-directory)$/i.test(t) && toks[i + 1])
      return resolveShellVars(toks[i + 1], vars);
    const eq = t.match(/^(?:--target-directory|-Destination(?:Path)?)=(.+)$/i);
    if (eq) return resolveShellVars(eq[1], vars);
    if (/^(?:-(?:Literal)?Path|-Source)$/i.test(t)) {
      hasSrc = true;
      i++;
    } else if (/^-(?:Filter|Include|Exclude)$/i.test(t)) i++;
    else if (!t.startsWith('-') && !((h.firstWord === 'robocopy' || h.firstWord === 'xcopy') && t.startsWith('/')))
      pos.push(t);
  }
  return pos.length >= 2
    ? resolveShellVars(h.firstWord === 'robocopy' ? pos[1] : pos[pos.length - 1], vars)
    : hasSrc && pos.length === 1
      ? resolveShellVars(pos[0], vars)
      : '';
}

function isExternalDest(destToken, wsDir) {
  const d = String(destToken || '').trim();
  if (!d || DESK_TGT_RE.test(d) || TMP_PATH_RE.test(d)) return false;
  if (SYS_INST_RE.test(d)) return true;
  const isAbs = /^[A-Za-z]:[\\/]|^\\\\|^[~/]|^~\\/.test(d);
  if (!isAbs && !d.startsWith('..')) return false;
  const res = isAbs ? (d.startsWith('~') ? join(homedir(), d.slice(2)) : d) : wsDir ? resolve(wsDir, d) : '';
  return Boolean(res) && !isInsideDir(res, tmpdir()) && !(wsDir && isInsideDir(res, wsDir));
}

const ANDROID_NS = 'http://schemas.android.com/apk/res/android';

const MAX_MANIFEST = 4 * 1024 * 1024;

const PKG_RE = /^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/;

const ISO_SUF_RE = /\.(?:autotest|debug|test)$/i;

const WL_SUF_RE = /^\*\.(autotest|debug|test|qa|staging|stage|sandbox|canary|dev|beta|preview|uat|internal|e2e)$/i;

const BAD_WL_RE = /\.(?:release|prod|production|official)$/i;

export const MODE_ROOT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');

let aapt2Cache;

export function inspectApkMetadata(apkPath, { workspaceDir = '' } = {}) {
  const abs = String(apkPath || '').trim() ? resolve(String(apkPath).trim()) : '';
  const err = (reason) => ({ ok: false, reason });
  if (!abs) return err('INVALID_APK');
  if (extname(abs).toLowerCase() !== '.apk' || !existsSync(abs)) return err('APK_NOT_FOUND');
  const u16 = (b, o) => b.readUInt16LE(o);
  const u32 = (b, o) => b.readUInt32LE(o);
  const i32 = (b, o) => b.readInt32LE(o);
  const MAN = 'AndroidManifest.xml';

  let [fd, buf] = [-1, null];
  try {
    fd = openSync(abs, 'r');
    const st = fstatSync(fd);
    if (!st.isFile() || st.size < 22) throw 0;
    const rd = (len, pos) => {
      const b = Buffer.allocUnsafe(len);
      for (let n = 0, r; n < len; n += r) if ((r = readSync(fd, b, n, len - n, pos + n)) <= 0) return null;
      return b;
    };
    const tLen = Math.min(st.size, 65557);
    const tail = rd(tLen, st.size - tLen);
    let eocd = tLen - 22;
    while (tail && eocd >= 0 && !(u32(tail, eocd) === 0x06054b50 && eocd + 22 + u16(tail, eocd + 20) === tLen)) eocd--;
    if (!tail || eocd < 0) throw 0;
    const [cdSz, cdOff] = [u32(tail, eocd + 12), u32(tail, eocd + 16)];
    if (!cdSz || cdSz > 16 * 1024 * 1024 || cdOff === 0xffffffff || cdOff + cdSz > st.size) throw 0;
    const cd = rd(cdSz, cdOff);
    let ent = null;
    for (let p = 0; cd && p < cdSz;) {
      if (p + 46 > cdSz || u32(cd, p) !== 0x02014b50) throw 0;
      const [nl, next] = [u16(cd, p + 28), p + 46 + u16(cd, p + 28) + u16(cd, p + 30) + u16(cd, p + 32)];
      if (next > cdSz) throw 0;
      if (cd.toString('utf8', p + 46, p + 46 + nl) === MAN) {
        if (ent) throw 'APK_DUP_MANIFEST';
        ent = { m: u16(cd, p + 10), cs: u32(cd, p + 20), us: u32(cd, p + 24), lho: u32(cd, p + 42) };
      }
      p = next;
    }
    if (!ent || !ent.us || ent.us > MAX_MANIFEST || ent.cs > MAX_MANIFEST || ent.lho + 30 > st.size) throw 0;
    const lh = rd(30, ent.lho);
    if (!lh || u32(lh, 0) !== 0x04034b50) throw 0;
    const lnl = u16(lh, 26);
    const dOff = ent.lho + 30 + lnl + u16(lh, 28);
    if (dOff + ent.cs > st.size || rd(lnl, ent.lho + 30)?.toString('utf8') !== MAN) throw 0;
    const raw = rd(ent.cs, dOff);
    if (!raw || (ent.m !== 0 && ent.m !== 8)) throw 0;
    buf = ent.m === 0 ? raw : inflateRawSync(raw, { maxOutputLength: MAX_MANIFEST });
    if (buf.length !== ent.us) throw 0;
  } catch (e) {
    return err(typeof e === 'string' ? e : 'INVALID_APK');
  } finally {
    if (fd >= 0)
      try {
        closeSync(fd);
      } catch {}
  }

  let [pkg, dbg, dbgRef] = [null, false, false];
  try {
    if (buf.length < 8 || u16(buf, 0) !== 3 || u16(buf, 2) !== 8 || u32(buf, 4) !== buf.length) throw 0;
    let [strs, rMap, mc, ac, dbgSeen] = [null, [], 0, 0, false];
    const stack = [];
    const str = (i) => (i >= 0 && i < strs.length ? strs[i] : '');
    for (let p = 8; p < buf.length;) {
      if (p + 8 > buf.length) throw 0;
      const [t, hs, sz] = [u16(buf, p), u16(buf, p + 2), u32(buf, p + 4)];
      if (sz < 8 || hs < 8 || hs > sz || p + sz > buf.length) throw 0;
      if (t === 1) {
        const ss = u32(buf, p + 20);
        const [n, utf8, base, end] = [u32(buf, p + 8), Boolean(u32(buf, p + 16) & 256), p + ss, p + sz];
        if (strs || hs < 28 || ss < hs || p + hs + n * 4 > end || base > end) throw 0;
        const rLen = (q) => {
          const s = utf8 ? 1 : 2;
          if (q + s > end) throw 0;
          const a = utf8 ? buf[q] : u16(buf, q);
          if (!(a & (utf8 ? 0x80 : 0x8000))) return [a, q + s];
          if (q + s * 2 > end) throw 0;
          return [utf8 ? ((a & 0x7f) << 8) | buf[q + 1] : ((a & 0x7fff) << 16) | u16(buf, q + 2), q + s * 2];
        };
        strs = Array.from({ length: n }, (_, i) => {
          const [l1, q1] = rLen(base + u32(buf, p + hs + i * 4));
          const [bl, q2] = utf8 ? rLen(q1) : [l1 * 2, q1];
          if (q2 + bl > end) throw 0;
          return buf.toString(utf8 ? 'utf8' : 'utf16le', q2, q2 + bl);
        });
      } else if (t === 0x0180) {
        rMap = Array.from({ length: (sz - hs) >> 2 }, (_, i) => u32(buf, p + hs + i * 4));
      } else if (t === 0x0102) {
        const e = p + hs;
        if (!strs || e + 20 > p + sz) throw 0;
        const [eNsI, eNm, aSt, aSz, aN] = [
          i32(buf, e),
          str(i32(buf, e + 4)),
          u16(buf, e + 8),
          u16(buf, e + 10),
          u16(buf, e + 12),
        ];
        if (aN && (aSz < 20 || e + aSt + aN * aSz > p + sz)) throw 0;
        stack.push(eNm);
        const isMan = stack.length === 1;
        const isApp = stack.length === 2 && stack[0] === 'manifest' && eNsI === -1 && eNm === 'application';
        if ((isMan && (eNsI !== -1 || eNm !== 'manifest' || ++mc > 1)) || (isApp && ++ac > 1)) throw 0;
        for (let i = 0, pkgSeen = false; (isMan || isApp) && i < aN; i++) {
          const o = e + aSt + i * aSz;
          const [aNsI, ni, rawI, dt, dv] = [
            i32(buf, o),
            i32(buf, o + 4),
            i32(buf, o + 8),
            buf[o + 15],
            u32(buf, o + 16),
          ];
          if (isMan && aNsI === -1 && str(ni) === 'package') {
            if (pkgSeen || (rawI >= 0 && dt === 3 && rawI !== dv)) throw 0;
            pkgSeen = true;
            pkg = rawI >= 0 ? str(rawI) : dt === 3 ? str(dv) : '';
          } else if (isApp && str(aNsI) === ANDROID_NS) {
            if (rMap[ni] === 0x0101000f) {
              if (dbgSeen) throw 0;
              dbgSeen = true;
              if (dt === 0x12 || dt === 0x10 || dt === 0x11) dbg = dv !== 0;
              else if (dt === 1) [dbgRef, dbg] = [true, null];
              else throw 0;
            } else if (str(ni) === 'debuggable') throw 0;
          }
        }
      } else if (t === 0x0103) {
        if (!strs || !stack.length || p + hs + 8 > p + sz || stack.pop() !== str(i32(buf, p + hs + 4))) throw 0;
      }
      p += sz;
    }
    if (stack.length || mc !== 1 || ac !== 1 || !pkg || !PKG_RE.test(pkg)) throw 0;
  } catch {
    return err('INVALID_APK');
  }

  const e = process.env;
  const ov = e.STUDIO_AAPT2_BIN;
  const win = process.platform === 'win32';
  const runA2 = (c, a) =>
    spawnSync(c, a, {
      cwd: win ? e.SystemRoot || 'C:\\Windows' : '/',
      encoding: 'utf8',
      timeout: 4000,
      windowsHide: true,
      maxBuffer: MAX_MANIFEST,
    });
  const safeBin = (p, allowTmp) =>
    Boolean(
      p &&
      isAbsolute(p) &&
      existsSync(p) &&
      !(workspaceDir && isInsideDir(p, workspaceDir)) &&
      (allowTmp || !isInsideDir(p, tmpdir())),
    );
  let [bin, explicitBin] = [undefined, false];
  if (ov !== undefined) {
    const t = ov.trim();
    if (!t || /^(?:disabled|none|0|false)$/i.test(t)) bin = null;
    else if (safeBin((bin = resolve(t)), true)) explicitBin = true;
    else return err('APK_AAPT2_FAIL');
  } else {
    bin = aapt2Cache === null ? null : aapt2Cache && safeBin(aapt2Cache, false) ? aapt2Cache : undefined;
  }
  if (bin === undefined) {
    const nm = win ? 'aapt2.exe' : 'aapt2';
    for (const r of [
      e.ANDROID_HOME,
      e.ANDROID_SDK_ROOT,
      e.LOCALAPPDATA && `${e.LOCALAPPDATA}/Android/Sdk`,
      `${homedir()}/Android/Sdk`,
      `${homedir()}/Library/Android/sdk`,
    ]) {
      const bt = r && join(r, 'build-tools');
      if (!bt || !existsSync(bt)) continue;
      try {
        for (const v of readdirSync(bt).sort((a, b) => b.localeCompare(a, undefined, { numeric: true })))
          if (safeBin(join(bt, v, nm), false)) {
            bin = aapt2Cache = join(bt, v, nm);
            break;
          }
      } catch {}
      if (bin) break;
    }
    if (!bin) {
      const wh = runA2(win ? 'where.exe' : 'which', [nm]);
      bin = aapt2Cache =
        (!wh.error && wh.status === 0
          ? String(wh.stdout || '')
              .split(/\r?\n/)
              .map((s) => s.trim())
          : []
        ).find((c) => safeBin(c, false) && !runA2(c, ['version']).error) || null;
    }
  }
  if (bin) {
    const r = runA2(bin, ['dump', 'badging', abs]);
    if (explicitBin || !r.error || r.error.code !== 'ENOENT') {
      const out = String(r.stdout || '');
      const m = !r.error && r.status === 0 && out.match(/^package:\s+name='([^']+)'/m);
      if (!m || !PKG_RE.test(m[1])) return err('APK_AAPT2_FAIL');
      const aDbg = /^application-debuggable\r?$/m.test(out);
      return m[1] !== pkg || (!dbgRef && aDbg !== dbg)
        ? err('APK_MISMATCH')
        : { ok: true, apkPath: abs, packageName: m[1], debuggable: aDbg, inspector: 'aapt2+axml' };
    }
  }
  return dbgRef
    ? err('APK_REF_NEED_AAPT2')
    : { ok: true, apkPath: abs, packageName: pkg, debuggable: dbg === true, inspector: 'axml' };
}

export function isIsolatedTestPackageName(packageName, profile = null) {
  const no = (reason) => ({ allowed: false, reason });
  const pkg = String(packageName || '').trim();
  if (!pkg || !PKG_RE.test(pkg) || pkg.split('.').length < 3) return no('APK_PKG_NOT_ISOLATED');
  const low = pkg.toLowerCase();
  const cfg = isPlainObject(profile?.android) ? profile.android : {};
  const rel = new Set(
    [...toList(cfg.releasePackageNames), ...toList(cfg.productionPackageNames)].map((s) => s.toLowerCase()),
  );
  if (rel.has(low)) return no('APK_RELEASE_PKG');
  if (ISO_SUF_RE.test(pkg)) return { allowed: true, matchedBy: 'default_suffix' };
  for (const w of [
    ...toList(cfg.testPackageWhitelist),
    ...toList(cfg.isolatedTestPackages),
    ...toList(profile?.androidTestPackageWhitelist),
  ]) {
    const wm = w.match(WL_SUF_RE);
    const wl = w.toLowerCase();
    if (
      (wm && low.endsWith(`.${wm[1].toLowerCase()}`)) ||
      (!wm &&
        !w.includes('*') &&
        PKG_RE.test(w) &&
        w.split('.').length >= 3 &&
        !BAD_WL_RE.test(w) &&
        !rel.has(wl) &&
        low === wl)
    ) {
      return { allowed: true, matchedBy: 'project_whitelist', pattern: w };
    }
  }
  return no('APK_PKG_NOT_ISOLATED');
}

const UNRES_VAR_RE = /\$\{?[A-Za-z_]|%[A-Za-z_]\w*%|[*?]/;

const hasUnsafe = (s) => hasShellCommandSubstitution(s) || /[<>]/.test(stripQuotedText(s));

const mkLiveAdb = (reason, extra = {}) => ({
  hit: true,
  kind: 'adb_install',
  platforms: ['android'],
  detail: `adb install (${extra.packageName ? `${extra.packageName}: ` : ''}${reason})`,
  adbRejectReason: reason,
  packageName: extra.packageName || null,
  debuggable: extra.debuggable ?? null,
});

const ADB_INSTALL_FLAG_RE =
  /^-(?:[rtdgl]+|-instant|-no-streaming|-fastdeploy|-bypass-low-target-sdk-block|-no-incremental|-staged|-force-non-staged)$/;

const ADB_INSTALL_VAL_RE = /^--(?:abi|user|install-location|originating-uri|referrer|staged-ready-timeout)(?:=.*)?$/;

const START_SKIP_RE =
  /^(?:\/(?:b|wait|min|max|normal|low|high|realtime|abovenormal|belownormal|i|separate|shared)|-(?:filepath|argumentlist|nonewwindow|wait|passthru))$/i;

export function isLiveInstallOrDeployCommand(cmd, workspaceDir = '', optOrDepth = 0) {
  const depth = typeof optOrDepth === 'number' ? optOrDepth : Number(optOrDepth?._depth || 0);
  const raw = String(cmd || '').trim();
  if (!raw || depth > 3) return { hit: false, kind: null, platforms: [] };
  const profile =
    typeof optOrDepth === 'object' && optOrDepth && 'profile' in optOrDepth
      ? optOrDepth.profile
      : workspaceDir
        ? loadProjectProfile(workspaceDir)
        : null;
  const segs = unwrapSubshellCommands(raw);
  const vars = new Map();
  const assignedVars = new Set();
  const dirStack = [];
  let curDir = workspaceDir ? resolve(workspaceDir) : '';
  const [testPkgs, testPaths, testInsps] = [[], [], []];
  const rawStrip = stripQuotedText(raw);
  let unsafeSib = hasUnsafe(raw) || /\|\|/.test(rawStrip) || /(?:^|[^&>])&(?![&>])/.test(rawStrip);
  const hit = (kind, platforms, detail) => ({ hit: true, kind, platforms, detail });
  const absIn = (p, base = curDir) => (isAbsolute(p) ? resolve(p) : base ? resolve(base, p) : resolve(p));

  for (const seg of segs) {
    const h = extractSegmentHead(seg);
    const ts = String(seg || '').trim();
    if (!ts) continue;
    if (h.hasSubshellGrouping || h.envPart) unsafeSib = true;
    const am =
      ts.match(/^\$([A-Za-z_]\w*)\s*=\s*(.+)$/) ||
      ts.match(/^set\s+["']?([A-Za-z_]\w*)=([^"'\r\n]+)["']?$/i) ||
      ts.match(/^(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.+)$/);
    const passiveAssign =
      Boolean(am) &&
      !hasUnsafe(ts) &&
      !/[|&;]/.test(stripQuotedText(ts)) &&
      ((!h.firstWord && !h.rawHead) ||
        (/^[A-Za-z_]\w*=/.test(h.rawHead) && !h.argsRest.trim()) ||
        (/^(?:export|set)$/.test(h.firstWord) &&
          /^["']?[A-Za-z_]\w*=/.test(h.argsRest) &&
          tokenizeShellWords(h.argsRest).length === 1) ||
        (/^\$[A-Za-z_]\w*$/.test(h.rawHead) &&
          /^\s*=/.test(h.argsRest) &&
          /^(?:Join-Path\s+[^()\r\n]+|\(\s*Join-Path\s+[^()\r\n]+\)|[^\s()]+)$/i.test(
            stripQuotedText(h.argsRest.replace(/^\s*=\s*/, '').trim()),
          )));
    if (passiveAssign) {
      const k = `$${am[1].toLowerCase()}`;
      if (assignedVars.has(k) || testPkgs.length > 0 || /^(?:path|pathext|ld_|dyld_|adb_|android_)/i.test(am[1]))
        unsafeSib = true;
      assignedVars.add(k);
      vars.set(k, evalSimpleShellExpr(am[2], vars));
      continue;
    }

    if (/^(?:cd|chdir|set-location|sl|pushd|push-location|popd|pop-location)$/.test(h.firstWord) && !hasUnsafe(seg)) {
      if (h.firstWord.startsWith('pop')) {
        if (!dirStack.length) [unsafeSib, curDir] = [true, ''];
        else curDir = dirStack.pop();
      } else {
        const toks = tokenizeShellWords(h.argsRest);
        let [dirTok, badFlag] = ['', false];
        for (let i = 0; i < toks.length; i++) {
          const t = toks[i];
          if (/^(?:-path|-literalpath)$/i.test(t)) {
            dirTok = toks[++i] || '';
            break;
          }
          if (/^\/d$/i.test(t) || t === '--') continue;
          if (t === '-' || t.startsWith('-') || /^\/[a-z]$/i.test(t)) {
            badFlag = true;
            break;
          }
          dirTok = t;
          break;
        }
        const r = dirTok ? resolveShellVars(dirTok, vars) : '';
        if (badFlag || !r || UNRES_VAR_RE.test(r)) [unsafeSib, curDir] = [true, ''];
        else {
          if (h.firstWord.startsWith('push')) dirStack.push(curDir);
          curDir = absIn(r);
        }
      }
      continue;
    }

    const { tw, rth, tt } = unwrapCommandWrappers(h.firstWord, h.rawHead, tokenizeShellWords(h.argsRest));
    if (tw !== h.firstWord) unsafeSib = true;

    if (tw === 'adb') {
      const toks = tt.map((t) => resolveShellVars(t, vars));
      const bad = (r = 'ADB_BAD_ARGS', ex) => mkLiveAdb(r, ex);
      if (/[\\/]/.test(rth)) {
        const rb = resolveShellVars(rth.replace(/^["']|["']$/g, ''), vars);
        const aBin = UNRES_VAR_RE.test(rb) ? '' : resolve(curDir || workspaceDir || process.cwd(), rb);
        if (!aBin || (workspaceDir && isInsideDir(aBin, workspaceDir)) || isInsideDir(aBin, tmpdir()))
          return bad('ADB_UNTRUSTED_BIN');
      }
      let idx = 0;
      while (idx < toks.length && toks[idx]?.startsWith('-')) {
        const gt = toks[idx];
        if (/^-[de]$/.test(gt) || /^--one-device=.+$/.test(gt)) idx++;
        else if (/^(?:-[stHPL]|--one-device)$/.test(gt) && idx + 1 < toks.length) idx += 2;
        else return bad();
      }
      const sub = String(toks[idx] || '').toLowerCase();
      if (/^(?:devices|wait-for-device|start-server|get-state|get-serialno)$/.test(sub) && !hasUnsafe(seg)) continue;
      if (sub === 'sideload' || sub === 'restore') return bad('ADB_SIDELOAD_OR_RESTORE');
      if (sub === 'push' && toks.slice(idx + 1).some((t) => /\.(?:apk|aab|apex)$/i.test(t))) return bad('ADB_PUSH_APK');
      if (sub === 'shell') {
        if (
          /\b(?:pm|cmd\s+package)\s+install(?:-(?:create|write|commit|abandon|existing))?\b/i.test(
            toks.slice(idx + 1).join(' '),
          )
        )
          return bad('ADB_SHELL_PM_INSTALL');
        unsafeSib = true;
        continue;
      }
      if (/^install(?:-(?:multiple|multi-package))?$/.test(sub)) {
        if (hasUnsafe(seg)) return bad();
        const [apks, declPkgs] = [[], []];
        for (let i = idx + 1, dd = false; i < toks.length; i++) {
          const t = toks[i];
          if (!t) continue;
          if (!dd && t === '--') {
            dd = true;
            continue;
          }
          if (!dd && t.startsWith('-')) {
            if (/^-S/.test(t)) return bad();
            if (t === '-p' || t === '--pkg') {
              if (i + 1 >= toks.length) return bad();
              declPkgs.push(toks[++i]);
            } else if (t.startsWith('-p') && t.length > 2) declPkgs.push(t.slice(2));
            else if (t.startsWith('--pkg=')) declPkgs.push(t.slice(6));
            else if (ADB_INSTALL_FLAG_RE.test(t)) continue;
            else if (ADB_INSTALL_VAL_RE.test(t)) {
              if (!t.includes('=') && ++i >= toks.length) return bad();
            } else return bad();
            continue;
          }
          apks.push(t);
        }
        if (!apks.length || (sub === 'install' && apks.length !== 1)) return bad();
        for (const dp of declPkgs)
          if (!isIsolatedTestPackageName(dp, profile).allowed) return bad('ADB_PKG_OPT', { packageName: dp });
        for (const a of apks) {
          const abs = !UNRES_VAR_RE.test(a) && (isAbsolute(a) || curDir) ? absIn(a) : '';
          if (!abs) return bad();
          const meta = inspectApkMetadata(abs, { workspaceDir });
          if (!meta.ok) return bad(meta.reason);
          if (!meta.debuggable) return bad('APK_NOT_DEBUGGABLE', { packageName: meta.packageName, debuggable: false });
          const chk = isIsolatedTestPackageName(meta.packageName, profile);
          if (!chk.allowed) return bad(chk.reason, { packageName: meta.packageName, debuggable: true });
          testPkgs.push(meta.packageName);
          testPaths.push(meta.apkPath);
          testInsps.push(meta.inspector);
        }
        continue;
      }
      unsafeSib = true;
      continue;
    }

    if (tw === 'gradle' || tw === 'gradlew') {
      const relTask = gradleActiveTasks(tt).find((t) => /^(?:[:a-z0-9_-]*:)?install[a-z0-9_]*release$/i.test(t));
      if (relTask) return hit('gradle_install_release', ['android'], relTask);
    }
    if (tw === 'flutter' && firstSubcmd(tt, FLUTTER_VF).toLowerCase() === 'install')
      return hit('flutter_install', ['android'], 'flutter install');
    if (skipCopySeg(seg, h)) {
      unsafeSib = true;
      continue;
    }
    const expRest = resolveShellVars(h.rest, vars);
    const expHead = resolveShellVars(rth || h.rawHead, vars);
    if (tw === 'msiexec' && /(?:^|\s)\/[ip]\b/i.test(inspectTextOf(h)))
      return hit('installer_exec', ['desktop'], 'msiexec');
    if (INST_EXE_RE.test(expHead)) return hit('installer_exec', ['desktop'], basename(expHead));
    if (tw === 'start') {
      const clean = [];
      let sDir = curDir || workspaceDir;
      for (let i = 0; i < tt.length; i++) {
        const t = tt[i];
        if (!t || START_SKIP_RE.test(t)) continue;
        if (/^\/d$/i.test(t) && tt[i + 1]) {
          const d = resolveShellVars(tt[++i], vars);
          if (d && !UNRES_VAR_RE.test(d)) sDir = absIn(d, sDir);
        } else if (/^\/(?:node|affinity)$/i.test(t) && tt[i + 1]) i++;
        else clean.push(resolveShellVars(t, vars));
      }
      if (clean.length) {
        if (INST_EXE_RE.test(clean[0])) return hit('installer_exec', ['desktop'], basename(clean[0]));
        const nest = (a) => isLiveInstallOrDeployCommand(a.join(' '), sDir, { profile, _depth: depth + 1 });
        let n = nest(clean);
        if (!n.hit && !n.testInstall?.hit && clean.length > 1) n = nest(clean.slice(1));
        if (n.hit) return n;
        if (n.testInstall?.hit) {
          testPkgs.push(...(n.testInstall.packageNames || [n.testInstall.packageName]));
          testPaths.push(...(n.testInstall.apkPaths || []));
          testInsps.push(n.testInstall.inspector);
          continue;
        }
      }
    }
    unsafeSib = true;
    if (!hasCopyVerb(h, false) || (!BIN_ART_RE.test(expRest) && !BLD_DIR_RE.test(expRest)) || isPureDocOnly(expRest))
      continue;
    const dest = copyDestOf(h, vars);
    if (dest && isExternalDest(dest, curDir || workspaceDir))
      return hit('external_binary_overwrite', /\.(?:apk|aab)\b/i.test(expRest) ? ['android'] : ['desktop'], dest);
  }

  if (testPkgs.length) {
    if (unsafeSib) return mkLiveAdb('ADB_TOCTOU');
    const pkgs = [...new Set(testPkgs)];
    const insps = [...new Set(testInsps.filter(Boolean))];
    return {
      hit: false,
      kind: null,
      platforms: [],
      testInstall: {
        hit: true,
        kind: 'adb_test_install',
        platforms: ['android'],
        packageName: pkgs[0] || null,
        packageNames: pkgs,
        debuggable: true,
        apkPaths: [...new Set(testPaths)],
        inspector: insps.length === 1 ? insps[0] : 'mixed',
        detail: `adb test install (${pkgs.join(', ')})`,
      },
    };
  }
  return { hit: false, kind: null, platforms: [] };
}

export function isCircuitBreakerBlockedGitOrGh(cmd, workspaceDir = '', profile = null, _depth = 0) {
  if (_depth > 2) return { blocked: false };
  for (const seg of unwrapSubshellCommands(cmd)) {
    const h = extractSegmentHead(seg);
    if (!h.firstWord || isReadOnlyQueryCommand(seg)) continue;
    if (h.firstWord === 'git') {
      const gi = parseGitInvocation(h.argsRest);
      if (gi.subcommand === 'push')
        return { blocked: true, rule: 'CIRCUIT_BREAKER_BLOCKS_GIT_PUSH', label: 'git push' };
      if (gi.subcommand === 'tag' && gi.subArgs.length) {
        const wr = gi.subArgs.some((t) =>
          /^(?:-[asudfmF]|--(?:annotate|sign|local-user|delete|force|message|file))$/i.test(t),
        );
        const ro = gi.subArgs.some((t) =>
          /^(?:-[lv]|--(?:list|verify|(?:no-)?contains|(?:no-)?merged|points-at)|-n\d*)$/i.test(t),
        );
        if (wr || !ro) return { blocked: true, rule: 'CIRCUIT_BREAKER_BLOCKS_GIT_TAG', label: 'git tag' };
      }
    } else if (h.firstWord === 'gh') {
      const toks = tokenizeShellWords(h.argsRest);
      const nf = [];
      for (let i = 0; i < toks.length; i++) {
        if (toks[i].startsWith('-')) {
          if (/^(?:-R|--repo|--hostname|-H|-q|--jq|-t|--template)$/.test(toks[i]) && !toks[i].includes('=')) i++;
        } else nf.push(toks[i].toLowerCase());
      }
      if (nf[0] === 'release' && /^(?:create|upload|edit|delete)$/.test(nf[1] || '')) {
        return { blocked: true, rule: 'CIRCUIT_BREAKER_BLOCKS_GH_RELEASE', label: `gh release ${nf[1]}` };
      }
    }
    for (const sub of extractIndirectExecCommandsFromSegment(seg, workspaceDir, profile).commands) {
      const n = isCircuitBreakerBlockedGitOrGh(sub, workspaceDir, profile, _depth + 1);
      if (n.blocked) return n;
    }
  }
  return { blocked: false };
}

const EXEC_PRIM_RE =
  /\b(?:exec(?:File)?(?:Sync)?|spawn(?:Sync)?|fork|child_process|subprocess\.(?:run|Popen|call|check_call|check_output)|os\.(?:system|popen)|Popen)\b/i;

export function extractIndirectExecCommandsFromSegment(seg, workspaceDir = '', profile = null) {
  const empty = { commands: [], scriptPath: null };
  const h = extractSegmentHead(seg);
  const fw = h.firstWord;
  if (!fw) return empty;
  const extractStrCmds = (code) => {
    const out = [];
    for (const m of code.matchAll(
      /\b(?:spawn(?:Sync)?|execFile(?:Sync)?|subprocess\.(?:run|Popen|call|check_call|check_output))\s*\(([^)]{1,600})\)/gi,
    )) {
      const ps = [...m[1].matchAll(/(['"`])((?:\\.|(?!\1)[^\\])*)\1/g)].map((x) => x[2].trim()).filter(Boolean);
      if (ps.length) out.push(ps.join(' '));
    }
    for (const m of code.matchAll(/\b(?:execSync|exec|os\.system|os\.popen)\s*\(\s*(['"`])((?:\\.|(?!\1)[^\\])*)\1/gi))
      if (m[2].trim()) out.push(m[2].trim());
    return [...new Set(out)];
  };
  if (/^(?:node|python3?|py)$/.test(fw)) {
    const toks = tokenizeShellWords(h.argsRest);
    const parts = [];
    let isTest = false;
    for (let i = 0; i < toks.length; i++) {
      if (toks[i] === '--test') isTest = true;
      if (/^(?:-e|--eval|-p|--print|-c)$/.test(toks[i]) && toks[i + 1]) parts.push(toks[++i]);
    }
    if (parts.length) {
      const code = parts.join('\n');
      return EXEC_PRIM_RE.test(code)
        ? { commands: extractStrCmds(code), scriptPath: null, hasExecPrimitive: true }
        : empty;
    }
    if (isTest) return empty;
  }
  const sRel = scriptPathOfSeg(seg);
  if (!sRel) return empty;
  const base = basename(sRel).toLowerCase();
  const baseDir = workspaceDir ? resolve(workspaceDir) : process.cwd();
  const abs = isAbsolute(sRel) ? resolve(sRel) : resolve(baseDir, sRel);
  const gCfg = process.env.STUDIO_GEMINI_CONFIG_DIR
    ? resolve(process.env.STUDIO_GEMINI_CONFIG_DIR)
    : join(process.env.STUDIO_GEMINI_DIR || join(homedir(), '.gemini'), 'config');
  const isTrustedStudioDir =
    isInsideDir(abs, MODE_ROOT_DIR) ||
    isInsideDir(abs, join(gCfg, 'tools')) ||
    (safeReadJson(join(baseDir, 'package.json'), null)?.name === 'mengren-ai-master-studio' &&
      (isInsideDir(abs, join(baseDir, 'scripts')) || isInsideDir(abs, join(baseDir, '02-全局自动化配套层'))));
  if (
    isTrustedStudioDir &&
    /^(?:studio-(?:engine|delivery-gate-hook|session-start-hook|pre-tool-guard|universal-guard)|verify-install|install(?:-universal)?|update|uninstall|audit-projects|bootstrap-batch|sync-docs-manual|rebaseline)\.mjs$/i.test(
      base,
    )
  ) {
    return empty;
  }
  if (
    isExcludedOrPrivatePath(baseDir, abs, profile?.excludedSensitivePaths || []) ||
    collectRobotConfigEntries(profile).some((e) => e.cmd.toLowerCase().includes(base))
  ) {
    return empty;
  }
  let body;
  try {
    const st = lstatSync(abs);
    if (st.isSymbolicLink() || !st.isFile() || !st.size || st.size > 128 * 1024) return empty;
    body = readFileSync(abs, 'utf8');
  } catch {
    return empty;
  }
  const ext = extname(abs).toLowerCase();
  if (SH_EXTS.has(ext)) {
    const lines = stripComments(body, ext)
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !/^@?echo\s+(?:off|on)$/i.test(l) && !/^rem\b/i.test(l));
    return { commands: lines, scriptPath: abs, hasExecPrimitive: lines.length > 0 };
  }
  return EXEC_PRIM_RE.test(body)
    ? { commands: extractStrCmds(body), scriptPath: abs, hasExecPrimitive: true }
    : { commands: [], scriptPath: abs, hasExecPrimitive: false };
}

const RANK = { none: 0, candidate_build: 1, preprod_deploy: 2, formal_release: 3 };

export function classifyBuildOrReleaseCommand(cmdStr, profile = null, workspaceDir = '', _depth = 0) {
  const raw = String(cmdStr || '').trim();
  const noneLive = { hit: false, kind: null, platforms: [] };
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
      liveInstall: noneLive,
      testInstall: noneLive,
      gitPushOrRelease: { blocked: false },
    };
  }
  const lowList = (v) => toList(v).map((c) => c.toLowerCase());
  const relCfg = lowList(profile?.commands?.release);
  const preCfg = [...lowList(profile?.commands?.preprodDeploy), ...lowList(profile?.commands?.stagingDeploy)];
  const candCfg = lowList(profile?.commands?.candidateBuild);

  let best = { kind: 'none', strictNoOverride: false, platforms: [] };
  const allPlats = new Set();
  let unscoped = false;
  let unsafe = /\$\(|`/.test(raw) || /[<>]/.test(stripQuotedText(raw));
  let execCount = 0;
  let indGit = { blocked: false };
  let indDesk = false;
  let indLive = noneLive;
  const promote = (k, sno) => {
    if (
      (RANK[k] || 0) > (RANK[best.kind] || 0) ||
      (k === 'formal_release' && best.kind === 'formal_release' && sno && !best.strictNoOverride)
    ) {
      best = { kind: k, strictNoOverride: sno, platforms: [...allPlats] };
    }
  };

  for (const seg of unwrapSubshellCommands(raw)) {
    if (/\$\(|`/.test(seg) || /[<>]/.test(stripQuotedText(seg))) unsafe = true;
    const h = extractSegmentHead(seg);
    const passive =
      !/\$\(|`|[<>]/.test(seg) &&
      (!h.firstWord ||
        SHELL_PASSIVE_CONTEXT_FIRST_WORDS.has(h.firstWord) ||
        (h.firstWord === 'set' && !/[|&;<>]/.test(seg)) ||
        (/^[A-Za-z_]\w*=\S*$/.test(h.rawHead) && !h.argsRest.trim()) ||
        (/^\$env:[A-Za-z_]\w*$/i.test(h.rawHead) && /^\s*=/.test(h.argsRest)));
    if (passive) continue;
    execCount++;
    if (isReadOnlyQueryCommand(seg)) continue;
    if (h.firstWord === 'git') {
      const gi = parseGitInvocation(h.argsRest);
      if (!gi.expandedShell && (!gi.subcommand || NON_BUILD_GIT_SUBCMDS.has(gi.subcommand))) continue;
    }
    const indCmds = [...extractIndirectExecCommandsFromSegment(seg, workspaceDir, profile).commands];
    const { tw: segTw, tt: segTt } = unwrapCommandWrappers(h.firstWord, h.rawHead, tokenizeShellWords(h.argsRest));
    if (/^(?:npm|pnpm|yarn)$/.test(segTw) && workspaceDir) {
      const sn = npmScriptName(segTw, quoteCommandArgs(segTt));
      const under = sn ? pkgScriptsOf(workspaceDir)[sn] : '';
      const isRegRobot =
        sn && collectRobotConfigEntries(profile).some((e) => new RegExp(`\\b${escapeRegExp(sn)}\\b`, 'i').test(e.cmd));
      if (typeof under === 'string' && under.trim() && !isRegRobot && sn !== 'test' && sn !== 't')
        indCmds.push(under.trim());
    }
    for (const sub of indCmds) {
      const sc = classifyBuildOrReleaseCommand(sub, profile, workspaceDir, _depth + 1);
      if (sc.gitPushOrRelease?.blocked) indGit = sc.gitPushOrRelease;
      if (sc.isDesktopDelivery) indDesk = true;
      if (sc.liveInstall?.hit) indLive = sc.liveInstall;
      if (sc.testInstall?.hit && !indLive.hit) indLive = mkLiveAdb('ADB_TOCTOU');
      sc.platforms.forEach((p) => allPlats.add(p));
      if (RANK[sc.kind]) promote(sc.kind, sc.strictNoOverride);
    }
    if (h.firstWord === 'node' && /(?:^|\s)(?:--test|-e|--eval|-p|--print)(?:\s|$)/.test(stripQuotedText(h.argsRest)))
      continue;

    const ins = inspectTextOf(h);
    const insLow = ins.toLowerCase();
    const tok = /^(?:npm|pnpm|yarn)$/.test(h.firstWord)
      ? npmScriptName(h.firstWord, h.argsRest) || ''
      : INTERP.has(h.firstWord)
        ? scriptPathOfSeg(seg) ||
          tokenizeShellWords(h.argsRest).find(
            (t) => t && !t.startsWith('-') && !(h.firstWord === 'cmd' && t.startsWith('/')),
          ) ||
          ''
        : h.rawHead || '';
    const segPlats = [...new Set([...detectPlatformFromText(ins), ...detectPlatformFromText(seg)])];
    const prodLock = PROD_LOCK_RE.test(ins) || PROD_LOCK_RE.test(seg);
    const multi = MULTI_RE.test(ins) || MULTI_RE.test(seg);
    const isDoc = Boolean(tok) && DOC_TOK_RE.test(tok) && !prodLock && !REL_CLI_RE.test(ins);
    const mCand = candCfg.some((c) => insLow.includes(c));
    const isPreT = Boolean(tok) && (PRE_SCRIPT_RE.test(tok) || (DEPLOY_RE.test(tok) && PRE_FLAG_RE.test(ins)));

    let k = 'none';
    let sno = false;
    if (!isDoc && (relCfg.some((c) => insLow.includes(c)) || NEVER_PRE_RE.test(ins)))
      [k, sno] = ['formal_release', true];
    else if ((preCfg.some((c) => insLow.includes(c)) || (!isDoc && isPreT)) && !prodLock && !multi && !unsafe)
      k = 'preprod_deploy';
    else if (!isDoc && HARD_REL_RE.test(ins)) [k, sno] = ['formal_release', true];
    else if (!isDoc && GRAY_BLD_RE.test(ins))
      k =
        mCand || (CAND_FLAG_RE.test(ins) && !/--(?:release|prod|publish)\b/i.test(ins))
          ? 'candidate_build'
          : 'formal_release';
    else if (mCand || CAND_BLD_RE.test(ins)) k = 'candidate_build';

    if (k !== 'none') {
      segPlats.forEach((p) => allPlats.add(p));
      if (k === 'formal_release' && (!segPlats.length || multi)) unscoped = true;
      promote(k, sno);
    }
  }

  const desktopDeliv = isDesktopDeliveryCommand(raw) || indDesk;
  const dLive = isLiveInstallOrDeployCommand(raw, workspaceDir, { profile });
  const liveInstall = dLive.hit ? dLive : indLive;
  const testInstall = !liveInstall.hit && dLive.testInstall?.hit ? dLive.testInstall : noneLive;
  const dGit = isCircuitBreakerBlockedGitOrGh(raw);
  const gitPushOrRelease = dGit.blocked ? dGit : indGit;
  if (testInstall.hit && !desktopDeliv && !liveInstall.hit && !gitPushOrRelease.blocked && !unsafe) {
    (testInstall.platforms || ['android']).forEach((p) => allPlats.add(p));
    promote('preprod_deploy', false);
  }
  if (best.kind === 'preprod_deploy' && (desktopDeliv || liveInstall.hit || gitPushOrRelease.blocked)) {
    best = { kind: 'formal_release', strictNoOverride: true, platforms: [...allPlats] };
    unscoped = true;
  }

  let kind = best.kind;
  if (kind === 'none') {
    if (desktopDeliv) {
      kind = 'desktop_delivery';
      detectPlatformFromText(raw).forEach((p) => allPlats.add(p));
      if (!allPlats.size) allPlats.add('desktop');
    } else if (liveInstall.hit) {
      kind = 'live_install';
      (liveInstall.platforms || []).forEach((p) => allPlats.add(p));
    } else if (gitPushOrRelease.blocked) kind = 'git_push';
  }
  if (kind === 'preprod_deploy' && !['desktop', 'android', 'web'].some((p) => allPlats.has(p))) {
    if (
      (workspaceDir ? detectProjectRealPlatforms(workspaceDir, profile) : []).includes('server') ||
      PRE_SRV_RE.test(raw)
    )
      allPlats.add('server');
  }
  const platforms = [...allPlats];
  const scopedSinglePlatform =
    best.kind === 'formal_release' && !unscoped && !unsafe && platforms.length === 1 && execCount === 1
      ? platforms[0]
      : null;
  const deployTier = /^(?:formal_release|desktop_delivery|live_install|git_push)$/.test(kind)
    ? 'prod_release'
    : kind === 'preprod_deploy' || kind === 'candidate_build'
      ? kind
      : 'none';
  return {
    kind,
    deployTier,
    isPreprodDeploy: kind === 'preprod_deploy',
    strictNoOverride: best.strictNoOverride,
    platforms,
    scopedSinglePlatform,
    hasUnscopedReleaseSegment: unscoped,
    executableSegmentCount: execCount,
    isDesktopDelivery: desktopDeliv,
    liveInstall,
    testInstall,
    gitPushOrRelease,
  };
}

function scriptPathOfSeg(seg) {
  const h = extractSegmentHead(seg);
  if (!h.firstWord) return null;
  const { tw, rth, tt } = unwrapCommandWrappers(h.firstWord, h.rawHead, tokenizeShellWords(h.argsRest));
  if (SCR_EXT_RE.test(rth)) return rth;
  if (!ROBOT_INTERP.has(tw)) return null;
  for (let i = 0; i < tt.length; i++) {
    const t = tt[i];
    if (/^(?:-File|-f)$/i.test(t) && tt[i + 1]) return tt[i + 1];
    if (t.startsWith('-')) {
      if (
        NODE_VALUED_FLAGS.has(t) ||
        PY_VF.has(t) ||
        /^(?:-ExecutionPolicy|-ep|-WindowStyle|--project|--config|--out|--report|--output|-o)$/i.test(t)
      )
        i++;
      continue;
    }
    return SCR_EXT_RE.test(t) ? t : null;
  }
  return null;
}

export function validateRobotSuiteEntry(projectDir, entryCmd, platOrScripts = null, profile = null, _depth = 0) {
  const root = projectDir ? resolve(projectDir) : '';
  const entry = String(entryCmd || '').trim();
  const expPlat = typeof platOrScripts === 'string' ? platOrScripts.trim().toLowerCase() : null;
  const fail = (code, reason, extra = {}) => ({ ok: false, entry, code, reason, ...extra });

  if (!entry || _depth > 4) return fail('INVALID_ROBOT_ENTRY', !entry ? '条目为空' : '嵌套过深');
  const cls = classifyVerifyCommand(entry, [], root, profile);
  if (!cls.ok) return fail(cls.code, cls.reason, { subcode: cls.subcode || null });
  const scripts = isPlainObject(platOrScripts) ? platOrScripts : pkgScriptsOf(root);
  const segs = unwrapSubshellCommands(entry);
  if (!segs.length) return fail('INVALID_ROBOT_ENTRY', '无有效命令');

  let okAny = false;
  let lastPath = null;
  let lastCmd = null;

  for (const seg of segs) {
    const h = extractSegmentHead(seg);
    if (!h.firstWord) continue;
    const rawToks = tokenizeShellWords(h.argsRest);

    if (/^(?:npm|pnpm|yarn)$/.test(h.firstWord)) {
      const sn = npmScriptName(h.firstWord, h.argsRest);
      if (sn !== null) {
        if (!sn || typeof scripts[sn] !== 'string' || !scripts[sn].trim())
          return fail('SCRIPT_NOT_FOUND', `缺脚本 "${sn || entry}"`);
        const sub = validateRobotSuiteEntry(root, scripts[sn], scripts, profile, _depth + 1);
        if (!sub.ok) return { ...sub, entry, resolvedCmd: scripts[sn] };
        okAny = true;
        lastPath = sub.scriptPath || null;
        lastCmd = scripts[sn];
        continue;
      }
    }

    const { tw, tt } = unwrapCommandWrappers(h.firstWord, h.rawHead, rawToks);
    if (isDirectE2e(tw, tt, seg)) {
      const mf = scriptPathOfSeg(seg);
      if (mf && root) {
        const abs = isAbsolute(mf) ? resolve(mf) : resolve(root, mf);
        if (existsSync(abs) && !lstatSync(abs).isSymbolicLink() && statSync(abs).isFile()) lastPath = abs;
      }
      okAny = true;
      continue;
    }

    const sRel = scriptPathOfSeg(seg);
    if (!sRel) return fail('INVALID_ROBOT_ENTRY', `非法命令段: ${seg}`);
    if (ROBOT_EXCLUDED_FILE_RE.test(basename(sRel)))
      return fail('UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY', `禁单测充机器人: ${basename(sRel)}`);
    if (!root) return fail('SCRIPT_NOT_FOUND', '缺根目录');
    if (
      isExcludedOrPrivatePath(
        root,
        sRel,
        Array.isArray(profile?.excludedSensitivePaths) ? profile.excludedSensitivePaths : [],
      )
    )
      return fail('FORBIDDEN_ROBOT_PATH', `私密路径: ${sRel}`);
    const abs = isAbsolute(sRel) ? resolve(sRel) : resolve(root, sRel);
    const rel = relative(root, abs);
    if (rel.startsWith('..') || isAbsolute(rel)) return fail('FORBIDDEN_ROBOT_PATH', `越界脚本: ${sRel}`);

    let lst;
    try {
      lst = lstatSync(abs);
    } catch {
      return fail('SCRIPT_NOT_FOUND', `不存在: ${sRel}`);
    }
    if (lst.isSymbolicLink() || !lst.isFile()) return fail('SCRIPT_NOT_FOUND', `非文件: ${sRel}`);
    const ext = extname(abs).toLowerCase();
    const body = stripComments(readFileSync(abs, 'utf8'), ext);
    if (!body) return fail('EMPTY_ROBOT_SCRIPT', `空壳脚本: ${sRel}`);
    if (SH_EXTS.has(ext)) {
      const lines = body
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l && !SH_BOIL_RE.test(l));
      if (!lines.length) return fail('EMPTY_ROBOT_SCRIPT', `空壳: ${basename(abs)}`);
      let valid = 0;
      let bad = null;
      for (const l of lines) {
        const r = classifyVerifyCommand(l, [], root, profile);
        if (!r.ok) {
          if (r.code === 'CLI_SKIP_FILTER_REJECTED') return fail(r.code, r.reason);
          if (r.code === 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY' && !bad) bad = r;
        } else valid++;
      }
      if (bad && !valid) return fail('UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY', `套壳单测 (${bad.reason})`);
    }
    okAny = true;
    lastPath = abs;
  }

  return okAny
    ? {
        ok: true,
        entry,
        ...(expPlat ? { platform: expPlat } : {}),
        ...(lastCmd ? { resolvedCmd: lastCmd } : {}),
        scriptPath: lastPath,
      }
    : fail('INVALID_ROBOT_ENTRY', `无有效入口: ${entry}`);
}

export function discoverFullAcceptSuitesByPlatform(projectDir, profile = null) {
  const res = mkSuite();
  if (!projectDir || !existsSync(projectDir)) return res;
  const root = resolve(projectDir);
  const rp = isPlainObject(profile) ? profile : loadProjectProfile(root);
  const reg = (entry, expPlat = null) => {
    const s = String(entry || '').trim();
    if (!s) return;
    pushU(res.all, s);
    if (expPlat && res.byPlatform[expPlat]) return pushU(res.byPlatform[expPlat], s);
    const inf = classifySuiteTargetPlatforms(s);
    pushU(inf.length === 1 && res.byPlatform[inf[0]] ? res.byPlatform[inf[0]] : res.general, s);
  };
  for (const e of iterProfileEntries(rp, { allAsNull: true, includeAllKeys: true })) if (e.cmd) reg(e.cmd, e.platform);
  for (const [name, val] of Object.entries(pkgScriptsOf(root))) {
    if (FA_NAME_RE.test(name) || /e2e-robot|accept-robot|full-accept/i.test(String(val || ''))) {
      const inf = classifySuiteTargetPlatforms(`${name} ${val}`);
      reg(`npm run ${name}`, inf.length === 1 ? inf[0] : null);
    }
  }
  const ex = Array.isArray(rp?.excludedSensitivePaths) ? rp.excludedSensitivePaths : [];
  const files = [];
  for (const dir of ROBOT_SCAN_SAFE_DIRS) scanRobotScriptsInDir(root, dir, ex, files, 0);
  files.forEach((f) => reg(f));
  return res;
}

export const discoverFullAcceptSuites = (projectDir, profile = null) =>
  discoverFullAcceptSuitesByPlatform(projectDir, profile).all;

export function getFullAcceptCheckTargets(suiteInfo, reqPlats, realPlats = []) {
  const tgts = [];
  if (Array.isArray(reqPlats) && reqPlats.length) {
    let uncov = false;
    for (const p of reqPlats) {
      if (suiteInfo.byPlatform[p]?.length)
        tgts.push({ key: `full-accept-${p}`, suites: suiteInfo.byPlatform[p], platform: p });
      else uncov = true;
    }
    if ((uncov || !tgts.length) && suiteInfo.general.length)
      tgts.push({ key: 'full-accept', suites: suiteInfo.general, platform: null });
    return tgts;
  }
  if (suiteInfo.general.length) return [{ key: 'full-accept', suites: suiteInfo.general, platform: null }];
  for (const [p, s] of Object.entries(suiteInfo.byPlatform || {})) {
    if (s.length && (!realPlats.length || realPlats.includes(p)))
      tgts.push({ key: `full-accept-${p}`, suites: s, platform: p });
  }
  return tgts;
}

export function resolveProjectRobotReadiness(projectDir, profile = null, requiredPlats = [], realPlatforms = null) {
  const mk = (status, extra = {}) => ({
    status,
    missingPlatforms: [],
    invalidEntries: [],
    validEntries: [],
    suiteInfo: mkSuite(),
    targets: [],
    ...extra,
  });
  if (!projectDir || !isCodeProj(projectDir)) return mk('NOT_REQUIRED', { reason: 'NOT_CODE_PROJECT' });
  const root = resolve(projectDir);
  const rp = isPlainObject(profile) ? profile : loadProjectProfile(root);
  const realP = Array.isArray(realPlatforms) ? realPlatforms : detectProjectRealPlatforms(root, rp);
  const [raw, pkgScripts, valid, invalidEntries, cache] = [
    discoverFullAcceptSuitesByPlatform(root, rp),
    pkgScriptsOf(root),
    mkSuite(),
    [],
    new Map(),
  ];
  const okEntry = (entry) => {
    if (cache.has(entry)) return cache.get(entry).ok;
    const r = validateRobotSuiteEntry(root, entry, pkgScripts, rp);
    cache.set(entry, r);
    if (!r.ok) invalidEntries.push({ entry, code: r.code, reason: r.reason });
    return r.ok;
  };
  for (const g of raw.general) if (okEntry(g)) (pushU(valid.general, g), pushU(valid.all, g));
  for (const p of PLAT_KEYS)
    for (const it of raw.byPlatform[p] || []) if (okEntry(it)) (pushU(valid.byPlatform[p], it), pushU(valid.all, it));
  const reqP = (Array.isArray(requiredPlats) ? requiredPlats : []).filter((p) => PLAT_KEYS.includes(p));
  const effP = reqP.length ? reqP : realP;
  const targets = getFullAcceptCheckTargets(valid, reqP, realP);
  if (!valid.all.length) {
    const missing = effP.length ? [...effP] : ['all'];
    const inv = invalidEntries.length ? `;无效(${invalidEntries.map((x) => `${x.entry}:${x.code}`).join(',')})` : '';
    return mk('MISSING_ROBOT', {
      code: 'MISSING_FULL_ACCEPT_ROBOT',
      missingPlatforms: missing,
      invalidEntries,
      suiteInfo: valid,
      reason: `缺全功能机器人(${missing.join(',')}${inv})`,
    });
  }
  if (effP.length && !valid.general.length) {
    const missing = effP.filter((p) => !(valid.byPlatform[p] || []).length);
    if (missing.length)
      return mk('MISSING_ROBOT', {
        code: 'MISSING_FULL_ACCEPT_ROBOT',
        missingPlatforms: missing,
        invalidEntries,
        validEntries: [...valid.all],
        suiteInfo: valid,
        targets,
        reason: `缺全功能机器人:${missing.join(',')}`,
      });
  }
  return mk('READY', { invalidEntries, validEntries: [...valid.all], suiteInfo: valid, targets });
}

export function normalizeCommandPathsForProject(cmdStr, projectDir = '') {
  const raw = String(cmdStr || '').trim();
  if (!raw || !projectDir) return raw;
  const rAbs = px(resolve(projectDir)).replace(/\/+$/, '');
  const rReal = px(realpathSafe(resolve(projectDir))).replace(/\/+$/, '');
  const isWin = process.platform === 'win32';
  const cmp = (s) => (isWin ? s.toLowerCase() : s);
  const toRel = (tok) => {
    const cl = String(tok || '')
      .trim()
      .replace(/^["']|["']$/g, '');
    if (!cl || (!isAbsolute(cl) && !/^[A-Za-z]:[\\/]/.test(cl))) return null;
    const abs = resolve(cl);
    const aP = px(abs);
    const inA = cmp(aP).startsWith(`${cmp(rAbs)}/`);
    const rP = existsSync(abs) ? px(realpathSafe(abs)) : aP;
    const inR = cmp(rP).startsWith(`${cmp(rReal)}/`);
    if ((!inA && !inR) || (existsSync(abs) && !inR)) return null;
    const rel = normRelPosix(inR ? rP.slice(rReal.length + 1) : aP.slice(rAbs.length + 1));
    return !rel || rel.startsWith('..') || isAbsolute(rel) ? null : rel;
  };
  let chg = false;
  const mapped = tokenizeShellWords(raw).map((t) => {
    const r = toRel(t);
    if (r) chg = true;
    return r || t;
  });
  if (chg) return quoteCommandArgs(mapped);
  const pRaw = px(raw);
  for (const rk of [...new Set([rAbs, rReal])].filter(Boolean)) {
    let hit = false;
    const rep = pRaw.replace(
      new RegExp(`(^|[\\s"'=])${escapeRegExp(rk)}/([^"'\\r\\n]+)`, isWin ? 'gi' : 'g'),
      (m, pre, rest) => {
        const fi = rest.search(/\s+--?[A-Za-z]/);
        const rel = (fi === -1 ? rest : rest.slice(0, fi)).trim()
          ? toRel(resolve(rk, (fi === -1 ? rest : rest.slice(0, fi)).trim()))
          : null;
        if (!rel) return m;
        hit = true;
        return `${pre}${rel}${fi === -1 ? '' : rest.slice(fi)}`;
      },
    );
    if (hit) return rep;
  }
  return raw;
}

function expandForMatch(cmd, pkgScripts, depth = 0, projectDir = '') {
  const raw = String(cmd || '').trim();
  if (!raw) return [];
  const out = [raw];
  if (projectDir) {
    const n = normalizeCommandPathsForProject(raw, projectDir);
    if (n && n !== raw) out.push(n);
  }
  if (depth >= 3 || !isPlainObject(pkgScripts)) return out;
  const h = extractSegmentHead(raw);
  if (/^(?:npm|pnpm|yarn)$/.test(h.firstWord)) {
    const sn = npmScriptName(h.firstWord, h.argsRest);
    if (sn && typeof pkgScripts[sn] === 'string' && pkgScripts[sn].trim())
      out.push(...expandForMatch(pkgScripts[sn], pkgScripts, depth + 1, projectDir));
  }
  return out;
}

export function commandMatchesSuiteList(cmdStr, suites, pkgScripts = null, projectDir = '') {
  const cmds = expandForMatch(cmdStr, pkgScripts, 0, projectDir)
    .map((c) => px(c).toLowerCase())
    .filter(Boolean);
  if (!cmds.length) return false;
  const has = (tok) => {
    const re = new RegExp(`(?:^|[\\s"'=])${escapeRegExp(tok)}(?:$|[\\s"'])`, 'i');
    return cmds.some((c) => re.test(c));
  };
  for (const s of suites || []) {
    for (const sv of expandForMatch(s, pkgScripts, 0, projectDir)) {
      const t = px(sv).toLowerCase();
      if (t && (has(t) || (t.startsWith('npm run ') && t.slice(8).trim() && has(t.slice(8).trim())))) return true;
    }
  }
  return false;
}

export const commandMatchesFullAcceptSuite = (cmdStr, fullSuites, pkgScripts = null, projectDir = '') =>
  Boolean(
    cmdStr &&
    !AD_HOC_LOCAL_PROBE_RE.test(cmdStr) &&
    !WEAK_RE.test(cmdStr) &&
    (FA_MARK_RE.test(cmdStr) || commandMatchesSuiteList(cmdStr, fullSuites, pkgScripts, projectDir)),
  );

const REAL_ROBOT_SIGNAL_RE =
  /\b(?:spawn(?:Sync)?|exec(?:File)?(?:Sync)?|fork|fetch|http|https|net\.|assert|expect|playwright|puppeteer|chromium|cdp|adb|uiautomator|readFile|writeFile|readdir|statSync|existsSync|webdriver|tauri|electron|Invoke-RestMethod|Start-Process|pytest|flutter)\b/i;

export function inspectProjectFullAcceptRobot(projectDir, profile = null) {
  const root = resolve(projectDir);
  const rp = isPlainObject(profile) ? profile : loadProjectProfile(root);
  const rawEntries = [];
  const seen = new Set();
  for (const e of iterProfileEntries(rp, { allAsNull: false, includeAllKeys: true })) {
    const inf = classifySuiteTargetPlatforms(e.cmd);
    const plat = e.platform || (inf.length === 1 ? inf[0] : 'all');
    const key = `${plat}::${e.cmd}`;
    if (!seen.has(key)) {
      seen.add(key);
      rawEntries.push({ command: e.cmd, platform: plat, source: e.source });
    }
  }
  const pkgScripts = pkgScriptsOf(root);
  const [validEntries, invalidEntries] = [[], []];
  const byPlatform = { all: [], desktop: [], android: [], web: [], server: [] };
  for (const entry of rawEntries) {
    const skip = detectCliSkipFilter(entry.command);
    let reason = null;
    let extra = {};
    if (skip) reason = `CONTAINS_CLI_SKIP_FILTER:${skip.matched}`;
    else if (classifyAcceptanceCommand(entry.command) === 'STATIC_OR_UNIT') reason = 'STATIC_OR_UNIT_COMMAND_NOT_ROBOT';
    else {
      const v = validateRobotSuiteEntry(root, entry.command, pkgScripts, rp);
      if (v.ok) {
        if (v.scriptPath) {
          extra.scriptPath = normRelPosix(relative(root, v.scriptPath));
          if (existsSync(v.scriptPath)) {
            const body = readFileSync(v.scriptPath, 'utf8')
              .replace(/\/\*[\s\S]*?\*\//g, '')
              .replace(/(^|[^:])\/\/.*$/gm, '$1')
              .replace(/^\s*#.*$/gm, '')
              .trim();
            if (body.length < 40 || !REAL_ROBOT_SIGNAL_RE.test(body))
              reason = `EMPTY_OR_STUB_ROBOT_SCRIPT:${extra.scriptPath}`;
          }
        }
        if (v.resolvedCmd) extra.expandedCommand = v.resolvedCmd;
      } else reason = v.code || v.reason || 'INVALID_ROBOT_ENTRY';
    }
    if (!reason) {
      const item = { ...entry, ...extra };
      validEntries.push(item);
      (byPlatform[entry.platform] || byPlatform.all).push(item);
    } else invalidEntries.push({ ...entry, ...extra, reason });
  }
  return {
    configured: rawEntries.length > 0,
    totalConfigured: rawEntries.length,
    validEntries,
    invalidEntries,
    byPlatform,
  };
}

export { BUILT_IN_PRIVATE_DIR_NAMES } from './fs-safety.mjs';
