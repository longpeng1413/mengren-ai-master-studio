import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, extname, isAbsolute, join, relative, resolve } from 'node:path';
import {
  BUILT_IN_PRIVATE_DIR_NAMES,
  escapeRegExp,
  isPlainObject,
  isSensitivePath,
  loadProjectProfile,
  normRelPosix,
  normalizePathKey,
  realpathSafe,
  safeReadJson,
} from './fs-safety.mjs';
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
const toSet = (s) => new Set(s.split(' '));
const px = (p) => String(p || '').replace(/\\/g, '/');
const toList = (v) =>
  typeof v === 'string'
    ? v.trim()
      ? [v.trim()]
      : []
    : Array.isArray(v)
      ? v.map((x) => String(x || '').trim()).filter(Boolean)
      : [];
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
const SRV_RE =
  /(?:^|[^a-z0-9])(?:server|backend|systemd|deploy[_-]api|api[_-](?:deploy|server|test|service))(?=$|[^a-z0-9])/i;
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
  'gradle(?:w)?\\b[^\\r\\n]*\\b(?:assemble|bundle)Release\\b',
  'flutter\\s+build\\s+(?:apk|appbundle|windows|macos|linux)\\b[^\\r\\n]*--release\\b',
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
const DOC_EXT_RE = /\.(?:md|html?|pdf|png|jpe?g|webp|svg|txt|csv|tsv|json|log)\b/i;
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
const WEAK_WORDS = toSet(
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
const CODE_MARKERS =
  '.git,package.json,Cargo.toml,pyproject.toml,go.mod,pubspec.yaml,.agents/studio-project.json'.split(',');
const isCodeProj = (d) => Boolean(d && existsSync(d) && CODE_MARKERS.some((m) => existsSync(join(d, m))));
const pkgScriptsOf = (root) => {
  const p = root ? safeReadJson(join(root, 'package.json'), null) : null;
  return isPlainObject(p?.scripts) ? p.scripts : {};
};
const mkSuite = () => ({ all: [], general: [], byPlatform: { desktop: [], android: [], web: [], server: [] } });

export function detectPlatformFromText(text) {
  const s = String(text || '');
  const p = [];
  if (/(?:android|apk|aab|adb\b|gradle|mobile|autotest|手机)/i.test(s)) p.push('android');
  if (/(?:tauri\s+build|cargo\s+(?:build|b|rustc)|\.exe\b|ui-probe|webview2|desktop|windows|src-tauri|桌面)/i.test(s))
    p.push('desktop');
  if (/(?:(?:^|[^a-z0-9])web(?=$|[^a-z0-9])|playwright|cypress|browser|localhost:\d+)/i.test(s)) p.push('web');
  if (SRV_RE.test(s)) p.push('server');
  return p;
}

export function classifySuiteTargetPlatforms(entryText) {
  const s = String(entryText || '').toLowerCase();
  const m = [];
  if (/(?:android|mobile|apk|adb)/.test(s)) m.push('android');
  if (/(?:desktop|windows|tauri|electron|win32)/.test(s)) m.push('desktop');
  if (/(?:(?:^|[^a-z0-9])web(?=$|[^a-z0-9])|browser)/.test(s)) m.push('web');
  if (SRV_RE.test(s)) m.push('server');
  return m;
}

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

function unwrapRunner(firstWord, rawHead, tokens) {
  let tw = firstWord;
  let rth = rawHead;
  let tt = [...tokens];
  const adv = (i) => {
    if (i >= tt.length) return false;
    rth = tt[i];
    tw = basename(px(rth))
      .toLowerCase()
      .replace(/\.(?:exe|cmd|bat)$/i, '');
    tt = tt.slice(i + 1);
    return true;
  };
  for (let d = 0; d < 6; d++) {
    if (/^(?:env|command|sudo|time|npx|pnpx|bunx)$/.test(tw)) {
      const isEnv = /^(?:env|command|sudo|time)$/.test(tw);
      const vr = isEnv ? /^(?:-u|--unset|-C|--chdir|-S)$/ : /^(?:-p|--package|-c|--call|--prefix|--workspace|-w)$/;
      let i = 0;
      for (; i < tt.length; i++) {
        if (tt[i] === '--') {
          i++;
          break;
        }
        if (tt[i].startsWith('-')) {
          if (vr.test(tt[i])) i++;
        } else if (!(isEnv && /^[A-Za-z_]\w*=/.test(tt[i]))) break;
      }
      if (adv(i)) continue;
      break;
    }
    if (/^(?:npm|pnpm|yarn)$/.test(tw)) {
      let i = 0;
      for (; i < tt.length && tt[i].startsWith('-'); i++)
        if (/^(?:--prefix|--cwd|-C|--workspace|-w|--filter|--dir)$/.test(tt[i])) i++;
      const sub = (tt[i] || '').toLowerCase();
      if (sub === 'exec' || sub === 'dlx' || (tw === 'pnpm' && sub === 'x')) {
        let n = i + 1;
        while (n < tt.length && tt[n] === '--') n++;
        if (adv(n)) continue;
      }
    }
    break;
  }
  return { tw, rth, tt };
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

    const { tw, tt } = unwrapRunner(h.firstWord, h.rawHead, rawToks);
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
  return exts.length > 0 && exts.every((e) => DOC_EXT_RE.test(e));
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
  if (!res) return false;
  const k = normalizePathKey(res);
  const sep = process.platform === 'win32' ? '\\' : '/';
  const under = (b) => {
    const bk = normalizePathKey(b);
    return k === bk || k.startsWith(`${bk}${sep}`);
  };
  return !under(tmpdir()) && !(wsDir && under(wsDir));
}

export function isLiveInstallOrDeployCommand(cmd, workspaceDir = '', _depth = 0) {
  const raw = String(cmd || '').trim();
  if (!raw || _depth > 3) return { hit: false, kind: null, platforms: [] };
  const segs = unwrapSubshellCommands(raw);
  const vars = collectShellAssignments(segs);

  for (const seg of segs) {
    const h = extractSegmentHead(seg);
    if (skipCopySeg(seg, h)) continue;
    const expRest = resolveShellVars(h.rest, vars);
    const ins = inspectTextOf(h);
    const expHead = resolveShellVars(h.rawHead, vars);

    if (
      h.firstWord === 'adb' &&
      /\badb(?:\.exe)?(?:\s+(?:-[A-Za-z]\s+\S+|-[A-Za-z]))*\s+install(?:-(?:multiple|multi-package))?\b/i.test(ins)
    ) {
      return { hit: true, kind: 'adb_install', platforms: ['android'], detail: 'adb install' };
    }
    if (h.firstWord === 'msiexec' && /(?:^|\s)\/[ip]\b/i.test(ins))
      return { hit: true, kind: 'installer_exec', platforms: ['desktop'], detail: 'msiexec' };
    if (INST_EXE_RE.test(expHead))
      return { hit: true, kind: 'installer_exec', platforms: ['desktop'], detail: basename(expHead) };
    if (h.firstWord === 'start') {
      const toks = tokenizeShellWords(h.argsRest);
      const fp = toks.find((t) => t && !t.startsWith('-'));
      if (fp) {
        const rfp = resolveShellVars(fp, vars);
        if (INST_EXE_RE.test(rfp))
          return { hit: true, kind: 'installer_exec', platforms: ['desktop'], detail: basename(rfp) };
        const nested = isLiveInstallOrDeployCommand(
          toks.map((t) => resolveShellVars(t, vars)).join(' '),
          workspaceDir,
          _depth + 1,
        );
        if (nested.hit) return nested;
      }
    }
    if (!hasCopyVerb(h, false) || (!BIN_ART_RE.test(expRest) && !BLD_DIR_RE.test(expRest)) || isPureDocOnly(expRest))
      continue;
    const dest = copyDestOf(h, vars);
    if (dest && isExternalDest(dest, workspaceDir)) {
      return {
        hit: true,
        kind: 'external_binary_overwrite',
        platforms: /\.(?:apk|aab)\b/i.test(expRest) ? ['android'] : ['desktop'],
        detail: dest,
      };
    }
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
  if (
    /^(?:studio-(?:engine|delivery-gate-hook|session-start-hook|pre-tool-guard|universal-guard)|verify-install|install(?:-universal)?|update|uninstall|audit-projects|bootstrap-batch|sync-docs-manual|rebaseline)\.mjs$/i.test(
      base,
    )
  ) {
    return empty;
  }
  const baseDir = workspaceDir ? resolve(workspaceDir) : process.cwd();
  const abs = isAbsolute(sRel) ? resolve(sRel) : resolve(baseDir, sRel);
  if (
    isExcludedOrPrivatePath(baseDir, abs, profile?.excludedSensitivePaths || []) ||
    collectRobotConfigEntries(profile).some((e) => e.cmd.toLowerCase().includes(base)) ||
    SCRIPTS_ROBOT_FILE_RE.test(base)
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
    for (const sub of extractIndirectExecCommandsFromSegment(seg, workspaceDir, profile).commands) {
      const sc = classifyBuildOrReleaseCommand(sub, profile, workspaceDir, _depth + 1);
      if (sc.gitPushOrRelease?.blocked) indGit = sc.gitPushOrRelease;
      if (sc.isDesktopDelivery) indDesk = true;
      if (sc.liveInstall?.hit) indLive = sc.liveInstall;
      sc.platforms.forEach((p) => allPlats.add(p));
      if (RANK[sc.kind]) promote(sc.kind, sc.strictNoOverride);
    }
    if (h.firstWord === 'node' && /(?:^|\s)(?:--test|-e|--eval|-p|--print)(?:\s|$)/.test(stripQuotedText(h.argsRest)))
      continue;

    const ins = inspectTextOf(h);
    const insLow = ins.toLowerCase();
    let tok = h.rawHead || '';
    if (/^(?:npm|pnpm|yarn)$/.test(h.firstWord)) tok = npmScriptName(h.firstWord, h.argsRest) || '';
    else if (INTERP.has(h.firstWord)) {
      const ts = tokenizeShellWords(h.argsRest);
      tok = '';
      for (let i = 0; i < ts.length; i++) {
        if (!ts[i]) continue;
        if (ts[i] === '--' || /^(?:-f|--file|-file|-script)$/i.test(ts[i])) {
          tok = ts[i + 1] || '';
          break;
        }
        if (/^(?:-executionpolicy|-ep|-m|-c|-command|-e|--eval|-p|--print|-o)$/i.test(ts[i])) i++;
        else if (!ts[i].startsWith('-') && !(h.firstWord === 'cmd' && ts[i].startsWith('/'))) {
          tok = ts[i];
          break;
        }
      }
    }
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
  const dLive = isLiveInstallOrDeployCommand(raw, workspaceDir);
  const liveInstall = dLive.hit ? dLive : indLive;
  const dGit = isCircuitBreakerBlockedGitOrGh(raw);
  const gitPushOrRelease = dGit.blocked ? dGit : indGit;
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
    gitPushOrRelease,
  };
}

function scriptPathOfSeg(seg) {
  const h = extractSegmentHead(seg);
  if (!h.firstWord) return null;
  const { tw, rth, tt } = unwrapRunner(h.firstWord, h.rawHead, tokenizeShellWords(h.argsRest));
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

    const { tw, tt } = unwrapRunner(h.firstWord, h.rawHead, rawToks);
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
  if (!projectDir || !isCodeProj(projectDir)) {
    return {
      status: 'NOT_REQUIRED',
      missingPlatforms: [],
      invalidEntries: [],
      validEntries: [],
      suiteInfo: mkSuite(),
      targets: [],
      reason: 'NOT_CODE_PROJECT',
    };
  }
  const root = resolve(projectDir);
  const rp = isPlainObject(profile) ? profile : loadProjectProfile(root);
  const realP = Array.isArray(realPlatforms) ? realPlatforms : detectProjectRealPlatforms(root, rp);
  const raw = discoverFullAcceptSuitesByPlatform(root, rp);
  const pkgScripts = pkgScriptsOf(root);
  const valid = mkSuite();
  const invalidEntries = [];
  const cache = new Map();
  const okEntry = (entry) => {
    if (cache.has(entry)) return cache.get(entry).ok;
    const r = validateRobotSuiteEntry(root, entry, pkgScripts, rp);
    cache.set(entry, r);
    if (!r.ok) invalidEntries.push({ entry, code: r.code, reason: r.reason });
    return r.ok;
  };
  for (const g of raw.general)
    if (okEntry(g)) {
      pushU(valid.general, g);
      pushU(valid.all, g);
    }
  for (const p of PLAT_KEYS)
    for (const it of raw.byPlatform[p] || [])
      if (okEntry(it)) {
        pushU(valid.byPlatform[p], it);
        pushU(valid.all, it);
      }

  const reqP = (Array.isArray(requiredPlats) ? requiredPlats : []).filter((p) => PLAT_KEYS.includes(p));
  const effP = reqP.length ? reqP : realP;
  const targets = getFullAcceptCheckTargets(valid, reqP, realP);

  if (!valid.all.length) {
    const missing = effP.length ? [...effP] : ['all'];
    const inv = invalidEntries.length ? `;无效(${invalidEntries.map((x) => `${x.entry}:${x.code}`).join(',')})` : '';
    return {
      status: 'MISSING_ROBOT',
      code: 'MISSING_FULL_ACCEPT_ROBOT',
      missingPlatforms: missing,
      invalidEntries,
      validEntries: [],
      suiteInfo: valid,
      targets: [],
      reason: `缺全功能机器人(${missing.join(',')}${inv})`,
    };
  }
  if (effP.length && !valid.general.length) {
    const missing = effP.filter((p) => !(valid.byPlatform[p] || []).length);
    if (missing.length) {
      return {
        status: 'MISSING_ROBOT',
        code: 'MISSING_FULL_ACCEPT_ROBOT',
        missingPlatforms: missing,
        invalidEntries,
        validEntries: [...valid.all],
        suiteInfo: valid,
        targets,
        reason: `缺全功能机器人:${missing.join(',')}`,
      };
    }
  }
  return {
    status: 'READY',
    missingPlatforms: [],
    invalidEntries,
    validEntries: [...valid.all],
    suiteInfo: valid,
    targets,
  };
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
        if (v.scriptPath) extra.scriptPath = normRelPosix(relative(root, v.scriptPath));
        if (v.resolvedCmd) extra.expandedCommand = v.resolvedCmd;
      } else reason = v.code || v.reason || 'INVALID_ROBOT_ENTRY';
    }
    if (!reason) {
      const item = { ...entry, ...extra };
      validEntries.push(item);
      (byPlatform[entry.platform] || byPlatform.all).push(item);
    } else invalidEntries.push({ ...entry, reason });
  }
  return {
    configured: rawEntries.length > 0,
    totalConfigured: rawEntries.length,
    validEntries,
    invalidEntries,
    byPlatform,
  };
}
