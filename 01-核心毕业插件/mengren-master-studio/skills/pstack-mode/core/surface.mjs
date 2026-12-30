import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { resolveActiveProfiles } from '../profiles/index.mjs';
import {
  DEFAULT_IGNORED_DIRS,
  isPlainObject,
  loadProjectProfile,
  normRelPosix,
  normalizePathForScan,
  safeReadJson,
  sp,
} from './fs-safety.mjs';

const pref = (ps, tail) => ps.map((p) => (p ? `${p}/${tail}` : tail));

const DESKTOP_MARKERS = [
  ...pref(['', 'app', 'apps/desktop'], 'src-tauri'),
  ...pref(['', 'src-tauri'], 'tauri.conf.json'),
  ...pref(['', 'app'], 'pubspec.yaml'),
  'apps/windows',
];

const ANDROID_GUI_MARKERS = [
  ...pref(['', 'app/src/main', 'android/app/src/main'], 'AndroidManifest.xml'),
  ...pref(['', 'app', 'apps'], 'android'),
  'android/app/build.gradle',
  'android/app/build.gradle.kts',
  ...pref(['src-tauri', 'app/src-tauri'], 'tauri.android.conf.json'),
];

const ANDROID_REAL_MARKERS = [
  ...ANDROID_GUI_MARKERS,
  ...pref(['', 'app'], 'build.gradle'),
  ...pref(['', 'app'], 'build.gradle.kts'),
];

const WEB_HTML = pref(['', 'src', 'web', 'frontend', 'apps/web'], 'index.html');

const WEB_CFGS = sp('vite next nuxt svelte')
  .flatMap((n) => sp('js ts mjs cjs').map((e) => `${n}.config.${e}`))
  .concat(['angular.json']);

const SKIP_DIRS = new Set(sp('node_modules target dist build out vendor __pycache__ venv .venv'));

const WEB_PKG_DEPS = new Set(sp('react-dom vue svelte next nuxt @angular/core solid-js'));

const GUI_SIG_KEYS = new Set(
  sp(
    'window windows windowTitle windowHandle hwnd windowVisible windowHidden headless offscreen minimized viewport viewportWidth viewportHeight canvas webview cdp pageUrl fps frameTimeP95Ms renderedFrames gfxinfo framestats pixelDiff uiTreeCaptured windowRendered realAppLaunched screenshots visualEvidence visualChecks apkPath adbSerial adbDevice',
  ),
);

const GUI_SHOT_KEYS = new Set(sp('shot screenshot screenshotPath'));

const GUI_TECH_RE = /\b(?:tauri|electron|flutter|webview|wpf|winforms|winui|maui|qt)\b/i;

const GUI_CARGO_RE = /\b(?:tauri|eframe|egui|iced|slint|dioxus-desktop|gpui)\b/;

const GUI_CSPROJ_RE = /<(?:UseWPF|UseWindowsForms|UseWinUI|UseMaui)>\s*true\s*<\//i;

const GUI_CMAKE_RE = /\b(?:Qt5|Qt6|SDL2|imgui)\b/;

export const SERVER_TOK_RE =
  /(?:^|[^a-z0-9])(?:server|backend|systemd|deploy[_-]api|api[_-](?:deploy|server|test|service))(?=$|[^a-z0-9])/i;

const CLI_BIN_RE =
  /^(?:node(?:js)?|python3?|py|cargo|rustc|git|cmd|powershell|pwsh|sh|bash|zsh|npm|npx|pnpm|yarn|bun|go|java|dotnet|mvn|gradle|gradlew|curl|wget|echo|true|false)$/i;

const SURF_GUI_DRV_RE =
  /\b(?:playwright|puppeteer|cypress|tauri-driver|winappdriver|pywinauto|uiautomation|cua-driver|flutter\s+drive|connected[A-Za-z0-9_]*AndroidTest|adb)\b/i;

export const hasCmd = (v) =>
  (typeof v === 'string' && v.trim().length > 0) ||
  (Array.isArray(v) && v.some((x) => typeof x === 'string' && x.trim().length > 0));

export const isOut = (r) => !r || r.startsWith('..') || isAbsolute(r);

export const toPosix = (p) => p.replace(/\\/g, '/');

const readTxt = (p, max = 512 * 1024) => {
  try {
    const st = existsSync(p) ? statSync(p) : null;
    return st?.isFile() && st.size <= max ? readFileSync(p, 'utf8') : '';
  } catch {
    return '';
  }
};

const isRealDir = (p) => {
  try {
    const l = lstatSync(p);
    return !l.isSymbolicLink() && l.isDirectory();
  } catch {
    return false;
  }
};

const listDirs = (dir, fn) => {
  try {
    return readdirSync(dir, { withFileTypes: true })
      .filter((e) => !DEFAULT_IGNORED_DIRS.has(e.name) && (!fn || fn(e.name)))
      .map((e) => join(dir, e.name))
      .filter(isRealDir);
  } catch {
    return [];
  }
};

const stripToml = (raw) =>
  String(raw || '').replace(/(?:"(?:\\.|[^"\\])*"|'[^'\n]*')|#.*/g, (m) => (m[0] === '#' ? '' : m));

const tomlSec = (clean, name) => {
  const m = new RegExp(`^\\s*\\[${name}\\]\\s*$`, 'm').exec(clean);
  if (!m) return '';
  const rest = clean.slice(m.index + m[0].length);
  const next = /^\s*\[[^\]]+\]/m.exec(rest);
  return next ? rest.slice(0, next.index) : rest;
};

const tomlArr = (body, key) => {
  const m = new RegExp(`(?:^|\\n)\\s*${key}\\s*=\\s*\\[([\\s\\S]*?)\\]`, 'm').exec(body);
  return m
    ? [...m[1].matchAll(/(?:"((?:\\.|[^"\\])*)"|'([^']*)')/g)].map((x) => (x[1] ?? x[2] ?? '').trim()).filter(Boolean)
    : [];
};

const cargoName = (p) => {
  const raw = readTxt(p);
  const m = raw && /(?:^|\n)\s*name\s*=\s*(?:"([^"]+)"|'([^']+)')/.exec(tomlSec(stripToml(raw), 'package'));
  return (m?.[1] || m?.[2] || '').trim();
};

function expandGlobs(base, pat) {
  const norm = normRelPosix(pat);
  if (!norm) return [];
  let cur = [base];
  for (const seg of norm.split('/').filter(Boolean)) {
    const next = [];
    for (const d of cur) {
      if (!existsSync(d)) continue;
      if (seg === '**') {
        for (const st = [d]; st.length;) {
          const x = st.pop();
          next.push(x);
          st.push(...listDirs(x));
        }
      } else if (seg.includes('*')) {
        const re = new RegExp(`^${seg.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*')}$`);
        next.push(...listDirs(d, (n) => re.test(n)));
      } else if (isRealDir(join(d, seg))) next.push(join(d, seg));
    }
    cur = [...new Set(next)];
  }
  return cur.sort();
}

export function discoverCargoWorkspaceMembers(rootDir, manifestRel = 'Cargo.toml') {
  const empty = { isWorkspace: false, workspaceDirRel: '', rootPackageName: '', members: [] };
  if (!rootDir || !existsSync(rootDir)) return empty;
  const root = resolve(rootDir);
  const relNorm = normRelPosix(manifestRel || 'Cargo.toml');
  const mf = !isOut(relNorm) ? resolve(root, relNorm) : '';
  const raw = mf && !isOut(relative(root, mf)) && existsSync(mf) ? readTxt(mf, 1024 * 1024) : '';
  if (!raw) return empty;
  const wsBody = tomlSec(stripToml(raw), 'workspace');
  const wsDir = dirname(mf);
  const workspaceDirRel = toPosix(relative(root, wsDir));
  const rootPackageName = cargoName(mf);
  if (!wsBody) return { isWorkspace: false, workspaceDirRel, rootPackageName, members: [] };

  const ex = new Set(tomlArr(wsBody, 'exclude').flatMap((p) => expandGlobs(wsDir, p).map(normalizePathForScan)));
  const members = [];
  const seen = new Set();
  for (const dir of tomlArr(wsBody, 'members').flatMap((p) => expandGlobs(wsDir, p))) {
    const k = normalizePathForScan(dir);
    if (ex.has(k) || seen.has(k) || [...ex].some((e) => k.startsWith(`${e}/`))) continue;
    const cm = join(dir, 'Cargo.toml');
    const relDir = toPosix(relative(root, dir));
    if (!existsSync(cm) || relDir.startsWith('..') || isAbsolute(relDir)) continue;
    seen.add(k);
    members.push({
      name: cargoName(cm) || basename(dir),
      relDir,
      manifestRel: relDir ? `${relDir}/Cargo.toml` : 'Cargo.toml',
    });
  }
  return { isWorkspace: true, workspaceDirRel, rootPackageName, members };
}

function scanCsprojCmake(root) {
  const cs = [];
  const cm = [];
  const dirs = [root];
  try {
    readdirSync(root, { withFileTypes: true }).forEach(
      (e) => e.isDirectory() && !SKIP_DIRS.has(e.name) && !e.name.startsWith('.') && dirs.push(join(root, e.name)),
    );
  } catch {}
  for (const d of dirs) {
    try {
      for (const e of readdirSync(d, { withFileTypes: true })) {
        if (!e.isFile()) continue;
        const full = join(d, e.name);
        if (/\.csproj$/i.test(e.name) && GUI_CSPROJ_RE.test(readTxt(full)))
          cs.push(`csproj:${toPosix(relative(root, full))}`);
        else if (e.name === 'CMakeLists.txt' && GUI_CMAKE_RE.test(readTxt(full)))
          cm.push(`cmake:${toPosix(relative(root, full))}`);
      }
    } catch {}
  }
  return { cs, cm };
}

const pkgDeps = (pkg, opt = false) =>
  isPlainObject(pkg)
    ? Object.keys({
        ...(isPlainObject(pkg.dependencies) ? pkg.dependencies : {}),
        ...(isPlainObject(pkg.devDependencies) ? pkg.devDependencies : {}),
        ...(opt && isPlainObject(pkg.optionalDependencies) ? pkg.optionalDependencies : {}),
      })
    : [];

export const PROD_PLAT_RULES = [
  [
    'android',
    /(?:^|\/)(?:(?:app|apps)\/)?android(?:\/|$)|^src-tauri\/gen\/android\/|tauri\.android\.conf\.json$|(?:^|\/)AndroidManifest\.xml$|\.gradle(?:\.kts)?$|\.kt$|(?:^|\/)(?:android|gen\/android)\/.*\.java$/i,
  ],
  [
    'desktop',
    /^(?:(?:app|apps\/desktop)\/)?src-tauri\/|^(?:apps\/)?(?:windows|desktop)\/|^electron\/|(?:^|\/)tauri\.conf\.json$/i,
  ],
  [
    'server',
    /^(?:server|backend|api|services)\/|^crates\/[^/]*server[^/]*\/|(?:^|\/)Dockerfile(?:\.[^/]+)?$|(?:^|\/)docker-compose\.[^/]+$|^scripts\/deploy-server/i,
  ],
  [
    'web',
    /^(?:apps\/)?web\/|^frontend\/|(?:^|\/)index\.html$|(?:^|\/)(?:vite|next|nuxt|svelte)\.config\.[a-z0-9]+$|(?:^|\/)angular\.json$/i,
  ],
];

export function detectRealPlatformFromPath(relPosix) {
  const s = normRelPosix(relPosix).toLowerCase();
  if (!s) return null;
  if (PROD_PLAT_RULES[0][1].test(s)) return 'android';
  if (PROD_PLAT_RULES[2][1].test(s) || SERVER_TOK_RE.test(s)) return 'server';
  if (PROD_PLAT_RULES[1][1].test(s) || /\.rs$/i.test(s)) return 'desktop';
  return PROD_PLAT_RULES[3][1].test(s) ? 'web' : null;
}

export function detectPlatformsFromPath(relPosix) {
  const s = normRelPosix(relPosix).toLowerCase();
  const p = [];
  if (/(?:android|kotlin|gradle|\.kt$)/i.test(s)) p.push('android');
  if (
    /(?:src-tauri|\.rs$|electron|desktop|(?:^|\/)apps\/windows(?:\/|$))/i.test(s) &&
    !/^src-tauri\/gen\/android\//.test(s)
  )
    p.push('desktop');
  if (SERVER_TOK_RE.test(s)) p.push('server');
  if (/^(?:apps\/)?web\/|^frontend\//.test(s)) p.push('web');
  return p;
}

function computeRealPlatforms(root, prof, pkg, csCount) {
  const plats = new Set();
  const ws = discoverCargoWorkspaceMembers(root, 'Cargo.toml');
  if (ws.isWorkspace) {
    for (const m of ws.members) {
      const n = m.relDir.toLowerCase();
      const d = join(root, m.relDir);
      if (
        /(?:^|[/_-])(?:android|mobile)(?:$|[/_-])/.test(n) ||
        sp('build.gradle build.gradle.kts AndroidManifest.xml').some((f) => existsSync(join(d, f)))
      )
        plats.add('android');
      if (
        /(?:^|[/_-])(?:desktop|windows|win32|tauri|electron)(?:$|[/_-])/.test(n) ||
        existsSync(join(d, 'tauri.conf.json'))
      )
        plats.add('desktop');
      if (/(?:^|[/_-])(?:server|backend)(?:$|[/_-])/.test(n)) plats.add('server');
      if (/(?:^|\/)apps\/web(?:$|\/)/.test(n)) plats.add('web');
    }
  }
  const pPlats = Array.isArray(prof?.platforms) ? prof.platforms.map((p) => String(p || '').toLowerCase()) : [];
  const pStack = Array.isArray(prof?.techStack) ? prof.techStack.map((t) => String(t || '').toLowerCase()) : [];
  const deps = pkgDeps(pkg).map((k) => k.toLowerCase());
  const has = (list) => list.some((r) => existsSync(join(root, r)));

  if (
    has(ANDROID_REAL_MARKERS) ||
    pPlats.some((p) => /android|mobile/.test(p)) ||
    pStack.some((t) => /android|kotlin/.test(t))
  )
    plats.add('android');
  if (
    has(DESKTOP_MARKERS) ||
    deps.some((k) => k === 'electron' || k.startsWith('@tauri-apps/')) ||
    csCount > 0 ||
    pPlats.some((p) => p.includes('desktop')) ||
    pStack.some((t) => GUI_TECH_RE.test(t))
  )
    plats.add('desktop');
  if (
    pPlats.some((p) => p === 'web' || p.includes('browser')) ||
    pStack.some((t) => /(?:browser|web\b|next\.js|nuxt)/i.test(t)) ||
    Boolean(prof?.commands?.fullAcceptByPlatform?.web?.length) ||
    (!plats.has('desktop') &&
      (has(sp('index.html vite.config.ts vite.config.js next.config.js next.config.mjs')) ||
        deps.some((k) => sp('react vue svelte next nuxt vite @angular/core').includes(k))))
  )
    plats.add('web');
  if (
    has(sp('server backend Dockerfile docker-compose.yml')) ||
    pPlats.some((p) => /server|backend/.test(p)) ||
    pStack.some((t) => /express|fastify|nestjs|fastapi|django|flask|spring/i.test(t))
  )
    plats.add('server');

  const alias = {
    desktop: 'desktop',
    windows: 'desktop',
    android: 'android',
    mobile: 'android',
    web: 'web',
    server: 'server',
  };
  for (const cfg of [prof?.commands?.robot, prof?.commands?.fullAcceptByPlatform]) {
    if (isPlainObject(cfg))
      for (const [k, v] of Object.entries(cfg))
        if (alias[k.toLowerCase()] && hasCmd(v)) plats.add(alias[k.toLowerCase()]);
  }
  return [...plats];
}

export function detectProjectRealPlatforms(rootDir, profile = null) {
  if (!rootDir || !existsSync(rootDir)) return [];
  const root = resolve(rootDir);
  return computeRealPlatforms(
    root,
    isPlainObject(profile) ? profile : loadProjectProfile(root),
    safeReadJson(join(root, 'package.json'), null),
    scanCsprojCmake(root).cs.length,
  );
}

export function detectProjectGuiCapabilities(rootDir, profile = null) {
  const gui = new Set();
  const sigs = [];
  const root = rootDir ? resolve(rootDir) : '';
  const hasRoot = Boolean(root && existsSync(root));
  const prof = isPlainObject(profile) ? profile : hasRoot ? loadProjectProfile(root) : null;
  const add = (p, s) => (gui.add(p), sigs.push(s));
  let pkg = null;
  let csLen = 0;

  if (hasRoot) {
    for (const [plat, list] of [
      ['desktop', DESKTOP_MARKERS],
      ['android', ANDROID_GUI_MARKERS],
      ['web', WEB_HTML],
    ]) {
      for (const r of list) if (existsSync(join(root, r))) add(plat, `path:${r}`);
    }
    pkg = safeReadJson(join(root, 'package.json'), null);
    for (const d of pkgDeps(pkg, true)) {
      const ld = d.toLowerCase();
      if (ld === 'electron' || ld === 'electron-builder' || ld.startsWith('@tauri-apps/')) add('desktop', `pkg:${d}`);
      if (WEB_PKG_DEPS.has(ld)) add('web', `pkg:${d}`);
    }
    for (const c of ['Cargo.toml', 'src-tauri/Cargo.toml'])
      if (GUI_CARGO_RE.test(readTxt(join(root, c)))) add('desktop', `cargo:${c}`);
    const { cs, cm } = scanCsprojCmake(root);
    csLen = cs.length;
    [...cs, ...cm].forEach((s) => add('desktop', s));
    if (existsSync(join(root, 'ios'))) {
      try {
        readdirSync(join(root, 'ios'), { withFileTypes: true }).forEach(
          (e) => /\.(?:xcodeproj|xcworkspace)$/i.test(e.name) && add('ios', `path:ios/${e.name}`),
        );
      } catch {}
    }
    for (const sub of ['', 'web', 'frontend', 'apps/web']) {
      for (const cfg of WEB_CFGS) {
        const r = sub ? `${sub}/${cfg}` : cfg;
        if (existsSync(join(root, r))) add('web', `path:${r}`);
      }
    }
  }

  if (prof) {
    const st = Array.isArray(prof.techStack) ? prof.techStack.join(' ') : String(prof.techStack || '');
    for (const [p, re] of [
      ['desktop', GUI_TECH_RE],
      ['android', /\b(?:android|mobile)\b/i],
      ['ios', /\bios\b/i],
    ])
      if (re.test(st)) add(p, 'profile:techStack');
    const pMap = { android: 'android', mobile: 'android', ios: 'ios', web: 'web', browser: 'web' };
    for (const p of Array.isArray(prof.platforms) ? prof.platforms : []) {
      const lp = String(p || '')
        .trim()
        .toLowerCase();
      if (pMap[lp]) add(pMap[lp], `profile:platform:${lp}`);
    }
  }

  const guiPlatforms = [...gui].sort();
  const nonGui = new Set();
  if (hasRoot) {
    for (const rp of computeRealPlatforms(root, prof, pkg, csLen)) if (!gui.has(rp)) nonGui.add(rp);
    if (existsSync(join(root, 'bin')) || pkg?.bin) nonGui.add('cli');
  }
  return {
    isGui: guiPlatforms.length > 0,
    hasGui: guiPlatforms.length > 0,
    guiPlatforms,
    nonGuiPlatforms: [...nonGui].sort(),
    signals: [...new Set(sigs)],
  };
}

export function detectProjectGuiPlatformsLite(rootDir, profile = null) {
  return rootDir && existsSync(rootDir) ? detectProjectGuiCapabilities(rootDir, profile).guiPlatforms : [];
}

export function formatCommandTokens(cmd, args = []) {
  return [cmd, ...(Array.isArray(args) ? args : [])]
    .map((p) => String(p ?? '').trim())
    .filter(Boolean)
    .map((p) => (/\s/.test(p) && !/^["'].*["']$/.test(p) ? `"${p}"` : p))
    .join(' ');
}

export function extractNodeCommands(node, loc = '') {
  const out = [];
  if (!isPlainObject(node)) return out;
  const ex = Array.isArray(node.args) ? node.args : Array.isArray(node.verifyArgs) ? node.verifyArgs : [];
  const push = (k, cmd) => out.push(loc ? { location: `${loc}.${k}`, command: cmd } : cmd);
  for (const k of sp('command cmd execCommand verifyCommand')) {
    const v = node[k];
    if (typeof v === 'string' && v.trim()) push(k, ex.length ? formatCommandTokens(v, ex) : v.trim());
    else if (Array.isArray(v) && v.length && v.every((x) => typeof x === 'string')) {
      const f = formatCommandTokens(v[0], [...v.slice(1), ...ex]);
      if (f) push(k, f);
    }
  }
  if (Array.isArray(node.commands)) {
    node.commands.forEach((x, i) => typeof x === 'string' && x.trim() && push(`commands[${i}]`, x.trim()));
  } else if (typeof node.commands === 'string' && node.commands.trim()) {
    push('commands', node.commands.trim());
  }
  return out;
}

export function detectReportGuiSignals(doc, extraGuiSignalKeys = []) {
  if (!doc || typeof doc !== 'object') return [];
  const sigs = new Set();
  const keys =
    Array.isArray(extraGuiSignalKeys) && extraGuiSignalKeys.length
      ? new Set([...GUI_SIG_KEYS, ...extraGuiSignalKeys])
      : GUI_SIG_KEYS;
  const seen = new WeakSet();
  const walk = (n) => {
    if (!n || typeof n !== 'object' || seen.has(n)) return;
    seen.add(n);
    if (Array.isArray(n)) return n.forEach(walk);
    for (const [k, v] of Object.entries(n)) {
      if (
        k === 'visualEvidence' &&
        isPlainObject(v) &&
        v.required === false &&
        (!Array.isArray(v.images) || v.images.length === 0) &&
        !(Number(v.passingCount || 0) > 0)
      )
        continue;
      if (GUI_SHOT_KEYS.has(k)) sigs.add(`shotKey:${k}`);
      else if (keys.has(k) && v !== undefined) sigs.add(`key:${k}`);
      if ((k === 'exe' || k === 'appBinary') && typeof v === 'string' && v.trim()) {
        const base = basename(toPosix(v.trim())).replace(/\.exe$/i, '');
        if (base && !CLI_BIN_RE.test(base)) sigs.add(`exe:${base}`);
      }
    }
    for (const c of extractNodeCommands(n)) {
      const m = SURF_GUI_DRV_RE.exec(c);
      if (m) sigs.add(`cmd:${m[0].toLowerCase()}`);
    }
    for (const v of Object.values(n)) if (v && typeof v === 'object') walk(v);
  };
  walk(doc);
  return [...sigs];
}

export function classifyQaReportSurface(arg, projectDirArg = '', profileArg = null, targetPlatformArg = '') {
  const o =
    arguments.length === 1 && isPlainObject(arg) && ('doc' in arg || 'projectDir' in arg || 'targetPlatform' in arg);
  const doc = o ? arg.doc : arg;
  const projectDir = o ? arg.projectDir || '' : projectDirArg || '';
  const pArg = o ? (arg.profile ?? null) : (profileArg ?? null);
  const tgt = o ? arg.targetPlatform || '' : targetPlatformArg || '';
  const declared = String(
    (typeof tgt === 'string' && tgt.trim()) || (isPlainObject(doc) && (doc.targetPlatform || doc.platform)) || '',
  )
    .trim()
    .toLowerCase();
  const prof = isPlainObject(pArg)
    ? pArg
    : projectDir && existsSync(resolve(projectDir))
      ? loadProjectProfile(projectDir)
      : null;
  const cap = detectProjectGuiCapabilities(projectDir, prof);
  const rSigs = detectReportGuiSignals(
    doc,
    resolveActiveProfiles({ projectDir, profile: prof, options: o && isPlainObject(arg.options) ? arg.options : {} })
      .guiSignalKeys,
  );
  const mk = (surface, isGui, downgradeAttempt, reason) => ({
    surface,
    isGui,
    platform: declared || (cap.guiPlatforms[0] ?? surface),
    declaredPlatform: declared,
    downgradeAttempt,
    projectGuiPlatforms: cap.guiPlatforms,
    projectGuiSignals: cap.signals,
    reportGuiSignals: rSigs,
    reason,
  });

  if (/^(?:server|backend|api)$/.test(declared))
    return rSigs.length
      ? mk('gui', true, true, 'SERVER_REPORT_CONTAINS_GUI_SIGNALS')
      : mk('server', false, false, 'DECLARED_SERVER_NO_GUI_SIGNALS');
  if (/^(?:cli|library|headless)$/.test(declared)) {
    if (rSigs.length) return mk('gui', true, true, 'CLI_REPORT_CONTAINS_GUI_SIGNALS');
    if (
      cap.guiPlatforms.length &&
      !hasCmd(prof?.commands?.fullAcceptByPlatform?.cli) &&
      String(tgt || '')
        .trim()
        .toLowerCase() !== 'server'
    )
      return mk('gui', true, true, 'GUI_PROJECT_DISGUISED_AS_CLI');
    return mk('cli', false, false, 'DECLARED_CLI_CLEAN');
  }
  if (/^(?:android|ios|mobile|web|browser)$/.test(declared))
    return mk('gui', true, false, `DECLARED_GUI_PLATFORM:${declared}`);
  if (rSigs.length) return mk('gui', true, false, 'REPORT_CONTAINS_GUI_SIGNALS');
  if (
    cap.guiPlatforms.length &&
    (!declared ||
      /^(?:full-accept(?:-[a-z0-9_-]+)?|all)$/.test(declared) ||
      (/^(?:desktop|windows(?:-desktop)?|win32|macos|linux)$/.test(declared) && cap.guiPlatforms.includes('desktop')))
  ) {
    return mk('gui', true, false, 'PROJECT_GUI_CAPABILITY_MATCHED');
  }
  return mk('cli', false, false, 'DEFAULT_NON_GUI_SURFACE');
}
