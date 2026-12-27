import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import {
  DEFAULT_IGNORED_DIRS,
  isPlainObject,
  loadProjectProfile,
  normalizePathForScan,
  normRelPosix,
  safeReadJson,
} from './fs-safety.mjs';
import { resolveActiveProfiles } from '../profiles/index.mjs';

const EXPLICIT_ANDROID_PROJECT_MARKERS = Object.freeze([
  'android',
  'app/android',
  'apps/android',
  'src-tauri/tauri.android.conf.json',
  'app/src-tauri/tauri.android.conf.json',
  'build.gradle',
  'build.gradle.kts',
  'app/build.gradle',
  'app/build.gradle.kts',
  'AndroidManifest.xml',
  'app/src/main/AndroidManifest.xml',
]);

const GUI_SCAN_SKIP_DIRS = new Set([
  'node_modules',
  'target',
  'dist',
  'build',
  'out',
  'vendor',
  '__pycache__',
  'venv',
  '.venv',
]);

const GUI_TECH_DESKTOP_RE = /\b(?:tauri|electron|flutter|webview|wpf|winforms|winui|maui|qt)\b/i;
const GUI_CARGO_DESKTOP_RE = /\b(?:tauri|eframe|egui|iced|slint|dioxus-desktop|gpui)\b/;
const GUI_CSPROJ_UI_RE =
  /<(?:UseWPF|UseWindowsForms|UseWinUI|UseMaui)>\s*true\s*<\/(?:UseWPF|UseWindowsForms|UseWinUI|UseMaui)>/i;
const GUI_CMAKE_UI_RE = /\b(?:Qt5|Qt6|SDL2|imgui)\b/;
const GUI_WEB_PKG_DEPS = new Set(['react-dom', 'vue', 'svelte', 'next', 'nuxt', '@angular/core', 'solid-js']);

const SERVER_PLATFORM_TOKEN_RE =
  /(?:^|[^a-z0-9])(?:server|backend|systemd|deploy[_-]api|api[_-]deploy|api[_-]server|api[_-]test|api[_-]service)(?=$|[^a-z0-9])/i;

const GUI_REPORT_SIGNAL_KEYS = new Set([
  'window',
  'windows',
  'windowTitle',
  'windowHandle',
  'hwnd',
  'windowVisible',
  'windowHidden',
  'headless',
  'offscreen',
  'minimized',
  'viewport',
  'viewportWidth',
  'viewportHeight',
  'canvas',
  'webview',
  'cdp',
  'pageUrl',
  'fps',
  'frameTimeP95Ms',
  'renderedFrames',
  'gfxinfo',
  'framestats',
  'pixelDiff',
  'uiTreeCaptured',
  'windowRendered',
  'realAppLaunched',
  'screenshots',
  'visualEvidence',
  'visualChecks',
  'apkPath',
  'adbSerial',
  'adbDevice',
]);

const GUI_SHOT_ATTR_KEYS = new Set(['shot', 'screenshot', 'screenshotPath']);

const CLI_TOOL_BASENAME_RE =
  /^(?:node|nodejs|python|python3|py|cargo|rustc|git|cmd|powershell|pwsh|sh|bash|zsh|npm|npx|pnpm|yarn|bun|go|java|dotnet|mvn|gradle|gradlew|curl|wget|echo|true|false)$/i;

const GUI_DRIVER_CMD_RE =
  /\b(?:playwright|puppeteer|cypress|tauri-driver|winappdriver|pywinauto|uiautomation|cua-driver|flutter\s+drive|connected[A-Za-z0-9_]*AndroidTest|adb)\b/i;

function safeReadSmallText(filePath, maxBytes = 512 * 1024) {
  try {
    if (!existsSync(filePath)) return '';
    const st = statSync(filePath);
    if (!st.isFile() || st.size > maxBytes) return '';
    return readFileSync(filePath, 'utf8');
  } catch {
    return '';
  }
}

function stripTomlComments(raw) {
  return String(raw || '')
    .split(/\r?\n/)
    .map((line) => {
      let quote = '';
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (quote) {
          if (ch === '\\' && quote === '"') {
            i++;
            continue;
          }
          if (ch === quote) quote = '';
          continue;
        }
        if (ch === '"' || ch === "'") {
          quote = ch;
          continue;
        }
        if (ch === '#') return line.slice(0, i);
      }
      return line;
    })
    .join('\n');
}

function extractTomlSectionBody(cleanToml, sectionName) {
  const esc = sectionName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const m = new RegExp(`^\\s*\\[${esc}\\]\\s*$`, 'm').exec(cleanToml);
  if (!m) return '';
  const rest = cleanToml.slice(m.index + m[0].length);
  const nextSec = /^\s*\[[^\]]+\]/m.exec(rest);
  return nextSec ? rest.slice(0, nextSec.index) : rest;
}

function extractTomlStringArray(sectionBody, key) {
  const m = new RegExp(`(?:^|\\n)\\s*${key}\\s*=\\s*\\[([\\s\\S]*?)\\]`, 'm').exec(sectionBody);
  if (!m) return [];
  const items = [];
  for (const sm of m[1].matchAll(/(?:"((?:\\.|[^"\\])*)"|'([^']*)')/g)) {
    const val = (sm[1] ?? sm[2] ?? '').trim();
    if (val) items.push(val);
  }
  return items;
}

function readCargoPackageName(cargoTomlAbs) {
  const raw = safeReadSmallText(cargoTomlAbs);
  if (!raw) return '';
  const clean = stripTomlComments(raw);
  const pkgBody = extractTomlSectionBody(clean, 'package');
  const m = /(?:^|\n)\s*name\s*=\s*(?:"([^"]+)"|'([^']+)')/.exec(pkgBody);
  return (m?.[1] || m?.[2] || '').trim();
}

function expandCargoGlobDirs(baseDirAbs, pattern) {
  const normPat = normRelPosix(pattern);
  if (!normPat) return [];
  const segs = normPat.split('/').filter(Boolean);
  let frontier = [baseDirAbs];
  for (const seg of segs) {
    const next = [];
    for (const cur of frontier) {
      if (!existsSync(cur)) continue;
      if (seg === '**') {
        const stack = [cur];
        while (stack.length) {
          const d = stack.pop();
          next.push(d);
          let entries = [];
          try {
            entries = readdirSync(d, { withFileTypes: true });
          } catch {
            continue;
          }
          for (const ent of entries) {
            if (DEFAULT_IGNORED_DIRS.has(ent.name)) continue;
            const full = join(d, ent.name);
            let lst;
            try {
              lst = lstatSync(full);
            } catch {
              continue;
            }
            if (lst.isSymbolicLink() || !lst.isDirectory()) continue;
            stack.push(full);
          }
        }
      } else if (seg.includes('*')) {
        const segRe = new RegExp(
          '^' + seg.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*') + '$',
        );
        let entries = [];
        try {
          entries = readdirSync(cur, { withFileTypes: true });
        } catch {
          continue;
        }
        for (const ent of entries) {
          if (DEFAULT_IGNORED_DIRS.has(ent.name) || !segRe.test(ent.name)) continue;
          const full = join(cur, ent.name);
          let lst;
          try {
            lst = lstatSync(full);
          } catch {
            continue;
          }
          if (lst.isSymbolicLink() || !lst.isDirectory()) continue;
          next.push(full);
        }
      } else {
        const full = join(cur, seg);
        let lst;
        try {
          lst = lstatSync(full);
        } catch {
          continue;
        }
        if (!lst.isSymbolicLink() && lst.isDirectory()) next.push(full);
      }
    }
    frontier = [...new Set(next)];
  }
  return frontier.sort();
}

export function discoverCargoWorkspaceMembers(rootDir, manifestRel = 'Cargo.toml') {
  if (!rootDir || !existsSync(rootDir)) {
    return { isWorkspace: false, workspaceDirRel: '', rootPackageName: '', members: [] };
  }
  const rootAbs = resolve(rootDir);
  const relNorm = normRelPosix(manifestRel || 'Cargo.toml');
  if (!relNorm || relNorm.startsWith('..') || isAbsolute(relNorm)) {
    return { isWorkspace: false, workspaceDirRel: '', rootPackageName: '', members: [] };
  }
  const manifestAbs = resolve(rootAbs, relNorm);
  const relCheck = relative(rootAbs, manifestAbs);
  if (!relCheck || relCheck.startsWith('..') || isAbsolute(relCheck) || !existsSync(manifestAbs)) {
    return { isWorkspace: false, workspaceDirRel: '', rootPackageName: '', members: [] };
  }

  const raw = safeReadSmallText(manifestAbs, 1024 * 1024);
  if (!raw) return { isWorkspace: false, workspaceDirRel: '', rootPackageName: '', members: [] };

  const clean = stripTomlComments(raw);
  const wsBody = extractTomlSectionBody(clean, 'workspace');
  const wsDirAbs = dirname(manifestAbs);
  const wsDirRel = relative(rootAbs, wsDirAbs).replace(/\\/g, '/');
  const rootPackageName = readCargoPackageName(manifestAbs);
  if (!wsBody) {
    return { isWorkspace: false, workspaceDirRel: wsDirRel, rootPackageName, members: [] };
  }

  const memberPatterns = extractTomlStringArray(wsBody, 'members');
  const excludePatterns = extractTomlStringArray(wsBody, 'exclude');
  const excludedAbs = new Set();
  for (const pat of excludePatterns) {
    for (const dirAbs of expandCargoGlobDirs(wsDirAbs, pat)) {
      excludedAbs.add(normalizePathForScan(dirAbs));
    }
  }

  const members = [];
  const seen = new Set();
  for (const pat of memberPatterns) {
    for (const dirAbs of expandCargoGlobDirs(wsDirAbs, pat)) {
      const normKey = normalizePathForScan(dirAbs);
      if (excludedAbs.has(normKey) || seen.has(normKey)) continue;
      let underExcluded = false;
      for (const ex of excludedAbs) {
        if (normKey.startsWith(`${ex}/`)) {
          underExcluded = true;
          break;
        }
      }
      if (underExcluded) continue;
      const memberManifest = join(dirAbs, 'Cargo.toml');
      if (!existsSync(memberManifest)) continue;
      const relDir = relative(rootAbs, dirAbs).replace(/\\/g, '/');
      if (relDir.startsWith('..') || isAbsolute(relDir)) continue;
      seen.add(normKey);
      const pkgName = readCargoPackageName(memberManifest) || basename(dirAbs);
      members.push({
        name: pkgName,
        relDir,
        manifestRel: relDir ? `${relDir}/Cargo.toml` : 'Cargo.toml',
      });
    }
  }
  return { isWorkspace: true, workspaceDirRel: wsDirRel, rootPackageName, members };
}

function detectPlatformsFromCargoWorkspace(root) {
  const plats = new Set();
  const ws = discoverCargoWorkspaceMembers(root, 'Cargo.toml');
  if (!ws.isWorkspace) return plats;
  for (const member of ws.members) {
    const norm = member.relDir.toLowerCase();
    const memberDir = join(root, member.relDir);
    if (
      /(?:^|[/_-])(?:android|mobile)(?:$|[/_-])/.test(norm) ||
      existsSync(join(memberDir, 'build.gradle')) ||
      existsSync(join(memberDir, 'build.gradle.kts')) ||
      existsSync(join(memberDir, 'AndroidManifest.xml'))
    ) {
      plats.add('android');
    }
    if (
      /(?:^|[/_-])(?:desktop|windows|win32|tauri|electron)(?:$|[/_-])/.test(norm) ||
      existsSync(join(memberDir, 'tauri.conf.json'))
    ) {
      plats.add('desktop');
    }
    if (/(?:^|[/_-])(?:server|backend)(?:$|[/_-])/.test(norm)) {
      plats.add('server');
    }
    if (/(?:^|\/)apps\/web(?:$|\/)/.test(norm)) {
      plats.add('web');
    }
  }
  return plats;
}

function hasGuiCsprojOrCmake(root) {
  let hasGuiCsproj = false;
  let hasGuiCmake = false;
  const csprojSignals = [];
  const cmakeSignals = [];
  const scanDirs = [root];
  try {
    for (const ent of readdirSync(root, { withFileTypes: true })) {
      if (ent.isDirectory() && !GUI_SCAN_SKIP_DIRS.has(ent.name) && !ent.name.startsWith('.')) {
        scanDirs.push(join(root, ent.name));
      }
    }
  } catch {}
  for (const dir of scanDirs) {
    let ents = [];
    try {
      ents = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of ents) {
      if (!ent.isFile()) continue;
      if (/\.csproj$/i.test(ent.name)) {
        const full = join(dir, ent.name);
        if (GUI_CSPROJ_UI_RE.test(safeReadSmallText(full))) {
          hasGuiCsproj = true;
          csprojSignals.push(`csproj:${relative(root, full).replace(/\\/g, '/')}`);
        }
      } else if (ent.name === 'CMakeLists.txt') {
        const full = join(dir, ent.name);
        if (GUI_CMAKE_UI_RE.test(safeReadSmallText(full))) {
          hasGuiCmake = true;
          cmakeSignals.push(`cmake:${relative(root, full).replace(/\\/g, '/')}`);
        }
      }
    }
  }
  return { hasGuiCsproj, hasGuiCmake, csprojSignals, cmakeSignals };
}

function collectRobotConfigPlatforms(profile) {
  const plats = new Set();
  const robotCfg = profile?.commands?.robot;
  if (isPlainObject(robotCfg)) {
    const alias = {
      desktop: 'desktop',
      windows: 'desktop',
      android: 'android',
      mobile: 'android',
      web: 'web',
      server: 'server',
    };
    for (const [k, v] of Object.entries(robotCfg)) {
      const target = alias[String(k || '').toLowerCase()];
      if (!target) continue;
      const hasVal =
        (typeof v === 'string' && v.trim().length > 0) ||
        (Array.isArray(v) && v.some((x) => typeof x === 'string' && x.trim().length > 0));
      if (hasVal) plats.add(target);
    }
  }
  const byPlatCfg = profile?.commands?.fullAcceptByPlatform;
  if (isPlainObject(byPlatCfg)) {
    for (const p of ['desktop', 'android', 'web', 'server']) {
      const val = byPlatCfg[p];
      const hasCmd =
        (typeof val === 'string' && val.trim().length > 0) ||
        (Array.isArray(val) && val.some((c) => typeof c === 'string' && c.trim().length > 0));
      if (hasCmd) plats.add(p);
    }
  }
  return plats;
}

export function detectRealPlatformFromPath(relPosix) {
  const s = normRelPosix(relPosix).toLowerCase();
  if (!s) return null;
  if (
    /(?:^|\/)(?:(?:app|apps)\/)?android(?:\/|$)|^src-tauri\/gen\/android\/|tauri\.android\.conf\.json$|(?:^|\/)androidmanifest\.xml$|\.gradle(?:\.kts)?$|\.kt$/i.test(
      s,
    ) ||
    /(?:^|\/)(?:android|gen\/android)\/.*\.java$/i.test(s)
  ) {
    return 'android';
  }
  if (
    /^(?:server|backend|api|services)\/|^crates\/[^/]*server[^/]*\/|(?:^|\/)dockerfile(?:\.[^/]+)?$|(?:^|\/)docker-compose\.[^/]+$|^scripts\/deploy-server/i.test(
      s,
    ) ||
    SERVER_PLATFORM_TOKEN_RE.test(s)
  ) {
    return 'server';
  }
  if (
    /^(?:(?:app|apps\/desktop)\/)?src-tauri\/|^(?:apps\/)?(?:windows|desktop)\/|^electron\/|(?:^|\/)tauri\.conf\.json$|\.rs$/i.test(
      s,
    )
  ) {
    return 'desktop';
  }
  if (
    /^(?:apps\/)?web\/|^frontend\/|(?:^|\/)index\.html$|(?:^|\/)(?:vite|next|nuxt|svelte)\.config\.[a-z0-9]+$/i.test(
      s,
    )
  ) {
    return 'web';
  }
  return null;
}

export function detectPlatformsFromPath(relPosix) {
  const s = normRelPosix(relPosix).toLowerCase();
  const plats = new Set();
  if (/(?:android|kotlin|gradle|\.kt$)/i.test(s)) plats.add('android');
  if (/(?:src-tauri|\.rs$|electron|desktop|(?:^|\/)apps\/windows(?:\/|$))/i.test(s)) {
    if (!/^src-tauri\/gen\/android\//.test(s)) plats.add('desktop');
  }
  if (SERVER_PLATFORM_TOKEN_RE.test(s)) plats.add('server');
  if (/^(?:apps\/)?web\/|^frontend\//.test(s)) plats.add('web');
  return [...plats];
}

export function detectProjectRealPlatforms(rootDir, profile = null) {
  const plats = new Set();
  if (!rootDir || !existsSync(rootDir)) return [];
  const root = resolve(rootDir);
  const resolvedProfile = isPlainObject(profile) ? profile : loadProjectProfile(root);

  const profilePlats = Array.isArray(resolvedProfile?.platforms)
    ? resolvedProfile.platforms.map((p) => String(p || '').toLowerCase())
    : [];
  const profileStack = Array.isArray(resolvedProfile?.techStack)
    ? resolvedProfile.techStack.map((t) => String(t || '').toLowerCase())
    : [];

  for (const wsPlat of detectPlatformsFromCargoWorkspace(root)) {
    plats.add(wsPlat);
  }

  const hasAndroidFs = EXPLICIT_ANDROID_PROJECT_MARKERS.some((rel) => existsSync(join(root, ...rel.split('/'))));
  const hasAndroidProfile =
    profilePlats.some((p) => p.includes('android') || p.includes('mobile')) ||
    profileStack.some((t) => t.includes('android') || t.includes('kotlin'));
  if (hasAndroidFs || hasAndroidProfile) plats.add('android');

  const pkg = safeReadJson(join(root, 'package.json'), null);
  const allDeps = { ...(pkg?.dependencies || {}), ...(pkg?.devDependencies || {}) };
  const depKeys = Object.keys(allDeps).map((k) => k.toLowerCase());
  const hasElectronOrTauriDep = depKeys.some((k) => k === 'electron' || k.startsWith('@tauri-apps/'));
  const { hasGuiCsproj } = hasGuiCsprojOrCmake(root);

  const hasDesktopFs =
    existsSync(join(root, 'src-tauri')) ||
    existsSync(join(root, 'app', 'src-tauri')) ||
    existsSync(join(root, 'apps', 'desktop', 'src-tauri')) ||
    existsSync(join(root, 'apps', 'windows')) ||
    existsSync(join(root, 'tauri.conf.json')) ||
    existsSync(join(root, 'pubspec.yaml')) ||
    existsSync(join(root, 'app', 'pubspec.yaml')) ||
    hasElectronOrTauriDep ||
    hasGuiCsproj;
  const hasDesktopProfile =
    profilePlats.some((p) => p.includes('desktop')) ||
    profileStack.some((t) => GUI_TECH_DESKTOP_RE.test(t));
  if (hasDesktopFs || hasDesktopProfile) plats.add('desktop');

  const hasWebExplicit =
    profilePlats.some((p) => p === 'web' || p.includes('browser')) ||
    profileStack.some((t) => /(?:browser|web\b|next\.js|nuxt)/i.test(t)) ||
    Boolean(resolvedProfile?.commands?.fullAcceptByPlatform?.web?.length);
  const hasWebFs =
    !plats.has('desktop') &&
    (existsSync(join(root, 'index.html')) ||
      existsSync(join(root, 'vite.config.ts')) ||
      existsSync(join(root, 'vite.config.js')) ||
      existsSync(join(root, 'next.config.js')) ||
      existsSync(join(root, 'next.config.mjs')) ||
      depKeys.some((k) => ['react', 'vue', 'svelte', 'next', 'nuxt', 'vite', '@angular/core'].includes(k)));
  if (hasWebExplicit || hasWebFs) plats.add('web');

  const hasServerFs =
    existsSync(join(root, 'server')) ||
    existsSync(join(root, 'backend')) ||
    existsSync(join(root, 'Dockerfile')) ||
    existsSync(join(root, 'docker-compose.yml'));
  const hasServerProfile =
    profilePlats.some((p) => p.includes('server') || p.includes('backend')) ||
    profileStack.some((t) => /(?:express|fastify|nestjs|fastapi|django|flask|spring)/i.test(t));
  if (hasServerFs || hasServerProfile) plats.add('server');

  for (const rp of collectRobotConfigPlatforms(resolvedProfile)) {
    plats.add(rp);
  }

  return [...plats];
}

export function detectProjectGuiCapabilities(rootDir, profile = null) {
  const guiPlatforms = new Set();
  const signals = [];
  const root = rootDir ? resolve(rootDir) : '';
  const hasRoot = Boolean(root && existsSync(root));
  const resolvedProfile = isPlainObject(profile) ? profile : hasRoot ? loadProjectProfile(root) : null;

  const addCap = (plat, sig) => {
    guiPlatforms.add(plat);
    signals.push(sig);
  };

  if (hasRoot) {
    for (const rel of [
      'src-tauri',
      'app/src-tauri',
      'apps/desktop/src-tauri',
      'tauri.conf.json',
      'src-tauri/tauri.conf.json',
      'pubspec.yaml',
      'app/pubspec.yaml',
      'apps/windows',
    ]) {
      if (existsSync(join(root, rel))) addCap('desktop', `path:${rel}`);
    }

    const pkg = safeReadJson(join(root, 'package.json'), null);
    if (isPlainObject(pkg)) {
      const allDeps = {
        ...(isPlainObject(pkg.dependencies) ? pkg.dependencies : {}),
        ...(isPlainObject(pkg.devDependencies) ? pkg.devDependencies : {}),
        ...(isPlainObject(pkg.optionalDependencies) ? pkg.optionalDependencies : {}),
      };
      for (const dep of Object.keys(allDeps)) {
        const ld = dep.toLowerCase();
        if (ld === 'electron' || ld === 'electron-builder' || ld.startsWith('@tauri-apps/')) {
          addCap('desktop', `pkg:${dep}`);
        }
        if (GUI_WEB_PKG_DEPS.has(ld)) {
          addCap('web', `pkg:${dep}`);
        }
      }
    }

    for (const cPath of [join(root, 'Cargo.toml'), join(root, 'src-tauri', 'Cargo.toml')]) {
      const text = safeReadSmallText(cPath);
      if (text && GUI_CARGO_DESKTOP_RE.test(text)) {
        addCap('desktop', `cargo:${relative(root, cPath).replace(/\\/g, '/')}`);
      }
    }

    const { csprojSignals, cmakeSignals } = hasGuiCsprojOrCmake(root);
    for (const s of csprojSignals) addCap('desktop', s);
    for (const s of cmakeSignals) addCap('desktop', s);

    for (const rel of [
      'AndroidManifest.xml',
      'app/src/main/AndroidManifest.xml',
      'android/app/src/main/AndroidManifest.xml',
      'android',
      'app/android',
      'apps/android',
      'android/app/build.gradle',
      'android/app/build.gradle.kts',
      'src-tauri/tauri.android.conf.json',
      'app/src-tauri/tauri.android.conf.json',
    ]) {
      if (existsSync(join(root, rel))) addCap('android', `path:${rel}`);
    }

    const iosDir = join(root, 'ios');
    if (existsSync(iosDir)) {
      try {
        for (const ent of readdirSync(iosDir, { withFileTypes: true })) {
          if (/\.(?:xcodeproj|xcworkspace)$/i.test(ent.name)) {
            addCap('ios', `path:ios/${ent.name}`);
          }
        }
      } catch {}
    }

    for (const rel of ['index.html', 'src/index.html', 'web/index.html', 'frontend/index.html', 'apps/web/index.html']) {
      if (existsSync(join(root, rel))) addCap('web', `path:${rel}`);
    }
    const webConfigDirs = ['', 'web', 'frontend', 'apps/web'];
    const webConfigNames = [
      'vite.config.js',
      'vite.config.ts',
      'vite.config.mjs',
      'vite.config.cjs',
      'next.config.js',
      'next.config.ts',
      'next.config.mjs',
      'next.config.cjs',
      'nuxt.config.js',
      'nuxt.config.ts',
      'nuxt.config.mjs',
      'nuxt.config.cjs',
      'svelte.config.js',
      'svelte.config.ts',
      'svelte.config.mjs',
      'svelte.config.cjs',
      'angular.json',
    ];
    for (const sub of webConfigDirs) {
      for (const cfgName of webConfigNames) {
        const rel = sub ? `${sub}/${cfgName}` : cfgName;
        if (existsSync(join(root, rel))) addCap('web', `path:${rel}`);
      }
    }
  }

  if (resolvedProfile) {
    const stackText = Array.isArray(resolvedProfile.techStack)
      ? resolvedProfile.techStack.join(' ')
      : String(resolvedProfile.techStack || '');
    if (GUI_TECH_DESKTOP_RE.test(stackText)) addCap('desktop', 'profile:techStack');
    if (/\b(?:android|mobile)\b/i.test(stackText)) addCap('android', 'profile:techStack');
    if (/\bios\b/i.test(stackText)) addCap('ios', 'profile:techStack');

    const plats = Array.isArray(resolvedProfile.platforms) ? resolvedProfile.platforms : [];
    for (const p of plats) {
      const lp = String(p || '').trim().toLowerCase();
      if (lp === 'android' || lp === 'mobile') addCap('android', `profile:platform:${lp}`);
      else if (lp === 'ios') addCap('ios', `profile:platform:${lp}`);
      else if (lp === 'web' || lp === 'browser') addCap('web', `profile:platform:${lp}`);
    }
  }

  const sortedGui = [...guiPlatforms].sort();
  const nonGuiSet = new Set();
  if (hasRoot) {
    for (const rp of detectProjectRealPlatforms(root, resolvedProfile)) {
      if (!guiPlatforms.has(rp)) nonGuiSet.add(rp);
    }
    if (existsSync(join(root, 'bin'))) nonGuiSet.add('cli');
    else {
      const pkg = safeReadJson(join(root, 'package.json'), null);
      if (pkg?.bin) nonGuiSet.add('cli');
    }
  }
  const nonGuiPlatforms = [...nonGuiSet].sort();

  return {
    isGui: sortedGui.length > 0,
    hasGui: sortedGui.length > 0,
    guiPlatforms: sortedGui,
    nonGuiPlatforms,
    signals: [...new Set(signals)],
  };
}

export function detectProjectGuiPlatformsLite(rootDir, profile = null) {
  if (!rootDir || !existsSync(rootDir)) return [];
  return detectProjectGuiCapabilities(rootDir, profile).guiPlatforms;
}

function formatCommandTokens(cmd, args = []) {
  return [cmd, ...(Array.isArray(args) ? args : [])]
    .map((p) => String(p ?? '').trim())
    .filter(Boolean)
    .map((p) => (/\s/.test(p) && !/^["'].*["']$/.test(p) ? `"${p}"` : p))
    .join(' ');
}

function extractCommandStringsFromNode(node) {
  const out = [];
  if (!isPlainObject(node)) return out;
  const extraArgs = Array.isArray(node.args)
    ? node.args
    : Array.isArray(node.verifyArgs)
      ? node.verifyArgs
      : [];
  for (const key of ['command', 'cmd', 'execCommand', 'verifyCommand']) {
    const val = node[key];
    if (typeof val === 'string' && val.trim()) {
      out.push(extraArgs.length > 0 ? formatCommandTokens(val, extraArgs) : val.trim());
    } else if (Array.isArray(val) && val.length > 0 && val.every((x) => typeof x === 'string')) {
      const full = formatCommandTokens(val[0], [...val.slice(1), ...extraArgs]);
      if (full) out.push(full);
    }
  }
  if (Array.isArray(node.commands)) {
    for (const item of node.commands) {
      if (typeof item === 'string' && item.trim()) out.push(item.trim());
    }
  } else if (typeof node.commands === 'string' && node.commands.trim()) {
    out.push(node.commands.trim());
  }
  return out;
}

export function detectReportGuiSignals(doc, extraGuiSignalKeys = []) {
  const signals = new Set();
  if (!doc || typeof doc !== 'object') return [];
  const effectiveSignalKeys =
    Array.isArray(extraGuiSignalKeys) && extraGuiSignalKeys.length > 0
      ? new Set([...GUI_REPORT_SIGNAL_KEYS, ...extraGuiSignalKeys])
      : GUI_REPORT_SIGNAL_KEYS;
  const visited = new WeakSet();

  const walk = (node) => {
    if (!node || typeof node !== 'object' || visited.has(node)) return;
    visited.add(node);
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      if (GUI_SHOT_ATTR_KEYS.has(k)) {
        signals.add(`shotKey:${k}`);
      } else if (effectiveSignalKeys.has(k) && v !== undefined) {
        signals.add(`key:${k}`);
      }
      if ((k === 'exe' || k === 'appBinary') && typeof v === 'string' && v.trim()) {
        const base = basename(v.trim().replace(/\\/g, '/')).replace(/\.exe$/i, '');
        if (base && !CLI_TOOL_BASENAME_RE.test(base)) {
          signals.add(`exe:${base}`);
        }
      }
    }
    for (const cmd of extractCommandStringsFromNode(node)) {
      const m = GUI_DRIVER_CMD_RE.exec(cmd);
      if (m) signals.add(`cmd:${m[0].toLowerCase()}`);
    }
    for (const v of Object.values(node)) {
      if (v && typeof v === 'object') walk(v);
    }
  };

  walk(doc);
  return [...signals];
}

function hasConfiguredCliFullAccept(profile) {
  const cliCfg = profile?.commands?.fullAcceptByPlatform?.cli;
  if (typeof cliCfg === 'string') return cliCfg.trim().length > 0;
  if (Array.isArray(cliCfg)) return cliCfg.some((x) => typeof x === 'string' && x.trim().length > 0);
  return false;
}

export function classifyQaReportSurface(reportObjOrOpts, projectDirArg = '', profileArg = null, targetPlatformArg = '') {
  const isOptionsObj =
    arguments.length === 1 &&
    isPlainObject(reportObjOrOpts) &&
    ('doc' in reportObjOrOpts || 'projectDir' in reportObjOrOpts || 'targetPlatform' in reportObjOrOpts);

  const doc = isOptionsObj ? reportObjOrOpts.doc : reportObjOrOpts;
  const projectDir = isOptionsObj ? reportObjOrOpts.projectDir || '' : projectDirArg || '';
  const profile = isOptionsObj ? reportObjOrOpts.profile ?? null : profileArg ?? null;
  const targetPlatform = isOptionsObj ? reportObjOrOpts.targetPlatform || '' : targetPlatformArg || '';

  const rawDeclared =
    (typeof targetPlatform === 'string' && targetPlatform.trim()) ||
    (isPlainObject(doc) && typeof doc.targetPlatform === 'string' && doc.targetPlatform.trim()) ||
    (isPlainObject(doc) && typeof doc.platform === 'string' && doc.platform.trim()) ||
    '';
  const declaredPlatform = rawDeclared.toLowerCase();
  const resolvedProfile = isPlainObject(profile)
    ? profile
    : projectDir && existsSync(resolve(projectDir))
      ? loadProjectProfile(projectDir)
      : null;
  const projCap = detectProjectGuiCapabilities(projectDir, resolvedProfile);
  const activeProfiles = resolveActiveProfiles({
    projectDir,
    profile: resolvedProfile,
    options: isOptionsObj && isPlainObject(reportObjOrOpts.options) ? reportObjOrOpts.options : {},
  });
  const reportGuiSignals = detectReportGuiSignals(doc, activeProfiles.guiSignalKeys);
  const targetLower = String(targetPlatform || '').trim().toLowerCase();

  const buildResult = (surface, isGui, downgradeAttempt, reason) => ({
    surface,
    isGui,
    platform: declaredPlatform || (projCap.guiPlatforms[0] ?? surface),
    declaredPlatform,
    downgradeAttempt,
    projectGuiPlatforms: projCap.guiPlatforms,
    projectGuiSignals: projCap.signals,
    reportGuiSignals,
    reason,
  });

  if (/^(?:server|backend|api)$/.test(declaredPlatform)) {
    if (reportGuiSignals.length === 0) {
      return buildResult('server', false, false, 'DECLARED_SERVER_NO_GUI_SIGNALS');
    }
    return buildResult('gui', true, true, 'SERVER_REPORT_CONTAINS_GUI_SIGNALS');
  }

  if (/^(?:cli|library|headless)$/.test(declaredPlatform)) {
    if (reportGuiSignals.length > 0) {
      return buildResult('gui', true, true, 'CLI_REPORT_CONTAINS_GUI_SIGNALS');
    }
    if (projCap.guiPlatforms.length > 0 && !hasConfiguredCliFullAccept(resolvedProfile) && targetLower !== 'server') {
      return buildResult('gui', true, true, 'GUI_PROJECT_DISGUISED_AS_CLI');
    }
    return buildResult('cli', false, false, 'DECLARED_CLI_CLEAN');
  }

  if (/^(?:android|ios|mobile|web|browser)$/.test(declaredPlatform)) {
    return buildResult('gui', true, false, `DECLARED_GUI_PLATFORM:${declaredPlatform}`);
  }

  if (reportGuiSignals.length > 0) {
    return buildResult('gui', true, false, 'REPORT_CONTAINS_GUI_SIGNALS');
  }

  if (
    projCap.guiPlatforms.length > 0 &&
    (!declaredPlatform ||
      /^(?:full-accept(?:-[a-z0-9_-]+)?|all)$/.test(declaredPlatform) ||
      (/^(?:desktop|windows|windows-desktop|win32|macos|linux)$/.test(declaredPlatform) &&
        projCap.guiPlatforms.includes('desktop')))
  ) {
    return buildResult('gui', true, false, 'PROJECT_GUI_CAPABILITY_MATCHED');
  }

  return buildResult('cli', false, false, 'DEFAULT_NON_GUI_SURFACE');
}
