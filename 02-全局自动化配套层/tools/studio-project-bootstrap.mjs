import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { resolveStudioVersionLabel } from './studio-resolve-root.mjs';
import {
  BUILT_IN_PRIVATE_DIR_NAMES,
  COLLAB_LOG_HEADER,
  DECISIONS_TSV_HEADER,
  ROBOT_SCAN_SAFE_DIRS,
  detectProjectRealPlatforms,
  isExcludedOrPrivatePath,
  resolveModeRoot,
  resolveProjectRobotReadiness,
  scanRobotScriptsInDir,
} from './studio-delivery-gate-hook.mjs';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
let remoteTrustMod = null;
let auditSnapshotMod = null;
try {
  const modeRoot = resolveModeRoot(THIS_DIR);
  const rtPath = join(modeRoot, 'core', 'remote-trust.mjs');
  if (existsSync(rtPath)) remoteTrustMod = await import(pathToFileURL(rtPath).href);
  const snapPath = join(modeRoot, 'core', 'audit-snapshot.mjs');
  if (existsSync(snapPath)) auditSnapshotMod = await import(pathToFileURL(snapPath).href);
} catch {}
const NORMALIZED_THIS_DIR = THIS_DIR.replace(/\\/g, '/').toLowerCase();
const IS_GEMINI_TOOLS_DIR = NORMALIZED_THIS_DIR.endsWith('/.gemini/config/tools');
const GEMINI_DIR = IS_GEMINI_TOOLS_DIR ? resolve(THIS_DIR, '..', '..') : join(homedir(), '.gemini');
const PORTABLE_ENGINE_PATH_HINT =
  '~/.gemini/config/plugins/mengren-master-studio/skills/pstack-mode/scripts/studio-engine.mjs';

const STUDIO_VERSION_LABEL = resolveStudioVersionLabel(THIS_DIR);
const DEFAULT_STUDIO_BASELINE_ID = 'unknown';
const MANAGED_START = '<!-- STUDIO_MANAGED_SECTION:START -->';
const MANAGED_END = '<!-- STUDIO_MANAGED_SECTION:END -->';
const FORBIDDEN_PATH_RE = /(?:^|[\\/])(?:private|private-signing|secrets|\.ssh|\.gnupg)(?:$|[\\/])/i;
const IGNORED_SCAN_DIRS = new Set([
  '.git',
  '.audit',
  '.agents',
  'node_modules',
  'target',
  '.venv',
  'venv',
  'dist',
  'build',
  'out',
  '__pycache__',
  '.dart_tool',
  '.tools',
  '.gradle',
  '.kotlin',
  '.cxx',
  '.next',
  '.nuxt',
  '.turbo',
  'private',
  'private-signing',
  'secrets',
  '.ssh',
  '.gnupg',
]);

function findRepoBaselineShortId(startDir) {
  let cur = resolve(startDir);
  for (let depth = 0; depth < 5; depth++) {
    const manifest = join(cur, '05-校验清单与安全声明', 'approved-plugin-files-sha256.json');
    if (existsSync(join(cur, '01-核心毕业插件')) && existsSync(manifest)) {
      try {
        const id = String(JSON.parse(readFileSync(manifest, 'utf8')).shortId || '')
          .trim()
          .toLowerCase();
        if (/^[0-9a-f]{12}$/.test(id)) return id;
      } catch {}
    }
    try {
      const entries = readdirSync(cur, { withFileTypes: true })
        .filter((e) => e.isDirectory())
        .map((e) => e.name.match(/^01-核心毕业插件-([0-9a-f]{12})$/i))
        .filter(Boolean)
        .map((m) => m[1].toLowerCase())
        .sort()
        .reverse();
      if (entries.length > 0) return entries[0];
    } catch (err) {
      if (!err || !['ENOENT', 'EACCES', 'EPERM'].includes(err.code)) throw err;
    }
    const parent = dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return null;
}

export function resolveCurrentStudioBaselineId() {
  const fromEnv = String(process.env.STUDIO_BASELINE_ID || '').trim();
  if (fromEnv) return fromEnv;

  if (!IS_GEMINI_TOOLS_DIR) {
    const repoId = findRepoBaselineShortId(THIS_DIR);
    if (repoId) return repoId;
  }

  const installStatePath = join(GEMINI_DIR, 'antigravity', 'studio-portable-install.json');
  if (existsSync(installStatePath)) {
    try {
      const doc = JSON.parse(readFileSync(installStatePath, 'utf8'));
      const id =
        (typeof doc?.pluginShortId === 'string' && doc.pluginShortId.trim()) ||
        (typeof doc?.studioVersion === 'string' && doc.studioVersion.trim()) ||
        (typeof doc?.baselineId === 'string' && doc.baselineId.trim()) ||
        (typeof doc?.pluginTreeSha256 === 'string' && doc.pluginTreeSha256.trim().slice(0, 12)) ||
        '';
      if (id) return id;
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        process.stderr.write(
          `[studio-project-bootstrap] warn: failed to read ${installStatePath}: ${err instanceof Error ? err.message : String(err)}\n`,
        );
      }
    }
  }

  const repoIdFallback = findRepoBaselineShortId(THIS_DIR);
  if (repoIdFallback) return repoIdFallback;
  return DEFAULT_STUDIO_BASELINE_ID;
}

function assertNotForbiddenPath(p) {
  if (FORBIDDEN_PATH_RE.test(String(p || ''))) {
    throw new Error(`FORBIDDEN_SENSITIVE_PATH_ACCESS:${p}`);
  }
}

function readExistingProfile(root) {
  const p = join(root, '.agents', 'studio-project.json');
  let lst;
  try {
    lst = lstatSync(p);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw new Error(`CORRUPT_STUDIO_PROJECT_JSON:${p}`);
  }
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`FORBIDDEN_SENSITIVE_PATH_ACCESS:${p}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(p, 'utf8'));
  } catch {
    throw new Error(`CORRUPT_STUDIO_PROJECT_JSON:${p}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`CORRUPT_STUDIO_PROJECT_JSON:${p}`);
  }
  return parsed;
}

function isSafeSubDir(root, relOrAbs, excludedSensitivePaths = []) {
  if (isExcludedOrPrivatePath(root, relOrAbs, excludedSensitivePaths)) return false;
  const abs = resolve(root, relOrAbs);
  try {
    const lst = lstatSync(abs);
    return !lst.isSymbolicLink() && lst.isDirectory();
  } catch {
    return false;
  }
}

function isSafeSubFile(root, relOrAbs, excludedSensitivePaths = []) {
  if (isExcludedOrPrivatePath(root, relOrAbs, excludedSensitivePaths)) return false;
  const abs = resolve(root, relOrAbs);
  try {
    const lst = lstatSync(abs);
    return !lst.isSymbolicLink() && lst.isFile();
  } catch {
    return false;
  }
}

function safeReadText(p, maxBytes = 65536, root = '', excludedSensitivePaths = []) {
  assertNotForbiddenPath(p);
  if (root && isExcludedOrPrivatePath(root, p, excludedSensitivePaths)) return '';
  if (!existsSync(p)) return '';
  const lst = lstatSync(p);
  if (lst.isSymbolicLink() || !lst.isFile()) return '';
  return readFileSync(p, 'utf8').slice(0, maxBytes);
}

function safeListTop(dir, excludedSensitivePaths = []) {
  assertNotForbiddenPath(dir);
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true })
    .filter((ent) => {
      if (ent.isSymbolicLink()) return false;
      if (IGNORED_SCAN_DIRS.has(ent.name) || BUILT_IN_PRIVATE_DIR_NAMES.has(ent.name.toLowerCase())) return false;
      if (FORBIDDEN_PATH_RE.test(ent.name)) return false;
      if (isExcludedOrPrivatePath(dir, ent.name, excludedSensitivePaths)) return false;
      return true;
    })
    .map((ent) => ({ name: ent.name, isDir: ent.isDirectory() }));
}

function makeSlug(name) {
  const ascii = String(name || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  if (ascii) return ascii;
  let hash = 0;
  for (const ch of String(name || 'project')) {
    hash = (hash * 31 + ch.codePointAt(0)) >>> 0;
  }
  return `project-${hash.toString(16).slice(0, 8)}`;
}

function stripTomlLineComment(line) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === '#') return line.slice(0, i);
  }
  return line;
}

function parseTomlStringArray(raw) {
  const items = [];
  const strRe = /"((?:\\.|[^"\\])*)"|'([^']*)'/g;
  let m;
  while ((m = strRe.exec(raw)) !== null) {
    const val = m[1] !== undefined ? m[1].replace(/\\(.)/g, '$1') : m[2];
    if (val) items.push(val);
  }
  return items;
}

function hasClosingBracketOutsideStrings(text) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === '[') depth++;
    else if (ch === ']') {
      depth--;
      if (depth <= 0) return true;
    }
  }
  return false;
}

function normalizeRelPosix(rel) {
  return String(rel || '')
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .replace(/\/+$/, '');
}

function globSegmentToRegex(seg) {
  const escaped = seg.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`);
}

function globPathToRegex(pattern) {
  const norm = normalizeRelPosix(pattern);
  const parts = norm.split('/').filter(Boolean);
  const body = parts
    .map((seg) => (seg === '**' ? '.*' : seg.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*')))
    .join('/');
  return new RegExp(`^${body}(?:/.*)?$`);
}

function expandWorkspacePattern(root, rawPattern, excludedSensitivePaths = []) {
  const norm = normalizeRelPosix(rawPattern);
  if (!norm || norm.split('/').some((seg) => seg === '..' || IGNORED_SCAN_DIRS.has(seg))) return [];
  if (FORBIDDEN_PATH_RE.test(norm) || isExcludedOrPrivatePath(root, norm, excludedSensitivePaths)) return [];

  if (!norm.includes('*')) {
    const abs = join(root, ...norm.split('/'));
    assertNotForbiddenPath(abs);
    if (isExcludedOrPrivatePath(root, abs, excludedSensitivePaths)) return [];
    if (existsSync(abs) && !lstatSync(abs).isSymbolicLink() && statSync(abs).isDirectory()) return [norm];
    return [];
  }

  const segments = norm.split('/').filter(Boolean);
  let frontier = [{ abs: root, rel: '' }];
  for (const seg of segments) {
    const next = [];
    const hasWildcard = seg.includes('*');
    const segRe = hasWildcard ? globSegmentToRegex(seg) : null;
    for (const cur of frontier) {
      if (!existsSync(cur.abs) || lstatSync(cur.abs).isSymbolicLink() || !statSync(cur.abs).isDirectory()) continue;
      if (!hasWildcard) {
        if (IGNORED_SCAN_DIRS.has(seg) || FORBIDDEN_PATH_RE.test(seg)) continue;
        const childRel = cur.rel ? `${cur.rel}/${seg}` : seg;
        if (isExcludedOrPrivatePath(root, childRel, excludedSensitivePaths)) continue;
        const childAbs = join(cur.abs, seg);
        assertNotForbiddenPath(childAbs);
        if (existsSync(childAbs) && !lstatSync(childAbs).isSymbolicLink() && statSync(childAbs).isDirectory()) {
          next.push({ abs: childAbs, rel: childRel });
        }
        continue;
      }
      for (const ent of readdirSync(cur.abs, { withFileTypes: true })) {
        if (ent.isSymbolicLink() || !ent.isDirectory()) continue;
        if (IGNORED_SCAN_DIRS.has(ent.name) || FORBIDDEN_PATH_RE.test(ent.name)) continue;
        if (!segRe.test(ent.name)) continue;
        const childRel = cur.rel ? `${cur.rel}/${ent.name}` : ent.name;
        if (isExcludedOrPrivatePath(root, childRel, excludedSensitivePaths)) continue;
        const childAbs = join(cur.abs, ent.name);
        assertNotForbiddenPath(childAbs);
        next.push({ abs: childAbs, rel: childRel });
      }
    }
    frontier = next;
    if (frontier.length === 0) break;
  }

  const withManifest = frontier.filter((item) => existsSync(join(item.abs, 'Cargo.toml')));
  const chosen = withManifest.length > 0 ? withManifest : frontier;
  return chosen.map((item) => item.rel);
}

export function parseCargoWorkspaceMembers(root, excludedSensitivePaths = []) {
  const absRoot = resolve(root);
  assertNotForbiddenPath(absRoot);
  const cargoPath = join(absRoot, 'Cargo.toml');
  const content = safeReadText(cargoPath, 131072, absRoot, excludedSensitivePaths);
  if (!content) return [];

  const lines = content.split(/\r?\n/);
  let inWorkspace = false;
  let activeKey = null;
  let buf = '';
  const rawMembers = [];
  const rawExclude = [];

  for (const rawLine of lines) {
    const line = stripTomlLineComment(rawLine).trim();
    if (!line) continue;

    if (activeKey) {
      buf += `\n${line}`;
      if (hasClosingBracketOutsideStrings(buf)) {
        const parsed = parseTomlStringArray(buf);
        if (activeKey === 'members') rawMembers.push(...parsed);
        else rawExclude.push(...parsed);
        activeKey = null;
        buf = '';
      }
      continue;
    }

    const sectionMatch = line.match(/^\[([^\]]+)\]$/);
    if (sectionMatch) {
      inWorkspace = sectionMatch[1].trim() === 'workspace';
      continue;
    }
    if (!inWorkspace) continue;

    const assignMatch = line.match(/^(members|exclude)\s*=\s*(.*)$/);
    if (!assignMatch) continue;
    const key = assignMatch[1];
    const rhs = assignMatch[2].trim();
    if (!rhs.startsWith('[')) continue;
    if (hasClosingBracketOutsideStrings(rhs)) {
      const parsed = parseTomlStringArray(rhs);
      if (key === 'members') rawMembers.push(...parsed);
      else rawExclude.push(...parsed);
    } else {
      activeKey = key;
      buf = rhs;
    }
  }

  if (rawMembers.length === 0) return [];

  const expanded = new Set();
  for (const pattern of rawMembers) {
    for (const rel of expandWorkspacePattern(absRoot, pattern, excludedSensitivePaths)) {
      expanded.add(rel);
    }
  }

  const excludeMatchers = rawExclude
    .map((p) => normalizeRelPosix(p))
    .filter(Boolean)
    .map((p) => globPathToRegex(p));

  const result = [];
  for (const member of expanded) {
    if (excludeMatchers.some((re) => re.test(member))) continue;
    result.push(member);
  }
  return result.sort();
}

function detectGitInfo(root) {
  const gitMarker = join(root, '.git');
  if (!existsSync(gitMarker)) return { isGit: false, branch: null, head: null, dirtyTrackedCount: 0 };
  const branch = (
    spawnSync('git', ['-C', root, 'rev-parse', '--abbrev-ref', 'HEAD'], { encoding: 'utf8' }).stdout || ''
  ).trim();
  const head = (
    spawnSync('git', ['-C', root, 'rev-parse', '--short', 'HEAD'], { encoding: 'utf8' }).stdout || ''
  ).trim();
  const stOut = (
    spawnSync('git', ['-C', root, 'status', '--short', '--untracked-files=no'], { encoding: 'utf8' }).stdout || ''
  ).trim();
  const dirtyLines = stOut ? stOut.split(/\r?\n/).filter(Boolean) : [];
  return { isGit: true, branch, head, dirtyTrackedCount: dirtyLines.length };
}

function detectExistingVerifySkills(root, excludedSensitivePaths = []) {
  const skillsDirRel = '.agents/skills';
  if (!isSafeSubDir(root, skillsDirRel, excludedSensitivePaths)) return [];
  const skillsDir = join(root, '.agents', 'skills');
  const found = [];
  for (const ent of readdirSync(skillsDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (ent.isSymbolicLink() || !ent.isDirectory() || !ent.name.startsWith('verify-')) continue;
    const skillMdRel = `.agents/skills/${ent.name}/SKILL.md`;
    if (!isSafeSubFile(root, skillMdRel, excludedSensitivePaths)) continue;
    const featRel = `.agents/skills/${ent.name}/features/README.md`;
    found.push({
      name: ent.name,
      skillMdRel,
      featureMapRel: isSafeSubFile(root, featRel, excludedSensitivePaths) ? featRel : null,
    });
  }
  return found;
}

export function inspectProject(projectDir, overrides = {}) {
  const root = resolve(projectDir);
  assertNotForbiddenPath(root);
  if (!existsSync(root)) throw new Error(`PROJECT_DIR_NOT_FOUND:${root}`);

  const prevProfile = readExistingProfile(root);
  const excludedSensitivePaths = [
    ...new Set([
      ...(Array.isArray(prevProfile?.excludedSensitivePaths) ? prevProfile.excludedSensitivePaths : []),
      ...(Array.isArray(overrides.excludedSensitivePaths) ? overrides.excludedSensitivePaths : []),
    ]),
  ];

  const topAll = readdirSync(root, { withFileTypes: true }).filter(
    (e) =>
      !e.isSymbolicLink() &&
      !FORBIDDEN_PATH_RE.test(e.name) &&
      !isExcludedOrPrivatePath(root, e.name, excludedSensitivePaths),
  );
  const topNames = new Set(topAll.map((x) => x.name));
  const top = safeListTop(root, excludedSensitivePaths);
  const dirName = basename(root);
  const slug = overrides.slug || makeSlug(dirName);
  const displayName = overrides.displayName || dirName;

  const techStack = [];
  const platforms = [];
  const entrypoints = [];
  const testCommands = [];
  const buildCommands = [];
  const candidateBuildCommands = [];
  const releaseCommands = [];
  const verifyCommands = [];
  const fullAcceptCommands = [];
  const fullAcceptByPlatform = { desktop: [], android: [], web: [], server: [] };
  const robotCommands = { all: [], desktop: [], android: [], web: [], server: [] };
  const moduleMap = [];
  const sensitiveBoundaries = [];

  const pushFullAcceptByPlat = (entry, hint = '') => {
    if (!fullAcceptCommands.includes(entry)) fullAcceptCommands.push(entry);
    const s = `${entry} ${hint}`.toLowerCase();
    const hits = [];
    if (/(?:android|mobile|apk)/.test(s)) hits.push('android');
    if (/(?:desktop|windows|tauri|electron)/.test(s)) hits.push('desktop');
    if (/(?:\bweb\b|browser)/.test(s)) hits.push('web');
    if (/(?:\bserver\b|backend)/.test(s)) hits.push('server');
    if (hits.length === 1) {
      if (!fullAcceptByPlatform[hits[0]].includes(entry)) {
        fullAcceptByPlatform[hits[0]].push(entry);
      }
      if (!robotCommands[hits[0]].includes(entry)) {
        robotCommands[hits[0]].push(entry);
      }
    } else if (!robotCommands.all.includes(entry)) {
      robotCommands.all.push(entry);
    }
  };

  if (topNames.has('package.json')) {
    try {
      const pkg = JSON.parse(safeReadText(join(root, 'package.json'), 65536, root, excludedSensitivePaths));
      techStack.push('Node.js / JavaScript');
      if (
        pkg.devDependencies?.typescript ||
        pkg.dependencies?.typescript ||
        existsSync(join(root, 'tsconfig.json')) ||
        existsSync(join(root, 'app', 'tsconfig.json'))
      ) {
        techStack.push('TypeScript');
      }
      if (pkg.scripts?.test) testCommands.push('npm test');
      if (pkg.scripts?.typecheck) verifyCommands.push('npm run typecheck');
      if (pkg.scripts?.lint) verifyCommands.push('npm run lint');
      if (pkg.scripts?.build) buildCommands.push('npm run build');
      if (pkg.scripts?.['verify:gate']) verifyCommands.push('npm run verify:gate');
      if (pkg.scripts?.['verify:doctor']) verifyCommands.push('npm run verify:doctor');
      for (const [sName, sVal] of Object.entries(pkg.scripts || {})) {
        const valStr = String(sVal || '');
        if (/^(?:release(?::\S+)?|deploy(?::\S+)?|publish(?::\S+)?|build:release)$/i.test(sName)) {
          releaseCommands.push(`npm run ${sName}`);
        }
        if (
          /^(?:build:(?:test|debug|dev|candidate|local)|tauri:dev)$/i.test(sName) ||
          (/^build\b/i.test(sName) && /(?:--no-bundle|--debug|--test)/i.test(valStr))
        ) {
          candidateBuildCommands.push(`npm run ${sName}`);
        }
        if (
          /^(?:verify:(?:accept|full|all|e2e|robot|android|desktop|web|server)(?::\S+)?|robot:(?:desktop|android|mobile|web|server|all|full)|test:(?:e2e|accept|full|all)(?::\S+)?|accept(?::\S+)?|e2e(?::full|:all|:robot|:desktop|:android|:web|:server)?)$/i.test(
            sName,
          ) ||
          /e2e-robot|accept-robot/i.test(valStr)
        ) {
          pushFullAcceptByPlat(`npm run ${sName}`, valStr);
        }
      }
      if (pkg.main) entrypoints.push(pkg.main);
    } catch {}
  }

  for (const relScript of [
    'release.sh',
    'scripts/release.sh',
    'scripts/release.ps1',
    'scripts/deploy.sh',
    'scripts/deploy-prod.sh',
  ]) {
    if (isSafeSubFile(root, relScript, excludedSensitivePaths)) {
      releaseCommands.push(relScript);
    }
  }
  const discoveredRobots = [];
  for (const dirName of ROBOT_SCAN_SAFE_DIRS) {
    scanRobotScriptsInDir(root, dirName, excludedSensitivePaths, discoveredRobots, 0);
  }
  for (const relFile of discoveredRobots) {
    pushFullAcceptByPlat(relFile);
  }

  const workspaceMembers = topNames.has('Cargo.toml') ? parseCargoWorkspaceMembers(root, excludedSensitivePaths) : [];
  if (topNames.has('Cargo.toml')) {
    if (workspaceMembers.length > 0) {
      techStack.push('Rust (Cargo Workspace)');
      testCommands.push('cargo test --workspace');
      verifyCommands.push('cargo fmt --all -- --check', 'cargo clippy --workspace --all-targets -- -D warnings');
      buildCommands.push('cargo build --workspace');
    } else {
      techStack.push('Rust (Cargo)');
      testCommands.push('cargo test');
      verifyCommands.push('cargo clippy --all-targets -- -D warnings');
      buildCommands.push('cargo build');
    }
    entrypoints.push('Cargo.toml');
  }

  if (topNames.has('pubspec.yaml') || (topNames.has('app') && existsSync(join(root, 'app', 'pubspec.yaml')))) {
    techStack.push('Flutter / Dart');
    platforms.push('Desktop', 'Mobile');
    verifyCommands.push('flutter analyze');
    testCommands.push('flutter test');
    if (existsSync(join(root, 'app', 'lib', 'main.dart'))) entrypoints.push('app/lib/main.dart');
    else if (existsSync(join(root, 'lib', 'main.dart'))) entrypoints.push('lib/main.dart');
  }

  if (
    existsSync(join(root, 'src-tauri')) ||
    (topNames.has('app') && existsSync(join(root, 'app', 'src-tauri'))) ||
    existsSync(join(root, 'apps', 'windows', 'src-tauri')) ||
    existsSync(join(root, 'apps', 'desktop', 'src-tauri'))
  ) {
    techStack.push('Tauri (Rust + WebView)');
    platforms.push('Windows', 'macOS/Linux');
    candidateBuildCommands.push('npx tauri build --no-bundle');
    if (existsSync(join(root, 'app', 'src', 'main.ts'))) entrypoints.push('app/src/main.ts');
    if (existsSync(join(root, 'app', 'src-tauri', 'src', 'lib.rs'))) entrypoints.push('app/src-tauri/src/lib.rs');
  }

  const hasAppsWindows = isSafeSubDir(root, 'apps/windows', excludedSensitivePaths);
  if (hasAppsWindows) {
    platforms.push('Windows');
  }

  const hasAppsAndroid = isSafeSubDir(root, 'apps/android', excludedSensitivePaths);
  const androidGradleCandidates = [
    'apps/android/build.gradle.kts',
    'apps/android/build.gradle',
    'apps/android/app/build.gradle.kts',
    'apps/android/app/build.gradle',
    'android/build.gradle.kts',
    'android/build.gradle',
    'android/app/build.gradle.kts',
    'android/app/build.gradle',
  ];
  const matchedAndroidGradle = androidGradleCandidates.find((rel) => isSafeSubFile(root, rel, excludedSensitivePaths));
  if (hasAppsAndroid || matchedAndroidGradle) {
    platforms.push('Android');
    techStack.push('Android');
    if (matchedAndroidGradle) entrypoints.push(matchedAndroidGradle);
    else if (isSafeSubDir(root, 'apps/android/app', excludedSensitivePaths)) entrypoints.push('apps/android/app');
  }

  if (topNames.has('requirements.txt') || topNames.has('pyproject.toml') || topNames.has('main.py')) {
    techStack.push('Python');
    const winVenv = join(root, '.venv', 'Scripts', 'python.exe');
    const posixVenv = join(root, '.venv', 'bin', 'python');
    const pyCmd = existsSync(winVenv)
      ? '.venv\\Scripts\\python.exe'
      : existsSync(posixVenv)
        ? '.venv/bin/python'
        : 'python';
    if (existsSync(join(root, 'tests', 'conftest.py')) || existsSync(join(root, 'pytest.ini'))) {
      testCommands.push(`${pyCmd} -m pytest -q`);
    } else if (existsSync(join(root, 'tests'))) {
      testCommands.push(`${pyCmd} -m unittest discover -s tests`);
    }
    if (existsSync(join(root, 'main.py'))) entrypoints.push('main.py');
    if (existsSync(join(root, 'app', 'main.py'))) entrypoints.push('app/main.py');
    if (existsSync(join(root, 'build.py'))) buildCommands.push(`${pyCmd} build.py`);
  }

  if (topNames.has('go.mod')) {
    techStack.push('Go');
    testCommands.push('go test ./...');
    verifyCommands.push('go vet ./...');
    buildCommands.push('go build ./...');
    entrypoints.push('go.mod');
  }

  if (topNames.has('pom.xml') || topNames.has('build.gradle') || topNames.has('build.gradle.kts')) {
    techStack.push('Java / JVM');
    if (topNames.has('pom.xml')) testCommands.push('mvn test');
    else {
      testCommands.push('./gradlew test');
      const rootGradle = safeReadText(
        join(root, topNames.has('build.gradle.kts') ? 'build.gradle.kts' : 'build.gradle'),
        65536,
        root,
        excludedSensitivePaths,
      );
      if (
        /com\.android\./i.test(rootGradle) ||
        isSafeSubFile(root, 'app/src/main/AndroidManifest.xml', excludedSensitivePaths)
      ) {
        platforms.push('Android');
        techStack.push('Android');
      }
    }
  }

  if (topNames.has('manifest.json') && isSafeSubDir(root, 'src', excludedSensitivePaths)) {
    techStack.push('Browser / Obsidian Plugin');
    entrypoints.push('manifest.json');
  }

  if (!platforms.length) {
    platforms.push(process.platform === 'win32' ? 'Windows' : process.platform === 'darwin' ? 'macOS' : 'Linux');
  }

  if (
    readdirSync(root, { withFileTypes: true }).some(
      (e) => e.isDirectory() && /^(?:private|private-signing|secrets)$/i.test(e.name),
    )
  ) {
    sensitiveBoundaries.push(
      '检测到敏感子目录（private / private-signing / secrets），严禁在未授权扫描、快照或外部共享中读取或导出',
    );
  }

  for (const item of top) {
    if (item.isDir) moduleMap.push(item.name + '/');
  }

  const ruleFiles = ['AGENTS.md', 'CLAUDE.md', 'GEMINI.md'].filter((f) => topNames.has(f));
  const existingVerifySkills = detectExistingVerifySkills(root, excludedSensitivePaths);
  const git = detectGitInfo(root);

  return {
    schema: 1,
    projectName: displayName,
    slug,
    rootDir: root,
    techStack: overrides.techStack || [...new Set(techStack)],
    platforms: overrides.platforms || [...new Set(platforms)],
    workspaceMembers: overrides.workspaceMembers || workspaceMembers,
    excludedSensitivePaths,
    git,
    existingRuleFiles: ruleFiles,
    moduleMap: overrides.moduleMap || moduleMap,
    entrypoints: overrides.entrypoints || [...new Set(entrypoints)],
    commands: {
      build: overrides.buildCommands || [...new Set(buildCommands)],
      candidateBuild: overrides.candidateBuildCommands || [...new Set(candidateBuildCommands)],
      release: overrides.releaseCommands || [...new Set(releaseCommands)],
      test: overrides.testCommands || [...new Set(testCommands)],
      verify: overrides.verifyCommands || [...new Set(verifyCommands)],
      fullAccept: overrides.fullAcceptCommands || [...new Set(fullAcceptCommands)],
      fullAcceptByPlatform: overrides.fullAcceptByPlatform || fullAcceptByPlatform,
      robot: overrides.robotCommands || robotCommands,
    },
    sensitiveBoundaries: overrides.sensitiveBoundaries || sensitiveBoundaries,
    releaseBoundaries: overrides.releaseBoundaries || [],
    existingVerifySkills,
    initialized: existsSync(join(root, '.agents', 'studio-project.json')),
    hasAuditDir: existsSync(join(root, '.audit')),
    hasLessonsIndex: existsSync(join(root, '.audit', 'lessons-regression-index.json')),
  };
}

function mergeUniqueStrings(...lists) {
  const out = [];
  for (const list of lists) {
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      const s = typeof item === 'string' ? item.trim() : '';
      if (s && !out.includes(s)) out.push(s);
    }
  }
  return out;
}

function classifyRobotEntryPlatform(entry) {
  const s = String(entry || '').toLowerCase();
  const hits = [];
  if (/(?:android|mobile|apk|adb)/.test(s)) hits.push('android');
  if (/(?:desktop|windows|tauri|electron|win32)/.test(s)) hits.push('desktop');
  if (/(?:\bweb\b|browser)/.test(s)) hits.push('web');
  if (/(?:\bserver\b|backend)/.test(s)) hits.push('server');
  return hits.length === 1 ? hits[0] : 'all';
}

function normalizeRobotCommandsObject(rawRobot) {
  const out = { all: [], desktop: [], android: [], web: [], server: [] };
  if (!rawRobot) return out;
  const pushItem = (val, bucket = null) => {
    const arr = typeof val === 'string' ? [val] : Array.isArray(val) ? val : [];
    for (const item of arr) {
      const s = typeof item === 'string' ? item.trim() : '';
      if (!s) continue;
      const target = bucket || classifyRobotEntryPlatform(s);
      if (!Array.isArray(out[target])) out[target] = [];
      if (!out[target].includes(s)) out[target].push(s);
    }
  };
  if (typeof rawRobot === 'string' || Array.isArray(rawRobot)) {
    pushItem(rawRobot, null);
    return out;
  }
  if (typeof rawRobot === 'object') {
    const alias = {
      all: 'all',
      general: 'all',
      desktop: 'desktop',
      windows: 'desktop',
      android: 'android',
      mobile: 'android',
      web: 'web',
      server: 'server',
    };
    for (const [k, v] of Object.entries(rawRobot)) {
      const lk = String(k || '')
        .trim()
        .toLowerCase();
      if (!lk) continue;
      const target = alias[lk] || lk;
      pushItem(v, target);
    }
  }
  return out;
}

function mergeProjectCommands(prevCmds, nextCmds) {
  const prev = prevCmds && typeof prevCmds === 'object' ? prevCmds : {};
  const next = nextCmds && typeof nextCmds === 'object' ? nextCmds : {};
  const merged = { ...prev };

  for (const key of ['build', 'candidateBuild', 'release', 'test', 'verify']) {
    merged[key] = mergeUniqueStrings(prev[key], next[key]);
  }

  const prevByPlat =
    prev.fullAcceptByPlatform && typeof prev.fullAcceptByPlatform === 'object' ? prev.fullAcceptByPlatform : {};
  const nextByPlat =
    next.fullAcceptByPlatform && typeof next.fullAcceptByPlatform === 'object' ? next.fullAcceptByPlatform : {};
  const prevRobot = normalizeRobotCommandsObject(prev.robot);
  const nextRobot = normalizeRobotCommandsObject(next.robot);

  const mergedByPlat = { desktop: [], android: [], web: [], server: [] };
  const mergedRobot = { all: [], desktop: [], android: [], web: [], server: [] };
  const allPlatKeys = [
    ...new Set([
      'desktop',
      'android',
      'web',
      'server',
      ...Object.keys(prevByPlat),
      ...Object.keys(nextByPlat),
      ...Object.keys(prevRobot).filter((k) => k !== 'all'),
      ...Object.keys(nextRobot).filter((k) => k !== 'all'),
    ]),
  ];

  const platEntrySet = new Set();
  for (const plat of allPlatKeys) {
    const combined = mergeUniqueStrings(prevByPlat[plat], prevRobot[plat], nextByPlat[plat], nextRobot[plat]);
    mergedByPlat[plat] = combined;
    mergedRobot[plat] = [...combined];
    for (const e of combined) platEntrySet.add(e);
  }

  const prevFullAccept = mergeUniqueStrings(prev.fullAccept, next.fullAccept);
  const generalPool = mergeUniqueStrings(prevRobot.all, nextRobot.all);
  for (const entry of prevFullAccept) {
    if (platEntrySet.has(entry)) continue;
    const plat = classifyRobotEntryPlatform(entry);
    if (plat === 'all') {
      if (!generalPool.includes(entry)) generalPool.push(entry);
    } else {
      if (!mergedByPlat[plat].includes(entry)) mergedByPlat[plat].push(entry);
      if (!mergedRobot[plat].includes(entry)) mergedRobot[plat].push(entry);
      platEntrySet.add(entry);
    }
  }
  mergedRobot.all = generalPool;
  merged.fullAcceptByPlatform = mergedByPlat;
  merged.robot = mergedRobot;
  merged.fullAccept = mergeUniqueStrings(prevFullAccept, mergedRobot.all, ...allPlatKeys.map((k) => mergedRobot[k]));

  return merged;
}

function upsertManagedSection(filePath, managedBody, fullFallbackDoc, root = '', excludedSensitivePaths = []) {
  if (root && isExcludedOrPrivatePath(root, filePath, excludedSensitivePaths)) {
    throw new Error(`FORBIDDEN_SENSITIVE_PATH_ACCESS:${filePath}`);
  }
  const wrapped = `${MANAGED_START}\n${managedBody.trim()}\n${MANAGED_END}`;
  let lst = null;
  try {
    lst = lstatSync(filePath);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }
  if (lst && lst.isSymbolicLink()) {
    throw new Error(`FORBIDDEN_SENSITIVE_PATH_ACCESS:${filePath}`);
  }
  if (!lst) {
    writeFileSync(filePath, fullFallbackDoc, 'utf8');
    return 'created';
  }
  const existing = readFileSync(filePath, 'utf8');
  const startIdx = existing.indexOf(MANAGED_START);
  const endIdx = existing.indexOf(MANAGED_END);
  if (startIdx !== -1 && endIdx !== -1 && endIdx > startIdx) {
    const before = existing.slice(0, startIdx);
    const after = existing.slice(endIdx + MANAGED_END.length);
    writeFileSync(filePath, `${before}${wrapped}${after}`, 'utf8');
    return 'updated_managed';
  }
  const sep = existing.endsWith('\n') ? '\n' : '\n\n';
  writeFileSync(filePath, `${existing}${sep}${wrapped}\n`, 'utf8');
  return 'appended_managed';
}

function ensureGitLocalExclude(root) {
  const gitDir = join(root, '.git');
  if (!existsSync(gitDir) || !statSync(gitDir).isDirectory()) return { updated: false, reason: 'NOT_GIT_DIR' };
  const gitignoreText = safeReadText(join(root, '.gitignore'));
  const excludePath = join(gitDir, 'info', 'exclude');
  mkdirSync(join(gitDir, 'info'), { recursive: true });
  const cur = existsSync(excludePath) ? readFileSync(excludePath, 'utf8') : '';
  const needed = [];
  if (!/(?:^|\n)\.audit\/?(?:\r?\n|$)/.test(gitignoreText) && !/(?:^|\n)\.audit\/?(?:\r?\n|$)/.test(cur)) {
    needed.push('.audit/');
  }
  if (needed.length === 0) return { updated: false, reason: 'ALREADY_EXCLUDED' };
  const prefix = cur && !cur.endsWith('\n') ? '\n' : '';
  const block = `${prefix}\n# Master Studio local runtime audit ledgers (kept out of git commits)\n${needed.join('\n')}\n`;
  writeFileSync(excludePath, cur + block, 'utf8');
  return { updated: true, added: needed };
}

export function bootstrapProject(projectDir, overrides = {}) {
  const rootAbs = resolve(projectDir);
  assertNotForbiddenPath(rootAbs);
  const prevProfile = readExistingProfile(rootAbs);
  const info = inspectProject(projectDir, overrides);
  const root = info.rootDir;
  const actions = [];
  const currentBaseline = resolveCurrentStudioBaselineId();

  mkdirSync(join(root, '.agents', 'rules'), { recursive: true });
  mkdirSync(join(root, '.audit'), { recursive: true });

  const excludeRes = ensureGitLocalExclude(root);
  if (excludeRes.updated) actions.push(`git-info-exclude:+${excludeRes.added.join(',')}`);

  const mergedProjectName = overrides.displayName || prevProfile?.projectName || info.projectName;
  const mergedSlug = overrides.slug || prevProfile?.slug || info.slug;
  const mergedCommands = prevProfile ? mergeProjectCommands(prevProfile.commands, info.commands) : info.commands;
  const mergedSensitiveBoundaries = mergeUniqueStrings(prevProfile?.sensitiveBoundaries, info.sensitiveBoundaries);
  const mergedReleaseBoundaries = mergeUniqueStrings(prevProfile?.releaseBoundaries, info.releaseBoundaries);
  const mergedExcludedSensitivePaths = mergeUniqueStrings(
    prevProfile?.excludedSensitivePaths,
    info.excludedSensitivePaths,
    overrides.excludedSensitivePaths,
  );
  const mergedAllowedIgnoredTests =
    overrides.allowedIgnoredTests !== undefined
      ? overrides.allowedIgnoredTests
      : Array.isArray(prevProfile?.allowedIgnoredTests)
        ? prevProfile.allowedIgnoredTests
        : [];
  const mergedProfiles = mergeUniqueStrings(prevProfile?.profiles, overrides.profiles);

  const prevSkillRel = prevProfile?.verifySkill?.skillMdRel;
  const prevSkillExists = Boolean(prevSkillRel && isSafeSubFile(root, prevSkillRel, mergedExcludedSensitivePaths));
  const primaryVerifySkill = prevSkillExists
    ? prevProfile.verifySkill
    : info.existingVerifySkills.length > 0
      ? info.existingVerifySkills[0]
      : prevSkillRel
        ? prevProfile.verifySkill
        : {
            name: `verify-${mergedSlug}`,
            skillMdRel: `.agents/skills/verify-${mergedSlug}/SKILL.md`,
            featureMapRel: `.agents/skills/verify-${mergedSlug}/features/README.md`,
          };

  const skillDir = join(root, '.agents', 'skills', primaryVerifySkill.name);
  const featDir = join(skillDir, 'features');
  mkdirSync(featDir, { recursive: true });

  const testLines = mergedCommands.test.length
    ? mergedCommands.test.map((c) => `- \`${c}\``).join('\n')
    : '- 按本项目技术栈执行对应自动化测试命令';
  const verifyLines = mergedCommands.verify.length
    ? mergedCommands.verify.map((c) => `- \`${c}\``).join('\n')
    : '- 驱动真实用户入口并读回可观察结果';
  const fullAcceptLines = mergedCommands.fullAccept.length
    ? mergedCommands.fullAccept.map((c) => `- \`${c}\``).join('\n')
    : '- ⚠ 尚未配置全功能验收机器人（MISSING_FULL_ACCEPT_ROBOT）：打包/发版/装机/投桌面已由本地护栏拦截，必须先设计并登记全功能验收机器人（如 `npm run verify:accept` / `scripts/e2e-robot.mjs`）';
  const robotPlatEntries = Object.entries(mergedCommands.robot || {})
    .filter(([, list]) => Array.isArray(list) && list.length > 0)
    .map(([plat, list]) => `- **${plat}**：${list.map((c) => `\`${c}\``).join('、')}`);
  const robotPlatLines = robotPlatEntries.length ? `\n### 检测机器人按端入口\n${robotPlatEntries.join('\n')}\n` : '';
  const buildLines = mergedCommands.build.length
    ? mergedCommands.build.map((c) => `- \`${c}\``).join('\n')
    : '- 本项目为脚本/轻量工程，无需单独二进制构建';
  const boundaryLines = mergedSensitiveBoundaries.length
    ? mergedSensitiveBoundaries.map((b) => `- ${b}`).join('\n')
    : '- 严禁修改正式用户数据、泄露密钥/凭证或未经授权覆盖正式发布产物';

  const managedSkillBlock = `### 全功能检测机器人三层架构与标准 JSON 证据契约（${STUDIO_VERSION_LABEL} / ${currentBaseline}）
- **Quick / Release 双轨与三层指纹隔离**：日常开发默认走 **Quick 单端轨道**（10~20 分钟快速闭环，仍强制真窗截图+零乱码），正式发版/跨多端自动切 **Release 全端轨道**；工作区按 \`productCodeDigest\` / \`testScriptDigest\` / \`docsDigest\` 三层隔离，调整测试脚本或文档不连坐作废产品回执。
- **内置标准探针 \`studio-probes\` 一行接入**：GUI 项目可直接调用全局 \`tools/studio-probes.mjs\`（或插件内 \`probes/gui-evidence.mjs\`，支持 \`file\` / \`cdp\` / \`adb\` / \`playwright\` 四模），一行自动输出合规 JSON、零依赖像素验图与零乱码 \`contentIntegrity\` 并打印 \`STUDIO_QA_REPORT=\`。
- **L1 核心单测 + CLI 真跑**：覆盖核心库/Workspace 单元测试与真实 CLI/协议端到端调用；合法重型 \`#[ignore]\` 测试必须在 \`.agents/studio-project.json\` 的 \`allowedIgnoredTests\` 中显式登记白名单与原因，禁止无登记跳过。
- **L2 桌面进程与 UI 探针**：真实拉起桌面进程与界面窗口，执行核心交互链路、状态读回、延迟观测与干净退出核查，严禁用纯静态编译或 mock 顶替。
- **L3 Android adb 帧率与零崩溃探针**：通过真实 \`adb\` 设备/模拟器完成安装、启动、关键页面操作，采集帧率/丢帧（\`gfxinfo\`）、启动与切换耗时及 \`logcat\` 零崩溃/零 ANR 证据。
- **标准 JSON 证据契约**：各层机器人统一输出结构化 JSON 报告至 \`.audit/\`，必须包含 \`schema\`、\`platform\`、\`startedAt\`/\`finishedAt\`、\`cases[]\`（逐过程操作轨迹与断言值）、\`metrics\`（含最差 Top 3 极值）、\`anomalies[]\` 与 \`verdict\`。

### ${STUDIO_VERSION_LABEL} 三道硬底线、分层信任根与反假绿 4.0（兼容 2.0/3.0）
- **底线 1 · Fail-Closed 缺机器人拦截（\`MISSING_FULL_ACCEPT_ROBOT\`）与真运行回执**：凡缺少有效全功能检测机器人或登记脚本缺失/空壳，正式发版、本机/真机装机、桌面交付与 \`Stop\` 终审一律拦截；严禁 \`cargo test\`、\`node --test\`、\`node -e\`、\`vitest/jest\`、\`gradlew testUnitTest\`、普通 \`pytest\` 或 \`--skip\` 参数顶替真机验收（\`UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY\`）。
- **底线 2 · 反假绿 4.0 真窗实见 + 像素验图 + 零乱码内容审计**：GUI 端验收严禁无头/隐藏窗口盲跑、严禁仅失败态截屏、严禁 \`allow*Mask\`/\`allowHeadlessCi\` 等报告内自我豁免后门与 \`count > 0\` 浅断言；\`file\` 模式仅作离线预检不可充当运行证据，必须落盘真实通过态非纯色/非黑屏/非白屏截图（PNG/JPEG/WebP），并输出零乱码可见文本内容完整性审计（\`contentIntegrity\`），由 \`studio-engine.mjs audit-qa-report\` 0 违规通过后签发 \`schema: 5\` 防伪回执并按磁盘哈希逐图复核。
- **底线 3 · 门禁 9 视觉目检、分层信任根与严禁打补丁铁律**：L2+ GUI 改动签发 \`schema: 5\` 通过态真图后，交付前须由研发总管或 \`pstack-qa-monkey\` 调用 \`read_file\` 亲自目检至少 1 张本次通过态截图（纯目检熔断在看图后即时自动解锁免重跑）；本地层承担护栏与事后快照篡改检出，远端仓库推送终审交分支保护 + CI；遇真实外部阻塞走 \`studio-engine.mjs report-blocker\` 附真实报错与 \`>=2\` 选项免误熔断；严禁打补丁式修复，必须系统级根治防复发。`;

  const fullSkillMd = `---
name: ${primaryVerifySkill.name}
description: ${mergedProjectName} 项目专属真实验证入口、门禁与功能地图技能。凡在本项目修改代码、规则、配置或打包流程后，交付前必须激活本技能执行真实运行取证。
---

# ${mergedProjectName} · 项目专属验证技能 (\`${primaryVerifySkill.name}\`)

## 1. Doctor（开工前只读诊断）
- 核对项目路径、Git 状态（\`git status --short\`，尊重未提交改动与并发窗口）及运行依赖是否齐备。
- 读取本项目既有文档：${info.existingRuleFiles.length ? info.existingRuleFiles.map((f) => `\`${f}\``).join('、') : '`AGENTS.md`'}、\`.agents/studio-project.json\` 与 \`.audit/lessons-regression-index.json\`。

## 2. Drive（真实编译、测试与验收命令）
### 自动化测试
${testLines}

### 静态/门禁核查
${verifyLines}

### 全功能验收机器人（测试版产出后、发正式版前必跑）
${fullAcceptLines}
${robotPlatLines}
${MANAGED_START}
${managedSkillBlock}
${MANAGED_END}

### 构建/打包入口
${buildLines}

## 3. Evidence & Regression（证据与防复发闭环）
- 使用本机已安装的全局毕业引擎执行全闭环：
  \`node "${PORTABLE_ENGINE_PATH_HINT}" intake|audit-verify-skill|freeze-and-verify|audit-qa-report|sync-regressions|backfill-lesson|verify-delivery\`
- 所有首败红灯、冻结校验、验证通过与历史错误回归统一沉淀在项目独立目录 \`.audit/\`，严禁与其他项目混用。

## 4. 数据安全与敏感边界
${boundaryLines}

## 5. 功能地图索引
- 详见 [\`features/README.md\`](./features/README.md)。
`;
  const skillMdPath = join(root, primaryVerifySkill.skillMdRel);
  mkdirSync(dirname(skillMdPath), { recursive: true });
  const skillAction = upsertManagedSection(
    skillMdPath,
    managedSkillBlock,
    fullSkillMd,
    root,
    mergedExcludedSensitivePaths,
  );
  actions.push(`${skillAction}:${primaryVerifySkill.skillMdRel}`);

  const featureMapPath = join(featDir, 'README.md');
  if (!existsSync(featureMapPath)) {
    const workspaceMapLine = info.workspaceMembers.length
      ? `\n- **Workspace 成员**：${info.workspaceMembers.map((m) => `\`${m}\``).join('、')}`
      : '';
    const featureMapMd = `# ${mergedProjectName} · 架构与用户视角功能地图

- **真实项目目录**：\`${root}\`
- **主要技术栈**：${info.techStack.join(' / ') || '通用项目'}
- **适用平台**：${info.platforms.join(' / ')}
- **核心入口**：${info.entrypoints.map((e) => `\`${e}\``).join('、') || '见目录地图'}
- **模块地图**：${info.moduleMap.map((m) => `\`${m}\``).join('、') || '见项目根目录'}${workspaceMapLine}
- **项目专属规则**：${info.existingRuleFiles.length ? info.existingRuleFiles.map((f) => `\`${f}\``).join('、') : '`AGENTS.md`'}

## 验收与防污染红线
${boundaryLines}
`;
    writeFileSync(featureMapPath, featureMapMd, 'utf8');
    actions.push(`created:.agents/skills/${primaryVerifySkill.name}/features/README.md`);
  }

  const governanceRulePath = join(root, '.agents', 'rules', 'studio-governance.md');
  const managedGovBlock = `## 受管标准治理条款（${STUDIO_VERSION_LABEL} / ${currentBaseline}）
- **${STUDIO_VERSION_LABEL} 三道硬底线 + 分层信任根 + Quick/Release 双轨 + 三层指纹隔离**：日常开发默认走 Quick 单端轨道（仍强制真窗截图+零乱码），正式发版/跨多端切 Release 全端轨道；工作区按产品代码/测试脚本/文档三层指纹隔离，修改测试脚本或文档不连坐作废已绿产品回执；本地层提供即时护栏与事后快照篡改检出，远端仓推送终审交分支保护 + CI；坚持严禁打补丁、必须系统级状态机根治防复发。
- **Fail-Closed 缺机器人拦截（\`MISSING_FULL_ACCEPT_ROBOT\`）**：缺少有效全功能检测机器人时，正式构建/发版、本机/真机装机、桌面交付与 \`Stop\` 终审一律拦截。
- **反假绿 4.0 与 \`schema: 5\` 视觉/内容联动审计（含 \`studio-probes\` 一行接入与门禁 9 视觉目检）**：严禁用纯单元测试（\`cargo test\` / \`node --test\` / \`node -e\` / \`--skip\`）顶替真机验收；GUI 验收优先接入内置 \`tools/studio-probes.mjs\`，\`file\` 模式仅作离线预检，严禁无头/隐藏窗口盲测，必须产出真实通过态非纯色截图与零乱码 \`contentIntegrity\` 审计，经 \`studio-engine.mjs audit-qa-report\` 0 违规通过签发 \`schema: 5\` 防伪回执，并由总管或 \`pstack-qa-monkey\` 经 \`read_file\` 亲自目检截图后放行。
- **自治止损与零摩擦经验沉淀**：同命令零改码连败 2 次自动早停；遇真实外部阻塞走 \`studio-engine.mjs report-blocker\` 附真报错与 \`>=2\` 选项免误熔断；红→绿修复自动沉淀至 \`.audit/lessons.jsonl\`，上下文偏重自动落盘 \`.audit/handoff-latest.md\`；私密目录与 \`excludedSensitivePaths\` 永久零触碰。`;

  const fullGovText = `# ${mergedProjectName} · 大师研发体系项目承接规则

1. **继承全局宪章 + 独立业务边界**：本项目自动继承全局 \`mengren-master-studio\`（${STUDIO_VERSION_LABEL}）全自动研发治理引擎，但所有业务规则、历史错误与回归测试严格隔离在本项目内，严禁与其他项目串味。
2. **跨模型/新窗口接手必读顺序**：开工前依次读取 ${info.existingRuleFiles.length ? info.existingRuleFiles.map((f) => `\`${f}\``).join(' → ') + ' → ' : '`AGENTS.md` → '}\`.agents/studio-project.json\` → \`${primaryVerifySkill.skillMdRel}\` → \`.audit/lessons-regression-index.json\` → \`.audit/checkpoints/latest.json\`（若有未完结任务优先经 \`studio-engine.mjs resume\` 校验代次锁并先核验外部结果后续跑；已完结不误续；损坏须显式核对，不继承旧窗口权限、令牌或敏感内容，绝不让老板重复讲背景）。
3. **强制闭环、全功能验收机器人与反假绿硬锁**：非纯问答任务必须通过全局引擎 \`studio-engine.mjs\` 完成「验收合同 \`intake\` → 验证技能静态审计 \`audit-verify-skill\` → 首败留证 → 最小根因修复 → 回归固化 → 冻结复验 \`freeze-and-verify\` → 反假绿报告审计 \`audit-qa-report\` → 反事实经验沉淀 \`backfill-lesson\` → 交付终审 \`verify-delivery\`」；任何软件项目都必须设计并维护「全功能验收机器人」，发布测试版后必须由 AI 跑通全功能验收机器人至 100% 全绿并经总管亲自核验最差 Top 3 极值与逐过程轨迹（查出问题自动修彻底重跑，放水事故双单连坐，严禁让老板在中间测试反馈），只有全部通过后才可发布正式版；连续 2 次同类失败立即触发两败拆前提。
4. **本项目专属数据与发布红线**：
${(mergedSensitiveBoundaries.length ? mergedSensitiveBoundaries : ['遵守本项目既有 AGENTS.md / CLAUDE.md 的数据、密钥与发布边界，未经授权严禁改动生产环境或覆盖正式版本']).map((b) => `   - ${b}`).join('\n')}

${MANAGED_START}
${managedGovBlock}
${MANAGED_END}
`;
  const govAction = upsertManagedSection(
    governanceRulePath,
    managedGovBlock,
    fullGovText,
    root,
    mergedExcludedSensitivePaths,
  );
  actions.push(`${govAction}:.agents/rules/studio-governance.md`);

  const lessonsPath = join(root, '.audit', 'lessons-regression-index.json');
  if (!existsSync(lessonsPath)) {
    writeFileSync(lessonsPath, '[]\n', 'utf8');
    actions.push('initialized:.audit/lessons-regression-index.json');
  } else {
    actions.push('preserved:.audit/lessons-regression-index.json');
  }

  const auditDirPath = join(root, '.audit');
  const auditDirStat = lstatSync(auditDirPath);
  if (auditDirStat.isSymbolicLink() || !auditDirStat.isDirectory()) {
    throw new Error(`FORBIDDEN_SENSITIVE_PATH_ACCESS:${auditDirPath}`);
  }
  for (const [relLedger, template] of [
    ['.audit/agent_collab_log.md', COLLAB_LOG_HEADER],
    ['.audit/decisions.tsv', DECISIONS_TSV_HEADER],
  ]) {
    if (isExcludedOrPrivatePath(root, relLedger, mergedExcludedSensitivePaths)) continue;
    const ledgerAbs = join(root, relLedger);
    let lst = null;
    try {
      lst = lstatSync(ledgerAbs);
    } catch (err) {
      if (!err || err.code !== 'ENOENT') throw err;
    }
    if (lst) {
      if (lst.isSymbolicLink() || !lst.isFile()) {
        throw new Error(`FORBIDDEN_SENSITIVE_PATH_ACCESS:${ledgerAbs}`);
      }
      actions.push(`preserved:${relLedger}`);
    } else {
      writeFileSync(ledgerAbs, template, 'utf8');
      actions.push(`initialized:${relLedger}`);
    }
  }

  const agentsMdPath = join(root, 'AGENTS.md');
  if (!existsSync(agentsMdPath) && !overrides.skipCreateAgentsMd) {
    const refDoc = info.existingRuleFiles.includes('CLAUDE.md')
      ? '请先完整阅读 `CLAUDE.md` 与 `README.md`，再读取 `.agents/studio-project.json` 与 `.agents/rules/studio-governance.md`。'
      : '请先阅读 `README.md`、`.agents/studio-project.json`、`.agents/rules/studio-governance.md` 与本项目验证技能。';
    const agentsMd = `# ${mergedProjectName} · 通用 AI 研发入口（Antigravity / Codex / Claude Code 兼容）

${refDoc}

## 核心命令与验证入口
- **构建**：${mergedCommands.build.map((c) => `\`${c}\``).join('；') || '见项目文档'}
- **测试**：${mergedCommands.test.map((c) => `\`${c}\``).join('；') || '见项目文档'}
- **门禁/核查**：${mergedCommands.verify.map((c) => `\`${c}\``).join('；') || '见验证技能'}
- **验证技能**：\`${primaryVerifySkill.skillMdRel}\`
- **错误经验索引**：\`.audit/lessons-regression-index.json\`
- **跨窗断点位置**：\`.audit/checkpoints/latest.json\`

## 项目级边界
${(mergedSensitiveBoundaries.length ? mergedSensitiveBoundaries : ['不泄露密钥/隐私数据，不未经授权修改正式版本或覆盖用户数据']).map((b) => `- ${b}`).join('\n')}
`;
    writeFileSync(agentsMdPath, agentsMd, 'utf8');
    actions.push('created:AGENTS.md');
  }

  const nowIso = new Date().toISOString();
  const profileDoc = {
    ...(prevProfile && typeof prevProfile === 'object' ? prevProfile : {}),
    schema: prevProfile?.schema || 1,
    studioVersion: currentBaseline,
    initializedAt: prevProfile?.initializedAt || nowIso,
    ...(prevProfile || overrides.mode === 'upgrade' ? { upgradedAt: nowIso } : {}),
    projectName: mergedProjectName,
    slug: mergedSlug,
    rootDir: root,
    techStack: mergeUniqueStrings(prevProfile?.techStack, info.techStack),
    platforms: mergeUniqueStrings(prevProfile?.platforms, info.platforms),
    workspaceMembers:
      info.workspaceMembers.length > 0
        ? info.workspaceMembers
        : Array.isArray(prevProfile?.workspaceMembers)
          ? prevProfile.workspaceMembers
          : [],
    allowedIgnoredTests: mergedAllowedIgnoredTests,
    excludedSensitivePaths: mergedExcludedSensitivePaths,
    ...(mergedProfiles.length > 0 ? { profiles: mergedProfiles } : {}),
    moduleMap: info.moduleMap,
    entrypoints: mergeUniqueStrings(prevProfile?.entrypoints, info.entrypoints),
    commands: mergedCommands,
    ruleEntries: {
      ...(prevProfile?.ruleEntries && typeof prevProfile.ruleEntries === 'object' ? prevProfile.ruleEntries : {}),
      universalAgentsMd: existsSync(agentsMdPath) ? 'AGENTS.md' : null,
      claudeMd: existsSync(join(root, 'CLAUDE.md')) ? 'CLAUDE.md' : null,
      governanceRule: '.agents/rules/studio-governance.md',
    },
    verifySkill: primaryVerifySkill,
    probesEntry: prevProfile?.probesEntry || {
      globalToolRel: 'tools/studio-probes.mjs',
      pluginProbeRel: 'skills/pstack-mode/probes/gui-evidence.mjs',
      modes: ['file', 'cdp', 'adb', 'playwright'],
    },
    auditLedgers: {
      ...(prevProfile?.auditLedgers && typeof prevProfile.auditLedgers === 'object' ? prevProfile.auditLedgers : {}),
      auditDir: '.audit',
      lessonsIndex: '.audit/lessons-regression-index.json',
      autoLessons: '.audit/lessons.jsonl',
      sessionHandoff: '.audit/handoff-latest.md',
      latestCheckpoint: '.audit/checkpoints/latest.json',
      collabLog: '.audit/agent_collab_log.md',
      decisionsTsv: '.audit/decisions.tsv',
      regressionManifest: existsSync(join(root, 'tests', 'regression-manifest.json'))
        ? 'tests/regression-manifest.json'
        : prevProfile?.auditLedgers?.regressionManifest || null,
    },
    sensitiveBoundaries: mergedSensitiveBoundaries,
    releaseBoundaries: mergedReleaseBoundaries,
    multiWindowPolicy: {
      coordinatorLock: 'studio-engine.mjs acquire-lease / release-lease',
      checkpointResume: 'studio-engine.mjs checkpoint / resume',
      preserveConcurrentEdits: true,
      ...(prevProfile?.multiWindowPolicy && typeof prevProfile.multiWindowPolicy === 'object'
        ? prevProfile.multiWindowPolicy
        : {}),
    },
    toolCompatibility: {
      antigravity: 'active_via_global_plugin_and_dot_agents',
      codex: 'compatible_via_AGENTS_md_and_local_cli_commands',
      claudeCode: existsSync(join(root, 'CLAUDE.md'))
        ? 'compatible_via_CLAUDE_md_and_AGENTS_md'
        : 'compatible_via_AGENTS_md_and_local_cli_commands',
      ...(prevProfile?.toolCompatibility && typeof prevProfile.toolCompatibility === 'object'
        ? prevProfile.toolCompatibility
        : {}),
    },
    ...(remoteTrustMod
      ? (() => {
          const rt = remoteTrustMod.detectRemoteTrustProfile(root, prevProfile);
          const prevTrust =
            prevProfile?.trustModel && typeof prevProfile.trustModel === 'object' ? { ...prevProfile.trustModel } : {};
          delete prevTrust.remoteCiEnforced;
          return {
            trustModel: {
              ...prevTrust,
              mode: rt.mode,
              hasRemote: rt.hasRemote,
              remoteHost: rt.remoteHost,
            },
          };
        })()
      : {}),
  };
  writeFileSync(join(root, '.agents', 'studio-project.json'), JSON.stringify(profileDoc, null, 2) + '\n', 'utf8');
  try {
    if (typeof auditSnapshotMod?.patchTrustedProtectedSnapshot === 'function') {
      auditSnapshotMod.patchTrustedProtectedSnapshot(root, [
        '.agents/studio-project.json',
        '.audit/lessons-regression-index.json',
      ]);
    }
  } catch {}
  actions.push(prevProfile ? 'upgraded:.agents/studio-project.json' : 'written:.agents/studio-project.json');

  if (prevProfile || overrides.mode === 'upgrade') {
    const legacyReceiptPath = join(root, '.audit', 'runtime-verify-full-accept.json');
    if (existsSync(legacyReceiptPath)) {
      try {
        const lst = lstatSync(legacyReceiptPath);
        if (!lst.isSymbolicLink() && lst.isFile()) {
          let shouldArchive = false;
          try {
            const doc = JSON.parse(readFileSync(legacyReceiptPath, 'utf8'));
            const hasBoundCopy =
              Array.isArray(doc?.qaReportPaths) &&
              doc.qaReportPaths.some((p) => /receipt-reports/i.test(String(p || '')));
            const hasPlatReceipts = ['desktop', 'android', 'web', 'server'].some((pl) =>
              existsSync(join(root, '.audit', `runtime-verify-full-accept-${pl}.json`)),
            );
            if (!doc || Number(doc.schema || 0) < 5 || !hasBoundCopy || hasPlatReceipts) {
              shouldArchive = true;
            }
          } catch {
            shouldArchive = true;
          }
          if (shouldArchive) {
            const subDir = `legacy-receipt-upgrade-${Date.now()}`;
            if (typeof auditSnapshotMod?.archiveProtectedAuditFile === 'function') {
              auditSnapshotMod.archiveProtectedAuditFile(root, legacyReceiptPath, subDir);
            } else {
              const archDir = join(root, '.audit', 'archive', subDir);
              mkdirSync(archDir, { recursive: true });
              renameSync(legacyReceiptPath, join(archDir, 'runtime-verify-full-accept.json'));
            }
            actions.push('archived_legacy:.audit/runtime-verify-full-accept.json');
          }
        }
      } catch {}
    }
  }

  if (
    remoteTrustMod &&
    (overrides.generateCi === true ||
      (profileDoc.trustModel?.hasRemote &&
        overrides.generateCi !== false &&
        overrides.mode !== 'upgrade' &&
        !existsSync(join(root, '.github', 'workflows', 'studio-verify.yml')) &&
        profileDoc.trustModel?.remoteHost === 'github'))
  ) {
    const wfPath = join(root, '.github', 'workflows', 'studio-verify.yml');
    if (!existsSync(wfPath)) {
      mkdirSync(dirname(wfPath), { recursive: true });
      writeFileSync(wfPath, remoteTrustMod.generateCiWorkflowYaml(profileDoc, root), 'utf8');
      actions.push('created:.github/workflows/studio-verify.yml');
    }
  }

  return {
    ok: true,
    upgraded: Boolean(prevProfile || overrides.mode === 'upgrade'),
    projectName: mergedProjectName,
    slug: mergedSlug,
    rootDir: root,
    studioVersion: currentBaseline,
    actions,
    profile: profileDoc,
  };
}

export function upgradeProject(projectDir, overrides = {}) {
  return bootstrapProject(projectDir, { ...overrides, mode: 'upgrade' });
}

export function verifyProjectSetup(projectDir) {
  const root = resolve(projectDir);
  assertNotForbiddenPath(root);
  const profilePath = join(root, '.agents', 'studio-project.json');
  const govPath = join(root, '.agents', 'rules', 'studio-governance.md');
  const lessonsPath = join(root, '.audit', 'lessons-regression-index.json');
  const issues = [];
  const warnings = [];
  if (!existsSync(profilePath)) issues.push('MISSING_STUDIO_PROJECT_JSON');
  if (!existsSync(govPath)) issues.push('MISSING_STUDIO_GOVERNANCE_RULE');
  if (!existsSync(lessonsPath)) issues.push('MISSING_LESSONS_INDEX');
  let profile = null;
  if (existsSync(profilePath)) {
    try {
      profile = JSON.parse(readFileSync(profilePath, 'utf8'));
      if (!profile.verifySkill?.skillMdRel || !existsSync(join(root, profile.verifySkill.skillMdRel))) {
        issues.push('MISSING_VERIFY_SKILL_MD');
      }
      if (profile.workspaceMembers !== undefined && !Array.isArray(profile.workspaceMembers)) {
        issues.push('INVALID_WORKSPACE_MEMBERS_FORMAT');
      }
      if (profile.allowedIgnoredTests !== undefined && !Array.isArray(profile.allowedIgnoredTests)) {
        issues.push('INVALID_ALLOWED_IGNORED_TESTS_FORMAT');
      }
      if (
        profile.profiles !== undefined &&
        (!Array.isArray(profile.profiles) || profile.profiles.some((p) => typeof p !== 'string' || !p.trim()))
      ) {
        issues.push('INVALID_PROFILES_FORMAT');
      }
    } catch {
      issues.push('INVALID_STUDIO_PROJECT_JSON');
    }
  }
  if (existsSync(lessonsPath)) {
    try {
      const parsed = JSON.parse(readFileSync(lessonsPath, 'utf8'));
      if (!Array.isArray(parsed)) issues.push('INVALID_LESSONS_INDEX_FORMAT');
    } catch {
      issues.push('INVALID_LESSONS_INDEX_JSON');
    }
  }

  const collabLogPath = join(root, '.audit', 'agent_collab_log.md');
  const decisionsTsvPath = join(root, '.audit', 'decisions.tsv');
  if (!existsSync(collabLogPath)) warnings.push('MISSING_COLLAB_LOG');
  if (!existsSync(decisionsTsvPath)) warnings.push('MISSING_DECISIONS_TSV');

  const currentBaseline = resolveCurrentStudioBaselineId();
  const outdatedBaseline = Boolean(profile && profile.studioVersion !== currentBaseline);
  if (outdatedBaseline) warnings.push('STUDIO_BASELINE_OUTDATED');

  const realPlatforms = detectProjectRealPlatforms(root, profile);
  const robotReadiness = resolveProjectRobotReadiness(root, profile, [], realPlatforms);
  if (robotReadiness.status === 'MISSING_ROBOT') {
    warnings.push('MISSING_FULL_ACCEPT_ROBOT');
  }
  const gateStatus = robotReadiness.status === 'MISSING_ROBOT' ? 'ROBOT_REQUIRED_BEFORE_RELEASE' : 'READY';

  return {
    ok: issues.length === 0,
    rootDir: root,
    issues,
    warnings,
    gateStatus,
    robotReadiness,
    outdatedBaseline,
    currentBaseline,
    profile,
  };
}

function isMainEntry(metaUrl) {
  if (!process.argv[1]) return false;
  const norm = (p) => {
    let resolved = resolve(p);
    try {
      resolved = realpathSync(resolved);
    } catch {
      resolved = resolve(p);
    }
    return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
  };
  return norm(process.argv[1]) === norm(fileURLToPath(metaUrl));
}

if (isMainEntry(import.meta.url)) {
  const args = process.argv.slice(2);
  const mode = args[0];
  const target = args[1] || process.cwd();
  try {
    if (mode === '--check') {
      console.log(JSON.stringify(inspectProject(target), null, 2));
    } else if (mode === '--init') {
      const generateCi = args.includes('--generate-ci');
      console.log(JSON.stringify(bootstrapProject(target, { ...(generateCi ? { generateCi: true } : {}) }), null, 2));
    } else if (mode === '--upgrade') {
      console.log(JSON.stringify(upgradeProject(target), null, 2));
    } else if (mode === '--verify') {
      const res = verifyProjectSetup(target);
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exit(1);
    } else {
      console.error('Usage: node studio-project-bootstrap.mjs <--check|--init|--upgrade|--verify> <projectDir>');
      process.exit(2);
    }
  } catch (err) {
    console.error(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
    process.exit(1);
  }
}
