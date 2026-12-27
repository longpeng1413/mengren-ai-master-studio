import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, parse, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { isCliArgError, isMainEntry, parseCliArgs, resolveKitPaths } from './lib/kit-utils.mjs';

const THIS_FILE = fileURLToPath(import.meta.url);
const KIT_ROOT = resolve(dirname(THIS_FILE), '..');

const BUILTIN_PRIVATE_DIR_NAMES = new Set(['private', 'private-signing', 'secrets', '.ssh', '.gnupg']);

const STRONG_NON_GIT_EXACT_MARKERS = new Set([
  'package.json',
  'Cargo.toml',
  'pyproject.toml',
  'requirements.txt',
  'pubspec.yaml',
  'go.mod',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'CMakeLists.txt',
]);

const CODE_DIR_NAMES = new Set([
  'src',
  'app',
  'apps',
  'scripts',
  'crates',
  'packages',
  'lib',
  'cmd',
  'internal',
  'server',
  'client',
  'tools',
  'tests',
  'bin',
]);

const CODE_FILE_EXT_RE =
  /\.(?:py|js|mjs|cjs|ts|tsx|jsx|rs|dart|go|ps1|sh|java|kt|kts|c|cc|cpp|h|hpp|cs|vue|svelte|rb|php|swift)$/i;

const SKIP_SCAN_DIRS = new Set([
  'node_modules',
  '.git',
  '.pnpm-store',
  '.audit',
  '.agents',
  'dist',
  'build',
  'target',
  'venv',
  '.venv',
  '__pycache__',
  '.dart_tool',
  '.gradle',
  '.kotlin',
  '.cxx',
  '.next',
  '.nuxt',
  '.turbo',
  'out',
  'private',
  'private-signing',
  'secrets',
  '.ssh',
  '.gnupg',
  'backup',
  'backups',
  'archive',
  'archives',
  '备份',
  '归档',
  '$recycle.bin',
  'system volume information',
]);

function normalizePathKey(p) {
  let target = resolve(p);
  try {
    target = realpathSync(target);
  } catch {
    target = resolve(p);
  }
  return process.platform === 'win32' ? target.toLowerCase() : target;
}

function normalizeRelPosix(rel) {
  return String(rel || '')
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .replace(/\/+$/, '');
}

function pathHasBuiltinPrivateSegment(p) {
  const segs = String(p || '')
    .replace(/\\/g, '/')
    .split('/')
    .filter(Boolean);
  return segs.some((seg) => BUILTIN_PRIVATE_DIR_NAMES.has(seg.toLowerCase()));
}

export function isForbiddenOrSymlinkPath(absPath) {
  const raw = String(absPath || '').trim();
  if (!raw) return true;
  const resolved = resolve(raw);
  if (pathHasBuiltinPrivateSegment(resolved)) return true;

  const parsed = parse(resolved);
  const tail = resolved.slice(parsed.root.length);
  const segs = tail.split(/[\\/]+/).filter(Boolean);
  let cur = parsed.root;
  for (const seg of segs) {
    cur = join(cur, seg);
    try {
      if (lstatSync(cur).isSymbolicLink()) return true;
    } catch {
      break;
    }
  }

  try {
    const real = realpathSync(resolved);
    if (pathHasBuiltinPrivateSegment(real)) return true;
  } catch {}

  return false;
}

function isNonSymlinkDir(p) {
  if (isForbiddenOrSymlinkPath(p)) return false;
  try {
    const lst = lstatSync(p);
    return !lst.isSymbolicLink() && lst.isDirectory();
  } catch {
    return false;
  }
}

function isNonSymlinkFile(p) {
  if (isForbiddenOrSymlinkPath(p)) return false;
  try {
    const lst = lstatSync(p);
    return !lst.isSymbolicLink() && lst.isFile();
  } catch {
    return false;
  }
}

function safeReadDirEntries(dir) {
  if (isForbiddenOrSymlinkPath(dir)) return [];
  try {
    return readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    return [];
  }
}

function isSkippedChildDir(name) {
  if (!name || name.startsWith('.')) return true;
  return SKIP_SCAN_DIRS.has(name.toLowerCase());
}

function readExistingStudioProfile(projectDir) {
  if (isForbiddenOrSymlinkPath(projectDir)) return null;
  const agentsDir = join(projectDir, '.agents');
  if (!isNonSymlinkDir(agentsDir)) return null;
  const profilePath = join(agentsDir, 'studio-project.json');
  if (!isNonSymlinkFile(profilePath)) return null;
  try {
    const parsed = JSON.parse(readFileSync(profilePath, 'utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function hasStudioProfileFile(dir) {
  if (isForbiddenOrSymlinkPath(dir)) return false;
  const agentsDir = join(dir, '.agents');
  if (!isNonSymlinkDir(agentsDir)) return false;
  return isNonSymlinkFile(join(agentsDir, 'studio-project.json'));
}

function isExcludedRelPath(rel, patterns) {
  const relPosix = normalizeRelPosix(rel).toLowerCase();
  if (!relPosix) return false;
  const segs = relPosix.split('/').filter(Boolean);
  for (const rawPat of patterns) {
    const normEx = normalizeRelPosix(rawPat).toLowerCase();
    if (!normEx) continue;
    if (relPosix === normEx || relPosix.startsWith(`${normEx}/`) || (!normEx.includes('/') && segs.includes(normEx))) {
      return true;
    }
  }
  return false;
}

function collectExcludedScopes(dir, inheritedScopes = []) {
  const profile = readExistingStudioProfile(dir);
  const rawList = Array.isArray(profile?.excludedSensitivePaths) ? profile.excludedSensitivePaths : [];
  const patterns = rawList.map((x) => (typeof x === 'string' ? x.trim() : '')).filter(Boolean);
  if (patterns.length === 0) return inheritedScopes;
  return [...inheritedScopes, { baseDir: resolve(dir), patterns }];
}

function isExcludedByScopes(absTarget, scopes = []) {
  if (!Array.isArray(scopes) || scopes.length === 0) return false;
  const abs = resolve(absTarget);
  for (const scope of scopes) {
    const rel = relative(scope.baseDir, abs);
    if (!rel || rel.startsWith('..') || isAbsolute(rel)) continue;
    if (isExcludedRelPath(rel, scope.patterns)) return true;
  }
  return false;
}

function inspectDirMarkers(dir) {
  const entries = safeReadDirEntries(dir);
  let hasGit = false;
  let hasManifest = false;
  const strongNonGit = [];

  for (const ent of entries) {
    if (ent.isSymbolicLink()) continue;
    const name = ent.name;
    if (name === '.git') {
      hasGit = true;
      continue;
    }
    if (ent.isFile()) {
      if (STRONG_NON_GIT_EXACT_MARKERS.has(name) || /\.sln$/i.test(name)) {
        strongNonGit.push(name);
      } else if (name === 'manifest.json') {
        hasManifest = true;
      }
    }
  }

  return {
    entries,
    hasGit,
    hasManifest,
    strongNonGit,
    hasStrong: hasGit || strongNonGit.length > 0,
    hasStudioProfile: hasStudioProfileFile(dir),
  };
}

function hasCodeContent(dir, entries = null, excludedScopes = []) {
  const topEntries = entries || safeReadDirEntries(dir);
  for (const ent of topEntries) {
    if (ent.isSymbolicLink()) continue;
    const lower = ent.name.toLowerCase();
    if (SKIP_SCAN_DIRS.has(lower)) continue;
    const childAbs = join(dir, ent.name);
    if (isForbiddenOrSymlinkPath(childAbs) || isExcludedByScopes(childAbs, excludedScopes)) continue;
    if (ent.isDirectory()) {
      if (CODE_DIR_NAMES.has(lower)) return true;
    } else if (ent.isFile()) {
      if (CODE_FILE_EXT_RE.test(ent.name)) return true;
    }
  }
  for (const ent of topEntries) {
    if (ent.isSymbolicLink() || !ent.isDirectory()) continue;
    if (isSkippedChildDir(ent.name)) continue;
    const childAbs = join(dir, ent.name);
    if (isForbiddenOrSymlinkPath(childAbs) || isExcludedByScopes(childAbs, excludedScopes)) continue;
    for (const child of safeReadDirEntries(childAbs)) {
      if (child.isSymbolicLink()) continue;
      const grandAbs = join(childAbs, child.name);
      if (isForbiddenOrSymlinkPath(grandAbs) || isExcludedByScopes(grandAbs, excludedScopes)) continue;
      if (child.isFile() && CODE_FILE_EXT_RE.test(child.name)) return true;
    }
  }
  return false;
}

function hasNestedStrongProject(dir, depth, maxDepth, excludedScopes = []) {
  if (depth >= maxDepth) return false;
  const activeScopes = collectExcludedScopes(dir, excludedScopes);
  for (const ent of safeReadDirEntries(dir)) {
    if (ent.isSymbolicLink() || !ent.isDirectory()) continue;
    if (isSkippedChildDir(ent.name)) continue;
    const childDir = join(dir, ent.name);
    if (isForbiddenOrSymlinkPath(childDir) || isExcludedByScopes(childDir, activeScopes)) continue;
    const info = inspectDirMarkers(childDir);
    if (info.hasStrong || info.hasStudioProfile) return true;
    if (hasNestedStrongProject(childDir, depth + 1, maxDepth, activeScopes)) return true;
  }
  return false;
}

export function discoverManagedProjects(scanRoots = [], { maxDepth = 2 } = {}) {
  const seen = new Set();
  const discovered = [];

  const record = (projectDir, classification, classificationReason) => {
    const abs = resolve(projectDir);
    const key = normalizePathKey(abs);
    if (seen.has(key)) return;
    seen.add(key);
    discovered.push({ projectDir: abs, classification, classificationReason });
  };

  const scan = (dir, depth, inheritedScopes) => {
    if (isForbiddenOrSymlinkPath(dir)) return;
    if (isExcludedByScopes(dir, inheritedScopes)) return;
    if (!isNonSymlinkDir(dir)) return;

    const scopes = collectExcludedScopes(dir, inheritedScopes);
    const info = inspectDirMarkers(dir);

    if (info.strongNonGit.length > 0) {
      record(dir, 'active_code_project', `STRONG_MARKER:${info.strongNonGit[0]}`);
      return;
    }

    if (info.hasGit) {
      if (info.hasStudioProfile) {
        record(dir, 'active_code_project', 'GIT_WITH_STUDIO_PROFILE');
        return;
      }
      if (hasCodeContent(dir, info.entries, scopes)) {
        record(dir, 'active_code_project', 'GIT_WITH_SOURCE_CONTENT');
        return;
      }
      record(dir, 'docs_only_repo', 'GIT_DOCS_ONLY_WITHOUT_PROFILE');
      return;
    }

    if (info.hasManifest) {
      if (depth < maxDepth && hasNestedStrongProject(dir, depth, maxDepth, scopes)) {
        record(dir, 'container_or_export_wrapper', 'MANIFEST_WRAPPER_WITH_NESTED_SOURCE');
        for (const ent of info.entries) {
          if (ent.isSymbolicLink() || !ent.isDirectory()) continue;
          if (isSkippedChildDir(ent.name)) continue;
          const childDir = join(dir, ent.name);
          if (isForbiddenOrSymlinkPath(childDir) || isExcludedByScopes(childDir, scopes)) continue;
          scan(childDir, depth + 1, scopes);
        }
        return;
      }
      if (info.hasStudioProfile || hasCodeContent(dir, info.entries, scopes)) {
        record(
          dir,
          'active_code_project',
          info.hasStudioProfile ? 'MANIFEST_WITH_STUDIO_PROFILE' : 'MANIFEST_WITH_SOURCE_CONTENT',
        );
        return;
      }
      record(dir, 'container_or_export_wrapper', 'MANIFEST_ONLY_WITHOUT_SOURCE');
      return;
    }

    if (info.hasStudioProfile) {
      record(dir, 'active_code_project', 'STUDIO_PROFILE_ONLY');
      return;
    }

    if (depth >= maxDepth) return;
    for (const ent of info.entries) {
      if (ent.isSymbolicLink() || !ent.isDirectory()) continue;
      if (isSkippedChildDir(ent.name)) continue;
      const childDir = join(dir, ent.name);
      if (isForbiddenOrSymlinkPath(childDir) || isExcludedByScopes(childDir, scopes)) continue;
      scan(childDir, depth + 1, scopes);
    }
  };

  for (const rawRoot of Array.isArray(scanRoots) ? scanRoots : [scanRoots]) {
    if (!rawRoot) continue;
    const absRoot = resolve(String(rawRoot));
    if (isForbiddenOrSymlinkPath(absRoot)) continue;
    if (!isNonSymlinkDir(absRoot)) continue;
    scan(absRoot, 0, []);
  }

  return discovered.sort((a, b) => a.projectDir.localeCompare(b.projectDir));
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

function countPreservedCustomFields(profile) {
  return {
    sensitiveBoundaries: Array.isArray(profile?.sensitiveBoundaries) ? profile.sensitiveBoundaries.length : 0,
    releaseBoundaries: Array.isArray(profile?.releaseBoundaries) ? profile.releaseBoundaries.length : 0,
    excludedSensitivePaths: Array.isArray(profile?.excludedSensitivePaths) ? profile.excludedSensitivePaths.length : 0,
    allowedIgnoredTests: Array.isArray(profile?.allowedIgnoredTests) ? profile.allowedIgnoredTests.length : 0,
  };
}

function snapshotCustomFields(profile) {
  return {
    sensitiveBoundaries: Array.isArray(profile?.sensitiveBoundaries) ? [...profile.sensitiveBoundaries] : [],
    releaseBoundaries: Array.isArray(profile?.releaseBoundaries) ? [...profile.releaseBoundaries] : [],
    excludedSensitivePaths: Array.isArray(profile?.excludedSensitivePaths) ? [...profile.excludedSensitivePaths] : [],
    allowedIgnoredTests: Array.isArray(profile?.allowedIgnoredTests) ? [...profile.allowedIgnoredTests] : [],
    profiles: Array.isArray(profile?.profiles) ? [...profile.profiles] : [],
  };
}

function serializePreservedItem(item) {
  if (typeof item === 'string') return `s:${item.trim()}`;
  return `j:${JSON.stringify(item)}`;
}

function verifyCustomFieldPreservation(before, afterProfile) {
  const missing = [];
  for (const field of [
    'sensitiveBoundaries',
    'releaseBoundaries',
    'excludedSensitivePaths',
    'allowedIgnoredTests',
    'profiles',
  ]) {
    const beforeArr = Array.isArray(before[field]) ? before[field] : [];
    const afterArr = Array.isArray(afterProfile?.[field]) ? afterProfile[field] : [];
    const beforeKeys = new Set(beforeArr.map(serializePreservedItem));
    const afterKeys = new Set(afterArr.map(serializePreservedItem));
    for (const key of beforeKeys) {
      if (!afterKeys.has(key)) {
        missing.push(`${field}:ITEM_LOST`);
        break;
      }
    }
  }
  return { ok: missing.length === 0, missing };
}

function scanSuspiciousReceipts(projectDir, profile, classifyVerifyCommand) {
  const auditDir = join(projectDir, '.audit');
  if (!isNonSymlinkDir(auditDir)) return [];
  const findings = [];
  for (const ent of safeReadDirEntries(auditDir)) {
    if (ent.isSymbolicLink() || !ent.isFile()) continue;
    if (!/^runtime-verify-.*\.json$/i.test(ent.name)) continue;
    const absPath = join(auditDir, ent.name);
    const relPath = relative(projectDir, absPath).replace(/\\/g, '/');
    let doc = null;
    try {
      doc = JSON.parse(readFileSync(absPath, 'utf8'));
    } catch {
      findings.push({
        file: relPath,
        schema: null,
        command: null,
        violations: ['RECEIPT_INVALID_JSON'],
      });
      continue;
    }
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
      findings.push({
        file: relPath,
        schema: null,
        command: null,
        violations: ['RECEIPT_INVALID_JSON'],
      });
      continue;
    }

    const violations = [];
    const pushViolation = (code) => {
      if (code && !violations.includes(code)) violations.push(code);
    };
    const schemaNum = Number(doc.schema || 0);
    if (!Number.isFinite(schemaNum) || schemaNum < 4) {
      pushViolation('LEGACY_RECEIPT_SCHEMA');
    }
    const cmdText = typeof doc.command === 'string' ? doc.command.trim() : '';
    if (cmdText) {
      const cls = classifyVerifyCommand(cmdText, [], projectDir, profile);
      if (!cls.ok && cls.code) {
        pushViolation(cls.code);
      }
    }
    const scopeLower = String(doc.scope || '').toLowerCase();
    const isFullAcceptName = /full-accept/i.test(ent.name);
    const isFullAcceptReceipt = scopeLower === 'full-accept' || isFullAcceptName;
    if (isFullAcceptName && scopeLower !== 'full-accept') {
      pushViolation('MISSING_FULL_ACCEPT_SCOPE');
    }
    if (doc.ok === true && isFullAcceptReceipt) {
      if (doc.qaAudit?.ok !== true || Number(doc.qaAudit?.violationCount ?? -1) !== 0) {
        pushViolation('UNAUDITED_FULL_ACCEPT_RECEIPT');
      }
    }
    const coversAndroid =
      /android/i.test(ent.name) ||
      String(doc.platform || '')
        .toLowerCase()
        .includes('android') ||
      (Array.isArray(doc.coveredPlatforms) && doc.coveredPlatforms.includes('android'));
    if (doc.ok === true && coversAndroid && doc.androidRuntimeEvidenceOk !== true) {
      pushViolation('MISSING_ANDROID_RUNTIME_EVIDENCE');
    }
    if (violations.length > 0) {
      findings.push({
        file: relPath,
        schema: doc.schema ?? null,
        command: cmdText || null,
        violations,
      });
    }
  }
  return findings;
}

function summarizeRobotReadiness(rr) {
  const status = rr?.status || 'NOT_REQUIRED';
  return {
    status,
    code: rr?.code || null,
    validEntries: Array.isArray(rr?.validEntries) ? rr.validEntries : [],
    invalidEntries: Array.isArray(rr?.invalidEntries) ? rr.invalidEntries : [],
    missingPlatforms: Array.isArray(rr?.missingPlatforms) ? rr.missingPlatforms : [],
    releaseBlocked: status === 'MISSING_ROBOT',
    reason: rr?.reason || null,
  };
}

async function loadStudioTools({ kitRoot = KIT_ROOT, targetHome } = {}) {
  const paths = resolveKitPaths({ kitRoot, targetHome });
  const installedBootstrap = join(paths.toolsDir, 'studio-project-bootstrap.mjs');
  const installedGate = join(paths.toolsDir, 'studio-delivery-gate-hook.mjs');
  const repoBootstrap = join(paths.srcGlobalDir, 'tools', 'studio-project-bootstrap.mjs');
  const repoGate = join(paths.srcGlobalDir, 'tools', 'studio-delivery-gate-hook.mjs');

  const preferInstalled = Boolean(targetHome);
  const bootstrapCandidates = preferInstalled
    ? [installedBootstrap, repoBootstrap]
    : [repoBootstrap, installedBootstrap];
  const gateCandidates = preferInstalled ? [installedGate, repoGate] : [repoGate, installedGate];

  let bootstrapMod = null;
  for (const candidate of bootstrapCandidates) {
    if (!existsSync(candidate)) continue;
    const mod = await import(pathToFileURL(candidate).href);
    if (typeof mod.upgradeProject === 'function' && typeof mod.resolveCurrentStudioBaselineId === 'function') {
      bootstrapMod = mod;
      break;
    }
    if (!bootstrapMod) bootstrapMod = mod;
  }

  let gateMod = null;
  for (const candidate of gateCandidates) {
    if (!existsSync(candidate)) continue;
    const mod = await import(pathToFileURL(candidate).href);
    if (typeof mod.resolveProjectRobotReadiness === 'function' && typeof mod.classifyVerifyCommand === 'function') {
      gateMod = mod;
      break;
    }
    if (!gateMod) gateMod = mod;
  }

  if (!bootstrapMod || !gateMod) {
    throw new Error('STUDIO_TOOLS_NOT_FOUND');
  }
  return { bootstrapMod, gateMod };
}

export async function auditAndUpgradeProjects({
  scanRoots = [],
  upgrade = false,
  dryRun = false,
  maxDepth = 2,
  targetHome,
  kitRoot = KIT_ROOT,
} = {}) {
  const roots = (Array.isArray(scanRoots) ? scanRoots : [scanRoots]).filter(Boolean).map((r) => resolve(String(r)));
  if (roots.length === 0) {
    throw new Error('AUDIT_SCAN_ROOTS_REQUIRED');
  }
  const missingRoots = roots.filter((r) => !existsSync(r));
  const forbiddenRoots = roots.filter((r) => existsSync(r) && isForbiddenOrSymlinkPath(r));
  if (missingRoots.length === roots.length) {
    return {
      ok: false,
      error: `SCAN_ROOT_NOT_FOUND:${missingRoots.join(',')}`,
      mode: upgrade ? (dryRun ? 'upgrade-dry-run' : 'upgrade') : 'audit',
      scanRoots: roots,
      missingRoots,
      projects: [],
    };
  }

  const { bootstrapMod, gateMod } = await loadStudioTools({ kitRoot, targetHome });
  const { inspectProject, upgradeProject, verifyProjectSetup, resolveCurrentStudioBaselineId } = bootstrapMod;
  const { classifyVerifyCommand, detectProjectRealPlatforms, resolveProjectRobotReadiness } = gateMod;

  const currentBaseline = resolveCurrentStudioBaselineId();
  const safeRoots = roots.filter((r) => existsSync(r) && !isForbiddenOrSymlinkPath(r));
  const discovered = discoverManagedProjects(safeRoots, { maxDepth });
  const projects = [];

  for (const item of discovered) {
    const { projectDir, classification, classificationReason } = item;
    if (classification !== 'active_code_project') {
      projects.push({
        projectDir,
        projectName: basename(projectDir),
        classification,
        classificationReason,
        initialized: false,
        studioVersion: null,
        currentBaseline,
        outdatedBaseline: false,
        techStack: [],
        platforms: [],
        robotReadiness: {
          status: 'NOT_REQUIRED',
          code: null,
          validEntries: [],
          invalidEntries: [],
          missingPlatforms: [],
          releaseBlocked: false,
          reason: classificationReason,
        },
        preservedCustomFields: {
          sensitiveBoundaries: 0,
          releaseBoundaries: 0,
          excludedSensitivePaths: 0,
          allowedIgnoredTests: 0,
        },
        profiles: [],
        suspiciousReceipts: [],
        upgraded: false,
        upgradeResult: null,
      });
      continue;
    }

    const beforeProfile = readExistingStudioProfile(projectDir);
    const beforeCustom = snapshotCustomFields(beforeProfile);
    const info = inspectProject(projectDir);
    const realPlatforms = detectProjectRealPlatforms(projectDir, beforeProfile);
    const rawReadiness = resolveProjectRobotReadiness(projectDir, beforeProfile, [], realPlatforms);
    const suspiciousReceipts = scanSuspiciousReceipts(projectDir, beforeProfile, classifyVerifyCommand);

    const migrationPlan = [];
    if (!beforeProfile) {
      migrationPlan.push(`首次接入项目并生成 .agents/studio-project.json (基线 ${currentBaseline})`);
    } else {
      if (beforeProfile.studioVersion !== currentBaseline) {
        migrationPlan.push(`升级 studioVersion: ${beforeProfile.studioVersion || 'legacy'} -> ${currentBaseline}`);
      }
      if (beforeProfile.trustModel && Object.hasOwn(beforeProfile.trustModel, 'remoteCiEnforced')) {
        migrationPlan.push('移除过时的自声明 trustModel.remoteCiEnforced（改由已签名远端缓存实时判定）');
      }
      if (!existsSync(join(projectDir, '.audit', 'protected-snapshot.json'))) {
        migrationPlan.push('初始化已签名的 .audit 事后防篡改快照基线');
      }
    }
    if (suspiciousReceipts.length > 0) {
      migrationPlan.push(`复核 ${suspiciousReceipts.length} 份历史可疑/旧版回执，重跑 --run-verified 签发 schema:5`);
    }
    if (rawReadiness.status === 'MISSING_ROBOT') {
      migrationPlan.push(`补齐缺失端 (${rawReadiness.missingPlatforms.join(', ') || 'all'}) 全功能验收机器人登记`);
    }
    if (migrationPlan.length === 0) {
      migrationPlan.push('配置与基线已是最新，无需破坏性变更（无损跳过）');
    }

    const record = {
      projectDir,
      projectName: beforeProfile?.projectName || info.projectName,
      classification,
      classificationReason,
      initialized: Boolean(beforeProfile),
      studioVersion: beforeProfile?.studioVersion || null,
      currentBaseline,
      outdatedBaseline: !beforeProfile || beforeProfile.studioVersion !== currentBaseline,
      techStack: mergeUniqueStrings(beforeProfile?.techStack, info.techStack),
      platforms: mergeUniqueStrings(beforeProfile?.platforms, info.platforms),
      robotReadiness: summarizeRobotReadiness(rawReadiness),
      profiles: Array.isArray(beforeProfile?.profiles) ? [...beforeProfile.profiles] : [],
      preservedCustomFields: countPreservedCustomFields(beforeProfile),
      suspiciousReceipts,
      migrationPlan,
      upgraded: false,
      upgradeResult: null,
    };

    if (upgrade && !dryRun) {
      try {
        const upRes = upgradeProject(projectDir);
        const verifyRes = verifyProjectSetup(projectDir);
        const afterProfile = verifyRes.profile || upRes.profile;
        const preservation = verifyCustomFieldPreservation(beforeCustom, afterProfile);
        const upgradeOk = Boolean(upRes.ok && verifyRes.ok && preservation.ok);

        record.initialized = true;
        record.studioVersion = afterProfile?.studioVersion || currentBaseline;
        record.outdatedBaseline = record.studioVersion !== currentBaseline;
        record.techStack = Array.isArray(afterProfile?.techStack) ? afterProfile.techStack : record.techStack;
        record.platforms = Array.isArray(afterProfile?.platforms) ? afterProfile.platforms : record.platforms;
        record.robotReadiness = summarizeRobotReadiness(verifyRes.robotReadiness);
        record.profiles = Array.isArray(afterProfile?.profiles) ? [...afterProfile.profiles] : [];
        record.preservedCustomFields = countPreservedCustomFields(afterProfile);
        record.upgraded = upgradeOk;
        record.upgradeResult = {
          ok: upgradeOk,
          actions: upRes.actions,
          verified: verifyRes.ok,
          issues: verifyRes.issues,
          preservationVerified: preservation.ok,
          preservationIssues: preservation.missing,
        };
      } catch (err) {
        record.upgraded = false;
        record.upgradeResult = {
          ok: false,
          verified: false,
          preservationVerified: false,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }

    projects.push(record);
  }

  const activeProjects = projects.filter((p) => p.classification === 'active_code_project');
  const upgradeFailedCount = activeProjects.filter((p) => p.upgradeResult && !p.upgradeResult.ok).length;
  const summary = {
    totalDiscovered: projects.length,
    activeCodeProjects: activeProjects.length,
    docsOnlyRepos: projects.filter((p) => p.classification === 'docs_only_repo').length,
    containersSkipped: projects.filter((p) => p.classification === 'container_or_export_wrapper').length,
    forbiddenRootsSkipped: forbiddenRoots.length,
    initializedCount: activeProjects.filter((p) => p.initialized).length,
    outdatedBaselineCount: activeProjects.filter((p) => p.outdatedBaseline).length,
    robotReadyCount: activeProjects.filter((p) => p.robotReadiness.status === 'READY').length,
    robotMissingReleaseBlockedCount: activeProjects.filter((p) => p.robotReadiness.releaseBlocked).length,
    suspiciousReceiptProjectsCount: activeProjects.filter((p) => p.suspiciousReceipts.length > 0).length,
    suspiciousReceiptsTotal: activeProjects.reduce((sum, p) => sum + p.suspiciousReceipts.length, 0),
    upgradedCount: activeProjects.filter((p) => p.upgraded).length,
    upgradeFailedCount,
  };

  return {
    ok: missingRoots.length === 0 && upgradeFailedCount === 0,
    mode: upgrade ? (dryRun ? 'upgrade-dry-run' : 'upgrade') : 'audit',
    currentBaseline,
    maxDepth,
    scanRoots: roots,
    ...(missingRoots.length > 0 ? { missingRoots } : {}),
    ...(forbiddenRoots.length > 0 ? { forbiddenRoots } : {}),
    summary,
    projects,
  };
}

function formatReadableSummary(report) {
  const s = report.summary;
  const lines = [
    `[Studio Audit] 模式: ${report.mode} | 当前基线: ${report.currentBaseline} | 扫描深度: ${report.maxDepth}`,
    `总发现: ${s.totalDiscovered} | 活跃源码项目: ${s.activeCodeProjects} | 纯文档仓: ${s.docsOnlyRepos} | 快照外壳跳过: ${s.containersSkipped}`,
    `已接入: ${s.initializedCount}/${s.activeCodeProjects} | 基线滞后: ${s.outdatedBaselineCount} | 机器人就绪: ${s.robotReadyCount} | 缺机器人已锁发版: ${s.robotMissingReleaseBlockedCount} | 可疑历史回执: ${s.suspiciousReceiptsTotal}`,
    '',
  ];
  for (const p of report.projects) {
    if (p.classification !== 'active_code_project') {
      lines.push(`- [跳过:${p.classification}] ${p.projectDir} (${p.classificationReason})`);
      continue;
    }
    const baseTag = p.outdatedBaseline ? `滞后(${p.studioVersion || '未接入'})` : `最新(${p.studioVersion})`;
    const robotTag = p.robotReadiness.releaseBlocked
      ? `缺机器人[发版已拦截:${p.robotReadiness.missingPlatforms.join(',') || 'all'}]`
      : `${p.robotReadiness.status}(${p.robotReadiness.validEntries.length})`;
    const receiptTag = p.suspiciousReceipts.length > 0 ? ` | 可疑回执:${p.suspiciousReceipts.length}` : '';
    const upTag = p.upgradeResult ? ` | 升级:${p.upgradeResult.ok ? 'OK' : 'FAIL'}` : '';
    lines.push(
      `- [项目] ${p.projectName} (${p.projectDir}) | 基线:${baseTag} | 机器人:${robotTag}${receiptTag}${upTag}`,
    );
    if (report.mode === 'upgrade-dry-run' && Array.isArray(p.migrationPlan) && p.migrationPlan.length > 0) {
      lines.push(`  拟迁移计划: ${p.migrationPlan.join('；')}`);
    }
  }
  return lines.join('\n');
}

const AUDIT_CLI_CONFIG = {
  allowedFlags: ['upgrade', 'dry-run', 'depth', 'json', 'home', 'target-home'],
  valueFlags: ['depth', 'home', 'target-home'],
};

if (isMainEntry(import.meta.url)) {
  try {
    const { flags, positional, targetHome } = parseCliArgs(process.argv.slice(2), AUDIT_CLI_CONFIG);
    if (positional.length === 0) {
      console.error(
        '用法: node scripts/audit-projects.mjs [--upgrade] [--dry-run] [--depth <1..3>] [--json] [--home <dir> | --target-home <dir>] <scanRoot1> [scanRoot2 ...]',
      );
      process.exit(2);
    }
    let maxDepth = 2;
    if (flags.depth !== undefined) {
      const parsed = Number(flags.depth);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 3) {
        const err = new Error(`INVALID_DEPTH:--depth 必须为 1..3 的整数，当前收到 ${flags.depth}`);
        err.code = 'INVALID_CLI_VALUE';
        throw err;
      }
      maxDepth = parsed;
    }

    auditAndUpgradeProjects({
      scanRoots: positional,
      upgrade: Boolean(flags.upgrade),
      dryRun: Boolean(flags['dry-run']),
      maxDepth,
      targetHome: targetHome || flags['target-home'],
      kitRoot: KIT_ROOT,
    })
      .then((res) => {
        if (flags.json) {
          console.log(JSON.stringify(res, null, 2));
        } else {
          console.log(formatReadableSummary(res));
          console.log('');
          console.log(JSON.stringify(res, null, 2));
        }
        if (!res.ok) process.exit(1);
      })
      .catch((err) => {
        console.error(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }, null, 2));
        process.exit(1);
      });
  } catch (err) {
    const isArg = isCliArgError(err) || err?.code === 'INVALID_CLI_VALUE';
    const code = isArg ? err.code : undefined;
    console.error(
      JSON.stringify(
        { ok: false, ...(code ? { code } : {}), error: err instanceof Error ? err.message : String(err) },
        null,
        2,
      ),
    );
    process.exit(isArg ? 2 : 1);
  }
}
