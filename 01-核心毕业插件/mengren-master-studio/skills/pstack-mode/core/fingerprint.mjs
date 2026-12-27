import { spawnSync } from 'node:child_process';
import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import {
  DEFAULT_IGNORED_DIRS,
  isSensitivePath,
  loadProjectProfile,
  normRelPosix,
  realpathSafe,
  resolveSafePathInsideRoot,
  sha256Buf,
  sha256Text,
} from './fs-safety.mjs';

export const PLATFORMS = Object.freeze(['desktop', 'android', 'web', 'server']);

const BUILD_GENERATED_PATH_RE =
  /(?:^|\/)(?:src-tauri\/gen\/(?:schemas(?:\/|$)|android\/(?:\.gradle(?:\/|$)|build(?:\/|$)|app\/build(?:\/|$)|app\/src\/main\/assets(?:\/|$)|app\/src\/main\/jniLibs(?:\/|$)|(?:app\/)?(?:tauri\.properties|gradle\.properties|local\.properties|build\.gradle\.kts|tauri\.build\.gradle\.kts|settings\.gradle\.kts)$)|apple\/(?:build(?:\/|$)|DerivedData(?:\/|$)))|(?:node_modules|\.gradle|src-tauri\/target|target\/(?:debug|release|aarch64-[^/]+|armv7-[^/]+|x86_64-[^/]+)|__pycache__|\.next|\.nuxt|\.svelte-kit|\.vite|\.turbo|\.parcel-cache)(?:\/|$))|^(?:dist|build|target)(?:\/|$)|^(?!src\/)(?:[^/]+\/)+(?:dist|build|target)(?:\/|$)/i;

const ALWAYS_IGNORED_SEGMENTS = new Set(
  [...DEFAULT_IGNORED_DIRS].filter((d) => d !== 'build' && d !== 'dist' && d !== 'target'),
);

const DOC_EXT_RE = /\.(?:md|txt|rst|adoc|log)$/i;
const DOC_ROOT_FILE_RE = /^(?:CHANGELOG|LICENSE|NOTICE|AUTHORS|CONTRIBUTORS)(?:\.[^/]+)?$/i;
const DOC_DIR_RE = /^(?:docs|04-安装指南与方法论传授手册|05-校验清单与安全声明|exports)(?:\/|$)/;

const PROD_SCRIPT_RE =
  /^scripts\/(?:install(?:-[^/]+)?|update(?:-[^/]+)?|uninstall(?:-[^/]+)?|rollback(?:-[^/]+)?|deploy(?:-[^/]+)?|release(?:-[^/]+)?|publish(?:-[^/]+)?|bootstrap(?:-[^/]+)?|sync-docs|verify-install)\.[a-z0-9]+$/i;

const TEST_DIR_RE = /^(?!src\/)(?:(?:[^/]+\/)*(?:tests?|__tests__|e2e|qa))\//i;
const RULE_OR_SKILL_MD_RE = /^(?:AGENTS|CLAUDE|GEMINI)\.md$|(?:^|\/)(?:rules|skills)\/.*\.md$/i;
const TEST_FILE_SUFFIX_RE =
  /(?:\.(?:test|spec)\.[a-z0-9]+$|_test\.(?:mjs|cjs|js|ts|go|py|rs)$|(?:^|\/)test_[^/]+\.py$)/i;
const TEST_SCRIPT_IN_SCRIPTS_RE = /^scripts\/.*(?:robot|verify|e2e|accept|probe|audit|check|test)[^/]*\.[a-z0-9]+$/i;

const TEST_PLAT_ANDROID_RE = /(?:^|[-_./])(?:android|mobile|apk|adb)(?:$|[-_./])/i;
const TEST_PLAT_DESKTOP_RE = /(?:^|[-_./])(?:desktop|windows|win32|win|tauri|electron)(?:$|[-_./])/i;
const TEST_PLAT_SERVER_RE = /(?:^|[-_./])(?:server|backend)(?:$|[-_./])/i;
const TEST_PLAT_WEB_RE = /(?:^|[-_./])(?:web|browser)(?:$|[-_./])/i;

const PROD_ANDROID_PATH_RE =
  /(?:^|\/)(?:(?:app|apps)\/)?android(?:\/|$)|^src-tauri\/gen\/android\/|tauri\.android\.conf\.json$|(?:^|\/)AndroidManifest\.xml$|\.gradle(?:\.kts)?$|\.kt$/i;
const PROD_ANDROID_JAVA_RE = /(?:^|\/)(?:android|gen\/android)\/.*\.java$/i;
const PROD_DESKTOP_PATH_RE =
  /^(?:(?:app|apps\/desktop)\/)?src-tauri\/|^(?:apps\/)?(?:windows|desktop)\/|^electron\/|(?:^|\/)tauri\.conf\.json$/i;
const PROD_WEB_PATH_RE =
  /^(?:apps\/)?web\/|^frontend\/|(?:^|\/)index\.html$|(?:^|\/)(?:vite|next|nuxt|svelte)\.config\.[a-z0-9]+$|(?:^|\/)angular\.json$/i;
const PROD_SERVER_PATH_RE =
  /^(?:server|backend|api|services)\/|^crates\/[^/]*server[^/]*\/|(?:^|\/)Dockerfile(?:\.[^/]+)?$|(?:^|\/)docker-compose\.[^/]+$|^scripts\/deploy-server/i;

const MAX_SCAN_FILES = 4000;
const HASH_CONTENT_LIMIT = 512 * 1024;

export function isBuildGeneratedPath(relPosix) {
  const norm = normRelPosix(relPosix);
  if (!norm) return false;
  return BUILD_GENERATED_PATH_RE.test(norm);
}

function classifyTestScriptPlatform(rel) {
  const hits = [];
  if (TEST_PLAT_ANDROID_RE.test(rel)) hits.push('android');
  if (TEST_PLAT_DESKTOP_RE.test(rel)) hits.push('desktop');
  if (TEST_PLAT_SERVER_RE.test(rel)) hits.push('server');
  if (TEST_PLAT_WEB_RE.test(rel)) hits.push('web');
  return hits.length === 1 ? hits[0] : 'general';
}

function classifyProductPlatform(rel) {
  if (PROD_ANDROID_PATH_RE.test(rel) || PROD_ANDROID_JAVA_RE.test(rel)) return 'android';
  if (PROD_DESKTOP_PATH_RE.test(rel)) return 'desktop';
  if (PROD_SERVER_PATH_RE.test(rel)) return 'server';
  if (PROD_WEB_PATH_RE.test(rel)) return 'web';
  return 'sharedCore';
}

export function classifyFileLayer(relPosix, profile = null) {
  const rel = normRelPosix(relPosix);
  if (!rel || rel === '..' || rel.startsWith('../')) {
    return { layer: 'ignored', platform: null };
  }

  const segs = rel.toLowerCase().split('/').filter(Boolean);
  for (const seg of segs) {
    if (ALWAYS_IGNORED_SEGMENTS.has(seg)) {
      return { layer: 'ignored', platform: null };
    }
  }
  if (isBuildGeneratedPath(rel)) {
    return { layer: 'ignored', platform: null };
  }
  const extraExcluded = Array.isArray(profile?.excludedSensitivePaths) ? profile.excludedSensitivePaths : [];
  if (isSensitivePath(rel, extraExcluded)) {
    return { layer: 'ignored', platform: null };
  }

  if (segs[0] === '.agents') {
    return { layer: 'test_script', platform: classifyTestScriptPlatform(rel) };
  }

  const base = segs[segs.length - 1] || '';
  if (RULE_OR_SKILL_MD_RE.test(rel)) {
    return { layer: 'product_code', platform: 'sharedCore' };
  }
  if (DOC_DIR_RE.test(rel) || DOC_EXT_RE.test(base) || DOC_ROOT_FILE_RE.test(rel)) {
    return { layer: 'docs', platform: null };
  }

  const extraTestDirs = Array.isArray(profile?.extraTestDirs)
    ? profile.extraTestDirs.map((d) => normRelPosix(d).replace(/\/+$/, '')).filter(Boolean)
    : [];
  const inExtraTestDir = extraTestDirs.some((d) => rel === d || rel.startsWith(`${d}/`));

  if (
    TEST_DIR_RE.test(rel) ||
    inExtraTestDir ||
    TEST_FILE_SUFFIX_RE.test(rel) ||
    (TEST_SCRIPT_IN_SCRIPTS_RE.test(rel) && !PROD_SCRIPT_RE.test(rel))
  ) {
    return { layer: 'test_script', platform: classifyTestScriptPlatform(rel) };
  }

  return { layer: 'product_code', platform: classifyProductPlatform(rel) };
}

function computeFileSignature(absPath) {
  try {
    const lst = lstatSync(absPath);
    if (lst.isSymbolicLink()) return 'SYMLINK';
    const st = statSync(absPath);
    if (st.isFile()) {
      if (st.size <= HASH_CONTENT_LIMIT) {
        return `${st.size}:${sha256Buf(readFileSync(absPath)).slice(0, 16)}`;
      }
      return `${st.size}:${Math.floor(st.mtimeMs)}`;
    }
    if (st.isDirectory()) return 'DIR';
  } catch {}
  return 'DELETED';
}

function buildLayeredResult(isGit, head, entries, profile, headTrackedEntries = null) {
  const productBuckets = { desktop: [], android: [], web: [], server: [], sharedCore: [] };
  const testBuckets = { desktop: [], android: [], web: [], server: [], general: [] };
  const docsBucket = [];

  const productFilesByPlatform = { desktop: [], android: [], web: [], server: [], sharedCore: [] };
  const testScripts = [];
  const docs = [];
  const codeChangedFiles = [];

  const pushToBucket = (rel, record, trackChanged) => {
    const cls = classifyFileLayer(rel, profile);
    if (cls.layer === 'ignored') return;
    if (cls.layer === 'docs') {
      docsBucket.push(record);
      if (trackChanged) docs.push(rel);
    } else if (cls.layer === 'test_script') {
      const platKey = testBuckets[cls.platform] ? cls.platform : 'general';
      testBuckets[platKey].push(record);
      if (trackChanged) testScripts.push(rel);
    } else {
      const platKey = productBuckets[cls.platform] ? cls.platform : 'sharedCore';
      productBuckets[platKey].push(record);
      if (trackChanged) {
        productFilesByPlatform[platKey].push(rel);
        codeChangedFiles.push(rel);
      }
    }
  };

  if (Array.isArray(headTrackedEntries)) {
    for (const { rel, blobSha } of headTrackedEntries) {
      pushToBucket(rel, `HEAD|${rel}|${blobSha}`, false);
    }
  }

  for (const { status, rel, fileSig } of entries) {
    pushToBucket(rel, `${status}|${rel}|${fileSig}`, true);
  }

  const headPrefix = Array.isArray(headTrackedEntries) ? 'TREE_V2' : (head ?? 'NO_GIT');
  const allProductRecords = [
    ...productBuckets.desktop,
    ...productBuckets.android,
    ...productBuckets.web,
    ...productBuckets.server,
    ...productBuckets.sharedCore,
  ].sort();
  const productCodeDigest = sha256Text(`${headPrefix}\n${allProductRecords.join('\n')}`);

  const allTestRecords = [
    ...testBuckets.desktop,
    ...testBuckets.android,
    ...testBuckets.web,
    ...testBuckets.server,
    ...testBuckets.general,
  ].sort();
  const testScriptDigest = sha256Text(`${headPrefix}\n${allTestRecords.join('\n')}`);

  const docsDigest = sha256Text(`${headPrefix}\n${[...docsBucket].sort().join('\n')}`);

  const productDigestByPlatform = {};
  for (const p of PLATFORMS) {
    const combined = [...productBuckets[p], ...productBuckets.sharedCore].sort();
    productDigestByPlatform[p] = sha256Text(`${headPrefix}\n${combined.join('\n')}`);
  }

  const testDigestByPlatform = {};
  for (const p of [...PLATFORMS, 'general']) {
    testDigestByPlatform[p] = sha256Text(`${headPrefix}\n${[...testBuckets[p]].sort().join('\n')}`);
  }

  codeChangedFiles.sort();
  testScripts.sort();
  docs.sort();
  for (const k of Object.keys(productFilesByPlatform)) {
    productFilesByPlatform[k].sort();
  }

  return {
    isGit,
    head,
    digest: productCodeDigest,
    productCodeDigest,
    testScriptDigest,
    docsDigest,
    productDigestByPlatform,
    testDigestByPlatform,
    codeChangedFiles,
    changedByLayer: {
      productByPlatform: productFilesByPlatform,
      testScripts,
      docs,
    },
  };
}

function emptyFingerprint(isGit, head) {
  const productDigestByPlatform = {};
  const testDigestByPlatform = {};
  for (const p of PLATFORMS) {
    productDigestByPlatform[p] = null;
    testDigestByPlatform[p] = null;
  }
  testDigestByPlatform.general = null;
  return {
    isGit,
    head,
    digest: null,
    productCodeDigest: null,
    testScriptDigest: null,
    docsDigest: null,
    productDigestByPlatform,
    testDigestByPlatform,
    codeChangedFiles: [],
    changedByLayer: {
      productByPlatform: { desktop: [], android: [], web: [], server: [], sharedCore: [] },
      testScripts: [],
      docs: [],
    },
  };
}

function scanNonGitEntries(rootAbs, profile) {
  const rootReal = realpathSafe(rootAbs);
  const entries = [];
  let scanned = 0;

  const walk = (dir) => {
    if (scanned >= MAX_SCAN_FILES || !existsSync(dir)) return;
    let names = [];
    try {
      names = readdirSync(dir).sort();
    } catch {
      return;
    }
    for (const name of names) {
      if (scanned >= MAX_SCAN_FILES) return;
      const full = join(dir, name);
      const rel = relative(rootAbs, full).replace(/\\/g, '/');
      if (!rel || rel.startsWith('..')) continue;
      if (DEFAULT_IGNORED_DIRS.has(name.toLowerCase())) continue;
      const safe = resolveSafePathInsideRoot(rootAbs, rel);
      if (!safe.ok) continue;
      let lst;
      try {
        lst = lstatSync(safe.absPath);
      } catch {
        continue;
      }
      if (lst.isSymbolicLink()) continue;
      const realRel = relative(rootReal, realpathSafe(safe.absPath)).replace(/\\/g, '/');
      if (realRel.startsWith('..')) continue;
      if (lst.isDirectory()) {
        if (isBuildGeneratedPath(`${rel}/`)) continue;
        walk(safe.absPath);
      } else if (lst.isFile()) {
        const cls = classifyFileLayer(rel, profile);
        if (cls.layer === 'ignored') continue;
        entries.push({ status: 'FS', rel, fileSig: computeFileSignature(safe.absPath) });
        scanned++;
      }
    }
  };

  walk(rootAbs);
  return entries;
}

export function captureLayeredGitFingerprint(rootDir, profile = null) {
  if (!rootDir || !existsSync(rootDir)) {
    return emptyFingerprint(false, null);
  }
  const rootAbs = resolve(rootDir);
  const resolvedProfile = profile && typeof profile === 'object' ? profile : loadProjectProfile(rootAbs);

  if (!existsSync(join(rootAbs, '.git'))) {
    const entries = scanNonGitEntries(rootAbs, resolvedProfile);
    return buildLayeredResult(false, null, entries, resolvedProfile);
  }

  try {
    const headRun = spawnSync('git', ['-C', rootAbs, 'rev-parse', 'HEAD'], {
      encoding: 'utf8',
      timeout: 5000,
      maxBuffer: 16 * 1024 * 1024,
      windowsHide: true,
    });
    const head = headRun.status === 0 ? (headRun.stdout || '').trim() : 'UNBORN';
    const stRun = spawnSync('git', ['-C', rootAbs, '-c', 'core.quotepath=false', 'status', '--porcelain=v1', '-uall'], {
      encoding: 'utf8',
      timeout: 5000,
      maxBuffer: 64 * 1024 * 1024,
      windowsHide: true,
    });
    if (stRun.status !== 0 || stRun.error) {
      return {
        ...emptyFingerprint(true, head),
        ok: false,
        error: stRun.error?.message || `GIT_STATUS_EXIT_${stRun.status}`,
      };
    }

    const lines = (stRun.stdout || '')
      .split(/\r?\n/)
      .filter((line) => line && !/^(?:\?\?|..)\s+"?\.audit(?:\/|"|$)/i.test(line));
    const entries = [];
    for (const line of lines) {
      const status = line.slice(0, 2);
      let rel = line.slice(3).trim();
      if (rel.includes(' -> ')) rel = rel.split(' -> ').pop().trim();
      rel = rel.replace(/^"|"$/g, '').replace(/\\/g, '/');
      if (!rel) continue;
      const cls = classifyFileLayer(rel, resolvedProfile);
      if (cls.layer === 'ignored') continue;
      entries.push({ status, rel, fileSig: computeFileSignature(join(rootAbs, rel)) });
    }
    let headTrackedEntries = [];
    if (head && head !== 'UNBORN') {
      const treeRun = spawnSync('git', ['-C', rootAbs, 'ls-tree', '-r', '-z', 'HEAD'], {
        encoding: 'utf8',
        timeout: 5000,
        maxBuffer: 64 * 1024 * 1024,
        windowsHide: true,
      });
      if (treeRun.status === 0 && !treeRun.error) {
        for (const rec of (treeRun.stdout || '').split('\0')) {
          if (!rec) continue;
          const tab = rec.indexOf('\t');
          if (tab <= 0) continue;
          const meta = rec.slice(0, tab).split(/\s+/);
          const blobSha = meta[2] || '';
          const rel = rec.slice(tab + 1).replace(/\\/g, '/');
          if (rel && blobSha && !/^\.audit(?:\/|$)/i.test(rel)) {
            headTrackedEntries.push({ rel, blobSha });
          }
        }
      } else {
        headTrackedEntries = null;
      }
    }
    return { ...buildLayeredResult(true, head, entries, resolvedProfile, headTrackedEntries), ok: true };
  } catch (err) {
    return { ...emptyFingerprint(true, null), ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export const captureWorkspaceGitFingerprint = captureLayeredGitFingerprint;
