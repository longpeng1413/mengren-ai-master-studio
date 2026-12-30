import { spawnSync } from 'node:child_process';
import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import {
  DEFAULT_IGNORED_DIRS,
  isPlainObject,
  isSensitivePath,
  loadProjectProfile,
  normRelPosix,
  realpathSafe,
  resolveSafePathInsideRoot,
  sha256Buf,
  sha256Text,
} from './fs-safety.mjs';
import { PROD_PLAT_RULES, toPosix } from './surface.mjs';

export const PLATFORMS = Object.freeze(['desktop', 'android', 'web', 'server']);

const BUILD_GENERATED_PATH_RE =
  /(?:^|\/)(?:src-tauri\/gen\/(?:schemas(?:\/|$)|android\/(?:\.gradle|build|app\/build|app\/src\/main\/(?:assets|jniLibs)|(?:app\/)?(?:(?:tauri|gradle|local)\.properties|(?:tauri\.build|build|settings)\.gradle\.kts)$)(?:\/|$)|apple\/(?:build|DerivedData)(?:\/|$))|(?:node_modules|\.gradle|src-tauri\/target|target\/(?:debug|release|(?:aarch64|armv7|x86_64)-[^/]+)|__pycache__|\.(?:next|nuxt|svelte-kit|vite|turbo|parcel-cache))(?:\/|$))|^(?:dist|build|target)(?:\/|$)|^(?!src\/)(?:[^/]+\/)+(?:dist|build|target)(?:\/|$)/i;

const ALWAYS_IGNORED = new Set([...DEFAULT_IGNORED_DIRS].filter((d) => !/^(?:build|dist|target)$/.test(d)));
const DOC_EXT_RE = /\.(?:md|txt|rst|adoc|log)$/i;
const DOC_ROOT_RE = /^(?:CHANGELOG|LICENSE|NOTICE|AUTHORS|CONTRIBUTORS)(?:\.[^/]+)?$/i;
const DOC_DIR_RE = /^(?:docs|04-安装指南与方法论传授手册|05-校验清单与安全声明|exports)(?:\/|$)/;
const PROD_SCRIPT_RE =
  /^scripts\/(?:(?:install|update|uninstall|rollback|deploy|release|publish|bootstrap)(?:-[^/]+)?|sync-docs|verify-install)\.[a-z0-9]+$/i;
const TEST_DIR_RE = /^(?!src\/)(?:(?:[^/]+\/)*(?:tests?|__tests__|e2e|qa))\//i;
const RULE_MD_RE = /^(?:AGENTS|CLAUDE|GEMINI)\.md$|(?:^|\/)(?:rules|skills)\/.*\.md$/i;
const TEST_FILE_RE = /(?:\.(?:test|spec)\.[a-z0-9]+$|_test\.(?:mjs|cjs|js|ts|go|py|rs)$|(?:^|\/)test_[^/]+\.py$)/i;
const TEST_SCRIPT_RE = /^scripts\/.*(?:robot|verify|e2e|accept|probe|audit|check|test)[^/]*\.[a-z0-9]+$/i;
const EXEC_EXT_RE =
  /\.(?:[cm]?[jt]sx?|py|rs|go|java|kts?|dart|swift|[ch]|cc|cpp|hpp|cs|rb|php|sh|bash|zsh|ps1|bat|cmd|wasm)$/i;
const TEST_PLAT_RULES = [
  ['android', /(?:^|[-_./])(?:android|mobile|apk|adb)(?:$|[-_./])/i],
  ['desktop', /(?:^|[-_./])(?:desktop|windows|win32|win|tauri|electron)(?:$|[-_./])/i],
  ['server', /(?:^|[-_./])(?:server|backend)(?:$|[-_./])/i],
  ['web', /(?:^|[-_./])(?:web|browser)(?:$|[-_./])/i],
];
const PROD_KEYS = [...PLATFORMS, 'sharedCore'];
const TEST_KEYS = [...PLATFORMS, 'general'];
const arrOf = (v) => (Array.isArray(v) ? v : []);
const mkMap = (keys, fn) => Object.fromEntries(keys.map((k) => [k, fn()]));

export const isBuildGeneratedPath = (rel) => {
  const n = normRelPosix(rel);
  return Boolean(n) && BUILD_GENERATED_PATH_RE.test(n);
};

const classifyTestPlat = (rel) => {
  const hits = TEST_PLAT_RULES.filter(([, re]) => re.test(rel)).map(([k]) => k);
  return hits.length === 1 ? hits[0] : 'general';
};

export function classifyFileLayer(relPosix, profile = null) {
  const rel = normRelPosix(relPosix);
  const ign = { layer: 'ignored', platform: null };
  if (!rel || rel === '..' || rel.startsWith('../')) return ign;
  const segs = rel.toLowerCase().split('/').filter(Boolean);
  if (
    segs.some((s) => ALWAYS_IGNORED.has(s)) ||
    isBuildGeneratedPath(rel) ||
    isSensitivePath(rel, arrOf(profile?.excludedSensitivePaths))
  )
    return ign;
  if (segs[0] === '.agents') return { layer: 'test_script', platform: classifyTestPlat(rel) };
  if (RULE_MD_RE.test(rel)) return { layer: 'product_code', platform: 'sharedCore' };
  const base = segs[segs.length - 1] || '';
  const rtSet = new Set(
    [...arrOf(profile?.entrypoints), ...arrOf(profile?.runtimeResources)]
      .map((x) => normRelPosix(x).toLowerCase())
      .filter(Boolean),
  );
  if (
    !rtSet.has(rel.toLowerCase()) &&
    !EXEC_EXT_RE.test(base) &&
    (DOC_DIR_RE.test(rel) || DOC_EXT_RE.test(base) || DOC_ROOT_RE.test(rel))
  )
    return { layer: 'docs', platform: null };
  const extraTests = arrOf(profile?.extraTestDirs)
    .map((d) => normRelPosix(d).replace(/\/+$/, ''))
    .filter(Boolean);
  if (
    TEST_DIR_RE.test(rel) ||
    extraTests.some((d) => rel === d || rel.startsWith(`${d}/`)) ||
    TEST_FILE_RE.test(rel) ||
    (TEST_SCRIPT_RE.test(rel) && !PROD_SCRIPT_RE.test(rel))
  )
    return { layer: 'test_script', platform: classifyTestPlat(rel) };
  return { layer: 'product_code', platform: PROD_PLAT_RULES.find(([, re]) => re.test(rel))?.[0] || 'sharedCore' };
}

function fileSigOf(abs) {
  try {
    if (lstatSync(abs).isSymbolicLink()) return 'SYMLINK';
    const st = statSync(abs);
    if (st.isFile())
      return st.size <= 524288
        ? `${st.size}:${sha256Buf(readFileSync(abs)).slice(0, 16)}`
        : `${st.size}:${Math.floor(st.mtimeMs)}`;
    if (st.isDirectory()) return 'DIR';
  } catch {}
  return 'DELETED';
}

const emptyFp = (isGit, head, extra = {}) => ({
  isGit,
  head,
  digest: null,
  productCodeDigest: null,
  testScriptDigest: null,
  docsDigest: null,
  productDigestByPlatform: mkMap(PLATFORMS, () => null),
  testDigestByPlatform: mkMap(TEST_KEYS, () => null),
  codeChangedFiles: [],
  changedByLayer: { productByPlatform: mkMap(PROD_KEYS, () => []), testScripts: [], docs: [] },
  ...extra,
});

function buildLayeredResult(isGit, head, entries, profile, headEntries = null) {
  const pB = mkMap(PROD_KEYS, () => []);
  const tB = mkMap(TEST_KEYS, () => []);
  const pFiles = mkMap(PROD_KEYS, () => []);
  const dB = [];
  const testScripts = [];
  const docs = [];
  const codeChangedFiles = [];
  const add = (rel, rec, ch) => {
    const cls = classifyFileLayer(rel, profile);
    if (cls.layer === 'ignored') return;
    if (cls.layer === 'docs') {
      dB.push(rec);
      if (ch) docs.push(rel);
    } else if (cls.layer === 'test_script') {
      tB[tB[cls.platform] ? cls.platform : 'general'].push(rec);
      if (ch) testScripts.push(rel);
    } else {
      const pk = pB[cls.platform] ? cls.platform : 'sharedCore';
      pB[pk].push(rec);
      if (ch) {
        pFiles[pk].push(rel);
        codeChangedFiles.push(rel);
      }
    }
  };
  if (Array.isArray(headEntries)) for (const { rel, blobSha } of headEntries) add(rel, `HEAD|${rel}|${blobSha}`, false);
  for (const { status, rel, fileSig } of entries) add(rel, `${status}|${rel}|${fileSig}`, true);
  const hp = Array.isArray(headEntries) ? 'TREE_V2' : (head ?? 'NO_GIT');
  const hRec = (recs) => sha256Text(`${hp}\n${[...recs].sort().join('\n')}`);
  const productCodeDigest = hRec(PROD_KEYS.flatMap((k) => pB[k]));
  [codeChangedFiles, testScripts, docs, ...Object.values(pFiles)].forEach((a) => a.sort());
  return {
    isGit,
    head,
    digest: productCodeDigest,
    productCodeDigest,
    testScriptDigest: hRec(TEST_KEYS.flatMap((k) => tB[k])),
    docsDigest: hRec(dB),
    productDigestByPlatform: Object.fromEntries(PLATFORMS.map((p) => [p, hRec([...pB[p], ...pB.sharedCore])])),
    testDigestByPlatform: Object.fromEntries([
      ...PLATFORMS.map((p) => [p, hRec([...tB[p], ...tB.general])]),
      ['general', hRec(tB.general)],
    ]),
    codeChangedFiles,
    changedByLayer: { productByPlatform: pFiles, testScripts, docs },
  };
}

function scanNonGit(rootAbs, profile, maxFiles = 4000) {
  const rootReal = realpathSafe(rootAbs);
  const entries = [];
  let scanned = 0;
  let truncated = false;
  const walk = (dir) => {
    if (truncated || !existsSync(dir)) return;
    let names;
    try {
      names = readdirSync(dir).sort();
    } catch {
      return;
    }
    for (const name of names) {
      if (truncated) return;
      const rel = toPosix(relative(rootAbs, join(dir, name)));
      if (!rel || rel.startsWith('..') || DEFAULT_IGNORED_DIRS.has(name.toLowerCase())) continue;
      const safe = resolveSafePathInsideRoot(rootAbs, rel);
      if (!safe.ok) continue;
      let lst;
      try {
        lst = lstatSync(safe.absPath);
      } catch {
        continue;
      }
      if (lst.isSymbolicLink() || toPosix(relative(rootReal, realpathSafe(safe.absPath))).startsWith('..')) continue;
      if (lst.isDirectory()) {
        if (!isBuildGeneratedPath(`${rel}/`)) walk(safe.absPath);
      } else if (lst.isFile() && classifyFileLayer(rel, profile).layer !== 'ignored') {
        if (scanned >= maxFiles) return (truncated = true);
        entries.push({ status: 'FS', rel, fileSig: fileSigOf(safe.absPath) });
        scanned++;
      }
    }
  };
  walk(rootAbs);
  return { entries, truncated, scannedCount: scanned };
}

export function captureLayeredGitFingerprint(rootDir, profile = null) {
  if (!rootDir || !existsSync(rootDir)) return emptyFp(false, null);
  const rootAbs = resolve(rootDir);
  const prof = isPlainObject(profile) ? profile : loadProjectProfile(rootAbs);
  if (!existsSync(join(rootAbs, '.git'))) {
    const scan = scanNonGit(rootAbs, prof);
    return scan.truncated
      ? emptyFp(false, null, {
          ok: false,
          incomplete: true,
          truncated: true,
          scannedCount: scan.scannedCount,
          error: 'NON_GIT_SCAN_LIMIT_EXCEEDED',
        })
      : { ...buildLayeredResult(false, null, scan.entries, prof), ok: true, truncated: false };
  }
  const git = (args, maxBuffer = 67108864) =>
    spawnSync('git', ['-C', rootAbs, ...args], { encoding: 'utf8', timeout: 5000, maxBuffer, windowsHide: true });
  try {
    const hr = git(['rev-parse', 'HEAD'], 16777216);
    const head = hr.status === 0 ? (hr.stdout || '').trim() : 'UNBORN';
    const sr = git(['-c', 'core.quotepath=false', 'status', '--porcelain=v1', '-uall']);
    if (sr.status !== 0 || sr.error)
      return emptyFp(true, head, { ok: false, error: sr.error?.message || `GIT_STATUS_EXIT_${sr.status}` });
    const entries = [];
    for (const line of (sr.stdout || '').split(/\r?\n/)) {
      if (!line || /^(?:\?\?|..)\s+"?\.audit(?:\/|"|$)/i.test(line)) continue;
      let rel = line.slice(3).trim();
      if (rel.includes(' -> ')) rel = rel.split(' -> ').pop().trim();
      rel = toPosix(rel.replace(/^"|"$/g, ''));
      if (rel && classifyFileLayer(rel, prof).layer !== 'ignored')
        entries.push({ status: line.slice(0, 2), rel, fileSig: fileSigOf(join(rootAbs, rel)) });
    }
    let headEntries = [];
    if (head && head !== 'UNBORN') {
      const tr = git(['ls-tree', '-r', '-z', 'HEAD']);
      if (tr.status === 0 && !tr.error) {
        for (const rec of (tr.stdout || '').split('\0')) {
          const tab = rec.indexOf('\t');
          if (tab <= 0) continue;
          const blobSha = rec.slice(0, tab).split(/\s+/)[2] || '';
          const rel = toPosix(rec.slice(tab + 1));
          if (rel && blobSha && !/^\.audit(?:\/|$)/i.test(rel)) headEntries.push({ rel, blobSha });
        }
      } else headEntries = null;
    }
    return { ...buildLayeredResult(true, head, entries, prof, headEntries), ok: true };
  } catch (err) {
    return emptyFp(true, null, { ok: false, error: err instanceof Error ? err.message : String(err) });
  }
}

export const captureWorkspaceGitFingerprint = captureLayeredGitFingerprint;
