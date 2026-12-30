import { spawnSync } from 'node:child_process';
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import {
  appendFileSync,
  closeSync,
  copyFileSync,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  rmdirSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from 'node:fs';
import { request as httpReq } from 'node:http';
import { request as httpsReq } from 'node:https';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, extname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateRawSync, inflateSync } from 'node:zlib';
import { resolveActiveProfiles } from '../profiles/index.mjs';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const sp = (s) => s.split(' ');
const toSet = (s) => new Set(sp(s));
const px = (p) => String(p ?? '').replace(/\\/g, '/');

export const INTERNAL_AUDIT_LEDGER_FILE_RE =
  /^(?:runtime-verify-|verify-pass-|verify-latest-|delivery-qualified-|contract-|qa-report-|gate-circuit-breaker\.json|lessons-regression-index\.json|latest\.json$)/i;

export const PROTECTED_GATE_FILE_RE =
  /(?:^|[\\/])(?:\.audit[\\/](?:verify-pass-|verify-latest-|delivery-qualified-|runtime-verify-|contract-|first-failure-|frozen-candidate-|blocker-report|qa-report-)[^\\/]+\.(?:json|md)|\.audit[\\/](?:evidence|receipt-reports)[\\/][^\\/]+\.json|\.audit[\\/]checkpoints[\\/][^\\/]+\.(?:json|jsonl)|\.audit[\\/](?:gate-circuit-breaker|circuit-breaker|frozen-candidate|blocker-report|lessons-regression-index)\.json|studio-gate-states[\\/][^\\/]+\.json|studio-gate-state-[^\\/]+\.json|\.studio-seal\.key|remote-trust-cache\.json)$/i;

const SELF_PLUGIN_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const GLOBAL_HOST_HOOK_RE =
  /(?:^|\/)(?:\.gemini\/config\/(?:hooks\.json|tools\/studio-[^/]+\.mjs|\.studio-seal\.key|plugins\/mengren-master-studio(?:\/|$))|\.claude\/(?:settings\.json|tools\/studio-[^/]+\.mjs|skills\/pstack-[^/]+(?:\/|$))|\.cursor\/(?:hooks\.json|tools\/studio-[^/]+\.mjs)|\.agents\/(?:skills\/pstack-[^/]+(?:\/|$)|agents\/pstack-[^/]+\.md)|\.codex\/skills\/pstack-[^/]+(?:\/|$))/i;

export const DEFAULT_IGNORED_DIRS = toSet(
  '.audit .git node_modules target dist build __pycache__ .venv venv .cache .dart_tool .tools .gradle .kotlin .cxx .idea .next .nuxt .turbo .parcel-cache .pytest_cache .mypy_cache .ruff_cache',
);
export const BUILT_IN_PRIVATE_DIR_NAMES = toSet('private-signing .ssh .gnupg secrets');
export const PROTECTED_BUSINESS_ROOTS = toSet(
  'src app lib bin scripts tests test crates packages server client web android ios windows source public assets docs config core modules',
);
const BUILT_IN_PRIVATE_PATH_RES = [/(?:^|\/)private-signing(?:\/|$)/i, /(?:^|\/)(?:\.ssh|\.gnupg)(?:\/|$)/i];
const SENSITIVE_EXCLUSION_SEGMENT_RE = /(?:private|secret|signing|keystore|credential|cert|vault|token)/i;
const DISALLOWED_EXCLUSION_EXT_RE =
  /\.(?:mjs|cjs|js|jsx|ts|tsx|rs|py|dart|go|java|kt|c|cc|cpp|h|hpp|cs|ps1|sh|bat|cmd|json|yaml|yml|toml|md|txt|html|css|vue|svelte)$/i;
const FS_SOURCE_EXT_RE = /\.(?:mjs|cjs|js|jsx|ts|tsx|rs|py|dart|go|java|kt|c|cc|cpp|h|hpp|cs|vue|svelte|md|txt)$/i;
const SENSITIVE_ENV_EXAMPLE_RE = /^\.env\.(?:example|sample|template|dist)$/i;
const SENSITIVE_ENV_FILE_RE = /^\.env(?:\.[^/]+)?$/i;
const SENSITIVE_CERT_EXT_RE = /\.(?:pem|key|p12|pfx|jks|keystore)$/i;
const SENSITIVE_SSH_KEY_RE = /^(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)(?:\.[^/]+)?$/i;
const SENSITIVE_CRED_NAME_RE = /^(?:credentials|secrets)(?:\.(?:json|ya?ml|toml|ini|conf|env|txt))?$/i;
const SEC_K =
  'api[_-]?key|secret|passphrase|lease[_-]?token|leaseToken|token|password|passwd|signature|private[_-]?key';
const SECRET_KV_RE = new RegExp(`(["']?\\b(?:${SEC_K})\\b["']?\\s*[:=]\\s*["']?)([^\\s"',;}\\]\\)&]+)`, 'gi');
const SECRET_FLAG_RE = new RegExp(`(--(?:${SEC_K})(?:=|\\s+)["']?)([^\\s"']+)`, 'gi');

const PEM_BLOCK_RE = /-----BEGIN [A-Z0-9 _-]+-----[\s\S]*?-----END [A-Z0-9 _-]+-----/g;
const PEM_HEADER_RE = /-----BEGIN [A-Z0-9 _-]+-----[^\r\n]*/g;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi;
const KNOWN_TOKEN_PREFIX_RE =
  /\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{16,})\b/g;
const USER_HOME_PATH_RE = /(?:[A-Za-z]:[\\/]Users[\\/][^\\/\s"'`<>|]+|\/Users\/[^/\s"'`<>|]+|\/home\/[^/\s"'`<>|]+)/g;

export const sha256Buf = (buf) => createHash('sha256').update(buf).digest('hex');
export const sha256Text = (text) =>
  createHash('sha256')
    .update(String(text ?? ''), 'utf8')
    .digest('hex');
export function sha256File(filePath) {
  try {
    return filePath && existsSync(filePath) ? sha256Buf(readFileSync(filePath)) : null;
  } catch {
    return null;
  }
}

export function snapAuditJsons(root, extra = []) {
  const snap = new Map();
  const add = (full) => {
    try {
      const st = existsSync(full) ? lstatSync(full) : null;
      if (st && !st.isSymbolicLink() && st.isFile() && st.size < 2097152)
        snap.set(normalizePathKey(full), { abs: full, mtimeMs: st.mtimeMs, size: st.size, sha: sha256File(full) });
    } catch {}
  };
  for (const dir of [join(root, '.audit'), join(root, '.audit', 'evidence')]) {
    try {
      if (existsSync(dir))
        for (const f of readdirSync(dir))
          if (f.endsWith('.json') && !INTERNAL_AUDIT_LEDGER_FILE_RE.test(f)) add(join(dir, f));
    } catch {}
  }
  for (const p of extra) {
    const c = String(p || '')
      .trim()
      .replace(/^["']|["']$/g, '');
    if (c && /\.json$/i.test(c)) add(isAbsolute(c) ? resolve(c) : resolve(root, c));
  }
  return snap;
}

const SEAL_KEY_FILENAME = '.studio-seal.key';
const resolveGeminiConfigDirInternal = () =>
  process.env.STUDIO_GEMINI_CONFIG_DIR
    ? resolve(process.env.STUDIO_GEMINI_CONFIG_DIR)
    : join(homedir(), '.gemini', 'config');

export const resolveSealKeyPath = () =>
  process.env.STUDIO_GATE_SEAL_KEY_FILE
    ? resolve(process.env.STUDIO_GATE_SEAL_KEY_FILE)
    : join(resolveGeminiConfigDirInternal(), SEAL_KEY_FILENAME);

function readOrInitSealKeyInternal(keyPath = resolveSealKeyPath()) {
  if (existsSync(keyPath))
    try {
      const existing = readFileSync(keyPath, 'utf8').trim();
      if (/^[0-9a-f]{64}$/i.test(existing) || existing.length >= 32) return existing;
    } catch {}
  const fresh = randomBytes(32).toString('hex');
  try {
    ensureDir(dirname(keyPath));
    writeFileSync(keyPath, `${fresh}\n`, { encoding: 'utf8', mode: 0o600 });
  } catch {}
  return fresh;
}

export const ensureSealKeyFile = (keyPath = resolveSealKeyPath()) => (
  readOrInitSealKeyInternal(keyPath),
  { ok: existsSync(keyPath), path: keyPath }
);

function resolveEffectiveSealKeyInternal(rootDir = '') {
  if (process.env.STUDIO_GATE_SEAL_KEY) return String(process.env.STUDIO_GATE_SEAL_KEY);
  const baseKey = readOrInitSealKeyInternal();
  return rootDir && process.env.STUDIO_SEAL_PER_PROJECT === '1'
    ? sha256Text(`${baseKey}|${resolve(rootDir)}`)
    : baseKey;
}

export function computeSealKeyGuardDigest() {
  try {
    const p = resolveSealKeyPath();
    const raw = existsSync(p) ? readFileSync(p, 'utf8').trim() : '';
    return raw ? sha256Text(`seal-guard|${raw}`) : null;
  } catch {
    return null;
  }
}

export const canonicalizePayload = (val) =>
  val === null || typeof val !== 'object'
    ? val
    : Array.isArray(val)
      ? val.map(canonicalizePayload)
      : Object.fromEntries(
          Object.keys(val)
            .sort()
            .filter((k) => val[k] !== undefined)
            .map((k) => [k, canonicalizePayload(val[k])]),
        );

export function verifyReceiptSignature(obj, rootDir = '') {
  if (!obj || typeof obj !== 'object' || typeof obj.integritySig !== 'string' || !obj.integritySig) return false;
  const { integritySig, ...clone } = obj;
  return (
    createHmac('sha256', resolveEffectiveSealKeyInternal(rootDir))
      .update(JSON.stringify(canonicalizePayload(clone)), 'utf8')
      .digest('hex') === integritySig
  );
}

export function scrubText(text) {
  return String(text ?? '')
    .replace(PEM_BLOCK_RE, '[REDACTED_PEM]')
    .replace(PEM_HEADER_RE, '[REDACTED_PEM]')
    .replace(BEARER_RE, 'Bearer ***')
    .replace(KNOWN_TOKEN_PREFIX_RE, '***')
    .replace(SECRET_KV_RE, '$1***')
    .replace(SECRET_FLAG_RE, '$1***')
    .replace(USER_HOME_PATH_RE, '<USER_HOME>');
}

export function sanitizeForExternalReport(value) {
  if (typeof value === 'string') return scrubText(value);
  if (Array.isArray(value)) return value.map((v) => sanitizeForExternalReport(v));
  if (!value || typeof value !== 'object') return value;
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (/^(?:token|leaseToken|secret|apiKey|passphrase|password|privateKey)$/i.test(k)) {
      out[k] = v ? '***REDACTED***' : v;
    } else {
      out[k] = sanitizeForExternalReport(v);
    }
  }
  return out;
}

export function normRelPosix(relPath) {
  return String(relPath ?? '')
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .replace(/^\/+|\/+$/g, '');
}

export function normalizePathForScan(input) {
  return String(input ?? '')
    .replace(/\\\\/g, '/')
    .replace(/\\/g, '/')
    .toLowerCase();
}

export function normalizePathKey(p) {
  const abs = resolve(p);
  return process.platform === 'win32' ? abs.toLowerCase() : abs;
}

export function escapeRegExp(str) {
  return String(str ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

export function safeIsFile(absPath) {
  if (!absPath) return false;
  try {
    return existsSync(absPath) && statSync(absPath).isFile();
  } catch {
    return false;
  }
}

export function realpathSafe(p) {
  try {
    return realpathSync.native ? realpathSync.native(p) : realpathSync(p);
  } catch {
    return resolve(p);
  }
}

export function ensureDir(dirPath) {
  if (!dirPath) return dirPath;
  mkdirSync(dirPath, { recursive: true });
  return dirPath;
}

export function safeReadJson(filePath, fallback = null) {
  if (!filePath || !existsSync(filePath)) return fallback;
  try {
    const raw = readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
    if (!raw.trim()) return fallback;
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

const RETRYABLE_WIN_FS_CODES = new Set(['EPERM', 'EBUSY', 'EACCES']);

function sleepSyncMs(ms) {
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  } catch {}
}

export function atomicWriteText(filePath, text) {
  ensureDir(dirname(filePath));
  const tmp = `${filePath}.${process.pid}.${randomUUID()}.tmp`;
  writeFileSync(tmp, String(text ?? ''), 'utf8');
  let lastErr = null;
  for (let attempt = 0; attempt < 6; attempt++) {
    try {
      renameSync(tmp, filePath);
      return;
    } catch (err) {
      lastErr = err;
      if (!err || !RETRYABLE_WIN_FS_CODES.has(err.code) || attempt === 5) break;
      sleepSyncMs(8 * (attempt + 1));
    }
  }
  try {
    unlinkSync(tmp);
  } catch {}
  throw lastErr;
}

const resolveGeminiPaths = () => {
  const geminiDir = process.env.STUDIO_GEMINI_DIR ? resolve(process.env.STUDIO_GEMINI_DIR) : join(homedir(), '.gemini');
  const geminiCfg = process.env.STUDIO_GEMINI_CONFIG_DIR
    ? resolve(process.env.STUDIO_GEMINI_CONFIG_DIR)
    : join(geminiDir, 'config');
  return { geminiDir, geminiCfg };
};

export function classifyProtectedRuntimeAsset(absOrRel, ws = '') {
  const raw = String(absOrRel || '').trim();
  if (!raw) return { blocked: false, kind: null };
  const abs = isAbsolute(raw) ? resolve(raw) : resolve(ws || process.cwd(), raw);
  const norm = abs.replace(/\\/g, '/');
  const normKey = normalizePathKey(abs);
  const wsKey = ws ? normalizePathKey(ws) : '';
  const isImplicitBareRelative =
    !wsKey &&
    !isAbsolute(raw) &&
    !/(?:^|[\\/])\.\.(?:$|[\\/])/.test(raw) &&
    !/(?:^|[\\/])(?:\.gemini|\.claude|\.cursor|\.codex|mengren-master-studio)(?:$|[\\/])/i.test(raw);
  const insideWs = Boolean(
    wsKey && (normKey === wsKey || normKey.startsWith(`${wsKey}${process.platform === 'win32' ? '\\' : '/'}`)),
  );
  const { geminiDir, geminiCfg } = resolveGeminiPaths();
  const sealKeyPath = process.env.STUDIO_GATE_SEAL_KEY_FILE
    ? resolve(process.env.STUDIO_GATE_SEAL_KEY_FILE)
    : join(geminiCfg, '.studio-seal.key');
  const stateDir = process.env.STUDIO_GATE_STATE_DIR
    ? resolve(process.env.STUDIO_GATE_STATE_DIR)
    : join(geminiDir, 'antigravity', 'scratch', 'studio-gate-states');
  const installedPluginDir = join(geminiCfg, 'plugins', 'mengren-master-studio');

  const isUnder = (baseDir) => {
    if (!baseDir) return false;
    const bk = normalizePathKey(baseDir);
    const sep = process.platform === 'win32' ? '\\' : '/';
    return normKey === bk || normKey.startsWith(`${bk}${sep}`);
  };

  const blk = (kind, msg) => ({ blocked: true, kind, reason: `【自保护防篡改】${msg} (${basename(norm)})` });
  if (normKey === normalizePathKey(sealKeyPath) || /(?:^|\/)\.studio-seal\.key$/i.test(norm))
    return blk('SEAL_KEY', '禁改签名密钥');
  if (isUnder(stateDir)) return blk('STATE_DIR', '禁改状态目录');
  if (!isImplicitBareRelative && (isUnder(installedPluginDir) || (isUnder(SELF_PLUGIN_ROOT) && !insideWs)))
    return blk('PLUGIN_INSTALL_DIR', '禁改已安装插件');
  if (PROTECTED_GATE_FILE_RE.test(norm))
    return blk('PROTECTED_AUDIT_FILE', '禁直接改门禁证据，须用 studio-engine.mjs 或 --run-verified');
  const hookMatchTarget = isImplicitBareRelative ? raw.replace(/\\/g, '/') : norm;
  if (GLOBAL_HOST_HOOK_RE.test(hookMatchTarget)) {
    const isHostCopy = /(?:^|\/)(?:\.claude|\.cursor|\.codex|\.gemini)\//i.test(hookMatchTarget);
    if (isHostCopy || !insideWs) return blk('GLOBAL_HOOK_CONFIG', '禁改全局钩子');
  }
  return { blocked: false, kind: null };
}

export function atomicWriteJson(filePath, data) {
  atomicWriteText(filePath, `${JSON.stringify(data, null, 2)}\n`);
}

function validateExclusionList(rawList) {
  const accepted = [];
  const rejected = [];
  for (const raw of Array.isArray(rawList) ? rawList : []) {
    const norm = normRelPosix(raw);
    if (!norm || norm === '.' || isAbsolute(String(raw || '')) || norm.includes('..') || /[*?[\]{}]/.test(norm)) {
      rejected.push({ raw, reason: 'INVALID_OR_WILDCARD_EXCLUSION' });
      continue;
    }
    const segs = norm.split('/').filter(Boolean);
    const firstSeg = segs[0].toLowerCase();
    const lastSeg = segs[segs.length - 1].toLowerCase();
    if (segs.length === 1 && PROTECTED_BUSINESS_ROOTS.has(firstSeg)) {
      rejected.push({ raw, reason: 'PROTECTED_BUSINESS_ROOT_CANNOT_BE_EXCLUDED' });
      continue;
    }
    if (DISALLOWED_EXCLUSION_EXT_RE.test(lastSeg)) {
      rejected.push({ raw, reason: 'SOURCE_OR_REGULAR_FILE_CANNOT_BE_EXCLUDED' });
      continue;
    }
    if (!segs.some((s) => SENSITIVE_EXCLUSION_SEGMENT_RE.test(s))) {
      rejected.push({ raw, reason: 'EXCLUSION_MUST_BE_EXPLICIT_SENSITIVE_DIRECTORY' });
      continue;
    }
    accepted.push(norm.toLowerCase());
  }
  return { accepted: [...new Set(accepted)], rejected };
}

export function loadProjectProfile(rootDir) {
  if (!rootDir) return null;
  const rootAbs = resolve(rootDir);
  const profilePath = join(rootAbs, '.agents', 'studio-project.json');
  if (!existsSync(profilePath)) return null;
  try {
    const lst = lstatSync(profilePath);
    if (lst.isSymbolicLink() || !lst.isFile()) return null;
    const realRoot = realpathSafe(rootAbs);
    const realFile = realpathSafe(profilePath);
    const rel = relative(realRoot, realFile);
    if (rel.startsWith('..') || isAbsolute(rel)) return null;
    const parsed = safeReadJson(profilePath, null);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export function loadTrustedProjectExclusions(projectDir, extraExcluded = []) {
  const root = resolve(projectDir);
  const profile = loadProjectProfile(root);
  const combined = [
    ...(Array.isArray(profile?.excludedSensitivePaths) ? profile.excludedSensitivePaths : []),
    ...(Array.isArray(extraExcluded) ? extraExcluded : []),
  ];
  return validateExclusionList(combined);
}

export function evaluatePathExclusionPolicy(projectDir, extraExcluded = []) {
  const root = resolve(projectDir);
  const policy = loadTrustedProjectExclusions(root, extraExcluded);
  return {
    rootDir: root,
    builtInPrivatePaths: ['private-signing', '.ssh', '.gnupg', 'secrets'],
    acceptedProjectExclusions: policy.accepted,
    rejectedProjectExclusions: policy.rejected,
  };
}

export function isSensitivePath(relPath, extraExcluded = []) {
  const rel = normRelPosix(relPath);
  if (!rel) return false;
  const relLower = rel.toLowerCase();
  const segs = relLower.split('/').filter(Boolean);
  const base = segs[segs.length - 1] || '';

  for (const seg of segs) {
    if (BUILT_IN_PRIVATE_DIR_NAMES.has(seg)) return true;
    if (seg === 'credentials' && seg !== base) return true;
  }
  for (const re of BUILT_IN_PRIVATE_PATH_RES) {
    if (re.test(relLower)) return true;
  }

  if (SENSITIVE_ENV_FILE_RE.test(base) && !SENSITIVE_ENV_EXAMPLE_RE.test(base)) return true;
  if (SENSITIVE_CERT_EXT_RE.test(base)) return true;
  if (SENSITIVE_SSH_KEY_RE.test(base)) return true;
  if (SENSITIVE_CRED_NAME_RE.test(base) && !FS_SOURCE_EXT_RE.test(base)) return true;

  if (Array.isArray(extraExcluded) && extraExcluded.length > 0) {
    const { accepted } = validateExclusionList(extraExcluded);
    for (const prefix of accepted) {
      if (relLower === prefix || relLower.startsWith(`${prefix}/`)) return true;
    }
  }
  return false;
}

export function isExcludedFromHash(relPath, extraExcluded = []) {
  const rel = normRelPosix(relPath);
  if (!rel) return false;
  const segs = rel.toLowerCase().split('/').filter(Boolean);
  for (const seg of segs) {
    if (DEFAULT_IGNORED_DIRS.has(seg)) return true;
  }
  return isSensitivePath(rel, extraExcluded);
}

export function resolveSafePathInsideRoot(rootDir, targetPath) {
  const bad = (reason, relPath = '') => ({ ok: false, absPath: null, relPath, abs: null, rel: relPath, reason });
  if (!rootDir || typeof targetPath !== 'string' || !targetPath.trim()) return bad('INVALID_TARGET_PATH');
  const [rootAbs, trimmed] = [resolve(rootDir), targetPath.trim()];
  const rootReal = realpathSafe(rootAbs);
  const absCandidate = isAbsolute(trimmed) ? resolve(trimmed) : resolve(rootAbs, trimmed);
  const relLex = relative(rootAbs, absCandidate);
  if (!relLex || relLex.startsWith('..') || isAbsolute(relLex))
    return bad('OUTSIDE_PROJECT_ROOT', normRelPosix(trimmed));
  const relPosix = relLex.replace(/\\/g, '/');
  let cur = rootAbs;
  for (const seg of relPosix.split('/').filter(Boolean)) {
    cur = join(cur, seg);
    if (!existsSync(cur)) break;
    let lst;
    try {
      lst = lstatSync(cur);
    } catch {
      return bad('STAT_FAILED', relPosix);
    }
    if (lst.isSymbolicLink()) return bad('SYMLINK_OR_JUNCTION_BLOCKED', relPosix);
  }
  if (existsSync(absCandidate)) {
    const realTarget = realpathSafe(absCandidate);
    const realRel = relative(rootReal, realTarget).replace(/\\/g, '/');
    if (!realRel || realRel.startsWith('..') || isAbsolute(realRel))
      return bad('REALPATH_ESCAPES_PROJECT_ROOT', relPosix);
    if (normalizePathForScan(realTarget) !== normalizePathForScan(resolve(rootReal, relPosix)))
      return bad('REPARSE_OR_LINK_REDIRECT_BLOCKED', relPosix);
  }
  return { ok: true, absPath: absCandidate, relPath: relPosix, abs: absCandidate, rel: relPosix, reason: null };
}

export function inspectSafeProjectEntry(rootDir, rootReal, relPath, acceptedExclusions = []) {
  const safe = resolveSafePathInsideRoot(rootDir, relPath);
  if (!safe.ok) return { allowed: false, reason: safe.reason, rel: safe.relPath, abs: null, lst: null };
  const ret = (reason, extra = {}) => ({
    allowed: false,
    reason,
    rel: safe.relPath,
    abs: safe.absPath,
    lst: null,
    ...extra,
  });
  if (isExcludedFromHash(safe.relPath, acceptedExclusions)) {
    const sensitive = isSensitivePath(safe.relPath, acceptedExclusions);
    return ret(sensitive ? 'SENSITIVE_PATH_EXCLUDED' : 'IGNORED_DIR_EXCLUDED', { sensitive });
  }
  let lst;
  try {
    lst = lstatSync(safe.absPath);
  } catch {
    return ret('STAT_FAILED');
  }
  if (lst.isSymbolicLink()) return ret('SYMLINK_OR_JUNCTION_BLOCKED', { lst });
  const realRel = relative(rootReal, realpathSafe(safe.absPath)).replace(/\\/g, '/');
  if (isExcludedFromHash(realRel, acceptedExclusions))
    return ret('REALPATH_TARGETS_EXCLUDED_PRIVATE_PATH', { sensitive: true, lst });
  return { allowed: true, reason: null, sensitive: false, rel: safe.relPath, abs: safe.absPath, lst };
}

function collectHashesMeta(projectDir, options = {}) {
  const root = resolve(projectDir);
  const rootReal = realpathSafe(root);
  const extraExcluded = Array.isArray(options?.excludedSensitivePaths) ? options.excludedSensitivePaths : [];
  const maxFiles = Number.isInteger(options?.maxFiles) && options.maxFiles > 0 ? options.maxFiles : Infinity;
  const policy = loadTrustedProjectExclusions(root, extraExcluded);
  const hashes = {};
  const skippedSensitive = [];
  let totalFiles = 0;

  if (BUILT_IN_PRIVATE_PATH_RES.some((re) => re.test(normalizePathForScan(rootReal)))) {
    return { hashes, skippedSensitive, totalFiles };
  }

  const walk = (dir) => {
    if (totalFiles >= maxFiles || !existsSync(dir)) return;
    let entries = [];
    try {
      entries = readdirSync(dir).sort();
    } catch {
      return;
    }
    for (const entry of entries) {
      if (totalFiles >= maxFiles) return;
      const full = join(dir, entry);
      const rel = relative(root, full).replace(/\\/g, '/');
      const check = inspectSafeProjectEntry(root, rootReal, rel, policy.accepted);
      if (!check.allowed) {
        if (check.sensitive) skippedSensitive.push(check.rel);
        continue;
      }
      if (check.lst.isDirectory()) {
        walk(check.abs);
      } else if (check.lst.isFile()) {
        const digest = sha256File(check.abs);
        if (digest) {
          hashes[check.rel] = digest;
          totalFiles++;
        }
      }
    }
  };

  walk(root);
  return { hashes, skippedSensitive, totalFiles };
}

const unq = (s) =>
  String(s ?? '')
    .trim()
    .replace(/^["']|["']$/g, '');
const resFrom = (base, p) => (isAbsolute(p) ? resolve(p) : resolve(base, p));
const cmdWord = (s) =>
  basename(px(s))
    .toLowerCase()
    .replace(/\.(?:exe|cmd|bat)$/i, '');
const walkUp = (start, limit, fn) => {
  for (let d = 0, cur = resolve(start); d < limit; d++) {
    if (fn(cur)) return;
    const par = dirname(cur);
    if (!par || par === cur) return;
    cur = par;
  }
};
const memoArr = (cache, key, build) => {
  if (cache.has(key)) return [...cache.get(key)];
  const val = build();
  if (cache.size >= 256) cache.clear();
  cache.set(key, val);
  return [...val];
};
const flagVal = (toks, i, names, ci = false) => {
  const t = ci ? toks[i].toLowerCase() : toks[i];
  for (const n of names) {
    if (t === n && toks[i + 1]) return [unq(toks[i + 1]), 1];
    if (t.startsWith(`${n}=`)) return [unq(toks[i].slice(n.length + 1)), 0];
  }
  return null;
};

export const NODE_VALUED_FLAGS = toSet(
  '-r --require --import --loader --experimental-loader --conditions -C --env-file --title --max-old-space-size --inspect-port --test-name-pattern',
);
export const SHELL_PASSIVE_CONTEXT_FIRST_WORDS = toSet('cd pushd popd set-location sl chdir export unset');
export const PS_SCRIPTBLOCK_CAPABLE_WORDS = toSet(
  'select-object select format-table ft format-list fl where-object where measure-object measure sort-object sort',
);
export const NON_BUILD_FIRST_WORDS = new Set([
  ...PS_SCRIPTBLOCK_CAPABLE_WORDS,
  ...toSet(
    'echo printf write-output rg grep select-string cat get-content head tail ls dir pwd get-process gps get-ciminstance gcim get-wmiobject gwmi ps pgrep pidof tasklist get-item gi get-childitem gci get-itemproperty gp test-path resolve-path get-filehash stat file wc which type',
  ),
]);
export const NON_BUILD_GIT_SUBCMDS = toSet('commit tag log status diff show add branch notes grep rev-parse ls-files');
const RO_GIT = toSet('status log diff show rev-parse ls-files grep describe blame shortlog');

export const SHELL_EXPLICIT_WRITE_RE =
  /(?:Set-Content|Add-Content|Out-File|Remove-Item|Clear-Content|Rename-Item|Move-Item|Copy-Item|(?:^|[\s;|&(])(?:ri|sc|ac|clc|cpi|mi|rni)\s+(?!=)|\b(?:rm|del|erase|mv|cp|tee|truncate)\b|writeFileSync|appendFileSync|unlinkSync|rmSync|\bfs(?:\.promises)?\.(?:writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\b|\b(?:writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\s*\(|sed\s+-i|open\s*\([^)\r\n]*['"][wax+][bt+]*['"]|\.write_(?:text|bytes)\s*\(|os\.(?:remove|unlink)\s*\(|shutil\.rmtree\s*\(|\[(?:System\.)?IO\.File\]::(?:WriteAllText|WriteAllBytes|AppendAllText|Delete)\b)/i;
export const SHELL_REDIRECT_RE = /(?<![=\-!<>])(?:>{1,2}|>\|)(?!=|\s*&)\s*["']?[^\s&|;]+/;
export const UNQUOTED_SHELL_META_RE = /[|&;`]|\$\(/;

const EXTRA_WRITE_RE =
  /\b(?:rmdir|rd|cpSync|renameSync|shutil\.(?:move|copy(?:2|file|tree)?))\b|\[(?:System\.)?IO\.(?:File|Directory)\]::(?:Copy|Move|Delete)\b/i;
const WIN_META_RE = /([()%!^"<>&|;, ])/g;
const WRAP = '(?:(?:env(?:\\s+[A-Za-z_]\\w*=\\S+)*|sudo|command|exec)\\s+)*';
const binPat = (b) =>
  `(?:"(?:[^"\\r\\n]*[\\\\/])?(?:${b})(?:\\.exe)?"|'(?:[^'\\r\\n]*[\\\\/])?(?:${b})(?:\\.exe)?'|(?:[^\\s"']*[\\\\/])?(?:${b})(?:\\.exe)?)`;
const POSIX_SUB_RE = new RegExp(
  `^${WRAP}${binPat('bash|sh|zsh')}\\s+(?:(?:--[A-Za-z0-9-]+|-(?!-[A-Za-z0-9])[A-Za-z0-9]+(?:\\s+(?!-[A-Za-z]*c\\b)[A-Za-z0-9_.][A-Za-z0-9_.-]*)?)\\s+)*-[A-Za-z]*c\\s+`,
  'i',
);
const WIN_SUB_RE = new RegExp(
  `^${WRAP}(?:${binPat('pwsh|powershell|cmd')}\\s+(?:(?:-[A-Za-z0-9]+(?:\\s+(?!-Command\\b|-c\\b|\\/[ck]\\b)[A-Za-z0-9_.][A-Za-z0-9_.-]*)?|\\/[A-Za-z]+(?::\\S+)?)\\s+)*(?:-Command|-c|\\/[ck])|(?:iex|invoke-expression))\\s+`,
  'i',
);

const SUBDIRS = 'evidence|checkpoints|receipt-reports';
const AUDIT_PREF = 'verify-(?:pass|latest)-|delivery-qualified-|runtime-verify-|contract-|first-failure-|qa-report-';
const GATE_EV_RE = new RegExp(
  `(?:${AUDIT_PREF}[^\\\\/\\s"'\`]+\\.(?:json|md)|verify-(?:pass|latest)-|delivery-qualified-|runtime-verify-|(?:frozen-candidate|gate-circuit-breaker|circuit-breaker|lessons-regression-index|remote-trust-cache)\\.json|blocker-report[^\\\\/\\s"'\`]*\\.json|\\.studio-seal\\.key|studio-gate-states|\\.audit[\\\\/](?:${SUBDIRS})[\\\\/][^\\\\/\\s"'\`]+\\.json)`,
  'i',
);
const GATE_SUBDIR_RE = new RegExp(`(?:^|[\\\\/\\s"'\`])\\.audit[\\\\/](?:${SUBDIRS})(?:[\\\\/]|$|[\\\\/\\s"'\`])`, 'i');
const GATE_DIR_RE = new RegExp(
  `(?:^|[\\\\/\\s"'\`])(?:\\.audit(?:[\\\\/](?:${SUBDIRS}))?|studio-gate-states)(?:[\\\\/]?$|[\\\\/\\s"'\`])`,
  'i',
);
const GLOBAL_HOOK_RE =
  /(?:\.gemini[\\/]config[\\/](?:hooks\.json|tools[\\/]studio-|\.studio-seal\.key|plugins[\\/]mengren-master-studio)|\.claude[\\/](?:settings\.json|tools[\\/]studio-|skills[\\/]pstack-)|\.cursor[\\/](?:hooks\.json|tools[\\/]studio-)|\.agents[\\/](?:skills[\\/]pstack-|agents[\\/]pstack-)|\.codex[\\/]skills[\\/]pstack-)/i;
const STUDIO_PROJ_RE = /(?:^|[\\/\s"'`])(?:\.agents[\\/])?studio-project\.json(?:$|[\\/\s"'`])/i;
const SENS_TAIL_RE = new RegExp(
  `^(?:(?:hooks|settings|studio-project|gate-circuit-breaker|circuit-breaker|frozen-candidate|latest|lessons-regression-index|remote-trust-cache)\\.json|\\.studio-seal\\.key|blocker-report.*\\.json|(?:${AUDIT_PREF}).*)$`,
  'i',
);
const SENS_DIR_RE = new RegExp(`^(?:\\.audit|${SUBDIRS}|studio-gate-states)$`, 'i');
const PROT_DIR_RE = /(?:^|[\\/])(?:\.audit|studio-gate-states|\.agents)[\\/]?$/i;

const DEL_H = toSet('rm del erase remove-item ri rmdir rd');
const MV_H = toSet('mv move move-item mi rename-item rni');
const CP_H = toSet('cp copy copy-item cpi');
const WR_H = toSet('set-content sc add-content ac clear-content clc out-file tee truncate sed');
const TV = '(?:TEMP|TMP|TMPDIR)';
const SAFE_TMP_RE = new RegExp(
  `^(?:process\\.env(?:\\.${TV}|\\[['"]${TV}['"]\\])|(?:os\\.)?tmpdir\\s*\\(\\s*\\)|tempfile\\.gettempdir\\s*\\(\\s*\\)|os\\.(?:environ(?:\\[['"]${TV}['"]\\]|\\.get\\s*\\(\\s*['"]${TV}['"]\\s*(?:,\\s*['"][^'"]*['"]\\s*)?\\))|getenv\\s*\\(\\s*['"]${TV}['"]\\s*\\))|\\$env:(?:TEMP|TMP)|\\[(?:System\\.)?IO\\.Path\\]::GetTempPath\\s*\\(\\s*\\))$`,
  'i',
);
const SAFE_RT_RE =
  /^(?:process\.cwd\s*\(\s*\)|__dirname|__filename|os\.getcwd\s*\(\s*\)|Path\.cwd\s*\(\s*\)|(?:path\.)?resolve\s*\(\s*\)|(?:fs\.)?mkdtempSync\s*\(|tempfile\.mkdtemp\s*\()/i;
const SCRIPT_WR_RE =
  /(?:\b(?:fs(?:\.promises)?\.)?(writeFileSync|appendFileSync|unlinkSync|rmSync|renameSync|copyFileSync|cpSync|writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\s*\(|\b(os\.(?:remove|unlink)|shutil\.(?:rmtree|move|copy(?:2|file|tree)?))\s*\(|\b(open)\s*\(|\.(write_text|write_bytes)\s*\(|\[(?:System\.)?IO\.(?:File|Directory)\]::(WriteAllText|WriteAllBytes|AppendAllText|Delete|Copy|Move)\s*\()/gi;

export function spawnCommandCrossPlatform(cmd, args = [], opts = {}) {
  const safeArgs = Array.isArray(args) ? args.map((a) => String(a ?? '')) : [];
  const merged = { encoding: 'utf8', windowsHide: true, maxBuffer: 67108864, timeout: 300000, ...opts };
  const cs = String(cmd ?? '');
  const needWin =
    process.platform === 'win32' &&
    !merged.shell &&
    cs.trim() &&
    (/\.(?:cmd|bat)$/i.test(cs) || /^(?:npm|npx|pnpm|pnpx|yarn|yarnpkg|corepack|gradlew|gradle)$/i.test(basename(cs)));
  let res;
  if (needWin) {
    if (/[\r\n\0]/.test(cs) || safeArgs.some((a) => /[\r\n\0]/.test(a))) {
      res = {
        pid: 0,
        output: [null, '', ''],
        stdout: '',
        stderr: '',
        status: 1,
        signal: null,
        error: Object.assign(new Error('Illegal control chars'), { code: 'EINVAL' }),
      };
    } else {
      // cmd 双轮解析，双 ^ 防 BatBadBut
      const esc = (a) =>
        `"${String(a)
          .replace(/(\\*)"/g, '$1$1\\"')
          .replace(/(\\*)$/, '$1$1')}"`
          .replace(WIN_META_RE, '^$1')
          .replace(WIN_META_RE, '^$1');
      res = spawnSync(
        process.env.ComSpec || process.env.COMSPEC || 'cmd.exe',
        ['/d', '/s', '/c', `"${[cs.replace(WIN_META_RE, '^$1'), ...safeArgs.map(esc)].join(' ')}"`],
        { ...merged, shell: false, windowsVerbatimArguments: true },
      );
    }
  } else res = spawnSync(cmd, safeArgs, merged);
  if (res?.error && res.error.code !== 'ETIMEDOUT') {
    const tag = `[SPAWN_ERROR:${res.error.code || 'UNKNOWN'}] ${res.error.message || res.error}`;
    res.stderr = res.stderr ? `${res.stderr}\n${tag}` : tag;
    if (!res.status) res.status = 1;
  }
  return res;
}

const FS_S_EXT = '\\.(?:exe|cmd|bat|ps1|sh|mjs|js|cjs|ts|py)';
const EXEC_P_RE = new RegExp(`^(?:[A-Za-z]:[\\\\/]|\\\\\\\\|\\/|\\.{1,2}[\\\\/]).+${FS_S_EXT}$`, 'i');
const EXEC_A_RE = new RegExp(`${FS_S_EXT}\\s+`, 'i');

export function quoteCommandArgs(args) {
  return !Array.isArray(args)
    ? ''
    : args
        .map((a, i) => {
          const s = String(a ?? '');
          if (!s) return '""';
          if (/^[A-Za-z0-9_./:\\@%+,=-]+$/.test(s) && !(i === 0 && /^[A-Za-z_]\w*=/.test(s))) return s;
          if (!/["'`$\r\n]/.test(s) && !s.includes('\\\\') && !s.endsWith('\\')) return `"${s}"`;
          if (!s.includes("'")) return `'${s}'`;
          return (
            s
              .split("'")
              .map((p) => (p ? `'${p}'` : ''))
              .join(`"'"`) || '""'
          );
        })
        .join(' ');
}

export function isSingleExecutablePathArg(arg, root = '') {
  const s = String(arg ?? '').trim();
  if (!s || /[\r\n;|&<>`]|^\s*["']/.test(s)) return false;
  if (root)
    try {
      const abs = resFrom(root, s);
      if (existsSync(abs) && statSync(abs).isFile()) return true;
    } catch {}
  return EXEC_P_RE.test(s) && !EXEC_A_RE.test(s);
}

export function formatCommandArgsForClassify(argv, root = '') {
  if (!Array.isArray(argv) || !argv.length) return '';
  if (argv.length > 1) return quoteCommandArgs(argv);
  const s = String(argv[0] ?? '').trim();
  return !s ? '' : isSingleExecutablePathArg(s, root) ? quoteCommandArgs([s]) : s;
}

function unquotedIdx(t, pred) {
  let q = null;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) {
      if (q === '"' && (c === '\\' || c === '`') && i + 1 < t.length) i++;
      else if (c === q) q = null;
    } else if (c === '"' || c === "'") q = c;
    else if (pred(c, i)) return i;
  }
  return -1;
}

export function stripQuotedText(cmd) {
  const t = String(cmd || '').replace(
    /<<-?\s*['"]?([A-Za-z_]\w*)['"]?[\r\n]+[\s\S]*?(?:^|[\r\n])\1(?=$|[\r\n])/g,
    ' <<EOF ',
  );
  let [out, q] = ['', null];
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) {
      if (q === '"' && (c === '\\' || c === '`') && i + 1 < t.length) i++;
      else if (c === q) [q, out] = [null, `${out}""`];
    } else if (c === '"' || c === "'") q = c;
    else out += c;
  }
  return q ? `${out}""` : out;
}

export function stripInlineShellComment(seg) {
  const t = String(seg || '');
  const idx = unquotedIdx(t, (c, i) => c === '#' && (i === 0 || /\s/.test(t[i - 1])));
  return (idx === -1 ? t : t.slice(0, idx)).trim();
}

export function tokenizeShellWords(cmdStr) {
  const t = String(cmdStr || '');
  const out = [];
  let [cur, q] = ['', null];
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) {
      if (q === '"' && c === '\\' && i + 1 < t.length && '"\\'.includes(t[i + 1])) cur += t[++i];
      else if (c === q) q = null;
      else cur += c;
    } else if (c === '"' || c === "'") q = c;
    else if (/\s/.test(c)) {
      if (cur) [out.push(cur), (cur = '')];
    } else cur += c;
  }
  if (cur) out.push(cur);
  return out;
}

const GIT_VF = toSet('-C -c --git-dir --work-tree --namespace --super-prefix --exec-path --config-env --list-cmds');

export function parseGitInvocation(argsRest) {
  const tokens = Array.isArray(argsRest) ? [...argsRest] : tokenizeShellWords(argsRest);
  const aliases = new Map();
  const addA = (kv) => {
    const eq = kv.indexOf('=');
    if (eq > 0 && kv.slice(0, eq).toLowerCase().startsWith('alias.')) {
      const [k, v] = [kv.slice(6, eq).trim().toLowerCase(), kv.slice(eq + 1).trim()];
      if (k && v) aliases.set(k, v);
    }
  };
  let idx = 0;
  for (; idx < tokens.length; idx++) {
    const t = tokens[idx];
    if (!t) continue;
    if (t === '--') {
      idx++;
      break;
    }
    if (!t.startsWith('-')) break;
    if (t === '-c' && idx + 1 < tokens.length) addA(tokens[++idx]);
    else if (t.startsWith('-c') && t.length > 2) addA(t.slice(2));
    else if (GIT_VF.has(t) && idx + 1 < tokens.length) idx++;
  }
  let [sub, subArgs, expandedShell] = [(tokens[idx] || '').toLowerCase(), tokens.slice(idx + 1), null];
  for (let d = 0; d < 3 && sub && aliases.has(sub); d++) {
    const raw = aliases.get(sub);
    if (raw.startsWith('!')) {
      [expandedShell, sub] = [[raw.slice(1).trim(), ...subArgs].filter(Boolean).join(' ').trim(), ''];
      break;
    }
    const at = tokenizeShellWords(raw);
    if (!at.length) break;
    [sub, subArgs] = [at[0].toLowerCase(), [...at.slice(1), ...subArgs]];
  }
  return { tokens, subcommand: sub, subArgs, aliases, expandedShell };
}

const SEG_CACHE = new Map();
const UNWRAP_CACHE = new Map();

export function splitShellSegments(cmdStr) {
  const t = String(cmdStr || '');
  return memoArr(SEG_CACHE, t, () => {
    const segs = [];
    let [cur, q] = ['', null];
    const flush = () => {
      if (cur.trim()) segs.push(cur.trim());
      cur = '';
    };
    for (let i = 0; i < t.length; i++) {
      const c = t[i];
      if (q) {
        cur += c;
        if (q === '"' && (c === '\\' || c === '`') && i + 1 < t.length) cur += t[++i];
        else if (c === q) q = null;
        continue;
      }
      if (c === '"' || c === "'") {
        [q, cur] = [c, cur + c];
        continue;
      }
      const two = t.slice(i, i + 2);
      if (two === '&&' || two === '||' || two === '|&') {
        flush();
        i++;
        continue;
      }
      const [prev, next] = [t[i - 1] || '', t[i + 1] || ''];
      if (
        (c === '&' && cur.trim() && (!prev || !'<>|&'.includes(prev)) && next !== '>' && next !== '&') ||
        (c === '|' && prev !== '>' && next !== '|') ||
        c === ';' ||
        c === '\n' ||
        c === '\r'
      )
        flush();
      else cur += c;
    }
    flush();
    return segs;
  });
}

export function extractSegmentHead(seg) {
  let rest = String(seg || '').trim();
  const envs = [];
  let hasSubshellGrouping = false;
  const stripGroup = () => {
    for (let k = 0; k < 8 && rest; k++) {
      if (rest[0] === '(' && rest[1] !== '(') {
        hasSubshellGrouping = true;
        rest = rest.slice(1).trimStart();
        if (rest.endsWith(')')) rest = rest.slice(0, -1).trimEnd();
      } else if (rest[0] === '{' && (rest.length === 1 || /\s/.test(rest[1]))) {
        hasSubshellGrouping = true;
        rest = rest.slice(1).trimStart();
        if (rest.endsWith('}')) rest = rest.slice(0, -1).trimEnd();
      } else if (rest[0] === '!' && rest.length > 1 && /\s/.test(rest[1])) {
        hasSubshellGrouping = true;
        rest = rest.slice(1).trimStart();
      } else break;
    }
  };
  stripGroup();
  for (let g = 0; rest && g < 64; g++) {
    const eq = rest.indexOf('=');
    let next = -1;
    if (eq > 0 && /^[A-Za-z_]\w*$/.test(rest.slice(0, eq)) && eq + 1 < rest.length) {
      let i = eq + 1;
      const q = rest[i];
      if (q === '"' || q === "'") {
        for (i++; i < rest.length; i++) {
          if (q === '"' && rest[i] === '\\' && i + 1 < rest.length) i++;
          else if (rest[i] === q) {
            i++;
            break;
          }
        }
        if (i > rest.length || (i < rest.length && !/\s/.test(rest[i]))) i = -1;
      } else while (i < rest.length && !/\s/.test(rest[i])) i++;
      if (i > 0) {
        let j = i;
        while (j < rest.length && /\s/.test(rest[j])) j++;
        if (j > i && j < rest.length) next = j;
      }
    }
    if (next > 0) {
      envs.push(rest.slice(0, next).trim());
      rest = rest.slice(next);
    } else if ((rest[0] === '&' || rest[0] === '.') && rest.length > 1 && /\s/.test(rest[1]))
      rest = rest.slice(1).trimStart();
    else break;
  }
  stripGroup();
  const envPart = envs.join(' ');
  if (!rest) return { envPart, rawHead: '', firstWord: '', argsRest: '', rest, hasSubshellGrouping };
  const idx = unquotedIdx(rest, (c) => /\s/.test(c));
  const rawHead = tokenizeShellWords(idx === -1 ? rest : rest.slice(0, idx))[0] ?? '';
  return {
    envPart,
    rawHead,
    firstWord: cmdWord(rawHead),
    argsRest: idx === -1 ? '' : rest.slice(idx).trimStart(),
    rest,
    hasSubshellGrouping,
  };
}

export function unwrapCommandWrappers(firstWord, rawHead, tokens) {
  let [tw, rth, tt] = [firstWord, rawHead, [...tokens]];
  const adv = (i) => {
    if (i >= tt.length) return false;
    rth = tt[i];
    tw = cmdWord(rth);
    tt = tt.slice(i + 1);
    return true;
  };
  for (let d = 0; d < 6; d++) {
    if (/^(?:env|command|sudo|time|exec|nohup|nice|timeout|npx|pnpx|bunx)$/.test(tw)) {
      const isEnv = /^(?:env|command|sudo|time|exec|nohup|nice|timeout)$/.test(tw);
      const vr =
        tw === 'timeout'
          ? /^(?:-[ks]|--kill-after|--signal)$/
          : tw === 'nice'
            ? /^(?:-n|--adjustment)$/
            : isEnv
              ? /^(?:-[uCSa]|--unset|--chdir|-u)$/
              : /^(?:-[pcw]|--package|--call|--prefix|--workspace)$/;
      let i = 0;
      for (; i < tt.length; i++) {
        if (tt[i] === '--') {
          i++;
          break;
        }
        if (tt[i].startsWith('-')) {
          if (vr.test(tt[i])) i++;
        } else if (tw === 'timeout' && /^\d+(?:\.\d+)?[smhd]?$/i.test(tt[i])) {
          i++;
          break;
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

function scanSub(seg, collect) {
  const t = String(seg || '');
  const out = [];
  let q = null;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q === "'") {
      if (c === "'") q = null;
      continue;
    }
    if (q === '"') {
      if (c === '\\' && i + 1 < t.length) {
        i++;
        continue;
      }
      if (c === '`' && i + 1 < t.length) {
        if ('"$`'.includes(t[i + 1]) || /[nrt0abfvux]/i.test(t[i + 1])) {
          i++;
          continue;
        }
        if (!collect) return true;
      }
      if (c === '"') {
        q = null;
        continue;
      }
      if (!(c === '$' && t[i + 1] === '(')) continue;
    } else {
      if (c === '\\' && i + 1 < t.length && (t[i + 1] === '$' || (!collect && t[i + 1] === '`'))) {
        i++;
        continue;
      }
      if (c === "'" || c === '"') {
        q = c;
        continue;
      }
      if (!collect && c === '`') return true;
    }
    if (c === '$' && t[i + 1] === '(') {
      if (!collect) return true;
      let [d, iq, j] = [1, null, i + 2];
      for (; j < t.length && d > 0; j++) {
        const ch = t[j];
        if (iq === "'") {
          if (ch === "'") iq = null;
        } else if (iq === '"') {
          if ((ch === '\\' || ch === '`') && j + 1 < t.length) j++;
          else if (ch === '"') iq = null;
        } else if (ch === "'" || ch === '"') iq = ch;
        else if (ch === '(') d++;
        else if (ch === ')') d--;
      }
      if (d === 0) {
        const inner = t.slice(i + 2, j - 1).trim();
        if (inner) out.push(inner);
        i = j - 1;
      }
    }
  }
  return collect ? out : false;
}

export const hasShellCommandSubstitution = (seg) => scanSub(seg, false);
export const extractCommandSubstitutions = (seg) => scanSub(seg, true);
export const hasPowerShellScriptBlock = (seg) => unquotedIdx(String(seg || ''), (c) => c === '{') !== -1;
export const isSafeReadOnlySegment = (head, seg) =>
  Boolean(
    head?.firstWord &&
    NON_BUILD_FIRST_WORDS.has(head.firstWord) &&
    !hasShellCommandSubstitution(seg) &&
    !(PS_SCRIPTBLOCK_CAPABLE_WORDS.has(head.firstWord) && hasPowerShellScriptBlock(seg)),
  );

export function unwrapSubshellCommands(cmd, depth = 0, opts = {}) {
  const leafOnly = opts?.leafOnly === true;
  const run = () => {
    const out = [];
    const rawSegs = splitShellSegments(cmd).map(stripInlineShellComment).filter(Boolean);
    const vars = opts?.vars instanceof Map ? new Map(opts.vars) : new Map();
    for (const [k, v] of collectShellAssignments(rawSegs)) vars.set(k, v);
    const nextOpts = { ...opts, vars };
    const exp = (seg, sub) => {
      if (!leafOnly) out.push(seg);
      out.push(...unwrapSubshellCommands(sub, depth + 1, nextOpts));
    };

    for (const seg of rawSegs) {
      if (depth >= 3) {
        out.push(seg);
        continue;
      }
      const h = extractSegmentHead(seg);
      const { envPart, rest, firstWord: fw } = h;
      if (
        vars.size &&
        h.rawHead &&
        !/^(?:\$(?:env:)?)?[A-Za-z_]\w*\s*=/i.test(seg) &&
        /^(?:\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%)$/.test(h.rawHead)
      ) {
        const rh = resolveShellVars(h.rawHead, vars);
        if (rh && rh !== h.rawHead) {
          exp(seg, [envPart, `${rh} ${resolveShellVars(h.argsRest, vars)}`.trim()].filter(Boolean).join(' '));
          continue;
        }
      }
      if (fw === 'git') {
        const gi = parseGitInvocation(h.argsRest);
        if (gi.expandedShell) {
          exp(seg, gi.expandedShell);
          continue;
        }
      }
      if (fw === 'pwsh' || fw === 'powershell') {
        const enc = rest.match(/(?:^|\s)(?:-EncodedCommand|-enc|-ec)\s+["']?([A-Za-z0-9+/=]{8,})["']?(?=$|\s)/i);
        if (enc)
          try {
            const dec = Buffer.from(enc[1], 'base64').toString('utf16le').replace(/\0/g, '').trim();
            if (dec) {
              exp(seg, dec);
              continue;
            }
          } catch {}
      }
      if (fw === 'start-process' || fw === 'saps') {
        const toks = tokenizeShellWords(h.argsRest);
        let fp = '';
        const ap = [];
        for (let i = 0; i < toks.length; i++) {
          const t = toks[i];
          if (/^-(?:File)?Path$/i.test(t) && toks[i + 1]) fp = resolveShellVars(toks[++i], vars);
          else if (/^-(?:ArgumentList|Args)$/i.test(t) && toks[i + 1]) {
            let ra = resolveShellVars(toks[++i], vars);
            while (
              i + 1 < toks.length &&
              !toks[i + 1].startsWith('-') &&
              (ra.endsWith(',') || toks[i + 1].startsWith(','))
            )
              ra += ' ' + resolveShellVars(toks[++i], vars);
            ap.push(ra.replace(/,\s*/g, ' '));
          } else if (t.startsWith('-')) {
            if (/^-(?:WorkingDirectory|Verb|WindowStyle|RedirectStandard(?:Output|Error))$/i.test(t)) i++;
          } else if (!fp) fp = resolveShellVars(t, vars);
          else ap.push(resolveShellVars(t, vars).replace(/,\s*/g, ' '));
        }
        if (fp) {
          exp(seg, `${fp} ${ap.join(' ')}`.trim());
          continue;
        }
      }
      const expQ = (pre) => {
        let i = pre;
        while (i < rest.length && /\s/.test(rest[i])) i++;
        const q = rest[i];
        if (q !== '"' && q !== "'") return false;
        let [inner, end] = ['', -1];
        for (let j = i + 1; j < rest.length; j++) {
          const c = rest[j];
          if (q === '"' && c === '\\' && j + 1 < rest.length && '"\\$'.includes(rest[j + 1])) inner += rest[++j];
          else if (q === '"' && c === '`' && rest[j + 1] === '"') [inner, j] = [`${inner}"`, j + 1];
          else if (c === q) {
            end = j + 1;
            break;
          } else inner += c;
        }
        if (end === -1 || !inner.trim()) return false;
        const res = [envPart, `${rest.slice(0, i)}""${rest.slice(end)}`].filter(Boolean).join(' ').trim();
        if (!leafOnly) out.push(seg);
        else if (res) out.push(res);
        for (const s of extractCommandSubstitutions(res)) out.push(...unwrapSubshellCommands(s, depth + 1, nextOpts));
        out.push(...unwrapSubshellCommands(inner, depth + 1, nextOpts));
        return true;
      };
      const pm = rest.match(POSIX_SUB_RE);
      if (pm && expQ(pm[0].length)) continue;
      const wm = rest.match(WIN_SUB_RE);
      if (wm) {
        if (expQ(wm[0].length)) continue;
        const bare = rest.slice(wm[0].length).trim();
        if (bare) {
          exp(seg, bare);
          continue;
        }
      }
      out.push(seg);
      for (const s of extractCommandSubstitutions(seg)) out.push(...unwrapSubshellCommands(s, depth + 1, nextOpts));
    }
    return out;
  };
  return depth === 0 && !(opts?.vars instanceof Map)
    ? memoArr(UNWRAP_CACHE, `${leafOnly ? 'L' : 'A'}\0${String(cmd || '')}`, run)
    : run();
}

const NODE_OPTS_RE = /(?:^|[\s;|&"'`$:(\[])NODE_OPTIONS(?:\s*=|[\s;|&"'\])]|$)/i;
const TRUST_SYN_RE =
  /(?:^|[\\/])(?:\.gemini[\\/]config[\\/](?:plugins[\\/]mengren-master-studio|tools)|\.(?:claude|cursor)[\\/]tools|mengren-master-studio|01-核心毕业插件|02-全局自动化配套层)[\\/]/i;

const firstNodeIdx = (toks) => {
  for (let i = 0; i < toks.length; i++) {
    if (!toks[i]) continue;
    if (toks[i].startsWith('-')) {
      if (toks[i] !== '--no-warnings') return -1;
      continue;
    }
    return i;
  }
  return -1;
};

const badMeta = (h, u, chk = true) =>
  (chk && (SHELL_REDIRECT_RE.test(u) || UNQUOTED_SHELL_META_RE.test(u))) ||
  NODE_OPTS_RE.test(h.envPart || '') ||
  NODE_OPTS_RE.test(u || '');

export function isTrustedNodeToolSegment(head, unquotedSeg, workspaceDir = '', opts = {}) {
  const { requireExisting = false, allowEventFlag = true, includeHostTools = true, checkMeta = true } = opts;
  if ((head.firstWord !== 'node' && head.firstWord !== 'nodejs') || badMeta(head, unquotedSeg, checkMeta)) return false;
  const toks = tokenizeShellWords(head.argsRest);
  const idx = firstNodeIdx(toks);
  if (idx === -1) return false;
  const [scriptTok, args] = [toks[idx], toks.slice(idx + 1)];
  if (
    !requireExisting &&
    (/(?:^|[\\/])\.\.(?:$|[\\/])/.test(scriptTok) || /(?:^|[\\/])(?:tmp|temp|sandbox|scratch)[\\/]/i.test(scriptTok))
  )
    return false;
  const abs = resFrom(workspaceDir ? resolve(workspaceDir) : process.cwd(), scriptTok);
  let okPath = false;
  if (!existsSync(abs)) okPath = !requireExisting && TRUST_SYN_RE.test(scriptTok);
  else {
    const cmp = (x) => (process.platform === 'win32' ? x.toLowerCase() : x);
    const f = cmp(px(realpathSafe(abs)));
    const envE = String(process.env.STUDIO_ENGINE_SCRIPT || '').trim();
    if (envE && existsSync(envE) && f === cmp(px(realpathSafe(resolve(envE))))) okPath = true;
    else {
      const gCfg =
        process.env.STUDIO_GEMINI_CONFIG_DIR ||
        join(process.env.STUDIO_GEMINI_DIR || join(homedir(), '.gemini'), 'config');
      const dirs = [
        join(gCfg, 'plugins', 'mengren-master-studio'),
        join(gCfg, 'tools'),
        resolve(THIS_DIR, '..'),
        ...(includeHostTools ? [join(homedir(), '.claude', 'tools'), join(homedir(), '.cursor', 'tools')] : []),
        ...String(process.env.STUDIO_TRUSTED_GOVERNANCE_DIRS || '')
          .split(process.platform === 'win32' ? ';' : ':')
          .filter((p) => p.trim())
          .map((p) => resolve(p.trim())),
      ];
      walkUp(resolve(THIS_DIR, '..'), 6, (cur) => {
        const [p1, p2] = [
          join(cur, '01-核心毕业插件', 'mengren-master-studio'),
          join(cur, '02-全局自动化配套层', 'tools'),
        ];
        return existsSync(p1) && existsSync(p2) ? Boolean(dirs.push(p1, p2)) : false;
      });
      okPath = dirs.some(
        (dir) =>
          existsSync(dir) && ((d) => f === d || f.startsWith(`${d}/`))(cmp(px(realpathSafe(dir))).replace(/\/+$/, '')),
      );
    }
  }
  if (!okPath) return false;
  const base = basename(px(scriptTok)).toLowerCase();
  if (base === 'studio-engine.mjs' || base === 'studio-session-start-hook.mjs') return true;
  if (base === 'studio-delivery-gate-hook.mjs')
    return (
      args.includes('--run-verified') ||
      (allowEventFlag && args.some((a) => a === '--event' || a.startsWith('--event=')))
    );
  return base === 'studio-project-bootstrap.mjs' && (args.includes('--init') || args.includes('--upgrade'));
}

export function isTrustedInstallerSegment(head, unquotedSeg) {
  if (badMeta(head, unquotedSeg)) return false;
  if (/^(?:npm|pnpm|yarn)$/.test(head.firstWord))
    return /^(?:run\s+)?(?:install:(?:studio|core|multi(?::all)?)|update|uninstall:(?:studio|multi)|rollback)(?:\s|$)/i.test(
      head.argsRest.trim(),
    );
  if (head.firstWord === 'node' || head.firstWord === 'nodejs') {
    const toks = tokenizeShellWords(head.argsRest);
    const idx = firstNodeIdx(toks);
    return idx !== -1 && /(?:^|[\\/])scripts[\\/](?:install(?:-universal)?|update|uninstall)\.mjs$/i.test(toks[idx]);
  }
  return false;
}

const assetRule = (c) =>
  !c.blocked
    ? null
    : /^(?:GLOBAL_HOOK_CONFIG|PLUGIN_INSTALL_DIR|SEAL_KEY)$/.test(c.kind)
      ? 'SHELL_TAMPER_GLOBAL_HOOKS'
      : 'SHELL_TAMPER_GATE_EVIDENCE';

function matchProtRe(s, incDir, delStudio) {
  if (GATE_EV_RE.test(s) || GATE_SUBDIR_RE.test(s) || (incDir && GATE_DIR_RE.test(s)))
    return 'SHELL_TAMPER_GATE_EVIDENCE';
  if (GLOBAL_HOOK_RE.test(s)) return 'SHELL_TAMPER_GLOBAL_HOOKS';
  if (STUDIO_PROJ_RE.test(s)) return delStudio ? 'SHELL_DELETE_STUDIO_PROJECT' : 'SHELL_TAMPER_STUDIO_PROJECT';
  return null;
}

const classifyProtected = (raw, allowDel, wsDir = '') => {
  const v = unq(raw);
  return !v ? null : assetRule(classifyProtectedRuntimeAsset(v, wsDir)) || matchProtRe(v, allowDel, allowDel);
};

function mentionsProtected(text, incDir, wsDir = '') {
  const s = String(text || '');
  const m = matchProtRe(s, incDir, true);
  if (m) return m;
  const sp = process.env.STUDIO_GATE_SEAL_KEY_FILE
    ? basename(resolve(process.env.STUDIO_GATE_SEAL_KEY_FILE)).toLowerCase()
    : '';
  if (sp && s.toLowerCase().includes(sp)) return 'SHELL_TAMPER_GLOBAL_HOOKS';
  const sd = process.env.STUDIO_GATE_STATE_DIR ? px(resolve(process.env.STUDIO_GATE_STATE_DIR)).toLowerCase() : '';
  if (sd && px(s).toLowerCase().includes(sd)) return 'SHELL_TAMPER_GATE_EVIDENCE';
  if (wsDir) {
    for (const t of tokenizeShellWords(s)) {
      const c = unq(t);
      const h = c.length > 3 && /[\\/]/.test(c) ? assetRule(classifyProtectedRuntimeAsset(c, wsDir)) : null;
      if (h) return h;
    }
  }
  return null;
}

const hasTrav = (s) => /(?:^|[\\/])\.\.(?:$|[\\/])/.test(String(s || ''));
const hasUnsafeVar = (s) =>
  /\$\{|\$\(|`|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%/.test(
    String(s || '').replace(
      /\$env:(?:TEMP|TMP)\b|%(?:TEMP|TMP)%|\$\{(?:TMPDIR|TEMP|TMP)\}|\$(?:TMPDIR|TEMP|TMP)\b/gi,
      'SAFE_TMP',
    ),
  );

function scanRedirs(seg) {
  const t = String(seg || '');
  const targets = [];
  let [out, q] = ['', null];
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) {
      out += c;
      if (q === '"' && (c === '\\' || c === '`') && i + 1 < t.length) out += t[++i];
      else if (c === q) q = null;
      continue;
    }
    if (c === '"' || c === "'") {
      [q, out] = [c, out + c];
      continue;
    }
    const [prev, next] = [i > 0 ? t[i - 1] : '', t[i + 1] || ''];
    if (c === '>' && (!prev || !'=-!<'.includes(prev)) && next !== '=') {
      if (/[0-9&*]/.test(prev) && (out.length === 1 || /\s/.test(out[out.length - 2]))) out = out.slice(0, -1);
      let j = i + 1 + (next === '>' || next === '|' ? 1 : 0);
      while (j < t.length && /\s/.test(t[j])) j++;
      if (t[j] === '&') for (j++; j < t.length && /[0-9]/.test(t[j]); j++);
      else {
        let tok = '';
        if (t[j] === '"' || t[j] === "'") {
          const rq = t[j++];
          tok += rq;
          while (j < t.length) {
            const x = t[j++];
            tok += x;
            if (rq === '"' && (x === '\\' || x === '`') && j < t.length) tok += t[j++];
            else if (x === rq) break;
          }
        } else while (j < t.length && !/[\s;|&<>]/.test(t[j])) tok += t[j++];
        const bare = unq(tok);
        if (bare && !/^(?:\/dev\/null|nul|\$null)$/i.test(bare)) targets.push(tok.trim());
      }
      out += ' ';
      i = j - 1;
      continue;
    }
    out += c;
  }
  return { targets, stripped: out.trim() };
}

export const extractShellRedirectionTargets = (seg) => scanRedirs(seg).targets;
export const stripRedirectionsFromSegment = (seg) => scanRedirs(seg).stripped;

export function evalSimpleShellExpr(rawExpr, vars) {
  let e = String(rawExpr || '').trim();
  if (/GetFolderPath\s*\(\s*['"]Desktop['"]\s*\)|SpecialFolder(?:\.|::)Desktop/i.test(e))
    return '$env:USERPROFILE/Desktop';
  e = e.replace(/^\(([\s\S]+)\)$/, '$1').trim();
  const jm = e.match(/^Join-Path\s+(.+)$/i);
  if (jm) {
    const toks = tokenizeShellWords(jm[1]);
    const ps = [];
    for (let i = 0; i < toks.length; i++) {
      if (/^-(?:Path|ChildPath|AdditionalChildPath)$/i.test(toks[i]) && toks[i + 1])
        ps.push(resolveShellVars(toks[++i], vars));
      else if (!toks[i].startsWith('-')) ps.push(resolveShellVars(toks[i], vars));
    }
    if (ps.length >= 2) return ps.map((p, i) => (i ? p.replace(/^[\\/]+/, '') : p.replace(/[\\/]+$/, ''))).join('/');
  }
  return resolveShellVars(unq(e), vars);
}

export function resolveShellVars(val, vars) {
  let out = String(val || '').trim();
  if (!out || !vars?.size) return out;
  for (let r = 0; r < 4; r++) {
    const prev = out;
    out = out.replace(/\(\s*(Join-Path\s+[^()\r\n]+)\)/gi, (_, inner) => evalSimpleShellExpr(inner, vars));
    const d = vars.get(out.toLowerCase());
    out =
      d !== undefined
        ? d
        : out.replace(/\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)|%([A-Za-z_]\w*)%/g, (m, a, b, c) =>
            vars.has(`$${(a || b || c).toLowerCase()}`) ? vars.get(`$${(a || b || c).toLowerCase()}`) : m,
          );
    if (out === prev) break;
  }
  return out;
}

export function collectShellAssignments(segments) {
  const vars = new Map();
  for (const seg of segments) {
    const t = String(seg || '').trim();
    const m =
      t.match(/^\$([A-Za-z_]\w*)\s*=\s*(.+)$/) ||
      t.match(/^set\s+["']?([A-Za-z_]\w*)=([^"'\r\n]+)["']?$/i) ||
      t.match(/^(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.+)$/);
    if (m) vars.set(`$${m[1].toLowerCase()}`, evalSimpleShellExpr(m[2], vars));
  }
  return vars;
}

export function isReadOnlyQueryCommand(cmdStr) {
  const raw = String(cmdStr || '').trim();
  if (!raw || hasShellCommandSubstitution(raw)) return false;
  const segs = splitShellSegments(raw).map(stripInlineShellComment).filter(Boolean);
  if (!segs.length) return false;
  for (const seg of segs) {
    if (extractShellRedirectionTargets(seg).length) return false;
    const h = extractSegmentHead(seg);
    if (!h.firstWord) return false;
    const u = `${h.firstWord} ${stripQuotedText(h.argsRest)}`.trim();
    if (
      SHELL_EXPLICIT_WRITE_RE.test(u) ||
      EXTRA_WRITE_RE.test(u) ||
      POSIX_SUB_RE.test(h.rest) ||
      WIN_SUB_RE.test(h.rest)
    )
      return false;
    if (isSafeReadOnlySegment(h, seg)) continue;
    if (h.firstWord === 'git') {
      const gi = parseGitInvocation(h.argsRest);
      if (
        !gi.expandedShell &&
        (RO_GIT.has(gi.subcommand) ||
          (gi.subcommand === 'branch' &&
            !gi.subArgs.some((t) => /^-(?:[dDmMf]|-delete|-move|-copy|-force)$/.test(t))) ||
          (gi.subcommand === 'tag' && gi.subArgs.some((t) => /^(?:-l|--list|-v|--verify)$/.test(t))))
      )
        continue;
    }
    return false;
  }
  return true;
}

function callArgs(t, openIdx) {
  let [d, q, cur] = [1, null, ''];
  const args = [];
  for (let i = openIdx + 1; i < t.length && d > 0; i++) {
    const c = t[i];
    if (q) {
      cur += c;
      if ((q === '"' || q === '`') && (c === '\\' || c === '`') && i + 1 < t.length) cur += t[++i];
      else if (c === q) q = null;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') q = c;
    else if ('([{'.includes(c)) d++;
    else if (')]}'.includes(c)) {
      if (--d === 0) {
        if (cur.trim()) args.push(cur.trim());
        return { args, endIdx: i + 1 };
      }
    } else if (c === ',' && d === 1) {
      args.push(cur.trim());
      cur = '';
      continue;
    }
    cur += c;
  }
  return null;
}

const tailOf = (p) => {
  const c = String(p || '')
    .trim()
    .replace(/[\\/]+$/, '');
  return c ? basename(px(c)) : '';
};
const protPre = (raw, res) => {
  for (const s of [res, raw]) {
    if (!s) continue;
    const t = unq(s);
    if (PROT_DIR_RE.test(t))
      return /(?:^|[\\/])\.agents[\\/]?$/i.test(t) ? 'SHELL_DELETE_STUDIO_PROJECT' : 'SHELL_TAMPER_GATE_EVIDENCE';
    const hit = matchProtRe(t, false, true);
    if (hit) return hit;
  }
  return null;
};
const mkEv = (r = null, pp = null, tr = false, uv = false, sb = false, tn = tailOf(r)) => ({
  r,
  st: Boolean(r) && !uv && Boolean(tn),
  tn,
  pp,
  tr,
  uv,
  sb,
});
const sensPreWr = (ev, del) =>
  Boolean(ev?.pp) &&
  (del ||
    !ev.st ||
    ev.pp !== 'SHELL_TAMPER_GATE_EVIDENCE' ||
    GATE_EV_RE.test(ev.r || '') ||
    GATE_SUBDIR_RE.test(ev.r || '') ||
    /studio-gate-states/i.test(ev.r || '') ||
    /\.json$/i.test(ev.tn) ||
    SENS_TAIL_RE.test(ev.tn));

function evalPath(rawExpr, vars, binds = null, d = 0) {
  if (d > 4) return mkEv();
  const e = String(rawExpr || '')
    .trim()
    .replace(/^\(([\s\S]+)\)$/, '$1')
    .trim();
  if (!e) return mkEv();
  if (SAFE_TMP_RE.test(e) || (SAFE_RT_RE.test(e) && !protPre(e, null)))
    return mkEv('SAFE_BASE', null, false, false, true, '');
  const s = /^[rRbBuU]["']/.test(e) ? e.slice(1) : e;
  if (s.length >= 2 && `"'${'`'}`.includes(s[0]) && s[s.length - 1] === s[0]) {
    const [q, inner] = [s[0], s.slice(1, -1)];
    let ok = !(q === '`' && inner.includes('${'));
    for (let i = 0; ok && i < inner.length; i++) {
      if ((q === '"' || q === '`') && inner[i] === '\\' && i + 1 < inner.length) i++;
      else if (inner[i] === q) ok = false;
    }
    if (ok) {
      const exp = resolveShellVars(inner.replace(/\\(["'\\])/g, '$1'), vars);
      return mkEv(exp, protPre(null, exp), hasTrav(exp), hasUnsafeVar(exp));
    }
  }
  if (/^[A-Za-z_$]\w*$/.test(e)) {
    const b = binds?.get(e);
    if (b) return { ...b };
    const sh = vars?.get(`$${e.toLowerCase()}`);
    return sh !== undefined ? mkEv(sh, protPre(null, sh), hasTrav(sh), hasUnsafeVar(sh)) : mkEv();
  }
  const jm = e.match(
    /^(?:(?:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*|require\s*\(\s*['"](?:node:)?path['"]\s*\))\.)?(?:join|resolve|Path)\s*\(/i,
  );
  if (jm) {
    const p = callArgs(e, jm[0].length - 1);
    if (p && p.endIdx === e.length && p.args.length) {
      const ps = p.args.map((a) => evalPath(a, vars, binds, d + 1));
      const partial = ps
        .map((x, i) => x.r || unq(p.args[i]))
        .filter(Boolean)
        .join('/');
      const pp = ps.map((x, i) => x.pp || protPre(p.args[i], x.r)).find(Boolean) || protPre(null, partial) || null;
      const [tr, uv] = [ps.some((x) => x.tr), ps.some((x) => x.uv)];
      if (ps.every((x) => x.r && (x.sb || x.st))) {
        const j = ps.map((x, i) => (i ? x.r.replace(/^[\\/]+/, '') : x.r.replace(/[\\/]+$/, ''))).join('/');
        return mkEv(j, pp || protPre(null, j), tr || hasTrav(j), uv || hasUnsafeVar(j));
      }
      return mkEv(null, pp, tr, false, false, ps[ps.length - 1]?.tn || '');
    }
  }
  if (e.startsWith('`') && e.endsWith('`')) {
    let [out, pp, tr, uv] = ['', null, false, false];
    for (const tm of e.slice(1, -1).matchAll(/\$\{([^}]+)\}|([^$]+|\$(?!\{))/g)) {
      if (tm[1] !== undefined) {
        const sub = evalPath(tm[1].trim(), vars, binds, d + 1);
        pp ||= sub.pp || protPre(tm[1].trim(), sub.r);
        tr ||= sub.tr;
        uv ||= sub.uv;
        if (!sub.r) return mkEv(null, pp, tr);
        out += sub.r;
      } else if (tm[2]) out += tm[2];
    }
    return mkEv(out, pp, tr || hasTrav(out), uv || hasUnsafeVar(out));
  }
  return mkEv(null, protPre(e, null));
}

function shellWrTargets(fw, segNoRedir, vars) {
  const toks = tokenizeShellWords(
    extractSegmentHead(segNoRedir).argsRest.replace(
      /\(\s*(Join-Path\s+[^()\r\n]+)\)/gi,
      (_, inner) => `"${evalSimpleShellExpr(inner, vars).replace(/"/g, '\\"')}"`,
    ),
  );
  const [tRe, eRe, sRe] = CP_H.has(fw)
    ? [
        /^(?:-Destination(?:Path)?|-Dest|-t|--target-directory)$/i,
        /^(?:--target-directory|-Destination(?:Path)?)=.+$/i,
        /^(?:-(?:Literal)?Path|-Source|-Filter|-Include|-Exclude|-Encoding)$/i,
      ]
    : MV_H.has(fw)
      ? [
          /^(?:-(?:Literal)?Path|-Destination|-NewName)$/i,
          /^(?:-(?:Literal)?Path|-Destination|-NewName)=.+$/i,
          /^-(?:Filter|Include|Exclude)$/i,
        ]
      : fw === 'sed'
        ? [/^(?:-e|-f|--expression|--file)$/i]
        : [
            /^-(?:Literal|File)?Path$/i,
            /^-(?:Literal|File)?Path=.+$/i,
            /^(?:-Value|-Encoding|-Filter|-Include|-Exclude|-Width|-s|--size)$/i,
          ];
  const [taken, pos] = [[], []];
  let src = false;
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (tRe?.test(t) && toks[i + 1]) taken.push(toks[++i]);
    else if (eRe?.test(t)) taken.push(t.slice(t.indexOf('=') + 1));
    else if (sRe?.test(t)) {
      if (/^(?:-(?:Literal)?Path|-Source)$/i.test(t)) src = true;
      i++;
    } else if (!t.startsWith('-')) pos.push(t);
  }
  if (CP_H.has(fw))
    return taken.length ? taken : pos.length >= 2 ? [pos[pos.length - 1]] : src && pos.length === 1 ? [pos[0]] : [];
  if (MV_H.has(fw)) return [...taken, ...pos];
  if (fw === 'sed') return taken.length ? pos : pos.slice(1);
  return taken.length ? taken : /^(?:set-content|sc|add-content|ac)$/.test(fw) ? pos.slice(0, 1) : pos;
}

export function detectShellProtectedWriteTamper(cmdStr, opts = {}) {
  const raw = String(cmdStr || '').trim();
  if (!raw) return { tampered: false };
  const wsDir = typeof opts?.workspaceDir === 'string' ? opts.workspaceDir : '';
  const leafSegs = unwrapSubshellCommands(raw, 0, { leafOnly: true });
  const vars = collectShellAssignments(leafSegs);
  const hit = (rule, detail) => ({ tampered: true, rule, detail });

  for (const seg of leafSegs) {
    const h = extractSegmentHead(seg);
    const uSeg = h.firstWord ? `${h.firstWord} ${stripQuotedText(h.argsRest)}`.trim() : stripQuotedText(seg);
    if (isTrustedNodeToolSegment(h, uSeg, wsDir)) continue;

    const expSeg = resolveShellVars(seg, vars);
    const isInst = isTrustedInstallerSegment(h, uSeg);
    const okR = (r) => (r && !(r === 'SHELL_TAMPER_GLOBAL_HOOKS' && isInst) ? r : null);
    const mRule = (incDir, withWs = true) =>
      mentionsProtected(expSeg, incDir, withWs ? wsDir : '') || mentionsProtected(seg, incDir, withWs ? wsDir : '');

    const rM = okR(mRule(false));
    for (const rt of extractShellRedirectionTargets(seg)) {
      if (hasShellCommandSubstitution(rt) && rM) return hit(rM, rt);
      const expRt = unq(resolveShellVars(rt, vars));
      const pHit = okR(classifyProtected(expRt, false, wsDir));
      if (pHit) return hit(pHit, expRt);
      if ((hasUnsafeVar(expRt) || hasTrav(expRt)) && rM) return hit(rM, expRt);
    }

    const fw = h.firstWord;
    const isDelMv = DEL_H.has(fw) || MV_H.has(fw);
    const isShWr = isDelMv || CP_H.has(fw) || WR_H.has(fw);
    const isEval =
      /^(?:node|python3?|py)$/.test(fw) &&
      /(?:^|\s)(?:-e|--eval|-p|--print|-c)(?:\s|$)/.test(stripQuotedText(h.argsRest));
    SCRIPT_WR_RE.lastIndex = 0;
    const hasCall = SCRIPT_WR_RE.test(seg);
    SCRIPT_WR_RE.lastIndex = 0;

    if (isSafeReadOnlySegment(h, seg) && !hasCall) continue;
    if (fw === 'git') {
      const gi = parseGitInvocation(h.argsRest);
      if (!gi.expandedShell && (NON_BUILD_GIT_SUBCMDS.has(gi.subcommand) || RO_GIT.has(gi.subcommand))) continue;
    }
    if (!(isEval ? hasCall : SHELL_EXPLICIT_WRITE_RE.test(uSeg) || EXTRA_WRITE_RE.test(uSeg) || hasCall)) continue;

    if (isShWr && !hasCall && !isEval) {
      const shR = okR(mRule(isDelMv));
      if (!shR) continue;
      if (hasShellCommandSubstitution(seg)) return hit(shR, 'command_substitution');
      const targets = shellWrTargets(fw, stripRedirectionsFromSegment(seg), vars);
      if (!targets.length) return hit(shR, 'unresolved_write_target');
      for (const t of targets) {
        const exp = unq(resolveShellVars(t, vars));
        if (!exp || hasTrav(exp) || hasUnsafeVar(exp)) return hit(shR, exp || t);
        const pHit = okR(classifyProtected(exp, isDelMv, wsDir));
        if (pHit) return hit(pHit, exp);
      }
      continue;
    }

    let body = seg;
    if (/^(?:node|python3?|py)$/.test(fw)) {
      const toks = tokenizeShellWords(h.argsRest);
      const ps = [];
      for (let i = 0; i < toks.length; i++) if (/^(?:-e|--eval|-c)$/.test(toks[i]) && toks[i + 1]) ps.push(toks[++i]);
      if (ps.length) body = ps.join('\n');
    }
    const binds = new Map();
    for (const st of body.split(/[;\r\n]+/)) {
      const m = st
        .trim()
        .replace(/^(?:const|let|var)\s+/, '')
        .match(/^([A-Za-z_$]\w*)\s*=(?!=)\s*([\s\S]+)$/);
      if (
        m &&
        !/^(?:if|for|while|return|import|export|from|function|class|async|await)$/.test(m[1]) &&
        m[2].trim() &&
        !m[2].trim().startsWith('>')
      )
        binds.set(m[1], evalPath(m[2].trim(), vars, binds, 0));
    }
    const checks = [];
    let parseOk = true;
    for (let m; (m = SCRIPT_WR_RE.exec(body)) !== null;) {
      const fn = (m[1] || m[2] || m[3] || m[4] || m[5] || '').toLowerCase();
      const p = callArgs(body, m.index + m[0].length - 1);
      if (!p) {
        parseOk = false;
        break;
      }
      if (fn === 'write_text' || fn === 'write_bytes') {
        const pre = body.slice(0, m.index).trimEnd();
        let rec = '';
        if (pre.endsWith(')')) {
          let [d, s] = [0, pre.length - 1];
          for (; s >= 0; s--)
            if (pre[s] === ')') d++;
            else if (pre[s] === '(' && --d === 0) break;
          while (s > 0 && /[A-Za-z0-9_.]/.test(pre[s - 1])) s--;
          rec = pre.slice(s).trim();
        } else rec = pre.match(/([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)$/)?.[1] || '';
        checks.push({ expr: rec, del: false });
      } else if (fn === 'open') {
        const mode = p.args[1] || p.args.find((a) => /^mode\s*=/i.test(a)) || '';
        if (mode && /['"][wax+][bt+]*['"]/.test(mode)) checks.push({ expr: p.args[0] || '', del: false });
      } else if (/^(?:rename(?:sync)?|shutil\.move|move)$/.test(fn))
        checks.push({ expr: p.args[0] || '', del: true }, { expr: p.args[1] || '', del: true });
      else if (/^(?:copyfile(?:sync)?|cpsync|shutil\.copy|copy)/.test(fn))
        checks.push({ expr: p.args[1] || '', del: false });
      else
        checks.push({
          expr: p.args[0] || '',
          del: /^(?:unlink(?:sync)?|rm(?:sync)?|os\.(?:remove|unlink)|shutil\.rmtree|delete)$/.test(fn),
        });
    }
    const segR = okR(mRule(parseOk && checks.some((c) => c.del), false));
    if (segR && hasShellCommandSubstitution(seg)) return hit(segR, 'command_substitution');
    if (!parseOk || !checks.length) {
      if (segR) return hit(segR, 'unproven_script_write');
      continue;
    }
    const hasAud = GATE_DIR_RE.test(body) || GATE_DIR_RE.test(expSeg);
    for (const c of checks) {
      const ev = evalPath(c.expr, vars, binds, 0);
      const pHit = ev.r ? okR(classifyProtected(ev.r, c.del, wsDir)) : null;
      if (pHit) return hit(pHit, ev.r || c.expr);
      if (sensPreWr(ev, c.del) && okR(ev.pp)) return hit(ev.pp, ev.r || c.expr);
      if (ev.st && !ev.tr && !ev.pp) continue;
      if (
        !ev.r &&
        /\b(?:process\.(?:env|argv)|os\.environ|sys\.argv)\b/.test(c.expr) &&
        (/\.json$/i.test(ev.tn) || SENS_TAIL_RE.test(ev.tn))
      )
        return hit('SHELL_TAMPER_GATE_EVIDENCE', c.expr);
      const safe = Boolean(
        ev.st &&
        !ev.tr &&
        !sensPreWr(ev, c.del) &&
        !SENS_TAIL_RE.test(ev.tn) &&
        !(c.del && SENS_DIR_RE.test(ev.tn)) &&
        classifyProtected(ev.r, c.del) === null,
      );
      const chkR = okR(mRule(c.del) || (hasAud && !safe ? 'SHELL_TAMPER_GATE_EVIDENCE' : null));
      if (chkR && !safe) return hit(chkR, c.expr || 'dynamic_write_arg');
    }
  }
  return { tampered: false };
}

const SCRIPT_H = toSet('node tsx ts-node deno bun python python3 py pwsh powershell bash sh zsh');
const CD_H = toSet('cd chdir set-location sl pushd push-location');
const FS_SCRIPT_EXT_RE = /\.(?:mjs|cjs|js|ts|py|ps1|sh|bat|cmd)$/i;

function findScriptArg(toks, skipNodeFlags = false) {
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (/^(?:-e|--eval|-c|-Command|-EncodedCommand)$/.test(t)) break;
    if (/^(?:-File|-f)$/i.test(t) && toks[i + 1]) return unq(toks[i + 1]);
    if (t.startsWith('-')) {
      if (skipNodeFlags && NODE_VALUED_FLAGS.has(t)) i++;
      continue;
    }
    const c = unq(t);
    return FS_SCRIPT_EXT_RE.test(c) ? c : '';
  }
  return '';
}

export function extractTargetWorkspacesFromCommand(cmdStr, baseCwd = process.cwd()) {
  const raw = String(cmdStr || '').trim();
  if (!raw) return [];
  const startCwd = resolve(baseCwd || process.cwd());
  let curDir = startCwd;
  const found = new Map();
  const addDir = (p, base = curDir) => {
    const start = p ? resFrom(base, unq(p)) : '';
    if (!start || !existsSync(start)) return;
    walkUp(start, 8, (cur) => {
      if (!CODE_MARKERS.some((m) => existsSync(join(cur, m)))) return false;
      found.set(normalizePathKey(cur), found.get(normalizePathKey(cur)) || cur);
      return true;
    });
  };

  for (const seg of unwrapSubshellCommands(raw, 0, { leafOnly: true })) {
    const { firstWord: fw, argsRest } = extractSegmentHead(seg);
    if (!fw) continue;
    const toks = tokenizeShellWords(argsRest);
    if (CD_H.has(fw)) {
      let target = '';
      for (let i = 0; i < toks.length && !target; i++) {
        const v = flagVal(toks, i, ['-path', '-literalpath'], true);
        if (v) target = v[0];
        else if (toks[i] !== '/d' && !toks[i].startsWith('-')) target = unq(toks[i]);
      }
      if (target && target !== '-') addDir((curDir = resFrom(curDir, target)));
    } else if (fw === 'git') {
      let gc = curDir;
      for (let i = 0; i < toks.length; i++) {
        const t = toks[i];
        if (t === '-C' && toks[i + 1]) addDir((gc = resFrom(gc, unq(toks[++i]))));
        else if (t.startsWith('-C') && t.length > 2) addDir((gc = resFrom(gc, unq(t.slice(2)))));
        else {
          const wt = flagVal(toks, i, ['--work-tree']);
          const gd = flagVal(toks, i, ['--git-dir']);
          if (wt) [i] = [i + wt[1], addDir(wt[0], gc)];
          else if (gd) {
            i += gd[1];
            const a = resFrom(gc, gd[0]);
            addDir(basename(a).toLowerCase() === '.git' ? dirname(a) : a);
          } else if (!t.startsWith('-')) break;
        }
      }
      addDir(gc);
    } else if (/^(?:npm|pnpm|yarn|cargo)$/.test(fw)) {
      const fl = fw === 'cargo' ? ['--manifest-path'] : ['--prefix', '-C', '--cwd'];
      for (let i = 0; i < toks.length; i++) {
        const v = flagVal(toks, i, fl);
        if (v) [i] = [i + v[1], addDir(fw === 'cargo' ? dirname(resFrom(curDir, v[0])) : v[0])];
      }
      addDir(curDir);
    } else {
      if (SCRIPT_H.has(fw)) {
        const sc = findScriptArg(toks);
        const a = sc ? resFrom(curDir, sc) : '';
        if (a && existsSync(a)) addDir(dirname(a));
      }
      if (curDir !== startCwd) addDir(curDir);
    }
  }
  return [...found.values()];
}

const NOISE_F = toSet(
  '--run-id --runid --id --tag --label --trace-id --attempt --retry --name --case-id --out -o --output --report --json-out --log --log-file --artifact --artifacts-dir --screenshot-dir --evidence --timeout --timeout-ms --wait --delay --sleep --poll --interval --retries --max-retries --workers --concurrency',
);
const TGT_F = toSet('--server --host --url --endpoint --base-url --target --env --cluster --node --port --addr --ip');
const V_SCR_RE =
  /(?:^|\/)(?:(?:verify|audit|accept|robot|e2e|probe|smoke|check|test)[-_a-z0-9]*|[a-z0-9_-]*[-_](?:robot|accept|verify|audit|e2e|probe|smoke))\.(?:mjs|cjs|js|ts|py|sh|ps1)$/i;
const V_CMD_RE =
  /\b(?:playwright\s+test|cypress\s+run|pytest|vitest|jest|mocha|cargo\s+test|go\s+test|flutter\s+(?:test|drive)|node\s+[^\r\n]*--test\b|(?:npm|pnpm|yarn)\s+(?:run\s+)?(?:test|(?:verify|robot|accept|e2e)(?::\S+)?))\b/i;
const PLAT_HINT_RE =
  /(?:^|[^a-z0-9])(?:(android|mobile|apk|adb)|(desktop|windows|win32|tauri|electron)|(server|backend|api)|(web|browser))(?=$|[^a-z0-9])/;

export function isPassiveContextOrAssignSegment(seg) {
  const t = String(seg || '').trim();
  if (!t || /^\$(?:env:)?[A-Za-z_]\w*\s*=/i.test(t) || /^[A-Za-z_]\w*=(?:"[^"]*"|'[^']*'|[^\s;|&]*)$/.test(t))
    return true;
  const fw = extractSegmentHead(t).firstWord;
  return !fw || SHELL_PASSIVE_CONTEXT_FIRST_WORDS.has(fw);
}

export function extractEarlyStopIdentity(cmdStr, profile = null, workspaceDir = '', opts = {}) {
  const empty = { key: '', exactSig: '', kind: 'command', coreTarget: '', platform: '', scope: '' };
  const leafs = (c) =>
    unwrapSubshellCommands(c, 0, { leafOnly: true })
      .map(stripInlineShellComment)
      .map(stripRedirectionsFromSegment)
      .filter((s) => s && !isPassiveContextOrAssignSegment(s));
  const rawSegs = leafs(String(cmdStr || '').trim());
  if (!rawSegs.length) return empty;
  let [fromRv, scope, platform] = [
    false,
    String(opts?.scopeHint || '')
      .trim()
      .toLowerCase(),
    String(opts?.platformHint || '')
      .trim()
      .toLowerCase(),
  ];
  const expSegs = [];
  const wsAbs = workspaceDir ? resolve(workspaceDir) : '';
  const pkgScripts = wsAbs ? safeReadJson(join(wsAbs, 'package.json'), null)?.scripts : null;

  for (const seg of rawSegs) {
    const h = extractSegmentHead(seg);
    if (!h.firstWord) continue;
    let [fw, toks] = [h.firstWord, tokenizeShellWords(h.argsRest)];
    const rv = toks.indexOf('--run-verified');
    if (rv !== -1) {
      fromRv = true;
      const dd = toks.indexOf('--', rv + 1);
      const own = dd === -1 ? toks.slice(rv + 1) : toks.slice(rv + 1, dd);
      for (let i = 0; i < own.length; i++) {
        const pf = flagVal(own, i, ['--platform']);
        const sf = flagVal(own, i, ['--scope']);
        if (pf) [platform, i] = [pf[0].toLowerCase(), i + pf[1]];
        else if (sf) [scope, i] = [sf[0].toLowerCase(), i + sf[1]];
      }
      if (dd !== -1 && dd + 1 < toks.length) {
        const inn = toks.slice(dd + 1);
        const idx = inn.findIndex((x) => !/^[A-Za-z_]\w*=/.test(x));
        if (idx !== -1) [fw, toks] = [cmdWord(inn[idx]), inn.slice(idx + 1)];
      }
    }
    let pkgExp = null;
    if (pkgScripts && /^(?:npm|pnpm|yarn)$/.test(fw) && toks.length) {
      const [name, ri] =
        toks[0] === 'run' && toks[1]
          ? [toks[1], 2]
          : toks[0] === 'test'
            ? ['test', 1]
            : fw !== 'npm' && !toks[0].startsWith('-') && typeof pkgScripts[toks[0]] === 'string'
              ? [toks[0], 1]
              : ['', -1];
      if (name && typeof pkgScripts[name] === 'string' && pkgScripts[name].trim())
        pkgExp = [pkgScripts[name].trim(), ...toks.slice(ri).filter((t, i) => !(i === 0 && t === '--'))].join(' ');
    }
    if (pkgExp)
      for (const sub of leafs(pkgExp)) {
        const sh = extractSegmentHead(sub);
        if (sh.firstWord) expSegs.push({ fw: sh.firstWord, toks: tokenizeShellWords(sh.argsRest) });
      }
    else expSegs.push({ fw, toks });
  }
  if (!expSegs.length) return empty;

  const wsN = wsAbs ? px(wsAbs) : '';
  const normTok = (tok, normNum = true) => {
    let out = String(tok || '').trim();
    if (!out) return '';
    if (wsAbs && isAbsolute(out)) {
      const tokN = px(resolve(out));
      if (
        process.platform === 'win32'
          ? tokN.toLowerCase().startsWith(`${wsN.toLowerCase()}/`)
          : tokN.startsWith(`${wsN}/`)
      )
        out = px(relative(wsAbs, resolve(out)));
    }
    out = px(out)
      .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<UUID>')
      .replace(/(?:\$env:(?:TEMP|TMP)|%(?:TEMP|TMP)%|\/tmp|appdata\/local\/temp)\/[^\s"']+/gi, '<TMP>')
      .replace(/\b(?:\d{4}-\d{2}-\d{2}(?:[T_ ]\d{2}[:_-]?\d{2}(?:[:_-]?\d{2})?(?:\.\d+)?Z?)?|\d{10,13})\b/g, '<TS>');
    return normNum &&
      !/[/.]/.test(out) &&
      !out.startsWith('-') &&
      !/^(?:python3|webview2|es\d+|sha256|sha512|utf8|v\d+)$/i.test(out)
      ? out.replace(/^([a-z][a-z0-9_-]*[a-z_-])\d+$/i, '$1<N>')
      : out;
  };

  const fullJoined = expSegs.map((s) => [s.fw, ...s.toks.map((t) => normTok(t, false))].join(' ')).join(' && ');
  let scrTgt = '';
  for (const s of expSegs) {
    const sc = SCRIPT_H.has(s.fw) && s.fw !== 'deno' && s.fw !== 'bun' ? findScriptArg(s.toks, true) : '';
    if (sc) {
      scrTgt = normTok(sc, false).toLowerCase();
      break;
    }
  }

  const flat = (v) =>
    typeof v === 'string' && v.trim()
      ? [v.trim().toLowerCase()]
      : Array.isArray(v)
        ? v.flatMap(flat)
        : v && typeof v === 'object'
          ? Object.values(v).flatMap(flat)
          : [];
  const profStrs = profile?.commands
    ? 'verify fullAccept accept robot fullAcceptByPlatform'.split(' ').flatMap((k) => flat(profile.commands[k]))
    : [];
  const isVerify =
    fromRv ||
    V_CMD_RE.test(fullJoined) ||
    (scrTgt && V_SCR_RE.test(scrTgt)) ||
    profStrs.some((vs) => fullJoined.toLowerCase().includes(vs));

  const exactSig = expSegs
    .map((s) => {
      const out = [];
      for (let i = 0; i < s.toks.length; i++) {
        const tok = s.toks[i];
        const eq = tok.indexOf('=');
        const fl = (eq !== -1 ? tok.slice(0, eq) : tok).toLowerCase();
        if (fl === '--platform') {
          const v = eq !== -1 ? tok.slice(eq + 1) : s.toks[++i] || '';
          if (!platform && v) platform = v.toLowerCase();
          if (!isVerify) out.push('--platform', normTok(v));
        } else if (NOISE_F.has(fl) || (isVerify && TGT_F.has(fl))) {
          if (eq === -1 && i + 1 < s.toks.length && !s.toks[i + 1].startsWith('-')) i++;
        } else out.push(normTok(tok));
      }
      return [s.fw, ...out].join(' ').trim();
    })
    .join(' && ')
    .replace(/\s+/g, ' ')
    .trim();

  const coreTarget = isVerify ? scrTgt || exactSig.toLowerCase() : exactSig;
  if (!platform && isVerify) {
    const pm = (scrTgt || coreTarget).toLowerCase().match(PLAT_HINT_RE);
    platform = pm ? (pm[1] ? 'android' : pm[2] ? 'desktop' : pm[3] ? 'server' : 'web') : 'any';
  }
  const np = platform === 'all' || platform === 'full-accept' ? 'any' : platform || (isVerify ? 'any' : '');
  return {
    key: isVerify ? `verify::${coreTarget}::${np || 'any'}` : exactSig,
    exactSig,
    kind: isVerify ? 'verify' : 'command',
    coreTarget,
    platform: np,
    scope,
  };
}

const DANGEROUS_ROOT_TARGET_RE =
  /^(?:\/+\*?|\.\.(?:[\\/]\.\.)*[\\/]*\*?|~(?:[\\/]\*?)?|[A-Za-z]:[\\/]*\*?|\$(?:HOME|env:USERPROFILE|env:SystemDrive|env:SystemRoot)(?:[\\/]\*?)?|\$\{HOME\}(?:[\\/]\*?)?|%(?:USERPROFILE|SystemDrive|SystemRoot)%(?:[\\/]\*?)?)$/i;
const BARE_VAR_TARGET_RE = /^(?:\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*\}|%[A-Za-z_]\w*%)(?:[\\/]\*?)?$/;
const isDangerousDeleteTarget = (rawTok) => {
  const t = String(rawTok || '').trim();
  return Boolean(t) && (DANGEROUS_ROOT_TARGET_RE.test(t) || BARE_VAR_TARGET_RE.test(t));
};
const dangerHit = (rule, detail) => ({ rule, reason: `全局护栏：禁未授权执行 ${detail}` });

function checkGitDanger(argsRest) {
  const gi = parseGitInvocation(argsRest);
  if (gi.expandedShell) return null;
  const { subcommand: sub, subArgs: args } = gi;
  if (sub === 'push') {
    for (let i = 0, dd = false, pos = 0; i < args.length; i++) {
      const tok = args[i];
      if (tok === '--') {
        dd = true;
        continue;
      }
      if (!dd && tok.startsWith('-')) {
        if (/^(?:-[A-Za-z]*f[A-Za-z]*|--force|--force-with-lease(?:=.*)?|--force-if-includes)$/.test(tok))
          return dangerHit('DANGER_GIT_FORCE_PUSH', 'git push --force/-f/--force-with-lease');
        if (/^(?:-o|--push-option|--receive-pack|--exec|--repo)$/.test(tok)) i++;
        continue;
      }
      if (pos++ >= 1 && (tok.startsWith('+') || tok.includes(':+')))
        return dangerHit('DANGER_GIT_FORCE_PUSH_REFSPEC', '+refspec 强推');
    }
  }
  if (sub === 'reset' && args.includes('--hard')) return dangerHit('DANGER_GIT_RESET_HARD', 'git reset --hard');
  if (sub === 'clean') {
    let [hasF, hasD] = [false, false];
    for (const tok of args) {
      if (tok === '--') break;
      if (tok === '--force' || (/^-[A-Za-z]+$/.test(tok) && tok.includes('f'))) hasF = true;
      if (/^-[dxX]$/.test(tok) || (/^-[A-Za-z]+$/.test(tok) && /[dxX]/.test(tok))) hasD = true;
    }
    if (hasF && hasD) return dangerHit('DANGER_GIT_CLEAN', 'git clean -fd/-fdx');
  }
  return null;
}

function checkRmDanger(firstWord, argsRest) {
  let toks = tokenizeShellWords(argsRest);
  if (firstWord === 'sudo') {
    let i = 0;
    while (i < toks.length && toks[i].startsWith('-')) i += /^(?:-[ughpC])$/.test(toks[i]) ? 2 : 1;
    if ((toks[i] || '').toLowerCase() !== 'rm') return null;
    toks = toks.slice(i + 1);
  }
  let [hasR, hasF, dd] = [false, false, false];
  const targets = [];
  for (const tok of toks) {
    if (!dd && tok === '--') dd = true;
    else if (!dd && tok.startsWith('-')) {
      if (tok === '--recursive' || (/^-[A-Za-z]+$/.test(tok) && /[rR]/.test(tok))) hasR = true;
      if (tok === '--force' || (/^-[A-Za-z]+$/.test(tok) && tok.includes('f'))) hasF = true;
    } else targets.push(tok);
  }
  const hit = hasR ? targets.find(isDangerousDeleteTarget) : null;
  return hit ? dangerHit('DANGER_RM_RF_ROOT', `递归删除 (${hasF ? 'rm -rf' : 'rm -r'} ${hit})`) : null;
}

function checkPsDeleteDanger(firstWord, argsRest) {
  const toks = tokenizeShellWords(argsRest);
  let hasRecursive = firstWord === 'rmdir' || firstWord === 'rd';
  const targets = [];
  for (let i = 0; i < toks.length; i++) {
    const tok = toks[i];
    if (/^(?:-Path|-LiteralPath)$/i.test(tok) && toks[i + 1]) targets.push(toks[++i]);
    else if (/^(?:-Path|-LiteralPath)=(.+)$/i.test(tok)) targets.push(tok.slice(tok.indexOf('=') + 1));
    else if (/^(?:-Recurse|-r|\/s)$/i.test(tok)) hasRecursive = true;
    else if (/^(?:-Filter|-Include|-Exclude)$/i.test(tok)) i++;
    else if (!tok.startsWith('-') && !(['rd', 'rmdir', 'del', 'erase'].includes(firstWord) && tok.startsWith('/')))
      targets.push(tok);
  }
  const hit = hasRecursive ? targets.find(isDangerousDeleteTarget) : null;
  return hit ? dangerHit('DANGER_PS_REMOVE_ITEM_ROOT', `递归删除 (${firstWord} ${hit})`) : null;
}

export function evaluateDangerCommand(cmd, { workspaceDir = '' } = {}) {
  const raw = String(cmd || '').trim();
  if (!raw) return { blocked: false };
  const dir = workspaceDir ? resolve(String(workspaceDir)) : '';
  const tauriWs = Boolean(
    dir &&
    existsSync(dir) &&
    (existsSync(join(dir, 'src-tauri', 'tauri.conf.json')) ||
      existsSync(join(dir, 'app', 'src-tauri', 'tauri.conf.json')) ||
      existsSync(join(dir, 'tauri.conf.json'))),
  );
  for (const seg of unwrapSubshellCommands(raw)) {
    const head = extractSegmentHead(seg);
    const fw = head.firstWord;
    if (!fw || isSafeReadOnlySegment(head, seg)) continue;
    if (fw === 'git') {
      const gi = parseGitInvocation(head.argsRest);
      if (!gi.expandedShell && (!gi.subcommand || NON_BUILD_GIT_SUBCMDS.has(gi.subcommand))) continue;
      const gitHit = checkGitDanger(head.argsRest);
      if (gitHit) return { blocked: true, ...gitHit };
      continue;
    }
    if (fw === 'rm' || fw === 'sudo') {
      const rmHit = checkRmDanger(fw, head.argsRest);
      if (rmHit) return { blocked: true, ...rmHit };
    }
    if (['remove-item', 'ri', 'rmdir', 'rd', 'del', 'erase'].includes(fw)) {
      const psHit = checkPsDeleteDanger(fw, head.argsRest);
      if (psHit) return { blocked: true, ...psHit };
    }
    if (tauriWs) {
      const uSeg = `${fw} ${stripQuotedText(head.argsRest)}`.trim();
      if (
        /\bcargo\s+(?:build|b|rustc)\b/i.test(uSeg) &&
        /(?:--release\b|-r\b|--profile(?:=|\s+)release\b)/i.test(uSeg) &&
        !/\btauri\s+build\b/i.test(uSeg) &&
        !/--features(?:=|\s+)["']?[^\r\n"']*custom-protocol/i.test(seg) &&
        !/\bcargo\s+test\b/i.test(uSeg)
      ) {
        return {
          blocked: true,
          rule: 'TAURI_BARE_CARGO_RELEASE',
          reason: 'Tauri 禁裸跑 cargo build --release，请改用 npx tauri build --no-bundle',
        };
      }
    }
  }
  return { blocked: false };
}

export function evaluateStudioGuard(payload) {
  const input = payload?.toolCall?.args || payload?.tool_input || payload?.toolInput || payload || {};
  const cmd = String(input.CommandLine || input.commandLine || input.command || '');
  if (!cmd) return { decision: 'allow' };
  const ws = payload?.cwd || (Array.isArray(payload?.workspacePaths) ? payload.workspacePaths[0] : '') || '';
  const danger = evaluateDangerCommand(cmd, { workspaceDir: ws });
  if (danger.blocked) return { decision: 'deny', reason: danger.reason, rule: danger.rule };
  const tamper = detectShellProtectedWriteTamper(cmd);
  if (tamper.tampered) return { decision: 'deny', reason: `【防篡改】${tamper.rule || 'PROTECTED_FILE'}` };
  return { decision: 'allow' };
}

export function formatHostGuardOutput(result, host = 'antigravity') {
  const h = String(host || 'antigravity').toLowerCase();
  if (h === 'claude')
    return result.decision === 'deny'
      ? {
          hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            permissionDecision: 'deny',
            permissionDecisionReason: result.reason,
          },
        }
      : {};
  if (h === 'cursor')
    return result.decision === 'deny'
      ? { permission: 'deny', userMessage: result.reason, agentMessage: result.reason }
      : { permission: 'allow' };
  return result;
}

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
const SERVER_TOK_RE =
  /(?:^|[^a-z0-9])(?:server|backend|systemd|deploy[_-]api|api[_-](?:deploy|server|test|service))(?=$|[^a-z0-9])/i;
const CLI_BIN_RE =
  /^(?:node(?:js)?|python3?|py|cargo|rustc|git|cmd|powershell|pwsh|sh|bash|zsh|npm|npx|pnpm|yarn|bun|go|java|dotnet|mvn|gradle|gradlew|curl|wget|echo|true|false)$/i;
const SURF_GUI_DRV_RE =
  /\b(?:playwright|puppeteer|cypress|tauri-driver|winappdriver|pywinauto|uiautomation|cua-driver|flutter\s+drive|connected[A-Za-z0-9_]*AndroidTest|adb)\b/i;

const hasCmd = (v) =>
  (typeof v === 'string' && v.trim().length > 0) ||
  (Array.isArray(v) && v.some((x) => typeof x === 'string' && x.trim().length > 0));
const isOut = (r) => !r || r.startsWith('..') || isAbsolute(r);
const toPosix = (p) => p.replace(/\\/g, '/');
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
const TEST_PLAT_RULES = [
  ['android', /(?:^|[-_./])(?:android|mobile|apk|adb)(?:$|[-_./])/i],
  ['desktop', /(?:^|[-_./])(?:desktop|windows|win32|win|tauri|electron)(?:$|[-_./])/i],
  ['server', /(?:^|[-_./])(?:server|backend)(?:$|[-_./])/i],
  ['web', /(?:^|[-_./])(?:web|browser)(?:$|[-_./])/i],
];
const PROD_PLAT_RULES = [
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

export const isBuildGeneratedPath = (relPosix) => {
  const norm = normRelPosix(relPosix);
  return Boolean(norm) && BUILD_GENERATED_PATH_RE.test(norm);
};

export function detectRealPlatformFromPath(relPosix) {
  const s = normRelPosix(relPosix).toLowerCase();
  if (!s) return null;
  if (PROD_PLAT_RULES[0][1].test(s)) return 'android';
  if (PROD_PLAT_RULES[2][1].test(s) || SERVER_TOK_RE.test(s)) return 'server';
  if (PROD_PLAT_RULES[1][1].test(s) || /\.rs$/i.test(s)) return 'desktop';
  return PROD_PLAT_RULES[3][1].test(s) ? 'web' : null;
}

function classifyTestScriptPlatform(rel) {
  const hits = TEST_PLAT_RULES.filter(([, re]) => re.test(rel)).map(([k]) => k);
  return hits.length === 1 ? hits[0] : 'general';
}

const EXEC_SOURCE_EXT_RE =
  /\.(?:[cm]?[jt]sx?|py|rs|go|java|kt|kts|dart|swift|c|cc|cpp|h|hpp|cs|rb|php|sh|bash|zsh|ps1|bat|cmd|wasm)$/i;

export function classifyFileLayer(relPosix, profile = null) {
  const rel = normRelPosix(relPosix);
  const ign = { layer: 'ignored', platform: null };
  if (!rel || rel === '..' || rel.startsWith('../')) return ign;
  const segs = rel.toLowerCase().split('/').filter(Boolean);
  if (segs.some((s) => ALWAYS_IGNORED_SEGMENTS.has(s)) || isBuildGeneratedPath(rel)) return ign;
  if (isSensitivePath(rel, Array.isArray(profile?.excludedSensitivePaths) ? profile.excludedSensitivePaths : []))
    return ign;
  if (segs[0] === '.agents') return { layer: 'test_script', platform: classifyTestScriptPlatform(rel) };
  const base = segs[segs.length - 1] || '';
  if (RULE_OR_SKILL_MD_RE.test(rel)) return { layer: 'product_code', platform: 'sharedCore' };
  const declaredRuntime = new Set(
    [
      ...(Array.isArray(profile?.entrypoints) ? profile.entrypoints : []),
      ...(Array.isArray(profile?.runtimeResources) ? profile.runtimeResources : []),
    ]
      .map((x) => normRelPosix(x).toLowerCase())
      .filter(Boolean),
  );
  const isRuntimeResource = declaredRuntime.has(rel.toLowerCase()) || EXEC_SOURCE_EXT_RE.test(base);
  if (!isRuntimeResource && (DOC_DIR_RE.test(rel) || DOC_EXT_RE.test(base) || DOC_ROOT_FILE_RE.test(rel)))
    return { layer: 'docs', platform: null };
  const extraTestDirs = Array.isArray(profile?.extraTestDirs)
    ? profile.extraTestDirs.map((d) => normRelPosix(d).replace(/\/+$/, '')).filter(Boolean)
    : [];
  if (
    TEST_DIR_RE.test(rel) ||
    extraTestDirs.some((d) => rel === d || rel.startsWith(`${d}/`)) ||
    TEST_FILE_SUFFIX_RE.test(rel) ||
    (TEST_SCRIPT_IN_SCRIPTS_RE.test(rel) && !PROD_SCRIPT_RE.test(rel))
  )
    return { layer: 'test_script', platform: classifyTestScriptPlatform(rel) };
  return { layer: 'product_code', platform: PROD_PLAT_RULES.find(([, re]) => re.test(rel))?.[0] || 'sharedCore' };
}

function computeFileSignature(absPath) {
  try {
    if (lstatSync(absPath).isSymbolicLink()) return 'SYMLINK';
    const st = statSync(absPath);
    if (st.isFile())
      return st.size <= 512 * 1024
        ? `${st.size}:${sha256Buf(readFileSync(absPath)).slice(0, 16)}`
        : `${st.size}:${Math.floor(st.mtimeMs)}`;
    if (st.isDirectory()) return 'DIR';
  } catch {}
  return 'DELETED';
}

const mkMap = (keys, fn) => Object.fromEntries(keys.map((k) => [k, fn()]));

function buildLayeredResult(isGit, head, entries, profile, headTrackedEntries = null) {
  const [prodKeys, testKeys] = [
    [...PLATFORMS, 'sharedCore'],
    [...PLATFORMS, 'general'],
  ];
  const productBuckets = mkMap(prodKeys, () => []);
  const testBuckets = mkMap(testKeys, () => []);
  const productFilesByPlatform = mkMap(prodKeys, () => []);
  const [docsBucket, testScripts, docs, codeChangedFiles] = [[], [], [], []];
  const pushToBucket = (rel, record, trackChanged) => {
    const cls = classifyFileLayer(rel, profile);
    if (cls.layer === 'ignored') return;
    if (cls.layer === 'docs') (docsBucket.push(record), trackChanged && docs.push(rel));
    else if (cls.layer === 'test_script') {
      testBuckets[testBuckets[cls.platform] ? cls.platform : 'general'].push(record);
      if (trackChanged) testScripts.push(rel);
    } else {
      const pk = productBuckets[cls.platform] ? cls.platform : 'sharedCore';
      productBuckets[pk].push(record);
      if (trackChanged) (productFilesByPlatform[pk].push(rel), codeChangedFiles.push(rel));
    }
  };
  if (Array.isArray(headTrackedEntries))
    for (const { rel, blobSha } of headTrackedEntries) pushToBucket(rel, `HEAD|${rel}|${blobSha}`, false);
  for (const { status, rel, fileSig } of entries) pushToBucket(rel, `${status}|${rel}|${fileSig}`, true);
  const hp = Array.isArray(headTrackedEntries) ? 'TREE_V2' : (head ?? 'NO_GIT');
  const hashRecs = (recs) => sha256Text(`${hp}\n${[...recs].sort().join('\n')}`);
  const productCodeDigest = hashRecs(prodKeys.flatMap((k) => productBuckets[k]));
  const testScriptDigest = hashRecs(testKeys.flatMap((k) => testBuckets[k]));
  const docsDigest = hashRecs(docsBucket);
  const productDigestByPlatform = mkMap(PLATFORMS, () => null);
  for (const p of PLATFORMS)
    productDigestByPlatform[p] = hashRecs([...productBuckets[p], ...productBuckets.sharedCore]);
  const testDigestByPlatform = mkMap(testKeys, () => null);
  for (const p of PLATFORMS) testDigestByPlatform[p] = hashRecs([...testBuckets[p], ...testBuckets.general]);
  testDigestByPlatform.general = hashRecs(testBuckets.general);
  [codeChangedFiles, testScripts, docs, ...Object.values(productFilesByPlatform)].forEach((a) => a.sort());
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
    changedByLayer: { productByPlatform: productFilesByPlatform, testScripts, docs },
  };
}

const emptyFingerprint = (isGit, head) => ({
  isGit,
  head,
  digest: null,
  productCodeDigest: null,
  testScriptDigest: null,
  docsDigest: null,
  productDigestByPlatform: mkMap(PLATFORMS, () => null),
  testDigestByPlatform: mkMap([...PLATFORMS, 'general'], () => null),
  codeChangedFiles: [],
  changedByLayer: { productByPlatform: mkMap([...PLATFORMS, 'sharedCore'], () => []), testScripts: [], docs: [] },
});

function scanNonGitEntries(rootAbs, profile, maxFiles = 4000) {
  const rootReal = realpathSafe(rootAbs);
  const entries = [];
  let scanned = 0;
  let truncated = false;
  const walk = (dir) => {
    if (truncated || !existsSync(dir)) return;
    let names = [];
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
        if (scanned >= maxFiles) {
          truncated = true;
          return;
        }
        entries.push({ status: 'FS', rel, fileSig: computeFileSignature(safe.absPath) });
        scanned++;
      }
    }
  };
  walk(rootAbs);
  return { entries, truncated, scannedCount: scanned };
}

export function captureLayeredGitFingerprint(rootDir, profile = null) {
  if (!rootDir || !existsSync(rootDir)) return emptyFingerprint(false, null);
  const rootAbs = resolve(rootDir);
  const resolvedProfile = isPlainObject(profile) ? profile : loadProjectProfile(rootAbs);
  if (!existsSync(join(rootAbs, '.git'))) {
    const scan = scanNonGitEntries(rootAbs, resolvedProfile);
    if (scan.truncated) {
      return {
        ...emptyFingerprint(false, null),
        ok: false,
        incomplete: true,
        truncated: true,
        scannedCount: scan.scannedCount,
        error: 'NON_GIT_SCAN_LIMIT_EXCEEDED',
      };
    }
    return { ...buildLayeredResult(false, null, scan.entries, resolvedProfile), ok: true, truncated: false };
  }
  const gitRun = (args, maxBuffer = 64 * 1024 * 1024) =>
    spawnSync('git', ['-C', rootAbs, ...args], { encoding: 'utf8', timeout: 5000, maxBuffer, windowsHide: true });
  try {
    const headRun = gitRun(['rev-parse', 'HEAD'], 16 * 1024 * 1024);
    const head = headRun.status === 0 ? (headRun.stdout || '').trim() : 'UNBORN';
    const stRun = gitRun(['-c', 'core.quotepath=false', 'status', '--porcelain=v1', '-uall']);
    if (stRun.status !== 0 || stRun.error)
      return {
        ...emptyFingerprint(true, head),
        ok: false,
        error: stRun.error?.message || `GIT_STATUS_EXIT_${stRun.status}`,
      };
    const entries = [];
    for (const line of (stRun.stdout || '').split(/\r?\n/)) {
      if (!line || /^(?:\?\?|..)\s+"?\.audit(?:\/|"|$)/i.test(line)) continue;
      let rel = line.slice(3).trim();
      if (rel.includes(' -> ')) rel = rel.split(' -> ').pop().trim();
      rel = toPosix(rel.replace(/^"|"$/g, ''));
      if (!rel || classifyFileLayer(rel, resolvedProfile).layer === 'ignored') continue;
      entries.push({ status: line.slice(0, 2), rel, fileSig: computeFileSignature(join(rootAbs, rel)) });
    }
    let headTrackedEntries = [];
    if (head && head !== 'UNBORN') {
      const treeRun = gitRun(['ls-tree', '-r', '-z', 'HEAD']);
      if (treeRun.status === 0 && !treeRun.error) {
        for (const rec of (treeRun.stdout || '').split('\0')) {
          const tab = rec.indexOf('\t');
          if (tab <= 0) continue;
          const blobSha = rec.slice(0, tab).split(/\s+/)[2] || '';
          const rel = toPosix(rec.slice(tab + 1));
          if (rel && blobSha && !/^\.audit(?:\/|$)/i.test(rel)) headTrackedEntries.push({ rel, blobSha });
        }
      } else headTrackedEntries = null;
    }
    return { ...buildLayeredResult(true, head, entries, resolvedProfile, headTrackedEntries), ok: true };
  } catch (err) {
    return { ...emptyFingerprint(true, null), ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export const captureWorkspaceGitFingerprint = captureLayeredGitFingerprint;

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

const isNum = (v) => typeof v === 'number' && Number.isFinite(v);
const trimStr = (v) => (typeof v === 'string' ? v.trim() : '');
const STATUS_KEYS = sp('status result verdict state');

const INTERNAL_AUDIT_RE =
  /^(?:contract|runtime-verify|verify-(?:latest|pass|unexecuted)|debug-verify|first-(?:(?:requirement|entrypoint)-)?failure|(?:entrypoint|requirement)-evidence|delivery-qualified|gap-report|rework-feedback|premise-check|frozen-manifest|lessons-(?:regression-)?index|regression-gate|qa-audit|gate-circuit-breaker|blocker-report)(?:-.+)?\.json$/i;
const QA_REPORT_RE =
  /^(?:verify-.+-evidence|.*(?:qa|e2e|robot|monkey|chaos|accept(?:ance)?).*report.*|qa-evidence-.*)\.json$/i;
const RUNTIME_RECEIPT_FILE_RE = /^runtime-verify-.+\.json$/i;
const POS_TEL_RE =
  /^(?:total(?:Observed|(?:Backend|Network)?Req(?:s|uests))|(?:observed|captured)(?:Req(?:s|uests)|Events)|(?:matched|network)Events|(?:requests|httpRequests|wsMessages)Observed|backendRequestsTotal|telemetryCount)$/i;
const NEG_NET_RE =
  /^(?:(?:max|forbidden|prohibited|blocked|leaked|storm|unexpected|unauthorized|redundant|duplicate)Req(?:s|uests)|forbiddenEndpointReqs|restPolls?|restPollCount|pollCount|rateLimit429Count)$/i;
const UNRES_RATIO_RE = /^(?:unresolved|unparsed|parseError|dropped)Ratio$/i;
const UNRES_CNT_RE = /^(?:unresolved|unparsed|parseError|dropped)Count$/i;
const RES_CNT_RE = /^(?:resolved|parsed|matched|valid)Count$/i;
const NET_TEXT_RE =
  /(?:network|http|api|rest|fetch|xhr|backend|request|reqs?\b|poll|storm|forbidden|leak|rate.?limit|网络|接口|请求|轮询|风暴|禁连|偷连)/i;
export const QA_NEGATIVE_EVENT_HAD_HAS_RE =
  /^(?:had|has)(?:Errors?|Fail(?:ures?)?|Crash(?:es)?|Exceptions?|Leaks?|Timeouts?|Warn(?:ings?)?|Conflicts?|Drifts?|Alerts?|Defects?|Bugs?|Stalls?|Retr(?:y|ies)|Fallbacks?|Overflow|Dropped|Reject(?:ed)?|Violations?|Blank|Empty|NaN|Null|Undefined|Duplicates?|Loop|Storm|Block(?:ed)?)/i;
const PRECOND_ZERO_RE =
  /^(?:(?:target)?FoundCount|matchedTargets?(?:Count)?|(?:tested|executed|verified|asserted)Count|executedSteps|candidatesFound)$/i;
const NEG_LABEL_RE =
  /(?:error|fail|warn|leak|skip|poll|forbidden|violation|crash|timeout|retry|conflict|drift|alert|defect|bug|duplicate|storm|blocked|unresolved|dropped)/i;
const CONT_TEXT_RE =
  /(?:\b(?:pan(?:ning)?|drag(?:ging)?|scroll(?:ing)?|swipe|continuous|stress|soak|poll(?:ing)?|loop|burst|rapid|flick)\b|拖拽|连拖|翻页|滚动|轮询|长按|压测|狂切)/i;
const TRACE_ARR_RE =
  /^(?:perStep|perPan|samples|frames|trace|iterationsLog|stepLogs|panLogs|history|timeline|series|records)$/i;
const RANGE_STR_RE = /^\s*\d+(?:\.\d+)?\s*[~～\-–—]\s*\d+(?:\.\d+)?(?:\s*[a-zA-Z%]+)?\s*$/;
const RANGE_META_RE =
  /^(?:id|taskId|version|date|time|timestamp|(?:created|updated|recorded|started|finished)At|commit|sha|hash|iso|month|year|build|platform|os|arch|nodeVersion)$/i;
const RANGE_METRIC_RE =
  /(?:range|span|count|ms|latency|fps|size|offset|earliest|window|value|metric|duration|delta|pan|step|scroll|drag|load)/i;
const SNAP_KEYS = sp(
  'earliest earliestTime firstTime startTime oldestTime minTime loadedCount scrollLeft scrollTop offset cursor page viewportStart visibleRange',
);
const DELTA_KEYS = sp('delta deltaX deltaY shift offsetDelta');
const PROG_BOOLS = sp('advanced moved changed progressed loadedMore');
const STALL_BOOLS = sp('stalled noChange frozen');
const WIN_ACTUAL = sp('sampleWindowMs observeWindowMs waitWindowMs pollWindowMs captureWindowMs totalWaitMs');
const WIN_REQ = sp('expectedDelayMs debounceMs maskDelayMs loadingDelayMs minWindowMs requiredWindowMs uiDelayMs');
const PASS_ST_RE = /^(?:pass(?:ed)?|ok|success|succeeded|green)$/i;
const FAIL_ST_RE = /^(?:fail(?:ed)?|error(?:ed)?|skip(?:ped)?|blocked|unverified|warn(?:ing)?|pending|aborted|red)$/i;

const GRADLE_CONN = '\\bgradlew?(?:\\.bat)?\\b[^\\n]*\\b(?::[\\w:-]+:)?connected[A-Za-z0-9_]*AndroidTest\\b';
const FLUTTER_INT = '\\bflutter\\s+(?:drive|test\\s+integration_test)\\b';
const PWSH_EVAL = '(?:pwsh|powershell)(?:\\.exe)?\\s+(?:[^\\n]*\\s)?-(?:c|Command)\\b';

export const CLI_SKIP_FILTER_RE =
  /(?:^|\s)(?:--?skip(?:-(?:tests?|unit-tests?|e2e))?(?:=|\s|$)|--test-skip-pattern(?:=|\s|$)|--test(?:Path|File)?IgnorePatterns?(?:=|\s|$)|--ignore(?:=|\s|$)|--deselect(?:=|\s|$)|--exclude-tests?(?:=|\s|$)|-x(?:\s+|=)(?::[\w:-]+:)?(?:test(?![/\\])[\w-]*|connected[\w-]*AndroidTest|check[\w-]*|lint[\w-]*)(?:\s|$)|-k(?:\s+|=)(?:["'][^"']*\bnot\b[^"']*["']|not\b))/i;

export const RUNTIME_PROBE_CMD_RE = new RegExp(
  `(?:\\b(?:full[-_]?accept|accept[-_]?robot|e2e[-_]?robot|verify[:_-](?:accept|full)|ui[-_]?probe|chaos[-_]?monkey|playwright|cypress|puppeteer|webdriverio|wdio|appium|detox|maestro|tauri-driver|winappdriver|pywinauto|uiautomation|xdotool)\\b|(?:^|[\\s/\\\\:._-])(?:e2e|robot)(?:[\\s/\\\\:._-]|$)|\\badb\\b(?:\\s+-s\\s+\\S+)?\\s+(?:shell|install|exec-out|forward|reverse|logcat|dumpsys|uiautomator|am\\s+instrument)\\b|${GRADLE_CONN}|${FLUTTER_INT}|(?:^|[\\s/\\\\"'\`])verify-(?!unit\\b|lint\\b|fmt\\b|format\\b|typecheck\\b|static\\b|syntax\\b)[a-z0-9][a-z0-9_-]*(?:\\.(?:mjs|js|cjs|ts|py|sh|ps1|bat|cmd))?(?:[\\s"'\`]|$)|\\b(?:curl|Invoke-(?:RestMethod|WebRequest))\\b[^\\n]*(?:https?:\\/\\/|localhost|127\\.0\\.0\\.1))`,
  'i',
);

export const STATIC_OR_UNIT_CMD_RE = new RegExp(
  `(?:^\\s*(?:[A-Za-z_]\\w*=\\S+\\s+)*(?:(?:npx|bunx|(?:npm|pnpm|yarn|bun)\\s+(?:exec|dlx|x))\\s+(?:--\\s+)?)?(?:cargo\\s+(?:test|nextest|check|clippy|fmt|doc)\\b|(?:\\.[\\\\/])?gradlew?(?:\\.bat)?\\b[^\\n]*\\b(?::[\\w:-]+:)?(?:test\\w*UnitTest|testDebug|testRelease|check|(?:lint|ktlint|compile|assemble)\\w*|detekt)\\b|(?:npm|pnpm|yarn|bun)\\s+(?:(?:run\\s+)?(?:test(?::unit|:ci)?|unit|lint|typecheck|check|format|fmt|compile))(?:\\s|$)|node(?:\\.exe)?\\s+(?:[^\\n]*\\s)?(?:--test|-e|--eval)\\b|(?:vitest|jest|mocha|ava|tap|tsc|eslint|biome|oxlint|prettier|ruff|mypy|pyright|flake8|pylint|ktlint|detekt|rustfmt|shellcheck)\\b|go\\s+(?:test|vet|fmt)\\b|flutter\\s+(?:analyze|test)\\b|python3?\\s+(?:-m\\s+(?:unittest|py_compile|compileall|flake8|mypy|ruff|pytest)|-c)\\b|pytest\\b|${PWSH_EVAL}|(?:dotnet\\s+test|mvn\\s+test|phpunit|rspec)\\b))`,
  'i',
);

const RUNTIME_OVR_RE = new RegExp(
  `^\\s*(?:[A-Za-z_]\\w*=\\S+\\s+)*(?:${FLUTTER_INT}|(?:\\.[\\\\/])?${GRADLE_CONN}|(?:python3?\\s+-m\\s+)?pytest\\b[^\\n]*(?:e2e|robot|accept|ui[-_]?probe))`,
  'i',
);
const INLINE_EVAL_RE = new RegExp(`\\b(?:node(?:\\.exe)?\\s+(?:-e|--eval)\\b|python3?\\s+-c\\b|${PWSH_EVAL})`, 'i');
const QA_NOOP_CMD_RE = /^\s*(?:echo|printf|true|false|exit|noop|write-host|cmd\s+\/c\s+echo)\b/i;
const STATIC_STEP_RE =
  /(?:^|[\s:_-])(?:cargo\s*(?:fmt|clippy|check|test|nextest)|gradlew?\s*[^\n]*test\w*unittest|test(?:debug|release)unittest|unit[\s_-]*tests?|unittest|vitest|jest|mocha|pytest|node\s+--test|eslint|biome|ruff|mypy|flake8|ktlint|detekt|clippy|rustfmt|typecheck|tsc|lint|fmt|format|static[\s_-]*check|compile|test_[a-z0-9_]+|单元测试|静态检查|类型检查|代码格式)(?:[\s:_-]|$)/i;
const RUNTIME_STEP_NAME_HINT_RE =
  /(?:\b(?:e2e|robot|full[-_]?accept|runtime|ui[-_]?probe|adb|device|emulator|window|viewport|render|launch|smoke|drag|pan|scroll|click|tap|swipe|ipc|http|ws)\b|真机|实测|界面|启动)/i;
const PLACEHOLDER_RE =
  /^(?:none|null|nil|n\/a|na|unknown|undefined|mock|fake|dummy|stub|placeholder|todo|tbd|skipped|-|0|test[-_]?device|simulator[-_]?stub)$/i;
const REAL_PLAT_RE =
  /^(?:desktop|windows-desktop|win32|macos|linux|android|ios|web|server|full-accept(?:-[a-z0-9_-]+)?)$/i;
const ANDROID_CMD_RE = new RegExp(
  `(?:\\badb\\b(?:\\s+-[A-Za-z]\\s+\\S+|\\s+-[A-Za-z])*\\s+shell\\s+am\\s+instrument\\b|${GRADLE_CONN}|\\bflutter\\s+drive\\b)`,
  'i',
);
const HEADLESS_CMD_RE = /(?:(?:^|\s)--headless(?:=|\s|$)|-WindowStyle\s+Hidden\b)/i;

const ADB_STRICT_STR = 'adbSerial adbDevice deviceSerial androidDevice emulatorId emulatorSerial';
const ADB_STRICT_KEYS = toSet(ADB_STRICT_STR);
const ADB_ID_KEYS = toSet(`${ADB_STRICT_STR} deviceId`);
const TEL_POS_STR =
  'totalBackendReqs totalBackendRequests totalRequests requestCount totalObserved observedRequests wsFrames wsMessagesObserved ipcCalls uiEvents httpChecks networkEvents capturedRequests capturedEvents';
const TEL_POS_KEYS = toSet(TEL_POS_STR);
const RT_STR_KEYS = toSet(
  `${ADB_STRICT_STR} deviceId windowTitle windowHandle hwnd processName appBinary apkPath endpoint baseUrl ipcChannel screenshotPath logcatPath tracePath`,
);
const RT_NUM_KEYS = toSet(
  `${TEL_POS_STR} pid cliInvocations realSubprocessesExecuted ipcChecks framesRendered renderedFrames totalFrames screenshotsCaptured actionsExecuted windowsInspected devicesVerified processesSpawned`,
);
const RT_BOOL_KEYS = toSet(
  'sandboxVerified realAppLaunched realDeviceVerified windowRendered processAlive adbConnected uiTreeCaptured e2eExecuted processLaunched windowVisible serviceHealthy',
);
const GFX_CORE = 'fps frameTimeP95Ms renderMs renderedFrames totalFrames';
const GFX_NUM_KEYS = toSet(`${GFX_CORE} drawCalls`);
const TRACE_POS_KEYS = toSet(
  `${GFX_CORE} backendReqs totalBackendReqs ipcCalls wsFrames httpChecks networkEvents viewportWidth viewportHeight`,
);
const TRACE_ANY_KEYS = toSet('frameMs pixelDiff scrollX scrollY scrollLeft scrollTop earliest');
const CONTENT_OBJ_KEYS = toSet('contentIntegrity textAudit textIntegrity uiTextAudit');
const CONTENT_ARR_KEYS = toSet('renderedTextSamples visibleTexts uiTextSamples uiTextChecks capturedTexts ocrTexts');
const STEP_TEXT_KEYS = toSet('renderedText visibleText uiText textSample headerText');
const SHOT_STR_KEYS = toSet('shot screenshot screenshotPath imagePath capturePath pngPath');
const SHOT_ARR_KEYS = toSet('screenshots visualEvidence visualChecks capturedScreenshots');

const isSkipped = (n) =>
  n.skipped === true ||
  n.isSkipped === true ||
  n.bypassed === true ||
  n.executed === false ||
  n.ran === false ||
  n.tested === false;
const isBoundary = (o) => o.reachedStart === true || o.reachedEnd === true || o.atBoundary === true;
const isUnderfill = (o) => o.underfilled === true || o.partialPage === true || o.truncatedEarly === true;
const isFailedObj = (o) => o.ok === false || FAIL_ST_RE.test(String(o.status || ''));
const pickNum = (o, ks) => {
  if (!isPlainObject(o)) return null;
  for (const k of ks) if (isNum(o[k])) return o[k];
  return null;
};
const nonPlaceholder = (v) => {
  const t = trimStr(v);
  return Boolean(t) && !PLACEHOLDER_RE.test(t);
};
const isFileSrc = (v) => trimStr(v).toLowerCase() === 'file';
const isFileProbeCmd = (s) => {
  const t = trimStr(s);
  if (!t || !/(?:gui-evidence\.mjs|studio-probes(?:\.mjs)?)/i.test(t)) return false;
  const m = t.match(/--mode(?:=|\s+)["']?([a-z0-9_-]+)["']?/i);
  return m ? m[1].toLowerCase() === 'file' : !/(?:--cdp\b|--adb-serial\b|--playwright\b)/i.test(t);
};
export function detectCliSkipFilter(cmdOrParts) {
  const s = Array.isArray(cmdOrParts)
    ? formatCommandTokens(cmdOrParts[0] || '', cmdOrParts.slice(1))
    : trimStr(cmdOrParts);
  const m = s && CLI_SKIP_FILTER_RE.exec(s);
  return m ? { matched: m[0].trim(), command: s } : null;
}

export function classifyAcceptanceCommand(cmdText) {
  const segs = splitShellSegments(cmdText);
  if (!segs.length) return 'OTHER';
  const ks = segs.map((seg) => {
    const s = trimStr(seg);
    if (!s) return 'OTHER';
    if (INLINE_EVAL_RE.test(s)) return 'STATIC_OR_UNIT';
    if (RUNTIME_OVR_RE.test(s)) return 'RUNTIME_PROBE';
    if (STATIC_OR_UNIT_CMD_RE.test(s)) return 'STATIC_OR_UNIT';
    return RUNTIME_PROBE_CMD_RE.test(s) ? 'RUNTIME_PROBE' : 'OTHER';
  });
  return ks.includes('RUNTIME_PROBE')
    ? 'RUNTIME_PROBE'
    : ks.every((k) => k === 'STATIC_OR_UNIT')
      ? 'STATIC_OR_UNIT'
      : 'OTHER';
}

function hasGfxPayload(val) {
  if (isPlainObject(val))
    return Object.entries(val).some(
      ([k, v]) =>
        isNum(v) &&
        v > 0 &&
        /^(?:totalFrames|renderedFrames|fps|frameTimeP95Ms|p95Ms|p90Ms|p50Ms|avgFrameMs|renderMs|drawCalls)$/i.test(k),
    );
  if (Array.isArray(val)) return val.some(hasGfxPayload);
  return nonPlaceholder(val) && /(?:total\s+frames\s+rendered:\s*[1-9]\d*|fps[:=\s]+[1-9]|p95[:=\s]+[1-9])/i.test(val);
}

const hasGfxMetric = (n) =>
  isPlainObject(n) &&
  Object.entries(n).some(
    ([k, v]) =>
      (GFX_NUM_KEYS.has(k) && isNum(v) && v > 0) || ((k === 'gfxinfo' || k === 'framestats') && hasGfxPayload(v)),
  );

function hasRtEvidenceObj(obj) {
  if (!isPlainObject(obj) || isFileSrc(obj.evidenceSource)) return false;
  for (const [k, v] of Object.entries(obj)) {
    if (
      (RT_STR_KEYS.has(k) && nonPlaceholder(v)) ||
      (RT_NUM_KEYS.has(k) && isNum(v) && v > 0) ||
      (RT_BOOL_KEYS.has(k) && v === true)
    )
      return true;
    if (
      Array.isArray(v) &&
      v.length &&
      /^(?:windows|screenshots|devices|httpChecks|ipcChecks|subprocesses|processes|probes)$/i.test(k) &&
      v.some((x) => (typeof x === 'string' ? nonPlaceholder(x) : isPlainObject(x) && Object.keys(x).length > 0))
    ) {
      return true;
    }
  }
  return false;
}

const nodeDesc = (n) =>
  isPlainObject(n)
    ? sp('name title action step check assertion label desc description scenario mode kind type id metric')
        .map((k) => trimStr(n[k]))
        .filter(Boolean)
        .join(' ')
    : '';

function isStaticStep(step) {
  if (!isPlainObject(step)) return false;
  const cmds = extractNodeCommands(step, 'step');
  if (cmds.length) {
    const ks = cmds.map((c) => classifyAcceptanceCommand(c.command));
    if (ks.includes('RUNTIME_PROBE')) return false;
    if (ks.every((k) => k === 'STATIC_OR_UNIT')) return true;
  }
  const d = nodeDesc(step);
  return Boolean(d) && !RUNTIME_STEP_NAME_HINT_RE.test(d) && STATIC_STEP_RE.test(d);
}

function hasRtTrace(arr, parent, prof) {
  if (!Array.isArray(arr) || !arr.length || (parent && isStaticStep(parent))) return false;
  const pKeys = new Set(prof?.enabled ? prof.runtimeMetricKeys || [] : []);
  for (const it of arr) {
    if (!isPlainObject(it) || isStaticStep(it)) continue;
    if (isNum(it.x) && isNum(it.y)) return true;
    for (const [k, v] of Object.entries(it)) {
      if (isNum(v) && (TRACE_POS_KEYS.has(k) || pKeys.has(k) ? v > 0 : TRACE_ANY_KEYS.has(k))) return true;
      if (
        (k === 'advanced' && typeof v === 'boolean') ||
        ((k === 'adbSerial' || k === 'adbDevice' || k === 'deviceId') && nonPlaceholder(v))
      )
        return true;
    }
  }
  return false;
}

const isExplicitFail = (d) =>
  isPlainObject(d) &&
  (d.ok === false ||
    d.passed === false ||
    STATUS_KEYS.some((k) => typeof d[k] === 'string' && FAIL_ST_RE.test(d[k].trim())));

const claimedPass = (n, inh) =>
  isPlainObject(n) &&
  !isExplicitFail(n) &&
  (n.ok === true ||
    n.passed === true ||
    STATUS_KEYS.some((k) => typeof n[k] === 'string' && PASS_ST_RE.test(n[k].trim())) ||
    Boolean(inh));

export function discoverProjectQaReports(projectDir, optionsOrExtraAuditDir = {}) {
  const extra =
    typeof optionsOrExtraAuditDir === 'string'
      ? optionsOrExtraAuditDir
      : String(optionsOrExtraAuditDir?.extraAuditDir || optionsOrExtraAuditDir?.auditDir || '');
  const dirs = [];
  const seenD = new Set();
  for (const d of [projectDir ? join(resolve(projectDir), '.audit') : '', extra]) {
    if (!d) continue;
    const abs = resolve(d);
    const k = normalizePathKey(abs);
    if (!seenD.has(k) && existsSync(abs)) (seenD.add(k), dirs.push(abs));
  }
  const found = [];
  const seenF = new Set();
  const walk = (dir, dep) => {
    if (dep > 2) return;
    try {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        const full = join(dir, e.name);
        let lst;
        try {
          lst = lstatSync(full);
        } catch {
          continue;
        }
        if (lst.isSymbolicLink()) continue;
        if (lst.isDirectory()) {
          if (
            dep < 2 &&
            e.name !== 'checkpoints' &&
            e.name !== 'archive' &&
            e.name !== 'receipt-reports' &&
            e.name !== 'node_modules' &&
            !/^isolated-/i.test(e.name)
          )
            walk(full, dep + 1);
        } else if (lst.isFile() && !INTERNAL_AUDIT_RE.test(e.name) && QA_REPORT_RE.test(e.name)) {
          const k = normalizePathKey(full);
          if (!seenF.has(k)) (seenF.add(k), found.push(full));
        }
      }
    } catch {}
  };
  dirs.forEach((d) => walk(d, 0));
  if (!found.length && projectDir) {
    const rootAbs = resolve(projectDir);
    for (const d of dirs) {
      let ents = [];
      try {
        ents = readdirSync(d, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const e of ents) {
        if (!e.isFile() || !RUNTIME_RECEIPT_FILE_RE.test(e.name)) continue;
        const rDoc = safeReadJson(join(d, e.name), null);
        if (!isPlainObject(rDoc) || rDoc.ok !== true || !verifyReceiptSignature(rDoc, rootAbs)) continue;
        const orig = Array.isArray(rDoc.originalQaReportPaths) ? rDoc.originalQaReportPaths : [];
        const bound = Array.isArray(rDoc.qaReportPaths) ? rDoc.qaReportPaths : [];
        const list = orig.some((p) => {
          const t = trimStr(p);
          return t && existsSync(isAbsolute(t) ? resolve(t) : resolve(rootAbs, t));
        })
          ? orig
          : bound;
        for (const rawRp of list) {
          const t = trimStr(rawRp);
          if (!t) continue;
          const abs = isAbsolute(t) ? resolve(t) : resolve(rootAbs, t);
          if (!existsSync(abs)) continue;
          const k = normalizePathKey(abs);
          if (!seenF.has(k)) (seenF.add(k), found.push(abs));
        }
      }
    }
  }
  return found.sort();
}

function getTelemetry(node, maxDepth = 0) {
  const out = { hasPositiveField: false, maxPositiveCount: -1, positiveFields: [] };
  const visit = (o, d) => {
    if (!isPlainObject(o)) return;
    for (const [k, v] of Object.entries(o)) {
      if (POS_TEL_RE.test(k) && isNum(v)) {
        out.hasPositiveField = true;
        if (v > out.maxPositiveCount) out.maxPositiveCount = v;
        out.positiveFields.push({ key: k, value: v });
      } else if (
        d < maxDepth &&
        isPlainObject(v) &&
        /^(?:telemetry|network|metrics|summary|networkTelemetry|probe|stats)$/i.test(k)
      )
        visit(v, d + 1);
    }
  };
  visit(node, 0);
  return out;
}

function isRangeVal(k, v) {
  if (typeof v !== 'string' || RANGE_META_RE.test(k) || !RANGE_STR_RE.test(v)) return false;
  if (/[~～–—]/.test(v) || RANGE_METRIC_RE.test(k)) return true;
  const m = /^\s*(\d+)\s*-\s*(\d+)\s*$/.exec(v);
  if (m && +m[1] >= 1900 && +m[1] <= 2100 && +m[2] >= 1 && +m[2] <= 12) return false;
  return /[a-zA-Z%]\s*$/.test(v);
}

function hasMinMax(node) {
  const mins = new Set();
  const maxs = new Set();
  for (const [k, v] of Object.entries(node)) {
    const m = isNum(v) && /^(min|max)([A-Z_]\w*)$/.exec(k);
    if (m) (m[1] === 'min' ? mins : maxs).add(m[2].toLowerCase());
  }
  return [...mins].some((m) => maxs.has(m));
}

function negNetAssertions(node) {
  const neg = [];
  for (const [k, v] of Object.entries(node)) {
    if (!NEG_NET_RE.test(k)) continue;
    if (isNum(v) && v >= 0) neg.push(`${k}=${v}`);
    else if (isPlainObject(v) && sp('max limit expected actual observed').some((f) => typeof v[f] === 'number'))
      neg.push(k);
  }
  if (neg.length) return neg;
  const d = nodeDesc(node);
  if (!d || !NET_TEXT_RE.test(d)) return [];
  const op = trimStr(node.operator).toLowerCase();
  if (/^(?:>=?|gt|gte|!==?)$/.test(op)) return [];
  const bound =
    node.expected === 0 ||
    sp('limit max lte').some((f) => typeof node[f] === 'number') ||
    (/^(?:<=?|lte|lt|===?|eq)$/.test(op) && typeof node.expected === 'number' && node.expected >= 0) ||
    /(?:<=|<|===?\s*0|不超过|为\s*0|零请求|无偷连|无轮询|禁止请求)/i.test(d);
  return bound ? [`semantic:${d.slice(0, 60)}`] : [];
}

function findTraceArr(node) {
  for (const [p, o] of [
    ['', node],
    ...sp('result data details')
      .filter((k) => isPlainObject(node[k]))
      .map((k) => [`${k}.`, node[k]]),
  ]) {
    for (const [k, v] of Object.entries(o))
      if (TRACE_ARR_RE.test(k) && Array.isArray(v)) return { key: `${p}${k}`, arr: v };
  }
  return null;
}

const minBase = (n, cfg) =>
  cfg.activeProfiles.enabled
    ? cfg.activeProfiles.resolveNodeMinBaseline(n)
    : isNum(n?.minItemsBaseline)
      ? n.minItemsBaseline
      : cfg.minItemsBaseline;

function auditTraceSequence({ arr, parentNode, location, cfg, addV }) {
  if (!Array.isArray(arr) || !arr.length || !arr.every(isPlainObject)) return;
  const snapKeys = [...SNAP_KEYS, ...cfg.activeProfiles.snapDiffKeys];
  const deltaKeys = [...DELTA_KEYS, ...cfg.activeProfiles.deltaKeys];
  const loadedKeys = [...cfg.activeProfiles.loadedCountKeys, ...sp('loadedCount count itemsCount fetchedCount')];
  const mb = minBase(parentNode, cfg);
  const planned = pickNum(parentNode, sp('plannedPans expectedSteps totalPans dragCount scrollCount'));
  const allowShort = parentNode?.expectedShortHistory === true;

  let earlyHit = false;
  for (let i = 0; i < arr.length; i++) {
    const it = arr[i];
    if (isUnderfill(it)) {
      earlyHit = true;
      addV('STALLED_OR_TAIL_DEAD', 'EARLY_UNDERFILL_BOUNDARY', `${location}[${i}]`, {
        index: i,
        underfilled: it.underfilled,
        partialPage: it.partialPage,
        truncatedEarly: it.truncatedEarly,
      });
      break;
    }
    if (isBoundary(it) && !allowShort && it.expectedShortHistory !== true) {
      const loaded = pickNum(it, loadedKeys);
      if ((mb > 0 && loaded !== null && loaded < mb) || (i <= 1 && planned !== null && planned >= 4)) {
        earlyHit = true;
        addV('STALLED_OR_TAIL_DEAD', 'EARLY_UNDERFILL_BOUNDARY', `${location}[${i}]`, {
          index: i,
          loaded,
          minBaseline: mb,
          planned,
        });
        break;
      }
    }
  }
  if (arr.length < 2) return;
  let effLen = arr.length;
  if (!earlyHit)
    for (let i = 2; i < arr.length; i++)
      if (isBoundary(arr[i])) {
        effLen = i + 1;
        break;
      }
  const readSnap = (o) => {
    const s = {};
    for (const k of snapKeys) if (o[k] != null) s[k] = o[k];
    return Object.keys(s).length ? s : null;
  };
  const snapDiff = (a, b) => {
    let cmp = 0;
    for (const k of snapKeys) {
      if (a[k] === undefined || b[k] === undefined) continue;
      cmp++;
      if (
        (typeof a[k] === 'object' ? JSON.stringify(a[k]) : a[k]) !==
        (typeof b[k] === 'object' ? JSON.stringify(b[k]) : b[k])
      )
        return true;
    }
    return cmp ? false : null;
  };
  const s0 = {};
  if (isPlainObject(parentNode)) {
    if ((parentNode.startEarliest ?? parentNode.initialEarliest) !== undefined)
      s0.earliest = parentNode.startEarliest ?? parentNode.initialEarliest;
    if (parentNode.startOffset !== undefined) s0.offset = parentNode.startOffset;
    for (const f of cfg.activeProfiles.startSnapFields)
      if (parentNode[f.parentKey] !== undefined) s0[f.snapKey] = parentNode[f.parentKey];
  }
  const startSnap = Object.keys(s0).length ? s0 : null;
  const sts = [];
  for (let i = 0; i < effLen; i++) {
    const it = arr[i];
    let st = null;
    for (const k of STALL_BOOLS)
      if (it[k] === true) st = 'stalled';
      else if (it[k] === false && st === null) st = 'advanced';
    for (const k of PROG_BOOLS)
      if (it[k] === true && st !== 'stalled') st = 'advanced';
      else if (it[k] === false) st = 'stalled';
    if (st === null) {
      const nums = deltaKeys.map((k) => it[k]).filter(isNum);
      if (nums.length) st = nums.some((n) => n !== 0) ? 'advanced' : 'stalled';
    }
    if (st !== null) {
      sts.push(st);
      continue;
    }
    const [cur, base] = [readSnap(it), i === 0 ? startSnap : readSnap(arr[i - 1])];
    const diff = cur && base ? snapDiff(base, cur) : null;
    if (diff !== null) sts.push(diff ? 'advanced' : 'stalled');
  }
  if (!sts.length) return;
  let [maxS, curS, adv] = [0, 0, 0];
  for (const s of sts)
    if (s === 'advanced') (adv++, (curS = 0));
    else if (++curS > maxS) maxS = curS;
  if (maxS >= cfg.maxConsecutiveStalls)
    addV('STALLED_OR_TAIL_DEAD', 'CONSECUTIVE_STALL', location, {
      maxStreak: maxS,
      threshold: cfg.maxConsecutiveStalls,
      effectiveSteps: sts.length,
      advancedCount: adv,
    });
  if (sts.length >= 4) {
    const tail = sts.slice(-cfg.tailDeadWindow);
    const halfAdv = sts.slice(sts.length >> 1).filter((s) => s === 'advanced').length;
    if ((tail.length >= cfg.tailDeadWindow && tail.every((s) => s === 'stalled')) || !halfAdv)
      addV('STALLED_OR_TAIL_DEAD', 'TAIL_DEAD', location, {
        effectiveSteps: sts.length,
        tailDeadWindow: cfg.tailDeadWindow,
        secondHalfAdvanced: halfAdv,
      });
  }
  if (sts.length >= 2 && adv / sts.length < cfg.minProgressRatio)
    addV('STALLED_OR_TAIL_DEAD', 'LOW_PROGRESS_RATIO', location, {
      adv,
      steps: sts.length,
      ratio: Number((adv / sts.length).toFixed(4)),
    });
}

export function hasRealAndroidDeviceEvidence(doc) {
  if (!doc || typeof doc !== 'object') return false;
  const seen = new WeakSet();
  let hasSerial = false;
  let hasRt = false;
  const isAndroid =
    isPlainObject(doc) &&
    ((typeof doc.platform === 'string' && /android/i.test(doc.platform)) ||
      (Array.isArray(doc.coveredPlatforms) && doc.coveredPlatforms.some((p) => /android/i.test(String(p || '')))));
  const chkSerial = (o) => {
    for (const [k, v] of Object.entries(o))
      if ((ADB_STRICT_KEYS.has(k) || ((k === 'deviceId' || k === 'serial') && isAndroid)) && nonPlaceholder(v))
        hasSerial = true;
  };
  const scan = (n, inh) => {
    if (!n || typeof n !== 'object' || seen.has(n)) return;
    seen.add(n);
    if (Array.isArray(n)) return n.forEach((x) => scan(x, inh));
    const cp = claimedPass(n, inh);
    if (!cp || isSkipped(n)) return;
    if (hasGfxMetric(n)) hasRt = true;
    for (const k of sp('runtimeEvidence runtimeProof deviceEvidence device android')) {
      if (isPlainObject(n[k])) (chkSerial(n[k]), hasRtEvidenceObj(n[k]) && (hasRt = true));
    }
    chkSerial(n);
    if (
      Object.entries(n).some(([k, v]) => TEL_POS_KEYS.has(k) && isNum(v) && v > 0) ||
      sp('cases steps scenarios').some((k) => Array.isArray(n[k]) && n[k].length)
    )
      hasRt = true;
    if (extractNodeCommands(n, 'n').some((c) => ANDROID_CMD_RE.test(c.command))) hasSerial = hasRt = true;
    for (const v of Object.values(n)) if (v && typeof v === 'object') scan(v, cp);
  };
  scan(doc, claimedPass(doc, false));
  return hasSerial && hasRt;
}

function auditNodeChecks(node, loc, cp, effTel, localTel, cfg, source, auditedTraces, addV, pushV) {
  let ratioHit = false;
  for (const [k, v] of Object.entries(node)) {
    if (UNRES_RATIO_RE.test(k) && isNum(v) && v > cfg.maxUnresolvedRatio) {
      ratioHit = true;
      addV('TELEMETRY_BLIND', 'HIGH_UNRESOLVED_RATIO', `${loc}.${k}`, {
        field: k,
        ratio: v,
        maxUnresolvedRatio: cfg.maxUnresolvedRatio,
      });
    }
  }
  if (!ratioHit) {
    let unres = null;
    let res = 0;
    for (const [k, v] of Object.entries(node)) {
      if (UNRES_CNT_RE.test(k) && isNum(v)) unres = (unres ?? 0) + v;
      if (RES_CNT_RE.test(k) && isNum(v)) res += v;
    }
    if (unres > 0) {
      const denom = Math.max(
        localTel.hasPositiveField && localTel.maxPositiveCount > 0 ? localTel.maxPositiveCount : 0,
        unres + res,
      );
      if (denom > 0 && unres / denom > cfg.maxUnresolvedRatio) {
        addV('TELEMETRY_BLIND', 'HIGH_UNRESOLVED_RATIO', loc, {
          unres,
          denom,
          ratio: Number((unres / denom).toFixed(4)),
        });
      }
    }
  }

  const negNet = negNetAssertions(node);
  if (negNet.length && (!effTel.hasPositiveField || effTel.maxPositiveCount <= 0)) {
    addV('TELEMETRY_BLIND', 'NO_POSITIVE_BASELINE', loc, {
      negNet,
      obs: effTel.hasPositiveField ? effTel.maxPositiveCount : null,
    });
  }

  if (cp) {
    const skip = [
      ...sp('skipped isSkipped bypassed')
        .filter((k) => node[k] === true)
        .map((k) => `${k}=true`),
      ...sp(
        'tested executed ran asserted verified preconditionMet preconditionsMet targetPresent targetFound elementFound hadTarget hasTarget',
      )
        .filter((k) => node[k] === false)
        .map((k) => `${k}=false`),
    ];
    for (const [k, v] of Object.entries(node)) {
      if (
        v === false &&
        !QA_NEGATIVE_EVENT_HAD_HAS_RE.test(k) &&
        /^(?:had|has)(?:Target|Btn|Button|Element|Control|Locator|Panel|Dialog|Modal|Menu|Tab|Input|Trigger)\w*$/i.test(
          k,
        ) &&
        !skip.includes(`${k}=false`)
      ) {
        skip.push(`${k}=false`);
      }
    }
    const allowZero = node.allowZeroTargets === true || node.expectedTargets === 0;
    if (!allowZero)
      for (const [k, v] of Object.entries(node)) if (PRECOND_ZERO_RE.test(k) && v === 0) skip.push(`${k}=0`);
    if (node.count === 0 && node.allowZero !== true && !allowZero && node.expectedCount !== 0 && node.expected !== 0) {
      const d = nodeDesc(node);
      if (
        sp('target selector action element locator button control').some((k) => Boolean(node[k])) ||
        (Boolean(d) && !NEG_LABEL_RE.test(d))
      )
        skip.push('count=0');
    }
    if (node.allowSkipped !== true)
      for (const k of ['skippedCount', 'skippedSteps'])
        if (typeof node[k] === 'number' && node[k] > 0) skip.push(`${k}=${node[k]}`);
    if (skip.length)
      addV('PRECONDITION_SKIP_FAKE_GREEN', 'PRECONDITION_MISSING_OR_SKIPPED', loc, { skipReasons: skip });
    if (cfg.activeProfiles.enabled)
      cfg.activeProfiles.auditViewportNode({ node, source, location: loc, pushViolation: pushV });

    const ex = sp(
      'allowColdMask allowMask maskExempted failureExempted exempted bypassedGate gateBypassed allowFailure ignoreFailure coldMaskExempted allowHeadlessCi skipVisualCheck ignoreGarbled',
    )
      .filter((k) => node[k] === true)
      .map((k) => `${k}=true`);
    if (ex.length) addV('EXEMPTION_BACKDOOR_USED', 'EXEMPTION_FLAG_ENABLED', loc, { exemptionFlags: ex });
    if (
      ((isNum(node.maskDelta) && node.maskDelta > 0) || node.maskVisible === true || node.coldMaskVisible === true) &&
      node.expectedMaskVisible !== true
    ) {
      addV('EXEMPTION_BACKDOOR_USED', 'UNEXPECTED_MASK_VISIBLE', loc, {
        maskDelta: node.maskDelta,
        maskVisible: node.maskVisible,
        coldMaskVisible: node.coldMaskVisible,
      });
    }
  }

  const desc = nodeDesc(node);
  const single = node.singleStep === true || node.plannedPans === 1 || node.expectedSteps === 1 || node.totalPans === 1;
  const contName = Boolean(desc) && CONT_TEXT_RE.test(desc) && !single;
  const expMulti = pickNum(node, sp('plannedPans expectedSteps totalPans dragCount scrollCount'));
  const genMulti = pickNum(node, sp('pans steps iterations rounds'));
  const multiDecl =
    (expMulti !== null && expMulti > 1) ||
    (genMulti !== null &&
      genMulti > 1 &&
      !sp('steps checks cases scenarios tests').some((k) => Array.isArray(node[k])));
  const startEnd =
    (node.startEarliest !== undefined && node.endEarliest !== undefined) ||
    (node.startOffset !== undefined && node.endOffset !== undefined) ||
    cfg.activeProfiles.startEndPairs.some(([s, e]) => node[s] !== undefined && node[e] !== undefined);
  const rangeKeys = Object.entries(node)
    .filter(([k, v]) => isRangeVal(k, v))
    .map(([k, v]) => `${k}=${v}`);
  const minMax = hasMinMax(node);

  if (contName || multiDecl || startEnd || rangeKeys.length || minMax) {
    const tr = findTraceArr(node);
    if (!tr) addV('BLACKBOX_AGGREGATE_ONLY', 'MISSING_TRACE_ARRAY', loc, { rangeKeys });
    else if (!tr.arr.length) addV('BLACKBOX_AGGREGATE_ONLY', 'EMPTY_TRACE_ARRAY', `${loc}.${tr.key}`, { key: tr.key });
    else {
      const expLen = expMulti ?? (genMulti !== null && genMulti > 1 ? genMulti : null);
      if (expLen !== null && tr.arr.length < expLen) {
        const last = tr.arr[tr.arr.length - 1];
        const mb = minBase(node, cfg);
        const ll = isPlainObject(last)
          ? pickNum(last, [...cfg.activeProfiles.loadedCountKeys, ...sp('loadedCount count itemsCount fetchedCount')])
          : null;
        const uf =
          mb > 0 && ll !== null && ll < mb && node.expectedShortHistory !== true && last?.expectedShortHistory !== true;
        if (!(tr.arr.length >= 3 && isPlainObject(last) && isBoundary(last) && !isUnderfill(last) && !uf)) {
          addV('BLACKBOX_AGGREGATE_ONLY', 'TRACE_LENGTH_MISMATCH', `${loc}.${tr.key}`, {
            key: tr.key,
            len: tr.arr.length,
            expLen,
          });
        }
      }
      if (!auditedTraces.has(tr.arr)) {
        auditedTraces.add(tr.arr);
        auditTraceSequence({ arr: tr.arr, parentNode: node, location: `${loc}.${tr.key}`, cfg, addV });
      }
    }
  }

  const sampleCnt = isNum(node.sampleCount)
    ? node.sampleCount
    : Array.isArray(node.samples)
      ? node.samples.length
      : Array.isArray(node.frames)
        ? node.frames.length
        : Array.isArray(node.trace)
          ? node.trace.length
          : null;
  let actualWin = pickNum(node, WIN_ACTUAL);
  if (actualWin === null && isNum(node.sampleIntervalMs) && node.sampleIntervalMs > 0 && sampleCnt !== null)
    actualWin = node.sampleIntervalMs * sampleCnt;
  const reqDelays = WIN_REQ.map((k) => node[k]).filter((v) => isNum(v) && v > 0);
  const reqDelay = reqDelays.length ? Math.max(...reqDelays) : null;
  if (cp && actualWin !== null && reqDelay !== null && actualWin < reqDelay)
    addV('SAMPLING_WINDOW_TOO_SHORT', 'WINDOW_SHORTER_THAN_DELAY', loc, { actualWin, reqDelay });
  if (
    cp &&
    (node.earlyBreak === true ||
      node.stoppedEarly === true ||
      node.abortedSampling === true ||
      node.windowTruncated === true)
  ) {
    addV('SAMPLING_WINDOW_TOO_SHORT', 'EARLY_BREAK_FLAG', loc, { earlyBreak: true });
  }
  const reqSamples = pickNum(node, ['minSamples', 'expectedSamples']);
  if (cp && reqSamples > 0 && sampleCnt !== null && sampleCnt < reqSamples)
    addV('SAMPLING_WINDOW_TOO_SHORT', 'INSUFFICIENT_SAMPLES', loc, { sampleCnt, reqSamples });
}

function auditLinkedReports(doc, entry, projectDir, auditDir, options, addV) {
  const raw = [];
  if (isPlainObject(doc)) {
    if (Array.isArray(doc.qaReportPaths)) doc.qaReportPaths.forEach((p) => trimStr(p) && raw.push(p.trim()));
    for (const k of ['qaReportPath', 'reportPath']) if (trimStr(doc[k])) raw.push(doc[k].trim());
  }
  if (!raw.length) return { ok: false, result: null };
  const baseDir = projectDir
    ? resolve(projectDir)
    : entry.kind === 'file'
      ? dirname(resolve(entry.source))
      : process.cwd();
  const nextVisited = new Set(options?._visitedPaths instanceof Set ? options._visitedPaths : []);
  if (entry.kind === 'file') nextVisited.add(normalizePathKey(entry.source));
  const resolved = [...new Set(raw.map((p) => (isAbsolute(p) ? resolve(p) : resolve(baseDir, p))))];
  let ok = resolved.length > 0;
  const noRes = { ok: false, result: null };
  const addL = (code, sub, ev) => addV(code, sub, 'root.qaReportPaths', ev, 'FAIL');
  for (const lp of resolved) {
    if (nextVisited.has(normalizePathKey(lp))) {
      ok = false;
      addL('UNIT_ONLY_FAKE_QA_REPORT', 'LINKED_QA_REPORT_CYCLE', { path: lp });
    } else if (!existsSync(lp)) {
      ok = false;
      addL('QA_REPORT_UNREADABLE_OR_INVALID_JSON', 'LINKED_QA_REPORT_MISSING', { path: lp });
    } else {
      let ld;
      try {
        ld = JSON.parse(readFileSync(lp, 'utf8'));
      } catch {
        ok = false;
        addL('QA_REPORT_UNREADABLE_OR_INVALID_JSON', 'LINKED_QA_REPORT_INVALID_JSON', { path: lp });
        continue;
      }
      if (isExplicitFail(ld)) {
        ok = false;
        addL('UNIT_ONLY_FAKE_QA_REPORT', 'LINKED_QA_REPORT_NOT_PASSED', { path: lp, ok: ld.ok, status: ld.status });
      }
    }
  }
  if (!ok) return noRes;
  const la = auditQaReport({
    reportPaths: resolved,
    projectDir: projectDir || baseDir,
    auditDir,
    options: { ...options, requireStructuredRuntimeEvidence: true, _visitedPaths: nextVisited },
  });
  if (!la.ok || la.violationCount > 0) {
    addL('UNIT_ONLY_FAKE_QA_REPORT', 'LINKED_QA_REPORT_AUDIT_FAILED', {
      paths: resolved,
      summaryByCode: la.summaryByCode,
    });
    return noRes;
  }
  return { ok: true, result: la };
}

function auditGuiVisual({
  doc,
  entry,
  projectDir,
  surface,
  cfg,
  hiddenHits,
  shotCands,
  hasContentEv,
  linkedRes,
  visualSummary,
  contentSummary,
  addV,
}) {
  if (surface.downgradeAttempt)
    addV(
      'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
      'GUI_PLATFORM_DISGUISED_AS_CLI',
      'root.platform',
      { declaredPlatform: surface.declaredPlatform },
      'FAIL',
    );
  if (hiddenHits.length && !cfg.allowHeadlessCi)
    addV(
      'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
      'HEADLESS_OR_HIDDEN_WINDOW_FORBIDDEN',
      hiddenHits[0].location,
      { hits: hiddenHits.slice(0, 5) },
      'FAIL',
    );
  const uniqueShots = [];
  const seenShots = new Set();
  for (const c of shotCands) {
    const k = process.platform === 'win32' ? c.path.toLowerCase() : c.path;
    if (!seenShots.has(k)) (seenShots.add(k), uniqueShots.push(c));
  }
  const linkedVis =
    Boolean(linkedRes) &&
    !uniqueShots.length &&
    (linkedRes.visualSummary?.validScreenshots || 0) >= cfg.minPassingScreenshots;
  const linkedCnt =
    Boolean(linkedRes) &&
    !hasContentEv &&
    (linkedRes.contentIntegritySummary?.auditedGuiReports || 0) > 0 &&
    !(linkedRes.contentIntegritySummary?.unauditedGuiReports || 0);

  if (linkedVis) {
    visualSummary.totalReferencedScreenshots += linkedRes.visualSummary.totalReferencedScreenshots;
    visualSummary.validScreenshots += linkedRes.visualSummary.validScreenshots;
    visualSummary.verifiedImages.push(...(linkedRes.visualSummary.verifiedImages || []));
  } else {
    visualSummary.totalReferencedScreenshots += uniqueShots.length;
    if (uniqueShots.length < cfg.minPassingScreenshots) {
      addV(
        'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
        'NO_PASSING_SCREENSHOT_FOUND',
        'root',
        { found: uniqueShots.length, min: cfg.minPassingScreenshots },
        'FAIL',
      );
    } else {
      const allowedRoots = [
        ...(projectDir ? [resolve(projectDir)] : []),
        ...(entry.kind === 'file' ? [dirname(resolve(entry.source))] : []),
      ];
      const ts = (v) => (typeof v === 'string' && Number.isFinite(Date.parse(v)) ? Date.parse(v) : 0);
      const fileFallbackMs = () => {
        try {
          return entry.kind === 'file' && existsSync(entry.source) ? statSync(entry.source).mtimeMs - 1800000 : 0;
        } catch {
          return 0;
        }
      };
      const reportStartMs =
        cfg.runStartedAtMs > 0
          ? cfg.runStartedAtMs
          : ts(doc.startedAt) || (ts(doc.finishedAt) ? ts(doc.finishedAt) - 1800000 : 0) || fileFallbackMs();
      const seenShas = new Set();
      let uniqValid = 0;
      const baseCands = [...allowedRoots, process.cwd()];

      for (const shot of uniqueShots) {
        const t = trimStr(shot.path);
        const baseDir = isAbsolute(t)
          ? allowedRoots[0] || ''
          : baseCands.find((d) => existsSync(resolve(d, t))) || baseCands[0];
        const img = inspectImageFileSync(shot.path, {
          baseDir,
          allowedRoots,
          minWidth: cfg.minScreenshotWidth,
          minHeight: cfg.minScreenshotHeight,
        });
        if (img.ok) {
          let stale = false;
          if (reportStartMs > 0 && img.absPath && existsSync(img.absPath)) {
            try {
              const mtime = statSync(img.absPath).mtimeMs;
              if (mtime > 0 && mtime < reportStartMs - 5000) {
                stale = true;
                visualSummary.invalidScreenshots++;
                addV(
                  'SCREENSHOT_STALE_BEFORE_RUN',
                  'HISTORICAL_SCREENSHOT_REPLAY',
                  shot.location,
                  { path: shot.path, shotMtimeMs: mtime, reportStartMs },
                  'FAIL',
                );
              }
            } catch {}
          }
          if (!stale) {
            const sha = String(img.sha256 || '').toLowerCase();
            if (!sha || !seenShas.has(sha)) {
              if (sha) seenShas.add(sha);
              uniqValid++;
              visualSummary.validScreenshots++;
              const { absPath, sha256, format, width, height, bytes, pixelStats } = img;
              visualSummary.verifiedImages.push({
                source: entry.source,
                location: shot.location,
                path: absPath,
                absPath,
                relPath: normRelPosix(img.relPath || ''),
                sha256,
                format,
                width,
                height,
                bytes,
                pixelStats,
              });
            }
          }
        } else if (img.code === 'DEGENERATE_FULLY_TRANSPARENT' || img.code === 'DEGENERATE_SOLID_OR_BLANK_IMAGE') {
          visualSummary.degenerateScreenshots++;
          addV(
            'SCREENSHOT_DEGENERATE_BLANK_OR_SOLID',
            img.code,
            shot.location,
            { path: shot.path, width: img.width, height: img.height, pixelStats: img.pixelStats },
            'FAIL',
          );
        } else if (img.code === 'RESOLUTION_TOO_SMALL') {
          visualSummary.invalidScreenshots++;
          addV(
            'SCREENSHOT_RESOLUTION_TOO_SMALL',
            img.code,
            shot.location,
            {
              path: shot.path,
              width: img.width,
              height: img.height,
              minWidth: cfg.minScreenshotWidth,
              minHeight: cfg.minScreenshotHeight,
            },
            'FAIL',
          );
        } else {
          visualSummary.invalidScreenshots++;
          addV(
            'SCREENSHOT_FILE_MISSING_OR_INVALID',
            img.code,
            shot.location,
            { path: shot.path, absPath: img.absPath, code: img.code, bytes: img.bytes },
            'FAIL',
          );
        }
      }
      if (uniqValid < cfg.minPassingScreenshots && seenShas.size < uniqueShots.length) {
        addV(
          'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
          'DUPLICATE_SCREENSHOT_REUSE',
          'root',
          { uniqValid, min: cfg.minPassingScreenshots },
          'FAIL',
        );
      }
    }
  }
  if (hasContentEv || linkedCnt) contentSummary.auditedGuiReports++;
  else {
    contentSummary.unauditedGuiReports++;
    addV(
      'GUI_CONTENT_INTEGRITY_UNAUDITED',
      'MISSING_CONTENT_INTEGRITY_EVIDENCE',
      'root',
      { surface: surface.surface, declaredPlatform: surface.declaredPlatform || null },
      'FAIL',
    );
  }
}

export function auditQaReport(arg1 = {}, arg2 = undefined, arg3 = undefined) {
  let reports = [];
  let reportPaths = [];
  let projectDir = '';
  let auditDir = '';
  let options = {};
  if (typeof arg1 === 'string') {
    projectDir = arg1;
    for (const it of Array.isArray(arg2) ? arg2 : [arg2]) {
      if (trimStr(it)) reportPaths.push(it.trim());
      else if (it && typeof it === 'object') reports.push(it);
    }
    options = isPlainObject(arg3) ? arg3 : {};
    auditDir = typeof options.auditDir === 'string' ? options.auditDir : '';
  } else if (isPlainObject(arg1)) {
    reports = Array.isArray(arg1.reports) ? arg1.reports : [];
    reportPaths = Array.isArray(arg1.reportPaths) ? arg1.reportPaths : [];
    projectDir = typeof arg1.projectDir === 'string' ? arg1.projectDir : '';
    auditDir = typeof arg1.auditDir === 'string' ? arg1.auditDir : '';
    options = isPlainObject(arg1.options) ? arg1.options : {};
  }

  const prof = projectDir && existsSync(resolve(projectDir)) ? loadProjectProfile(resolve(projectDir)) : null;
  const activeProfiles = resolveActiveProfiles({ projectDir, profile: prof, options });
  const profUiSet = new Set(activeProfiles.uiTextKeys.map((k) => k.toLowerCase()));
  const stepUiKeys = new Set([...STEP_TEXT_KEYS, ...activeProfiles.uiTextKeys]);
  const isUiKey = (k) => QA_UI_TEXT_FIELD_RE.test(k || '') || profUiSet.has(String(k || '').toLowerCase());
  const numOpt = (k, d) => (isNum(options?.[k]) ? options[k] : d);
  const cfg = {
    maxUnresolvedRatio: numOpt('maxUnresolvedRatio', 0.1),
    minProgressRatio: numOpt('minProgressRatio', 0.5),
    maxConsecutiveStalls: numOpt('maxConsecutiveStalls', 3),
    tailDeadWindow: numOpt('tailDeadWindow', 3),
    minItemsBaseline: numOpt('minItemsBaseline', 0),
    activeProfiles,
    targetPlatform: trimStr(options?.targetPlatform),
    allowHeadlessCi: options?.allowHeadlessCi === true,
    minPassingScreenshots: numOpt('minPassingScreenshots', 1),
    minScreenshotWidth: numOpt('minScreenshotWidth', 200),
    minScreenshotHeight: numOpt('minScreenshotHeight', 200),
    requireAndroidDeviceEvidence: options?.requireAndroidDeviceEvidence !== false,
    runStartedAtMs: numOpt('runStartedAtMs', 0),
  };

  const sources = [];
  reports.forEach((it, i) => {
    if (isPlainObject(it) && typeof it.source === 'string' && isPlainObject(it.data))
      sources.push({ kind: 'inline', source: it.source, data: it.data });
    else if (it && typeof it === 'object')
      sources.push({
        kind: 'inline',
        source: typeof it.reportName === 'string' ? it.reportName : `inline-report-${i}`,
        data: it,
      });
  });
  let paths = reportPaths
    .map(trimStr)
    .filter(Boolean)
    .map((t) =>
      isAbsolute(t)
        ? resolve(t)
        : projectDir && existsSync(resolve(projectDir, t))
          ? resolve(projectDir, t)
          : resolve(t),
    );
  if (!sources.length && !paths.length && projectDir) paths = discoverProjectQaReports(projectDir, auditDir);
  const seenP = new Set();
  for (const p of paths) {
    const k = normalizePathKey(p);
    if (!seenP.has(k)) (seenP.add(k), sources.push({ kind: 'file', source: p }));
  }

  const surfaceSummary = {
    guiReportCount: 0,
    cliReportCount: 0,
    serverReportCount: 0,
    downgradeAttemptCount: 0,
    overallSurface: 'cli',
    reports: [],
  };
  const visualSummary = {
    required: false,
    ok: true,
    passingCount: 0,
    totalReferencedScreenshots: 0,
    validScreenshots: 0,
    invalidScreenshots: 0,
    degenerateScreenshots: 0,
    verifiedImages: [],
    images: [],
  };
  const contentIntegritySummary = {
    required: false,
    ok: true,
    auditedGuiReports: 0,
    unauditedGuiReports: 0,
    garbledFindingCount: 0,
    garbledCount: 0,
    findings: [],
  };

  if (!sources.length) {
    return {
      ok: false,
      code: 'QA_REPORT_NOT_FOUND',
      reportCount: 0,
      auditedSources: [],
      violationCount: 0,
      violations: [],
      summaryByCode: {},
      surfaceSummary,
      visualSummary,
      contentIntegritySummary,
      visualInspectionSummary: { required: false, inspectPaths: [], verifiedImages: [], note: '' },
    };
  }

  const violations = [];
  const auditedSources = [];
  const pushV = (v) => violations.push(v);
  const effectiveSources = [];
  const seenEffective = new Set();
  const failRec = (src, code, subcode, evidence) => {
    auditedSources.push(src);
    pushV({
      code,
      subcode,
      severity: 'FAIL',
      source: src,
      location: 'root',
      message: subcode,
      fixHint: code,
      evidence,
    });
  };
  const isEnv = (doc) =>
    isPlainObject(doc) &&
    Number(doc.schema || 0) >= 4 &&
    Array.isArray(doc.qaReportPaths) &&
    isPlainObject(doc.qaReportSha256s) &&
    Number.isFinite(Number(doc.verifiedAtMs));

  for (const entry of sources) {
    if (entry.kind === 'file') {
      const isByName = RUNTIME_RECEIPT_FILE_RE.test(basename(entry.source));
      const rDoc = existsSync(entry.source) ? safeReadJson(entry.source, null) : null;
      if (isByName || isEnv(rDoc)) {
        const rRoot = projectDir ? resolve(projectDir) : dirname(dirname(entry.source));
        if (!isPlainObject(rDoc)) {
          failRec(entry.source, 'QA_REPORT_UNREADABLE_OR_INVALID_JSON', 'INVALID_RECEIPT_JSON', { path: entry.source });
          continue;
        }
        if (!verifyReceiptSignature(rDoc, rRoot)) {
          failRec(entry.source, 'RECEIPT_SIGNATURE_INVALID', 'FORGED_OR_TAMPERED_RECEIPT', { path: entry.source });
          continue;
        }
        if (rDoc.ok !== true || Number(rDoc.exitCode) !== 0) {
          failRec(entry.source, 'RECEIPT_NOT_PASSED', 'RECEIPT_FAILED_STATUS', {
            ok: rDoc.ok,
            exitCode: rDoc.exitCode,
          });
          continue;
        }
        const shaMap = isPlainObject(rDoc.qaReportSha256s) ? rDoc.qaReportSha256s : null;
        const rpList = Array.isArray(rDoc.qaReportPaths) ? rDoc.qaReportPaths.map(trimStr).filter(Boolean) : [];
        if (!shaMap || !Object.keys(shaMap).length || !rpList.length) {
          failRec(entry.source, 'RECEIPT_QA_REPORT_MISSING', 'MISSING_BOUND_QA_REPORTS', { path: entry.source });
          continue;
        }
        for (const rawRp of rpList) {
          const abs = isAbsolute(rawRp) ? resolve(rawRp) : resolve(rRoot, rawRp);
          const relKey = normRelPosix(relative(rRoot, abs));
          const expSha = shaMap[relKey] || shaMap[rawRp] || shaMap[abs];
          let lst = null;
          try {
            if (existsSync(abs)) lst = lstatSync(abs);
          } catch {}
          if (
            !resolveSafePathInsideRoot(rRoot, relKey).ok ||
            !lst ||
            lst.isSymbolicLink() ||
            !lst.isFile() ||
            !expSha
          ) {
            failRec(entry.source, 'RECEIPT_QA_REPORT_MISSING', 'BOUND_QA_REPORT_MISSING_OR_UNSAFE', { rawRp, abs });
            continue;
          }
          const actSha = sha256File(abs);
          if (!actSha || actSha !== expSha) {
            failRec(entry.source, 'RECEIPT_QA_REPORT_SHA_MISMATCH', 'BOUND_QA_REPORT_TAMPERED', {
              rawRp,
              expSha,
              actSha,
            });
            continue;
          }
          const k = normalizePathKey(abs);
          if (!seenEffective.has(k)) (seenEffective.add(k), effectiveSources.push({ kind: 'file', source: abs }));
        }
        continue;
      }
    }
    if (
      entry.kind === 'inline' &&
      isEnv(entry.data) &&
      !verifyReceiptSignature(entry.data, projectDir ? resolve(projectDir) : '')
    ) {
      failRec(entry.source, 'RECEIPT_SIGNATURE_INVALID', 'FORGED_OR_TAMPERED_RECEIPT', { source: entry.source });
      continue;
    }
    const k = entry.kind === 'file' ? normalizePathKey(entry.source) : `inline:${entry.source}`;
    if (!seenEffective.has(k)) (seenEffective.add(k), effectiveSources.push(entry));
  }

  for (const entry of effectiveSources) {
    auditedSources.push(entry.source);
    const addV = (code, subcode, location, evidence, severity, msg) =>
      pushV({
        code,
        subcode,
        ...(severity && { severity }),
        source: entry.source,
        location,
        message: msg || subcode,
        fixHint: code,
        evidence,
      });
    let doc = entry.kind === 'inline' ? entry.data : null;
    if (entry.kind !== 'inline') {
      if (!existsSync(entry.source)) {
        addV('QA_REPORT_UNREADABLE_OR_INVALID_JSON', 'FILE_NOT_FOUND', 'root', { path: entry.source });
        continue;
      }
      try {
        doc = JSON.parse(readFileSync(entry.source, 'utf8'));
      } catch (err) {
        addV(
          'QA_REPORT_UNREADABLE_OR_INVALID_JSON',
          'INVALID_JSON',
          'root',
          { path: entry.source },
          undefined,
          err instanceof Error ? err.message : String(err),
        );
        continue;
      }
    }
    if (!doc || typeof doc !== 'object') {
      addV('QA_REPORT_UNREADABLE_OR_INVALID_JSON', 'NON_OBJECT_ROOT', 'root', { type: typeof doc });
      continue;
    }

    const surface = classifyQaReportSurface({
      doc,
      projectDir,
      profile: prof,
      targetPlatform: cfg.targetPlatform,
      options,
    });
    if (surface.surface === 'gui') surfaceSummary.guiReportCount++;
    else if (surface.surface === 'server') surfaceSummary.serverReportCount++;
    else surfaceSummary.cliReportCount++;
    if (surface.downgradeAttempt) surfaceSummary.downgradeAttemptCount++;
    surfaceSummary.reports.push({
      source: entry.source,
      surface: surface.surface,
      isGui: surface.isGui,
      downgradeAttempt: surface.downgradeAttempt,
      declaredPlatform: surface.declaredPlatform || null,
      reason: surface.reason,
    });

    const rootTel = getTelemetry(doc, 2);
    const seen = new WeakSet();
    const auditedTraces = new WeakSet();
    const cmds = [];
    const passedCmds = [];
    const shotCands = [];
    const hiddenHits = [];
    let hasRt = false;
    let hasStructRt = false;
    let hasContentEv = false;

    const recGarbled = (loc, sub, snippet, recoveredPreview) => {
      contentIntegritySummary.garbledFindingCount++;
      const ex = recoveredPreview ? { recoveredPreview } : {};
      contentIntegritySummary.findings.push({ source: entry.source, location: loc, code: sub, snippet, ...ex });
      addV('RENDERED_TEXT_GARBLED_OR_CORRUPTED', sub, loc, { snippet, ...ex }, 'FAIL', `${sub}:${snippet}`);
    };
    const isNegFix = (o) =>
      isPlainObject(o) && (o.isNegativeTest === true || o.expectedGarbled === true || o.redteamFixture === true);

    const walk = (node, loc, inh, ancTel, par, key, skipG = false, skipE = false) => {
      if (!node || typeof node !== 'object' || seen.has(node)) return;
      seen.add(node);
      if (Array.isArray(node)) {
        if (TRACE_ARR_RE.test(key || '')) {
          if (inh && hasRtTrace(node, par, cfg.activeProfiles)) hasRt = hasStructRt = true;
          if (!auditedTraces.has(node)) {
            auditedTraces.add(node);
            auditTraceSequence({ arr: node, parentNode: par, location: loc, cfg, addV });
          }
        }
        const isUi = isUiKey(key);
        const isShot = SHOT_ARR_KEYS.has(key || '');
        const isCnt = CONTENT_ARR_KEYS.has(key || '');
        node.forEach((el, i) => {
          const elLoc = `${loc}[${i}]`;
          if (typeof el === 'string') {
            if (!skipG && !QA_CORRUPTION_SKIP_KEYS.has(key || '')) {
              const cor = detectTextCorruption(el, { isUiTextField: isUi });
              if (!cor.ok) cor.findings.forEach((f) => recGarbled(elLoc, f.code, f.snippet, f.recoveredPreview));
            }
            if (!skipE && !skipG && inh && nonPlaceholder(el)) {
              if (isShot) shotCands.push({ path: el.trim(), location: elLoc });
              if (isCnt) hasContentEv = true;
            }
          } else if (el && typeof el === 'object') {
            if (!skipE && !skipG && !isNegFix(el) && inh && isPlainObject(el)) {
              if (
                isCnt &&
                el.ok !== false &&
                nonPlaceholder(el.text ?? el.renderedText ?? el.visibleText ?? el.uiText ?? el.sample ?? el.value)
              )
                hasContentEv = true;
              if (isShot && !isFailedObj(el)) {
                const p =
                  el.path ?? el.screenshot ?? el.screenshotPath ?? el.shot ?? el.file ?? el.filePath ?? el.imagePath;
                if (nonPlaceholder(p)) shotCands.push({ path: p.trim(), location: elLoc });
              }
            }
            walk(el, elLoc, inh, ancTel, node, key, skipG, skipE);
          }
        });
        return;
      }

      const hasNeg = loc !== 'root' && isNegFix(node);
      const nextSkipG = skipG || (hasNeg && !CONTENT_OBJ_KEYS.has(key || ''));
      const nextSkipE = skipE || hasNeg;
      const cp = claimedPass(node, inh);
      const credit = cp && !isSkipped(node);

      for (const c of extractNodeCommands(node, loc)) {
        const sh = detectCliSkipFilter(c.command);
        if (sh)
          addV(
            'CLI_SKIP_FILTER_IN_ACCEPTANCE',
            'CLI_SKIP_FILTER_DETECTED',
            c.location,
            { command: c.command, matched: sh.matched },
            'FAIL',
          );
        if (credit && HEADLESS_CMD_RE.test(c.command)) hiddenHits.push({ location: c.location, signal: c.command });
        const rec = { ...c, kind: classifyAcceptanceCommand(c.command), credited: credit };
        cmds.push(rec);
        if (credit) (passedCmds.push(rec), rec.kind === 'RUNTIME_PROBE' && (hasRt = true));
      }

      if (credit) {
        for (const [k, bad] of [
          ['headless', true],
          ['windowVisible', false],
          ['windowHidden', true],
          ['offscreen', true],
          ['minimized', true],
        ]) {
          if (node[k] === bad) hiddenHits.push({ location: `${loc}.${k}`, signal: `${k}=${bad}` });
        }
        if (!nextSkipG && !nextSkipE) {
          for (const sk of SHOT_STR_KEYS) {
            const v = node[sk];
            if (nonPlaceholder(v)) shotCands.push({ path: v.trim(), location: `${loc}.${sk}` });
            else if (isPlainObject(v) && !isNegFix(v) && !isFailedObj(v)) {
              const p = v.path ?? v.file ?? v.filePath ?? v.relPath ?? v.absPath;
              if (nonPlaceholder(p)) shotCands.push({ path: p.trim(), location: `${loc}.${sk}` });
            }
          }
          for (const ck of CONTENT_OBJ_KEYS) {
            const ao = node[ck];
            if (isPlainObject(ao) && !isNegFix(ao) && ao.ok !== false) {
              const cnt = pickNum(ao, sp('checkedCount sampledCount textsChecked totalChecked sampleCount'));
              const gc = pickNum(ao, sp('garbledCount corruptedTextCount mojibakeCount'));
              const arr = Array.isArray(ao.samples) ? ao.samples : Array.isArray(ao.texts) ? ao.texts : null;
              if (
                (cnt > 0 ||
                  Boolean(arr?.some((x) => (typeof x === 'string' ? nonPlaceholder(x) : isPlainObject(x))))) &&
                !gc
              )
                hasContentEv = true;
            }
          }
          if ([...stepUiKeys].some((tk) => nonPlaceholder(node[tk]))) hasContentEv = true;
        }
        for (const gk of sp('garbledCount corruptedTextCount mojibakeCount')) {
          if (isNum(node[gk]) && node[gk] > 0)
            recGarbled(`${loc}.${gk}`, 'EXPLICIT_GARBLED_COUNT_POSITIVE', `${gk}=${node[gk]}`);
        }
        const expFile =
          isFileSrc(node.evidenceSource) ||
          isFileSrc(node.runtimeEvidence?.evidenceSource) ||
          isFileSrc(node.telemetry?.evidenceSource);
        if (expFile || (surface.isGui && isFileProbeCmd(node.command))) {
          addV(
            'FILE_MODE_NOT_RUNTIME_EVIDENCE',
            'PROBE_FILE_MODE_REJECTED',
            loc,
            {
              evidenceSource: node.evidenceSource || node.runtimeEvidence?.evidenceSource || 'file',
              command: node.command || null,
            },
            'FAIL',
          );
        } else if (sp('runtimeEvidence runtimeProof deviceEvidence').some((k) => hasRtEvidenceObj(node[k])))
          hasRt = hasStructRt = true;
        if (
          !hasStructRt &&
          (hasGfxMetric(node) ||
            Object.entries(node).some(
              ([k, v]) => (TEL_POS_KEYS.has(k) && isNum(v) && v > 0) || (ADB_ID_KEYS.has(k) && nonPlaceholder(v)),
            ))
        ) {
          hasRt = hasStructRt = true;
        }
      }

      if (!nextSkipG) {
        for (const [k, v] of Object.entries(node)) {
          if (typeof v !== 'string' || !v || QA_CORRUPTION_SKIP_KEYS.has(k)) continue;
          const isUi = isUiKey(k);
          const cor = detectTextCorruption(isUi ? v : v.replace(/\x1b\[[0-9;]*[A-Za-z]/g, ''), { isUiTextField: isUi });
          if (!cor.ok) cor.findings.forEach((f) => recGarbled(`${loc}.${k}`, f.code, f.snippet, f.recoveredPreview));
        }
      }

      const localTel = getTelemetry(node, 1);
      const effTel = localTel.hasPositiveField ? localTel : ancTel.hasPositiveField ? ancTel : rootTel;
      auditNodeChecks(node, loc, cp, effTel, localTel, cfg, entry.source, auditedTraces, addV, pushV);
      for (const [k, v] of Object.entries(node))
        if (v && typeof v === 'object') walk(v, `${loc}.${k}`, cp, effTel, node, k, nextSkipG, nextSkipE);
    };

    walk(doc, 'root', claimedPass(doc, false), rootTel, null, '');
    const rootFail = isExplicitFail(doc);
    if (!rootFail) {
      const addF = (c, sc, loc, ev) => addV(c, sc, loc, ev, 'FAIL');
      const toMs = (v) =>
        typeof v === 'number'
          ? Number.isFinite(v) && v > 0
            ? v
            : NaN
          : typeof v === 'string' && v.trim()
            ? Date.parse(v)
            : NaN;
      const [sMs, fMs, isFull] = [toMs(doc.startedAt), toMs(doc.finishedAt), /^full-accept$/i.test(trimStr(doc.scope))];
      const [sOk, fOk] = [Number.isFinite(sMs), Number.isFinite(fMs)];
      if (
        ((isFull && Number(doc.schema) >= 1) || doc.startedAt !== undefined || doc.finishedAt !== undefined) &&
        (!sOk || !fOk)
      )
        addF('QA_REPORT_INVALID_TIMESTAMPS', 'MISSING_TIMESTAMPS', 'root', {
          startedAt: doc.startedAt ?? null,
          finishedAt: doc.finishedAt ?? null,
        });
      else if (sOk && fOk && fMs < sMs)
        addF('QA_REPORT_INVALID_TIMESTAMPS', 'FINISHED_BEFORE_STARTED', 'root', {
          startedAt: doc.startedAt,
          finishedAt: doc.finishedAt,
        });
      if (Array.isArray(doc.cases)) {
        if (!doc.cases.length) addF('QA_REPORT_EMPTY_CASES', 'EMPTY_CASES_ARRAY', 'root.cases', { count: 0 });
        else {
          const ids = new Set();
          doc.cases.forEach((c, ci) => {
            const cid = trimStr(c?.id);
            if (cid) {
              if (ids.has(cid))
                addF('QA_REPORT_DUPLICATE_CASE_ID', 'DUPLICATE_CASE_ID', `root.cases[${ci}].id`, { id: cid });
              ids.add(cid);
            }
          });
        }
      } else if (isFull && !Number(doc.passed || 0) && !Number(doc.failed || 0) && !Array.isArray(doc.steps))
        addF('QA_REPORT_EMPTY_CASES', 'ZERO_EXECUTED_CASES', 'root', { passed: 0, failed: 0 });
      if (Array.isArray(doc.anomalies) && doc.anomalies.length) {
        const bad = doc.anomalies.filter((a) =>
          typeof a === 'string'
            ? a.trim()
            : isPlainObject(a)
              ? a.advisory !== true && !/^(?:info|note)$/i.test(String(a.severity || ''))
              : Boolean(a),
        );
        if (bad.length)
          addF('QA_REPORT_UNRESOLVED_ANOMALIES', 'UNRESOLVED_ANOMALIES_UNDER_PASS', 'root.anomalies', {
            count: bad.length,
            sample: bad.slice(0, 3),
          });
      }
      const seenC = new WeakSet();
      const walkC = (nd, loc, isCh) => {
        if (!nd || typeof nd !== 'object' || seenC.has(nd)) return;
        seenC.add(nd);
        if (Array.isArray(nd)) return nd.forEach((it, i) => walkC(it, `${loc}[${i}]`, isCh));
        if (loc !== 'root' && isNegFix(nd)) return;
        for (const dk of ['durationMs', 'duration', 'elapsedMs'])
          if (typeof nd[dk] === 'number' && (!Number.isFinite(nd[dk]) || nd[dk] < 0))
            addF('QA_REPORT_INVALID_DURATION', 'NEGATIVE_DURATION', `${loc}.${dk}`, { [dk]: nd[dk] });
        if (isCh) {
          const [st, id] = [trimStr(nd.status || nd.verdict || nd.result), nd.id || nd.name || null];
          if (
            nd.ok === false ||
            nd.passed === false ||
            (typeof nd.exitCode === 'number' && nd.exitCode !== 0) ||
            /^(?:fail(?:ed)?|error|crash(?:ed)?|aborted|timeout)$/i.test(st)
          )
            addF('QA_REPORT_CHILD_FAILURE', 'CHILD_FAILED_UNDER_PASS_ROOT', loc, {
              id,
              status: st || null,
              ok: nd.ok,
              exitCode: nd.exitCode,
            });
          else if (nd.skipped === true || nd.isSkipped === true || /^(?:skip(?:ped)?|ignored|pending|todo)$/i.test(st))
            addF('QA_REPORT_CHILD_SKIPPED', 'CHILD_SKIPPED_UNDER_PASS_ROOT', loc, { id, status: st || 'SKIPPED' });
          const obs = nd.observed !== undefined ? nd.observed : nd.actual;
          const op = trimStr(nd.operator);
          if (
            nd.expected !== undefined &&
            obs !== undefined &&
            /^(?:===?|strictEqual|deep(?:Strict)?Equal|equal)$/i.test(op) &&
            JSON.stringify(obs) !== JSON.stringify(nd.expected)
          )
            addF('QA_REPORT_EXPECTATION_MISMATCH', 'EXPECTED_NEQ_OBSERVED', loc, {
              operator: op,
              expected: nd.expected,
              observed: obs,
            });
        }
        for (const [k, v] of Object.entries(nd))
          if (v && typeof v === 'object')
            walkC(v, `${loc}.${k}`, Array.isArray(v) && /^(?:cases|assertions|steps|checks|scenarios|tests)$/i.test(k));
      };
      walkC(doc, 'root', false);
    }
    const linked = rootFail
      ? { ok: false, result: null }
      : auditLinkedReports(doc, entry, projectDir, auditDir, options, addV);
    if (
      linked.ok &&
      !hasRt &&
      passedCmds.length &&
      passedCmds.every((c) => c.kind !== 'STATIC_OR_UNIT' && !QA_NOOP_CMD_RE.test(c.command))
    )
      hasRt = hasStructRt = true;
    if (surface.isGui && !rootFail) {
      auditGuiVisual({
        doc,
        entry,
        projectDir,
        surface,
        cfg,
        hiddenHits,
        shotCands,
        hasContentEv,
        linkedRes: linked.result,
        visualSummary,
        contentSummary: contentIntegritySummary,
        addV,
      });
    }
    const platLower = trimStr(doc.platform).toLowerCase() || cfg.targetPlatform.toLowerCase();
    if (
      !rootFail &&
      cfg.requireAndroidDeviceEvidence &&
      (platLower === 'android' || platLower === 'full-accept-android') &&
      !linked.result &&
      !hasRealAndroidDeviceEvidence(doc)
    ) {
      addV(
        'ANDROID_REAL_DEVICE_EVIDENCE_MISSING',
        'NO_REAL_ANDROID_DEVICE_SERIAL',
        'root',
        { declaredPlatform: platLower },
        'FAIL',
      );
    }
    const reqStruct = options?.requireStructuredRuntimeEvidence === true;
    if (!rootFail && !(reqStruct ? hasStructRt : hasRt)) {
      const effCmds = passedCmds.length ? passedCmds : cmds;
      const staticCmds = effCmds.filter((c) => c.kind === 'STATIC_OR_UNIT');
      const steps = sp('steps cases checks suites').flatMap((k) =>
        Array.isArray(doc[k]) ? doc[k].filter(isPlainObject) : [],
      );
      const actSteps = steps.filter(
        (s) =>
          claimedPass(s, true) && s.skipped !== true && s.isSkipped !== true && s.executed !== false && s.ran !== false,
      );
      const dp = trimStr(doc.platform);
      const ds = trimStr(doc.scope);
      const triggers = [];
      if (effCmds.length && staticCmds.length === effCmds.length) triggers.push('ALL_COMMANDS_STATIC_OR_UNIT');
      if ((actSteps.length && actSteps.every(isStaticStep)) || (steps.length && steps.every(isStaticStep)))
        triggers.push('ALL_STEPS_STATIC_OR_UNIT');
      if (REAL_PLAT_RE.test(dp) || /^full-accept$/i.test(ds) || reqStruct)
        triggers.push('PLATFORM_REPORT_MISSING_RUNTIME_EVIDENCE');
      if (triggers.length) {
        addV(
          'UNIT_ONLY_FAKE_QA_REPORT',
          triggers[0],
          'root',
          { triggers, declaredPlatform: dp || null, sampleCommands: staticCmds.slice(0, 5).map((c) => c.command) },
          'FAIL',
        );
      }
    }
  }

  const gCnt = surfaceSummary.guiReportCount;
  surfaceSummary.overallSurface =
    gCnt && (surfaceSummary.cliReportCount || surfaceSummary.serverReportCount)
      ? 'mixed'
      : gCnt
        ? 'gui'
        : surfaceSummary.serverReportCount
          ? 'server'
          : 'cli';
  visualSummary.required = gCnt > 0;
  visualSummary.passingCount = visualSummary.validScreenshots;
  visualSummary.images = visualSummary.verifiedImages;
  visualSummary.ok =
    !visualSummary.required ||
    (visualSummary.validScreenshots >= cfg.minPassingScreenshots &&
      !visualSummary.invalidScreenshots &&
      !visualSummary.degenerateScreenshots);
  contentIntegritySummary.required = gCnt > 0;
  contentIntegritySummary.garbledCount = contentIntegritySummary.garbledFindingCount;
  contentIntegritySummary.ok = contentIntegritySummary.required
    ? contentIntegritySummary.auditedGuiReports > 0 &&
      !contentIntegritySummary.unauditedGuiReports &&
      !contentIntegritySummary.garbledFindingCount
    : !contentIntegritySummary.garbledFindingCount;

  const summaryByCode = {};
  for (const v of violations) summaryByCode[v.code] = (summaryByCode[v.code] || 0) + 1;
  const inspectPaths = [...new Set(visualSummary.verifiedImages.map((img) => img.absPath))];
  return {
    ok: !violations.length,
    code: violations.length ? 'QA_REPORT_FAKE_GREEN_DETECTED' : 'OK',
    reportCount: effectiveSources.length || sources.length,
    auditedSources,
    violationCount: violations.length,
    violations,
    summaryByCode,
    surfaceSummary,
    visualSummary,
    contentIntegritySummary,
    visualInspectionSummary: {
      required: gCnt > 0,
      inspectPaths,
      verifiedImages: visualSummary.verifiedImages,
      note: gCnt
        ? inspectPaths.length
          ? `verified ${inspectPaths.length} screenshots; inspect with read_file`
          : 'no valid passing screenshot'
        : 'non-GUI surface',
    },
  };
}

const IMG_EXT_RE = /\.(?:png|jpe?g|webp)$/i;
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_CH = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
const PNG_BITS = { 0: [1, 2, 4, 8, 16], 2: [8, 16], 3: [1, 2, 4, 8], 4: [8, 16], 6: [8, 16] };
const MAX_INF = 64 * 1024 * 1024;
const rnd = (n, d) => Number(n.toFixed(d));
const badImg = (reason, extra = {}) => ({ ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', reason, ...extra });
const smallRes = (w, h, mw, mh) => ({
  ok: false,
  code: 'RESOLUTION_TOO_SMALL',
  width: w,
  height: h,
  reason: `${w}x${h}<${mw}x${mh}`,
});

export const isImageFilePath = (filePath) => typeof filePath === 'string' && IMG_EXT_RE.test(filePath.trim());

function byteEntropy(buf) {
  if (!buf?.length) return 0;
  const cnt = new Uint32Array(256);
  const step = Math.max(1, (buf.length / 16384) | 0);
  let tot = 0;
  for (let i = 0; i < buf.length; i += step) (cnt[buf[i]]++, tot++);
  let e = 0;
  for (let i = 0; i < 256; i++) if (cnt[i]) e -= (cnt[i] / tot) * Math.log2(cnt[i] / tot);
  return e;
}

function checkEntropy(buf, width, height, bppLimit, maxBytes = Infinity, rawBuf = null, extra = {}) {
  const px = width * height;
  const bpp = px > 0 ? buf.length / px : 0;
  const ent = byteEntropy(buf);
  const rawEnt = rawBuf ? byteEntropy(rawBuf) : null;
  const pixelStats = {
    bytesPerPixel: rnd(bpp, 5),
    byteEntropy: rnd(ent, 2),
    ...(rawEnt !== null ? { rawByteEntropy: rnd(rawEnt, 2) } : {}),
    ...extra,
  };
  const deg =
    ent < 3.5 || (rawEnt !== null && rawEnt < 1.5) || (px >= 40000 && buf.length < maxBytes && bpp < bppLimit);
  return deg
    ? { ok: false, code: 'DEGENERATE_SOLID_OR_BLANK_IMAGE', width, height, pixelStats, reason: 'degenerate' }
    : { ok: true, code: 'OK', width, height, pixelStats };
}

function samplePngPx(row, sx, ct, bd, plte, trns) {
  let idx = -1;
  if (bd < 8) {
    const bo = sx * bd;
    const m = (1 << bd) - 1;
    const v = (row[bo >> 3] >> (8 - bd - (bo & 7))) & m;
    if (ct === 3) idx = v;
    else {
      const s = Math.round((v * 255) / m);
      return [s, s, s, 255];
    }
  } else {
    const st = bd >> 3;
    const px = sx * PNG_CH[ct] * st;
    if (ct === 3) idx = row[px];
    else if (ct === 0 || ct === 4) return [row[px], row[px], row[px], ct === 4 ? row[px + st] : 255];
    else return [row[px], row[px + st], row[px + st * 2], ct === 6 ? row[px + st * 3] : 255];
  }
  const ok = plte && idx * 3 + 2 < plte.length;
  return [
    ok ? plte[idx * 3] : 0,
    ok ? plte[idx * 3 + 1] : 0,
    ok ? plte[idx * 3 + 2] : 0,
    trns && idx < trns.length ? trns[idx] : 255,
  ];
}

function unfilterRow(ft, raw, off, stride, bpp, cur, prev) {
  if (ft === 0) return (cur.set(raw.subarray(off, off + stride)), true);
  if (ft < 1 || ft > 4) return false;
  for (let x = 0; x < stride; x++) {
    const a = x >= bpp ? cur[x - bpp] : 0;
    const b = prev[x];
    let pred = ft === 1 ? a : ft === 2 ? b : (a + b) >>> 1;
    if (ft === 4) {
      const c = x >= bpp ? prev[x - bpp] : 0;
      const p = a + b - c;
      const pa = Math.abs(p - a);
      const pb = Math.abs(p - b);
      pred = pa <= pb && pa <= Math.abs(p - c) ? a : pb <= Math.abs(p - c) ? b : c;
    }
    cur[x] = (raw[off + x] + pred) & 0xff;
  }
  return true;
}

function parsePng(buf, minW, minH) {
  let [off, w, h, bd, ct, il, ihdr, iend, plte, trns] = [8, 0, 0, 0, 0, 0, false, false, null, null];
  const idat = [];
  while (off + 12 <= buf.length) {
    const len = buf.readUInt32BE(off);
    const type = buf.toString('ascii', off + 4, off + 8);
    const [ds, de] = [off + 8, off + 8 + len];
    if (de + 4 > buf.length) return badImg(type, { width: w, height: h });
    if (type === 'IHDR') {
      if (len !== 13) return badImg('IHDR', { width: w, height: h });
      [ihdr, w, h, bd, ct, il] = [
        true,
        buf.readUInt32BE(ds),
        buf.readUInt32BE(ds + 4),
        buf[ds + 8],
        buf[ds + 9],
        buf[ds + 12],
      ];
    } else if (type === 'PLTE') plte = buf.subarray(ds, de);
    else if (type === 'tRNS') trns = buf.subarray(ds, de);
    else if (type === 'IDAT') idat.push(buf.subarray(ds, de));
    else if (type === 'IEND') {
      iend = true;
      break;
    }
    off = de + 4;
  }
  const wh = { width: w, height: h };
  if (!ihdr || !iend || w <= 0 || h <= 0 || !idat.length) return badImg('PNG', wh);
  if (w < minW || h < minH) return smallRes(w, h, minW, minH);
  if (!PNG_BITS[ct]?.includes(bd) || (il !== 0 && il !== 1) || (ct === 3 && !plte)) return badImg('IHDR', wh);
  const idatBuf = Buffer.concat(idat);
  const bpx = PNG_CH[ct] * bd;
  const stride = Math.ceil((w * bpx) / 8);
  const rowLen = 1 + stride;
  const expectedRawBytes = h * rowLen;
  if (expectedRawBytes > MAX_INF)
    return checkEntropy(idatBuf, w, h, 0.005, Infinity, null, {
      bitDepth: bd,
      oversizedPngFallback: true,
      expectedRawBytes,
    });
  let raw;
  try {
    raw = inflateSync(idatBuf, { maxOutputLength: MAX_INF });
  } catch {
    return badImg('inflate', wh);
  }
  if (il !== 0) return checkEntropy(idatBuf, w, h, 0.01, Infinity, raw, { bitDepth: bd, interlace: il });
  if (raw.length < expectedRawBytes) return badImg('trunc', wh);
  const [bpp, mx, my, cols, rows] = [Math.max(1, Math.ceil(bpx / 8)), (w * 0.02) | 0, (h * 0.02) | 0, [], new Map()];
  let maxY = 0;
  for (let g = 0; g < 32; g++) {
    cols.push(Math.min(w - 1, mx + Math.floor(((g + 0.5) * Math.max(1, w - mx * 2)) / 32)));
    const sy = Math.min(h - 1, my + Math.floor(((g + 0.5) * Math.max(1, h - my * 2)) / 32));
    rows.set(sy, (rows.get(sy) || 0) + 1);
    if (sy > maxY) maxY = sy;
  }
  let [prev, cur, sCnt, tCnt, bCnt, wCnt, sumL, sumL2] = [
    new Uint8Array(stride),
    new Uint8Array(stride),
    0,
    0,
    0,
    0,
    0,
    0,
  ];
  const buckets = new Set();
  for (let y = 0; y <= maxY; y++) {
    const base = y * rowLen;
    if (!unfilterRow(raw[base], raw, base + 1, stride, bpp, cur, prev)) return badImg('filter', wh);
    for (let rep = rows.get(y) || 0; rep > 0; rep--) {
      for (const sx of cols) {
        const [r, g, b, a] = samplePngPx(cur, sx, ct, bd, plte, trns);
        sCnt++;
        if (a < 16) tCnt++;
        else if (r <= 12 && g <= 12 && b <= 12) bCnt++;
        else if (r >= 243 && g >= 243 && b >= 243) wCnt++;
        buckets.add(((r >> 4) << 8) | ((g >> 4) << 4) | (b >> 4));
        const l = 0.299 * r + 0.587 * g + 0.114 * b;
        sumL += l;
        sumL2 += l * l;
      }
    }
    [prev, cur] = [cur, prev];
  }
  const [tr, br, wr, mean] = [tCnt, bCnt, wCnt, sumL].map((n) => (sCnt ? n / sCnt : 0));
  const blr = Math.max(tr, br, wr);
  const std = sCnt ? Math.sqrt(Math.max(0, sumL2 / sCnt - mean * mean)) : 0;
  const pixelStats = {
    sampleCount: sCnt,
    uniqueColorBuckets: buckets.size,
    meanLuma: rnd(mean, 2),
    lumaStdDev: rnd(std, 2),
    transparentRatio: rnd(tr, 4),
    blackRatio: rnd(br, 4),
    whiteRatio: rnd(wr, 4),
    blankRatio: rnd(blr, 4),
    bitDepth: bd,
  };
  if (tr >= 0.98) return { ok: false, code: 'DEGENERATE_FULLY_TRANSPARENT', ...wh, pixelStats, reason: 'transparent' };
  if ((buckets.size <= 2 && std < 2) || (blr >= 0.995 && std < 3))
    return { ok: false, code: 'DEGENERATE_SOLID_OR_BLANK_IMAGE', ...wh, pixelStats, reason: 'blank' };
  return { ok: true, code: 'OK', ...wh, pixelStats };
}

function parseJpeg(buf) {
  let eoi = false;
  for (let i = buf.length - 2; i >= Math.max(0, buf.length - 64); i--)
    if (buf[i] === 0xff && buf[i + 1] === 0xd9) {
      eoi = true;
      break;
    }
  if (!eoi) return badImg('JPEG');
  let off = 2;
  while (off + 4 <= buf.length) {
    if (buf[off] !== 0xff) {
      off++;
      continue;
    }
    while (off < buf.length && buf[off] === 0xff) off++;
    const mk = buf[off++];
    if (off > buf.length || mk === 0xd9 || mk === 0xda) break;
    if (mk === 0x01 || (mk >= 0xd0 && mk <= 0xd7)) continue;
    if (off + 2 > buf.length) break;
    const len = buf.readUInt16BE(off);
    if (len < 2 || off + len > buf.length) return badImg('JPEG');
    if (mk >= 0xc0 && mk <= 0xcf && mk !== 0xc4 && mk !== 0xc8 && mk !== 0xcc)
      return len < 7
        ? badImg('JPEG')
        : { ok: true, height: buf.readUInt16BE(off + 3), width: buf.readUInt16BE(off + 5) };
    off += len;
  }
  return badImg('JPEG');
}

function parseWebp(buf) {
  if (buf.length < 30 || buf.readUInt32LE(4) < 22 || buf.readUInt32LE(4) + 8 > buf.length) return badImg('WebP');
  const ck = buf.toString('ascii', 12, 16);
  if (ck === 'VP8X')
    return {
      ok: true,
      width: 1 + (buf[24] | (buf[25] << 8) | (buf[26] << 16)),
      height: 1 + (buf[27] | (buf[28] << 8) | (buf[29] << 16)),
    };
  if (ck === 'VP8L') {
    if (buf[20] !== 0x2f) return badImg('VP8L');
    const b = buf.readUInt32LE(21);
    return { ok: true, width: (b & 0x3fff) + 1, height: ((b >> 14) & 0x3fff) + 1 };
  }
  if (ck === 'VP8 ' && buf[23] === 0x9d && buf[24] === 0x01 && buf[25] === 0x2a)
    return { ok: true, width: buf.readUInt16LE(26) & 0x3fff, height: buf.readUInt16LE(28) & 0x3fff };
  return badImg('WebP');
}

export function inspectImageFileSync(
  filePath,
  {
    baseDir = '',
    projectDir = '',
    allowedRoots = [],
    minBytes = 1024,
    maxBytes = 25 * 1024 * 1024,
    minWidth = 200,
    minHeight = 200,
  } = {},
) {
  const ctx = { absPath: '', relPath: '', sha256: null, format: null, width: 0, height: 0, bytes: 0 };
  const mk = (partial) => {
    const [ok, code, reason, s] = [
      Boolean(partial.ok),
      partial.code || (partial.ok ? 'OK' : 'FILE_MISSING'),
      partial.reason || '',
      partial.pixelStats || null,
    ];
    return {
      ok,
      code,
      ...ctx,
      distinctColors: s?.uniqueColorBuckets ?? null,
      lumaStdDev: s?.lumaStdDev ?? null,
      blankRatio: s?.blankRatio ?? null,
      blackRatio: s?.blackRatio ?? null,
      whiteRatio: s?.whiteRatio ?? null,
      pixelStats: s,
      reason,
      ...partial,
      failureCode: ok ? null : code,
      failureReason: ok ? '' : reason,
    };
  };
  const trimmed = typeof filePath === 'string' ? filePath.trim() : '';
  if (!trimmed) return mk({ code: 'FILE_MISSING', reason: 'empty' });
  const base = baseDir || projectDir ? resolve(baseDir || projectDir) : '';
  ctx.absPath = isAbsolute(trimmed) ? resolve(trimmed) : base ? resolve(base, trimmed) : resolve(trimmed);
  ctx.relPath = (base ? relative(base, ctx.absPath) : trimmed).replace(/\\/g, '/');
  const tryStat = (fn) => {
    try {
      return existsSync(ctx.absPath) ? fn(ctx.absPath) : null;
    } catch {
      return null;
    }
  };
  const lst = tryStat(lstatSync);
  if (!lst) return mk({ code: 'FILE_MISSING', reason: trimmed });
  const roots = (Array.isArray(allowedRoots) ? allowedRoots : [])
    .filter((r) => typeof r === 'string' && r.trim())
    .map((r) => resolve(r));
  const bounds = roots.length ? roots : base ? [base] : [];
  if (bounds.length) {
    const real = realpathSafe(ctx.absPath);
    if (!bounds.some((r) => isInsideDir(real, realpathSafe(r))))
      return mk({ code: 'SYMLINK_ESCAPE_FORBIDDEN', reason: trimmed });
  } else if (lst.isSymbolicLink()) return mk({ code: 'SYMLINK_ESCAPE_FORBIDDEN', reason: trimmed });
  const st = tryStat(statSync);
  if (!st) return mk({ code: 'FILE_MISSING', reason: trimmed });
  if (!st.isFile()) return mk({ code: 'NOT_A_REGULAR_FILE', reason: trimmed });
  ctx.bytes = st.size;
  const ext = extname(ctx.absPath).toLowerCase();
  if (!IMG_EXT_RE.test(ext)) return mk({ code: 'UNSUPPORTED_IMAGE_FORMAT', reason: ext });
  if (ctx.bytes > maxBytes) return mk({ code: 'FILE_TOO_LARGE', reason: `${ctx.bytes}>${maxBytes}` });
  if (ctx.bytes < 24) return mk({ code: 'FILE_TOO_SMALL', reason: `${ctx.bytes}<${minBytes}` });
  const buf = readFileSync(ctx.absPath);
  ctx.bytes = buf.length;
  ctx.sha256 = sha256Buf(buf);
  if (ctx.bytes >= 24 && buf.subarray(0, 8).equals(PNG_MAGIC)) {
    ctx.format = 'png';
    const p = parsePng(buf, minWidth, minHeight);
    return !p.ok
      ? mk(p)
      : ctx.bytes < minBytes
        ? mk({ ...p, ok: false, code: 'FILE_TOO_SMALL', reason: `${ctx.bytes}<${minBytes}` })
        : mk(p);
  }
  if (ctx.bytes < minBytes) return mk({ code: 'FILE_TOO_SMALL', reason: `${ctx.bytes}<${minBytes}` });
  const isJpeg = ctx.bytes >= 16 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  const isWebp = ctx.bytes >= 30 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP';
  if (!isJpeg && !isWebp) return mk({ code: 'INVALID_IMAGE_HEADER', reason: 'magic' });
  ctx.format = isJpeg ? 'jpeg' : 'webp';
  const p = isJpeg ? parseJpeg(buf) : parseWebp(buf);
  if (!p.ok) return mk(p);
  return p.width < minWidth || p.height < minHeight
    ? mk(smallRes(p.width, p.height, minWidth, minHeight))
    : mk(checkEntropy(buf, p.width, p.height, 0.005, 2048));
}

export const QA_CORRUPTION_SKIP_KEYS = toSet(
  'integritySig sha256 manifestSha256 treeDigest hash digest signature base64 dataUri command cmd execCommand verifyCommand commands args verifyArgs rawStdout rawStderr stack source path absPath relPath filePath reportPath qaReportPath qaReportPaths shot screenshot screenshotPath imagePath capturePath pngPath apkPath',
);
export const QA_UI_TEXT_FIELD_RE =
  /^(?:renderedText|visibleText|uiText|textSample|headerText|windowTitle|title|label|caption|displayText|renderedTextSamples|visibleTexts|uiTextSamples|uiTextChecks|capturedTexts|ocrTexts|text|texts)$/i;
export const CLASSIC_MOJIBAKE_RE = /(?:锟斤拷|烫烫烫|屯屯屯|锘؟|锘挎)/;
const CONTROL_CHAR_CORRUPTION_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;
const UI_PLACEHOLDER_CORRUPTION_RE = /\b(?:NaN|Infinity|-Infinity|undefined)\b|\[object\s+[A-Z][A-Za-z0-9_]*\]/;
const CP1252_EXTRA_CHARS =
  '\u20ac\0\u201a\u0192\u201e\u2026\u2020\u2021\u02c6\u2030\u0160\u2039\u0152\0\u017d\0\0\u2018\u2019\u201c\u201d\u2022\u2013\u2014\u02dc\u2122\u0161\u203a\u0153\0\u017e\u0178';
const CP1252_EXTRA_BYTE_MAP = new Map(
  [...CP1252_EXTRA_CHARS].map((c, i) => (c !== '\0' ? [c.charCodeAt(0), 0x80 + i] : null)).filter(Boolean),
);
const LATIN1_MOJIBAKE_RE = new RegExp(`[\\u0080-\\u00FF${CP1252_EXTRA_CHARS.replace(/\0/g, '')}]{2,}`, 'g');
let cachedGbkReverseMap = null;
let cachedUtf8FatalDecoder = null;
const getUtf8FatalDecoder = () => (cachedUtf8FatalDecoder ||= new TextDecoder('utf-8', { fatal: true }));

function getGbkReverseMap() {
  if (cachedGbkReverseMap) return cachedGbkReverseMap;
  const map = new Map([[0x20ac, { bytes: [0x80], isLevel1: false }]]);
  const [pairs, rawBytes] = [[], []];
  for (let lead = 0x81; lead <= 0xfe; lead++)
    for (let trail = 0x40; trail <= 0xfe; trail++)
      if (trail !== 0x7f) (pairs.push([lead, trail]), rawBytes.push(lead, trail, 0x0a));
  const decoded = new TextDecoder('gbk').decode(Uint8Array.from(rawBytes)).split('\n');
  for (let i = 0; i < pairs.length && i < decoded.length; i++) {
    const ch = decoded[i];
    if (!ch || ch.length !== 1) continue;
    const cp = ch.codePointAt(0);
    if (cp === 0xfffd || map.has(cp)) continue;
    const [b1, b2] = pairs[i];
    map.set(cp, {
      bytes: [b1, b2],
      isLevel1: b1 >= 0xb0 && b1 <= 0xd7 && b2 >= 0xa1 && b2 <= 0xfe && !(b1 === 0xd7 && b2 >= 0xfa),
    });
  }
  return (cachedGbkReverseMap = map);
}

function hasUnpairedSurrogate(str) {
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      if (i + 1 >= str.length || str.charCodeAt(i + 1) < 0xdc00 || str.charCodeAt(i + 1) > 0xdfff) return true;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) return true;
  }
  return false;
}

function isValidRecoveredChineseText(str) {
  for (let i = 0; i < str.length; i++) {
    const cp = str.charCodeAt(i);
    if (
      !(cp >= 0x20 && cp <= 0x7e) &&
      !(cp >= 0x4e00 && cp <= 0x9fff) &&
      !(cp >= 0x3000 && cp <= 0x303f) &&
      !(cp >= 0xff00 && cp <= 0xffef) &&
      ![0x2014, 0x2026, 0x2018, 0x2019, 0x201c, 0x201d].includes(cp)
    )
      return false;
  }
  return true;
}

function detectLatin1Mojibake(text) {
  LATIN1_MOJIBAKE_RE.lastIndex = 0;
  const decoder = getUtf8FatalDecoder();
  for (let m; (m = LATIN1_MOJIBAKE_RE.exec(text)) !== null;) {
    const seg = m[0];
    const bytes = [];
    let okMap = true;
    for (let i = 0; i < seg.length; i++) {
      const cp = seg.charCodeAt(i);
      if (cp <= 0xff) bytes.push(cp);
      else if (CP1252_EXTRA_BYTE_MAP.has(cp)) bytes.push(CP1252_EXTRA_BYTE_MAP.get(cp));
      else {
        okMap = false;
        break;
      }
    }
    if (!okMap || bytes.length < 2) continue;
    try {
      const rec = decoder.decode(Uint8Array.from(bytes));
      if (rec && rec !== seg && /[\u4E00-\u9FFF\u3040-\u30FF\uAC00-\uD7AF\u3000-\u303F\uFF00-\uFFEF]/.test(rec))
        return { snippet: seg.slice(0, 40), recoveredPreview: rec.slice(0, 40) };
    } catch {}
  }
  return null;
}

function detectGbkMojibake(text) {
  const segRe = /[^\x00-\x7F]{2,}/g;
  const [gbkMap, utf8Decoder] = [getGbkReverseMap(), getUtf8FatalDecoder()];
  for (let m; (m = segRe.exec(text)) !== null;) {
    const seg = m[0];
    const mapped = Array.from(seg, (ch) => gbkMap.get(ch.charCodeAt(0)) || null);
    for (let runStart = 0; runStart < mapped.length;) {
      if (!mapped[runStart]) {
        runStart++;
        continue;
      }
      let runEnd = runStart;
      while (runEnd < mapped.length && mapped[runEnd]) runEnd++;
      if (runEnd - runStart >= 2) {
        for (let s = runStart; s <= runEnd - 2; s++) {
          const byteBuf = [];
          let hasNonL1 = false;
          for (let e = s; e < Math.min(runEnd, s + 18); e++) {
            const ent = mapped[e];
            byteBuf.push(...ent.bytes);
            if (!ent.isLevel1) hasNonL1 = true;
            const charLen = e - s + 1;
            if (charLen < 2 || !hasNonL1 || (byteBuf.length % 3 !== 0 && byteBuf.length < 6)) continue;
            let rec = '';
            try {
              rec = utf8Decoder.decode(Uint8Array.from(byteBuf));
            } catch {
              continue;
            }
            const origSub = seg.slice(s, e + 1);
            if (!rec || rec === origSub || !isValidRecoveredChineseText(rec)) continue;
            let [recCjk, recL1] = [0, 0];
            for (let k = 0; k < rec.length; k++) {
              const rcp = rec.charCodeAt(k);
              if (rcp >= 0x4e00 && rcp <= 0x9fff) {
                recCjk++;
                if (gbkMap.get(rcp)?.isLevel1) recL1++;
              }
            }
            if (recCjk >= 2 && charLen >= recCjk * 1.35 && recL1 >= Math.ceil(recCjk * 0.5))
              return { snippet: origSub.slice(0, 40), recoveredPreview: rec.slice(0, 40) };
          }
        }
      }
      runStart = runEnd + 1;
    }
  }
  return null;
}

function scanSingleText(text, isUiTextField) {
  const s = typeof text === 'string' ? text : '';
  if (!s) return [];
  const findings = [];
  const add = (code, snippet, extra) => findings.push({ code, snippet, ...extra });
  const rIdx = s.indexOf('\uFFFD');
  if (rIdx >= 0) add('UNICODE_REPLACEMENT_CHAR', s.slice(Math.max(0, rIdx - 8), rIdx + 16));
  const ctrlM = CONTROL_CHAR_CORRUPTION_RE.exec(s);
  if (ctrlM || hasUnpairedSurrogate(s))
    add('CONTROL_CHAR_CORRUPTION', ctrlM ? `charCode=0x${ctrlM[0].charCodeAt(0).toString(16)}` : 'unpaired-surrogate');
  const classicM = CLASSIC_MOJIBAKE_RE.exec(s);
  if (classicM) add('MOJIBAKE_CLASSIC_SIGNATURE', classicM[0]);
  const l1 = detectLatin1Mojibake(s);
  if (l1) add('MOJIBAKE_UTF8_AS_LATIN1', l1.snippet, { recoveredPreview: l1.recoveredPreview });
  const gbk = detectGbkMojibake(s);
  if (gbk) add('MOJIBAKE_UTF8_AS_GBK', gbk.snippet, { recoveredPreview: gbk.recoveredPreview });
  if (isUiTextField) {
    const t = s.trim();
    const phM = UI_PLACEHOLDER_CORRUPTION_RE.exec(t);
    if (phM || t === 'null') add('RENDERED_PLACEHOLDER_CORRUPTION', phM ? phM[0] : 'null');
  }
  return findings;
}

export function detectTextCorruption(texts, options = {}) {
  const isUi = Boolean(options?.isUiTextField);
  if (!Array.isArray(texts)) {
    const s = typeof texts === 'string' ? texts : '';
    const findings = scanSingleText(s, isUi);
    return {
      ok: !findings.length,
      checkedCount: s ? 1 : 0,
      garbledCount: findings.length ? 1 : 0,
      samples: findings.length ? [s.slice(0, 80)] : [],
      findings,
    };
  }
  let [checkedCount, garbledCount] = [0, 0];
  const [samples, findings] = [[], []];
  for (let i = 0; i < texts.length; i++) {
    const item = texts[i];
    if (typeof item !== 'string' || !item) continue;
    checkedCount++;
    const itemF = scanSingleText(item, isUi);
    if (itemF.length) {
      garbledCount++;
      if (samples.length < 20) samples.push(item.slice(0, 80));
      for (const f of itemF) findings.push({ index: i, ...f });
    }
  }
  return { ok: !findings.length, checkedCount, garbledCount, samples, findings };
}

const PRECOND_RE =
  /^(?:(?:had|has)[A-Z_]\w*|found[A-Z0-9_]?\w*|target(?:Found|Present|Exists|Btn)|elementFound|is(?:Present|Visible)|btn|button|el|element|locator|selector|panel|dialog|modal|trigger|control)$/i;
const SL_NET_NEG_RE =
  /(?:(?:forbidden|prohibited|blocked|leaked|storm|unexpected|unauthorized|redundant|duplicate|extra|spurious|net|rest)Req\w*|(?:rest|backend|api|http)Poll\w*|pollCount\w*|rateLimit429\w*|req(?:uest)?Count\w*|requests\.length)/i;
const SL_NET_POS_RE =
  /(?:total(?:Observed|BackendReq\w*|NetworkReq\w*|Req\w*)|(?:observed|captured)(?:Req\w*|Event\w*)|matchedEvent\w*|networkEvent\w*|requestsObserved|backendRequestsTotal|httpRequestsObserved|wsMessagesObserved|telemetryCount|(?:allRequests|captured|observed|networkLogs)\.length)/i;
const ASYNC_CTX_RE =
  /\b(?:sleep|wait|delay|setTimeout|poll|sampl(?:e|ing)|mask|loading|debounce|overlay|spinner|toast|observe|frame|tick|raf|requestAnimationFrame|waitFor(?:Timeout|Selector))\b/i;
const VERIFY_FILE_RE = /^(?:verify-.*|.*(?:robot|e2e|qa-gate|acceptance).*)\.(?:mjs|js|cjs|ts)$/i;
const PREV_RE_KW = toSet('return case throw in of typeof void delete new else do yield await');
const CTRL_KW = toSet('if for while switch catch with else try finally do return function class constructor get set');
const GUI_CORE =
  'playwright|puppeteer|cypress|tauri-driver|winappdriver|pywinauto|uiautomation|cua-driver|BrowserWindow|Page\\.captureScreenshot|flutter\\s+drive';
const CDP_HOST = '(?:localhost|127\\.0\\.0\\.1):9222';
const GUI_SIG_RE = new RegExp(
  `\\b(?:${GUI_CORE}|selenium|webdriverio|WebView2|Runtime\\.evaluate|page\\.(?:goto|locator|screenshot)|windowTitle|screencap|connected[A-Za-z0-9_]*AndroidTest)\\b|${CDP_HOST}`,
  'i',
);
const GUI_DRV_RE = new RegExp(
  `\\b(?:${GUI_CORE}|page\\.(?:goto|click|locator)|browser\\.newPage|chromium\\.launch|adb\\b)\\b|${CDP_HOST}`,
  'i',
);
const SHOT_CALL_RE =
  /\b(?:(?:capture|take|save)Screenshot|captureWindow|grabScreen|copyFromScreen|screenshot|screencap)\s*\(/gi;
const SHOT_STR_RE = /['"`]Page\.captureScreenshot['"`]|\badb\b[^\n;]{0,120}\bscreencap\b|['"`]screencap['"`]/gi;
const CONTENT_CHK_RE =
  /\b(?:contentIntegrity|text(?:Audit|Integrity|Sample)|uiText(?:Audit|Samples|Checks)?|renderedText(?:Samples)?|visibleTexts?|capturedTexts|ocrTexts?|getVisibleTexts|garbled|mojibake|detectTextCorruption|corruptedText|ufffd|(?:assert|check|verify|checkUi|audit)Text|allInnerTexts|allTextContents|ariaSnapshot|dumpWindowHierarchy)\b|\\uFFFD|\uFFFD|锟斤拷/i;
const FAIL_COND_RE =
  /!\s*(?:ok|passed?|success|valid|healthy|allOk)\b|(?:ok|passed?|success|valid|healthy|allOk)\s*===?\s*false\b|===?\s*false\b|\b(?:err(?:or)?|fail(?:ed|ure)?|has(?:Error|Failure)|(?:issues|errors)\.length)\b/;
const EX_GRP =
  'allowHeadless(?:Ci)?|allow(?:Cold)?Mask|allowFailure|skipMaskCheck|ignoreFailure|bypassGate|gateBypass|(?:cold)?[Mm]askExempted|failureExempted|exempt[A-Z]\\w*';
const EX_ASSIGN_RE = new RegExp(`\\b(${EX_GRP})\\s*(?:=|:)\\s*true\\b`, 'g');
const EX_GUARD_RE = new RegExp(
  `\\b(?:if\\s*\\([^)\\n]{0,120}\\b(${EX_GRP})\\b[^)\\n]{0,120}\\)|!\\s*(${EX_GRP})\\s*&&)`,
  'g',
);

export function stripJsCommentsPreserveLines(source, stripStrings = false) {
  const src = String(source ?? '');
  const len = src.length;
  let [out, i, prevSig, prevWord] = ['', 0, '', ''];
  if (src.startsWith('#!')) while (i < len && src[i] !== '\n') ((out += ' '), i++);
  const tplStack = [];
  const scanTpl = () => {
    for (; i < len;) {
      const c = src[i];
      if (c === '\\' && i + 1 < len) {
        out += stripStrings ? (src[i + 1] === '\n' ? ' \n' : '  ') : c + src[i + 1];
        i += 2;
        continue;
      }
      if (c === '$' && src[i + 1] === '{') {
        out += '${';
        i += 2;
        tplStack.push(0);
        return;
      }
      out += c === '`' ? '`' : stripStrings ? (c === '\n' ? '\n' : ' ') : c;
      i++;
      if (c === '`') return;
    }
  };
  while (i < len) {
    const [ch, next] = [src[i], src[i + 1] || ''];
    if (ch === '/' && next === '/') {
      for (out += '  ', i += 2; i < len && src[i] !== '\n'; i++) out += ' ';
      continue;
    }
    if (ch === '/' && next === '*') {
      for (out += '  ', i += 2; i < len && !(src[i] === '*' && src[i + 1] === '/'); i++)
        out += src[i] === '\n' ? '\n' : ' ';
      if (i < len) ((out += '  '), (i += 2));
      continue;
    }
    if (ch === '`') {
      out += ch;
      i++;
      scanTpl();
      [prevSig, prevWord] = [ch, ''];
      continue;
    }
    if (ch === '{' && tplStack.length) {
      tplStack[tplStack.length - 1]++;
      out += ch;
      [prevSig, prevWord] = [ch, ''];
      i++;
      continue;
    }
    if (ch === '}' && tplStack.length) {
      if (tplStack[tplStack.length - 1] > 0) {
        tplStack[tplStack.length - 1]--;
        out += ch;
        [prevSig, prevWord] = [ch, ''];
        i++;
      } else {
        tplStack.pop();
        out += ch;
        i++;
        scanTpl();
        [prevSig, prevWord] = ['`', ''];
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      out += ch;
      for (i++; i < len;) {
        const c = src[i];
        if (c === '\\' && i + 1 < len) {
          out += stripStrings ? (src[i + 1] === '\n' ? ' \n' : '  ') : c + src[i + 1];
          i += 2;
          continue;
        }
        out += c === ch ? ch : stripStrings ? (c === '\n' ? '\n' : ' ') : c;
        i++;
        if (c === ch) break;
      }
      [prevSig, prevWord] = [ch, ''];
      continue;
    }
    if (ch === '/' && (!prevSig || '([{,;:!&|?+-*%^~<>=\n'.includes(prevSig) || PREV_RE_KW.has(prevWord))) {
      out += ch;
      let inCls = false;
      for (i++; i < len;) {
        const c = src[i];
        if (c === '\\' && i + 1 < len) {
          out += stripStrings ? '  ' : c + src[i + 1];
          i += 2;
          continue;
        }
        if (c === '[') inCls = true;
        else if (c === ']') inCls = false;
        else if (c === '/' && !inCls) {
          out += c;
          i++;
          while (i < len && /[a-z]/i.test(src[i])) out += src[i++];
          break;
        }
        out += c === '\n' ? '\n' : stripStrings ? ' ' : c;
        i++;
        if (c === '\n') break;
      }
      [prevSig, prevWord] = ['/', ''];
      continue;
    }
    if (/[A-Za-z_$]/.test(ch)) {
      let j = i + 1;
      while (j < len && /[A-Za-z0-9_$]/.test(src[j])) j++;
      prevWord = src.slice(i, j);
      out += prevWord;
      prevSig = prevWord[prevWord.length - 1];
      i = j;
      continue;
    }
    out += ch;
    if (!/\s/.test(ch) || ch === '\n') [prevSig, prevWord] = [ch, ''];
    i++;
  }
  return out;
}

const offsetToLine = (t, off) => {
  let line = 1;
  for (let i = 0; i < off && i < t.length; i++) if (t[i] === '\n') line++;
  return line;
};
const extractBalanced = (t, oi, o, c) => {
  if (t[oi] !== o) return null;
  for (let i = oi, d = 0; i < t.length; i++) {
    if (t[i] === o) d++;
    else if (t[i] === c && --d === 0) return { start: oi, end: i, body: t.slice(oi + 1, i) };
  }
  return null;
};
const firstCommaOff = (s) => {
  for (let i = 0, p = 0, b = 0, c = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '(') p++;
    else if (ch === ')') p--;
    else if (ch === '[') b++;
    else if (ch === ']') b--;
    else if (ch === '{') c++;
    else if (ch === '}') c--;
    else if (ch === ',' && !p && !b && !c) return i;
  }
  return -1;
};
const isPrecond = (expr) => {
  const leaf =
    String(expr || '')
      .trim()
      .split('.')
      .pop() || '';
  return Boolean(leaf && leaf !== 'entry' && !QA_NEGATIVE_EVENT_HAD_HAS_RE.test(leaf) && PRECOND_RE.test(leaf));
};
const hasPriorAssert = (pre, expr) => {
  const e = escapeRegExp(expr.trim());
  return [
    `\\bassert(?:\\.ok|\\.equal|\\.strictEqual)?\\s*\\(\\s*${e}\\b`,
    `\\bexpect\\s*\\(\\s*${e}\\s*\\)\\.(?:toBeTruthy|toBe\\s*\\(\\s*true\\s*\\)|toBeDefined)`,
    `\\bif\\s*\\(\\s*!\\s*${e}\\s*\\)\\s*(?:\\{[^}]{0,220}(?:throw|process\\.exit|fail|(?:errors|failures)\\.push|ok\\s*:\\s*false)|(?:throw|process\\.exit|fail))`,
  ].some((p) => new RegExp(p).test(pre));
};
const scanRe = (str, re, fn) => {
  re.lastIndex = 0;
  for (let m; (m = re.exec(str)) !== null;) fn(m);
};

function collectShotHelpers(noStr, keepStr) {
  const [helpers, seen, rawRe, strRe] = [
    [],
    new Set(),
    new RegExp(SHOT_CALL_RE.source, 'i'),
    new RegExp(SHOT_STR_RE.source, 'i'),
  ];
  for (const re of [
    /(?:^|[;\n{,])\s*(?:(?:export|static)\s+)?(?:async\s+)?(?:function\s+([A-Za-z_$]\w*)\s*\([^)]*\)|([A-Za-z_$]\w*)\s*\([^)\n]*\))\s*\{/gm,
    /(?:^|[;\n{,])\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$]\w*)\s*=\s*(?:async\s*)?(?:(?:\([^)]*\)|[A-Za-z_$]\w*)\s*=>|function(?:\s+[A-Za-z_$]\w*)?\s*\([^)]*\))\s*\{/gm,
  ]) {
    scanRe(noStr, re, (m) => {
      const [name, oi] = [m[1] || m[2], m.index + m[0].length - 1];
      if (!name || CTRL_KW.has(name) || seen.has(oi)) return;
      seen.add(oi);
      const blk = extractBalanced(noStr, oi, '{', '}');
      if (!blk) return;
      const [bNo, bKeep] = [noStr.slice(blk.start, blk.end + 1), keepStr.slice(blk.start, blk.end + 1)];
      if (!rawRe.test(bNo) && !strRe.test(bKeep)) return;
      const loop = /\b(?:for|while)\s*\(/.test(bNo);
      const named = /(?:shot|screen|snap|capture)/i.test(name) && bNo.length <= 1200 && (!loop || bNo.length <= 600);
      const short =
        bNo.length <= 600 &&
        !loop &&
        bNo.split('\n').filter((l) => l.trim()).length <= 15 &&
        !/\b(?:page\.goto|browser\.newPage|chromium\.launch)\b/i.test(bKeep);
      if (named || short) helpers.push({ name, declStart: m.index, bodyEnd: blk.end });
    });
  }
  return helpers;
}

function matchFailIf(pre) {
  let last = null;
  scanRe(pre, /\bif\s*\(/g, (m) => (last = m));
  const par = last && extractBalanced(pre, last.index + last[0].length - 1, '(', ')');
  if (!par) return false;
  const after = pre.slice(par.end + 1);
  return !/^\s*\{/.test(after) && !after.includes(';') && FAIL_COND_RE.test(par.body);
}

function inFailOnlyBranch(noStr, off) {
  const pre = noStr.slice(Math.max(0, off - 800), off);
  const ls = pre.lastIndexOf('\n');
  const cur = pre.slice(ls + 1);
  if (/\?\s*null\s*:\s*[^;\n]*$/.test(cur)) return true;
  const stmt = cur.slice(cur.lastIndexOf(';') + 1);
  if (matchFailIf(stmt)) return true;
  if (ls > 0 && !cur.includes(';') && !/\bif\s*\(/.test(stmt)) {
    for (const pl of pre.slice(0, ls).split('\n').reverse()) {
      const t = pl.trim();
      if (!t) continue;
      if (t.endsWith(')') && matchFailIf(t)) return true;
      break;
    }
  }
  for (let i = pre.length - 1, d = 0; i >= 0; i--) {
    if (pre[i] === '}') d++;
    else if (pre[i] === '{') {
      if (d > 0) d--;
      else {
        const hdr = pre.slice(Math.max(0, i - 160), i).trim();
        if (/\bcatch\s*(?:\([^)]*\))?\s*$/.test(hdr) || (hdr.endsWith(')') && matchFailIf(hdr))) return true;
        if (!/\btry\s*$/.test(hdr)) return false;
      }
    }
  }
  return false;
}

const lstatSafe = (p) => {
  try {
    return existsSync(p) ? lstatSync(p) : null;
  } catch {
    return null;
  }
};

function discoverScripts(projectDir) {
  const [root, found, seen] = [resolve(projectDir), [], new Set()];
  const add = (abs) => {
    const lst = lstatSafe(abs);
    if (!lst || lst.isSymbolicLink() || !lst.isFile()) return;
    const k = normalizePathKey(abs);
    if (!seen.has(k)) (seen.add(k), found.push(abs));
  };
  const walk = (dir, d, fn) => {
    if (d > 3 || !existsSync(dir)) return;
    try {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        if (e.name === 'node_modules' || e.name === '.audit' || e.name === '.git') continue;
        const full = join(dir, e.name);
        const lst = lstatSafe(full);
        if (!lst || lst.isSymbolicLink()) continue;
        if (lst.isDirectory()) walk(full, d + 1, fn);
        else if (lst.isFile() && fn(e.name)) add(full);
      }
    } catch {}
  };
  const sb = join(root, '.agents', 'skills');
  if (existsSync(sb)) {
    try {
      for (const d of readdirSync(sb, { withFileTypes: true })) {
        if (!d.isDirectory() || !d.name.startsWith('verify-')) continue;
        const sd = join(sb, d.name);
        walk(sd, 0, (n) => /\.(?:mjs|js|cjs|ts)$/i.test(n));
        const md = join(sd, 'SKILL.md');
        if (!existsSync(md)) continue;
        for (const m of readFileSync(md, 'utf8').matchAll(/`([^`]+)`/g))
          for (const r of m[1].matchAll(/(?:^|[\s"'=])((?:\.\.?\/)?[A-Za-z0-9_./-]+\.(?:mjs|js|cjs|ts))\b/g)) {
            const c = r[1].replace(/^\.\//, '');
            add(existsSync(resolve(root, c)) ? resolve(root, c) : resolve(sd, c));
          }
      }
    } catch {}
  }
  for (const sub of ['scripts', 'tests']) walk(join(root, sub), 0, (n) => VERIFY_FILE_RE.test(n));
  return found.sort();
}

function lintScriptContent(source, code, maxIter, { activeProfiles = null } = {}) {
  const violations = [];
  const [noStr, keepStr] = [stripJsCommentsPreserveLines(code, true), stripJsCommentsPreserveLines(code, false)];
  const lines = noStr.split('\n');
  const ln = (i, s = noStr) => offsetToLine(s, i);
  const blkOf = (m, o = '{', c = '}') => extractBalanced(noStr, m.index + m[0].length - 1, o, c);
  const ctxOf = (line, a, b) => lines.slice(Math.max(0, line - a), Math.min(lines.length, line + b)).join('\n');
  const addLine = (codeId, subcode, line, evidence) =>
    violations.push({
      code: codeId,
      subcode,
      source,
      location: `line:${line}`,
      message: subcode,
      fixHint: codeId,
      evidence,
    });
  const addAt = (codeId, subcode, off, evidence = {}, txt = noStr) => {
    const line = ln(off, txt);
    addLine(codeId, subcode, line, { ...evidence, line });
  };
  scanRe(noStr, /\bif\s*\(\s*([A-Za-z_$][\w$.]*)\s*&&\s*!\s*([A-Za-z_$][\w$.]*)\s*\)/g, (m) => {
    if (isPrecond(m[1]) && !hasPriorAssert(noStr.slice(0, m.index), m[1]))
      addAt('CONDITIONAL_SKIP_FAKE_GREEN', 'CONJUNCTIVE_PRECONDITION_GUARD', m.index, {
        preconditionVar: m[1],
        checkedVar: m[2],
      });
  });
  scanRe(noStr, /\bif\s*\(\s*([A-Za-z_$][\w$.]*)\s*\)\s*\{/g, (m) => {
    if (!isPrecond(m[1])) return;
    const blk = blkOf(m);
    if (!blk || /^else\b/.test(noStr.slice(blk.end + 1).trimStart())) return;
    if (
      !/\b(?:assert(?:\.\w+)?|expect|fail|(?:errors|failures|violations)\.push|(?:passed|ok|status)\s*=|verify|check)\b/.test(
        blk.body,
      )
    )
      return;
    if (!hasPriorAssert(noStr.slice(0, m.index), m[1]))
      addAt('CONDITIONAL_SKIP_FAKE_GREEN', 'UNGUARDED_IF_WITHOUT_ELSE_ASSERT', m.index, { preconditionVar: m[1] });
  });
  scanRe(noStr, /\bif\s*\(\s*([A-Za-z_$]\w*)\s*(>=|>|===|==)\s*(\d+)\s*\)\s*(?:(\{)|(break\b))/g, (m) => {
    const rawN = +m[3];
    if ((m[2] === '>' ? rawN + 1 : rawN) > maxIter) return;
    if (m[4] === '{') {
      const blk = blkOf(m);
      if (!blk || !/\bbreak\b/.test(blk.body)) return;
    }
    const line = ln(m.index);
    const ctx = ctxOf(line, 26, 25);
    if (/\b(?:for|while)\s*\(/.test(ctx) && ASYNC_CTX_RE.test(ctx))
      addLine('EARLY_BREAK_SAMPLING', 'TINY_ITERATION_HARD_BREAK', line, {
        iterVar: m[1],
        operator: m[2],
        threshold: rawN,
        maxEarlyBreakIter: maxIter,
        line,
      });
  });
  scanRe(
    noStr,
    /\bfor\s*\(\s*(?:let|var)\s+([A-Za-z_$]\w*)\s*=\s*0\s*;\s*\1\s*(<|<=)\s*(\d+)\s*;\s*(?:\1\+\+|\+\+\1|\1\s*\+=\s*1)\s*\)\s*\{/g,
    (m) => {
      const iters = m[2] === '<=' ? +m[3] + 1 : +m[3];
      if (iters < 1 || iters > maxIter) return;
      const blk = blkOf(m);
      const sm =
        blk &&
        (/\b(?:sleep|wait|delay|waitForTimeout)\s*\(\s*(\d+)\s*\)/.exec(blk.body) ||
          /\bsetTimeout\s*\([^,]+,\s*(\d+)\s*\)/.exec(blk.body));
      const sleepMs = sm ? +sm[1] : 0;
      if (!(sleepMs > 0 && sleepMs <= 250)) return;
      const line = ln(m.index);
      const ctx = ctxOf(line, 12, 20);
      if (
        !/\b(?:Date\.now|performance\.now|deadline)\b/.test(ctx) &&
        (ASYNC_CTX_RE.test(ctx) || iters * sleepMs <= 250)
      )
        addLine('EARLY_BREAK_SAMPLING', 'SHORT_FIXED_POLL_LOOP', line, {
          iterations: iters,
          sleepMs,
          totalWindowMs: iters * sleepMs,
          line,
        });
    },
  );
  const negNet = [];
  for (const re of [
    /\bassert(?:\.(?:equal|strictEqual)\s*\(\s*([^,\n)]+?)\s*,\s*0|(?:\.ok)?\s*\(\s*([^,\n)]+?)\s*(?:<=|<|===|==)\s*\d+)\s*[,)]/g,
    /\bexpect\s*\(\s*([^)\n]+?)\s*\)\.(?:(?:toBe|toEqual)\s*\(\s*0\s*\)|(?:toBeLessThanOrEqual|toBeLessThan)\s*\(\s*\d+\s*\))/g,
    /\bif\s*\(\s*([A-Za-z0-9_$.]+)\s*(?:>|>=|!==|!=)\s*\d+\s*\)\s*(?:\{[^}]{0,220}(?:throw|fail|push|process\.exit)|(?:throw|fail|process\.exit))/g,
  ])
    scanRe(noStr, re, (m) => {
      const expr = (m[1] || m[2] || '').trim();
      if (SL_NET_NEG_RE.test(expr)) negNet.push({ expr, line: ln(m.index) });
    });
  if (negNet.length) {
    const p = SL_NET_POS_RE.source;
    const hasPos = [
      `\\bassert(?:\\.ok)?\\s*\\([^;\\n]*(?:${p}[^;\\n]*(?:>\\s*0|>=\\s*1|!==?\\s*0)|(?:0\\s*<|1\\s*<=)[^;\\n]*${p})`,
      `\\bexpect\\s*\\([^)\\n]*${p}[^)\\n]*\\)\\.(?:toBeGreaterThan(?:OrEqual)?\\s*\\(\\s*[01]\\s*\\)|not\\.toBe\\s*\\(\\s*0\\s*\\))`,
      `\\bif\\s*\\([^)\\n]*${p}[^)\\n]*(?:<=\\s*0|===?\\s*0|<\\s*1)\\s*\\)[^;\\n]*(?:\\{[^}]{0,220}(?:throw|fail|push|process\\.exit|ok\\s*:\\s*false)|(?:throw|fail|process\\.exit))`,
    ].some((pat) => new RegExp(pat).test(noStr));
    if (!hasPos)
      addLine('BLIND_NEGATIVE_NETWORK_ASSERTION', 'MISSING_POSITIVE_OBSERVED_ASSERT', negNet[0].line, {
        negativeAssertions: negNet.slice(0, 5),
        line: negNet[0].line,
      });
  }
  const seenEx = new Set();
  scanRe(noStr, EX_ASSIGN_RE, (m) => {
    const line = ln(m.index);
    seenEx.add(line);
    addLine('FAKE_GREEN_EXEMPTION_BACKDOOR', 'EXEMPTION_DEFAULT_TRUE', line, { flagName: m[1], line });
  });
  scanRe(noStr, EX_GUARD_RE, (m) => {
    const line = ln(m.index);
    if (
      !seenEx.has(line) &&
      /\b(?:assert|expect|throw|fail|errors?|failures|violations|skip|continue|return|pass|ok|mask|headless)\b/i.test(
        ctxOf(line, 2, 8),
      )
    ) {
      seenEx.add(line);
      addLine('FAKE_GREEN_EXEMPTION_BACKDOOR', 'EXEMPTION_BRANCH_BYPASS', line, { flagName: m[1] || m[2], line });
    }
  });
  scanRe(
    noStr,
    /\b(?:assert(?:\.ok)?\s*\(\s*true\s*[,)]|expect\s*\(\s*(true|false)\s*\)\.(?:toBe|toEqual)\s*\(\s*\1\s*\))/g,
    (m) => addAt('TAUTOLOGICAL_OR_DEAD_ASSERTION', 'CONSTANT_TRUTH_ASSERTION', m.index, { snippet: m[0].slice(0, 60) }),
  );
  scanRe(noStr, /\bif\s*\(\s*(?:false|0)\s*\)\s*\{/g, (m) => {
    const blk = blkOf(m);
    if (blk && /\b(?:assert(?:\.\w+)?|expect|throw|fail|process\.exit)\b/.test(blk.body))
      addAt('TAUTOLOGICAL_OR_DEAD_ASSERTION', 'DEAD_BRANCH_ASSERTION', m.index);
  });
  scanRe(
    noStr,
    /\b(?:assert(?:\.ok)?\s*\(\s*([A-Za-z_$][\w$.]*)\s*(?:===|==|<=|>=)\s*\1(?![\w$.])|assert\.(?:equal|strictEqual|deepEqual|deepStrictEqual)\s*\(\s*([A-Za-z_$][\w$.]*)\s*,\s*\2\s*[,)]|expect\s*\(\s*([A-Za-z_$][\w$.]*)\s*\)\.(?:toBe|toEqual|toStrictEqual|toBeLessThanOrEqual|toBeGreaterThanOrEqual)\s*\(\s*\3\s*\))/g,
    (m) =>
      addAt('TAUTOLOGICAL_OR_DEAD_ASSERTION', 'SELF_COMPARISON_ASSERTION', m.index, { ident: m[1] || m[2] || m[3] }),
  );
  if (activeProfiles?.enabled)
    activeProfiles.scanVerifyScript({ codeNoStr: noStr, source, offsetToLineNumber: offsetToLine, violations });
  const guiSigs = [
    ...new Set([...keepStr.matchAll(new RegExp(GUI_SIG_RE.source, 'gi'))].map((m) => m[0].toLowerCase())),
  ];
  if (guiSigs.length) {
    for (const [re, sub] of [
      [/\bheadless\s*:\s*(?:true|['"]new['"])/g, 'HEADLESS_OPTION_ENABLED'],
      [/--headless\b|-WindowStyle\s+Hidden\b/gi, 'HEADLESS_CLI_FLAG'],
    ])
      scanRe(keepStr, re, (m) =>
        addAt('GUI_BLIND_HEADLESS_OR_HIDDEN_LAUNCH', sub, m.index, { snippet: m[0].slice(0, 80) }, keepStr),
      );
    scanRe(noStr, /\bnew\s+BrowserWindow\s*\(\s*\{/g, (m) => {
      const blk = blkOf(m);
      if (blk && /\bshow\s*:\s*false\b/.test(blk.body))
        addAt('GUI_BLIND_HEADLESS_OR_HIDDEN_LAUNCH', 'BROWSER_WINDOW_SHOW_FALSE', m.index, {
          snippet: keepStr.slice(m.index, Math.min(blk.end + 1, m.index + 80)),
        });
    });
    scanRe(noStr, /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(/g, (m) => {
      const cb = blkOf(m, '(', ')');
      if (!cb || !/\bwindowsHide\s*:\s*true\b/.test(cb.body)) return;
      const keepArgs = keepStr.slice(cb.start + 1, cb.end);
      const co = firstCommaOff(cb.body);
      const exe = (co >= 0 ? keepArgs.slice(0, co) : keepArgs).trim();
      if (
        /\b(?:appExe|desktopExe|guiExe|binaryPath|exePath|appBinary|appPath|clientExe)\b/i.test(exe) ||
        (/\.exe['"`]\s*$/i.test(exe) &&
          !/\b(?:node|cmd|powershell|pwsh|git|cargo|python3?|npm|npx|adb)\.exe/i.test(exe))
      )
        addAt('GUI_BLIND_HEADLESS_OR_HIDDEN_LAUNCH', 'GUI_SPAWN_WINDOWS_HIDE_TRUE', m.index, {
          exeExpr: exe.slice(0, 80),
        });
    });
    const [effLines, isDrv, helpers, shots, seenOff] = [
      lines.filter((l) => l.trim()).length,
      GUI_DRV_RE.test(keepStr),
      collectShotHelpers(noStr, keepStr),
      [],
      new Set(),
    ];
    const inDef = (o) => helpers.some((h) => o >= h.declStart && o <= h.bodyEnd);
    const rec = (o, snippet) =>
      !seenOff.has(o) && (seenOff.add(o), shots.push({ line: ln(o), snippet, failOnly: inFailOnlyBranch(noStr, o) }));
    for (const [s, re] of [
      [noStr, new RegExp(SHOT_CALL_RE.source, 'gi')],
      [keepStr, new RegExp(SHOT_STR_RE.source, 'gi')],
    ])
      scanRe(s, re, (m) => !inDef(m.index) && rec(m.index, m[0]));
    for (const hn of [...new Set(helpers.map((h) => h.name))]) {
      scanRe(noStr, new RegExp(`(?:\\.|^|[^\\w$])(${escapeRegExp(hn)})\\s*\\(`, 'gm'), (m) => {
        const no = m.index + m[0].indexOf(m[1]);
        if (inDef(no) || /\bfunction\s+$/.test(noStr.slice(Math.max(0, no - 24), no))) return;
        const par = blkOf(m, '(', ')');
        if (
          !par ||
          !noStr
            .slice(par.end + 1, par.end + 16)
            .trimStart()
            .startsWith('{')
        )
          rec(no, `${hn}(`);
      });
    }
    const baseEv = { effectiveCodeLines: effLines, guiSignals: guiSigs.slice(0, 6) };
    if (shots.length && shots.every((c) => c.failOnly))
      addLine('FAIL_ONLY_SCREENSHOT_BLIND_PASS', 'SCREENSHOT_ONLY_ON_FAILURE_BRANCH', shots[0].line, {
        screenshotCalls: shots.map(({ line, snippet }) => ({ line, snippet })),
      });
    else if (!shots.length && effLines >= 40 && isDrv)
      addLine('FAIL_ONLY_SCREENSHOT_BLIND_PASS', 'ZERO_SCREENSHOT_CALLS_IN_GUI_SCRIPT', 1, baseEv);
    if (effLines >= 40 && isDrv && !CONTENT_CHK_RE.test(keepStr))
      addLine('GUI_SCRIPT_MISSING_CONTENT_INTEGRITY_CHECK', 'NO_VISIBLE_TEXT_OR_MOJIBAKE_AUDIT', 1, baseEv);
  }
  return violations;
}

export function scanVerifyScriptsForFakeGreen(projectDirOrOpts = {}, options = {}) {
  const opts =
    typeof projectDirOrOpts === 'string'
      ? { projectDir: projectDirOrOpts, ...options }
      : isPlainObject(projectDirOrOpts)
        ? projectDirOrOpts
        : {};
  const [projectDir, maxIter, targets, seen] = [
    typeof opts.projectDir === 'string' ? opts.projectDir : '',
    Number.isInteger(opts.maxEarlyBreakIter) ? opts.maxEarlyBreakIter : 5,
    [],
    new Set(),
  ];
  const pushFile = (p) => {
    const t = String(p || '').trim();
    if (!t) return;
    let abs = isAbsolute(t) ? resolve(t) : projectDir ? resolve(projectDir, t) : resolve(t);
    if (!existsSync(abs) && projectDir && !isAbsolute(t)) abs = resolve(t);
    const k = normalizePathKey(abs);
    if (!seen.has(k) && existsSync(abs)) {
      seen.add(k);
      targets.push({
        source: projectDir ? relative(resolve(projectDir), abs).replace(/\\/g, '/') : abs,
        code: readFileSync(abs, 'utf8'),
      });
    }
  };
  if (projectDir) discoverScripts(projectDir).forEach(pushFile);
  (Array.isArray(opts.scriptPaths) ? opts.scriptPaths : []).forEach(pushFile);
  (Array.isArray(opts.inlineSources) ? opts.inlineSources : []).forEach((it, i) => {
    if (typeof it === 'string') targets.push({ source: `inline-script-${i}`, code: it });
    else if (isPlainObject(it) && typeof it.code === 'string')
      targets.push({ source: it.source || `inline-script-${i}`, code: it.code });
  });
  const activeProfiles = resolveActiveProfiles({ projectDir, options: opts });
  const [violations, scannedScripts] = [[], []];
  for (const t of targets)
    (scannedScripts.push(t.source),
      violations.push(...lintScriptContent(t.source, t.code, maxIter, { activeProfiles })));
  const summaryByCode = {};
  for (const v of violations) summaryByCode[v.code] = (summaryByCode[v.code] || 0) + 1;
  return {
    ok: !violations.length,
    code: violations.length ? 'VERIFY_SCRIPT_FAKE_GREEN_RISK' : 'OK',
    scannedCount: targets.length,
    scannedScripts,
    violationCount: violations.length,
    violations,
    summaryByCode,
  };
}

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
const CODE_MARKERS =
  '.git,package.json,Cargo.toml,pyproject.toml,go.mod,pubspec.yaml,.agents/studio-project.json'.split(',');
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
const MODE_ROOT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
let aapt2Cache;

const realpathAnc = (p) => {
  let [cur, tail] = [resolve(p), []];
  while (!existsSync(cur)) {
    const par = dirname(cur);
    if (par === cur) break;
    tail.unshift(basename(cur));
    cur = par;
  }
  return tail.length ? join(realpathSafe(cur), ...tail) : realpathSafe(cur);
};

const isInsideDir = (p, base) => {
  if (!p || !base) return false;
  const [pk, bk] = [normalizePathKey(realpathAnc(p)), normalizePathKey(realpathAnc(base))];
  const sep = process.platform === 'win32' ? '\\' : '/';
  return pk === bk || pk.startsWith(`${bk}${sep}`);
};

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

export const VISIBLE_TEXT_TREE_WALKER_EXPR = `(() => {
  const s = new Set('SCRIPT STYLE NOSCRIPT TEMPLATE SVG'.split(' ')), t = [], m = new Set();
  const b = document.body || document.documentElement;
  if (b) {
    for (let w = document.createTreeWalker(b, 4), n; (n = w.nextNode()) && t.length < 120; ) {
      const v = (n.nodeValue || '').replace(/\\s+/g, ' ').trim(), e = n.parentElement;
      if (!v || v.length > 240 || !e || s.has(e.tagName) || m.has(v)) continue;
      const c = getComputedStyle(e), r = e.getBoundingClientRect();
      if (c.display === 'none' || c.visibility === 'hidden' || +c.opacity === 0 || r.width <= 0 || r.height <= 0) continue;
      m.add(v); t.push(v);
    }
  }
  return { title: document.title || '', url: location.href || '', viewportWidth: innerWidth || 0, viewportHeight: innerHeight || 0, texts: t };
})()`;

const XML_ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
const decodeXml = (s) =>
  String(s || '').replace(
    /&(?:(amp|lt|gt|quot|apos)|#(\d+)|#x([0-9a-f]+));/gi,
    (_, n, d, h) => XML_ENT[n?.toLowerCase()] || String.fromCodePoint(d ? +d : parseInt(h, 16)),
  );
const guiToList = (v) =>
  (Array.isArray(v) ? v : [v]).map((s) => (typeof s === 'string' ? s.trim() : '')).filter(Boolean);
const numOr = (v, d) => (Number.isFinite(v) ? v : d);
const writeOut = (p, d) => {
  const abs = resolve(p);
  ensureDir(dirname(abs));
  writeFileSync(abs, d);
  return abs;
};

export function verifyGuiSnapshotSync({
  projectDir = '',
  screenshots = [],
  renderedTexts = [],
  minWidth = 200,
  minHeight = 200,
} = {}) {
  const root = projectDir ? resolve(projectDir) : process.cwd();
  const shots = guiToList(screenshots);
  const texts = guiToList(renderedTexts);
  const anomalies = [];
  const images = [];
  if (!shots.length) anomalies.push({ code: 'NO_PASSING_SCREENSHOT_FOUND', message: 'NO_PASSING_SCREENSHOT_FOUND' });
  for (const p of shots) {
    const img = inspectImageFileSync(p, { baseDir: root, allowedRoots: [root], minWidth, minHeight });
    if (img.ok) {
      const { absPath, sha256, format, width, height, bytes, pixelStats } = img;
      images.push({
        path: absPath,
        absPath,
        relPath: normRelPosix(img.relPath || relative(root, absPath)),
        sha256,
        format,
        width,
        height,
        bytes,
        pixelStats,
      });
    } else
      anomalies.push({ code: img.code || 'SCREENSHOT_INVALID', path: p, message: img.reason || 'SCREENSHOT_INVALID' });
  }
  const findings = [];
  if (!texts.length)
    anomalies.push({ code: 'GUI_CONTENT_INTEGRITY_UNAUDITED', message: 'GUI_CONTENT_INTEGRITY_UNAUDITED' });
  texts.forEach((txt, i) => {
    const cor = detectTextCorruption(txt, { isUiTextField: true });
    if (!cor.ok) {
      for (const f of cor.findings) {
        findings.push({ index: i, ...f });
        anomalies.push({
          code: 'RENDERED_TEXT_GARBLED_OR_CORRUPTED',
          subcode: f.code,
          snippet: f.snippet,
          ...(f.recoveredPreview ? { recoveredPreview: f.recoveredPreview } : {}),
          message: `#${i}:${f.snippet}`,
        });
      }
    }
  });
  const vOk = images.length > 0 && images.length === shots.length;
  const cOk = texts.length > 0 && !findings.length;
  return {
    ok: vOk && cOk && !anomalies.length,
    visualEvidence: { required: true, ok: vOk, passingCount: images.length, images },
    contentIntegrity: {
      required: true,
      ok: cOk,
      checkedCount: texts.length,
      garbledCount: findings.length,
      samples: texts.slice(0, 60),
      findings,
    },
    anomalies,
  };
}

function wsFrame(str, op = 1) {
  const p = Buffer.from(str, 'utf8');
  const n = p.length;
  const e = n < 126 ? 0 : n < 65536 ? 2 : 8;
  const b = Buffer.alloc(6 + e + n);
  b[0] = 0x80 | op;
  b[1] = 0x80 | (e === 0 ? n : e === 2 ? 126 : 127);
  if (e === 2) b.writeUInt16BE(n, 2);
  else if (e === 8) b.writeBigUInt64BE(BigInt(n), 2);
  const m = randomBytes(4);
  m.copy(b, 2 + e);
  for (let i = 0; i < n; i++) b[6 + e + i] = p[i] ^ m[i & 3];
  return b;
}

function connectWs(wsUrl, timeoutMs = 15000) {
  return new Promise((resConn, rejConn) => {
    const u = new URL(wsUrl);
    const key = randomBytes(16).toString('base64');
    const accept = createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
    const pend = new Map();
    let done = false;
    let seq = 1;
    let sock = null;
    let recv = Buffer.alloc(0);
    let fOp = 0;
    let fChunks = [];
    const fail = (err) => {
      pend.forEach((p) => p.rej(err));
      pend.clear();
      if (!done) ((done = true), clearTimeout(timer), rejConn(err));
    };
    const wss = u.protocol === 'wss:';
    const req = (wss ? httpsReq : httpReq)({
      hostname: u.hostname,
      port: Number(u.port || (wss ? 443 : 80)),
      path: `${u.pathname || '/'}${u.search || ''}`,
      headers: { Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Key': key, 'Sec-WebSocket-Version': '13' },
    });
    const timer = setTimeout(
      () => (req.destroy(), sock?.destroy(), fail(new Error(`CDP_WS_CONNECT_TIMEOUT:${wsUrl}`))),
      timeoutMs,
    );
    req
      .on('error', fail)
      .on('response', (r) => (r.resume(), fail(new Error(`CDP_WS_HANDSHAKE_FAILED:HTTP_${r.statusCode}`))))
      .on('upgrade', (r, s, head) => {
        sock = s;
        if (r.headers['sec-websocket-accept'] !== accept)
          return (s.destroy(), fail(new Error('CDP_WS_HANDSHAKE_FAILED')));
        done = true;
        clearTimeout(timer);
        const onFrame = (op, d) => {
          if (op === 8) return s.end();
          if (op === 9) return s.write(wsFrame(d.toString('utf8'), 10));
          if (op !== 1) return;
          try {
            const msg = JSON.parse(d.toString('utf8'));
            const p = typeof msg?.id === 'number' && pend.get(msg.id);
            if (!p) return;
            pend.delete(msg.id);
            if (msg.error) p.rej(new Error(`CDP_ERROR:${msg.error.message || JSON.stringify(msg.error)}`));
            else p.res(msg.result || {});
          } catch {}
        };
        const drain = (chunk) => {
          if (chunk?.length) recv = recv.length ? Buffer.concat([recv, chunk]) : chunk;
          while (recv.length >= 2) {
            const op = recv[0] & 15;
            const msk = recv[1] & 128;
            let len = recv[1] & 127;
            const off = len < 126 ? 2 : len === 126 ? 4 : 10;
            if (recv.length < off) return;
            if (len === 126) len = recv.readUInt16BE(2);
            else if (len === 127) len = Number(recv.readBigUInt64BE(2));
            const hLen = off + (msk ? 4 : 0);
            if (recv.length < hLen + len) return;
            const d = Buffer.from(recv.subarray(hLen, hLen + len));
            if (msk) for (let i = 0; i < len; i++) d[i] ^= recv[off + (i & 3)];
            const fin = recv[0] & 128;
            recv = recv.subarray(hLen + len);
            if (op >= 8) onFrame(op, d);
            else {
              if (op) ((fOp = op), (fChunks = [d]));
              else fChunks.push(d);
              if (fin) {
                onFrame(fOp, fChunks.length === 1 ? fChunks[0] : Buffer.concat(fChunks));
                fOp = 0;
                fChunks = [];
              }
            }
          }
        };
        s.on('data', drain)
          .on('error', fail)
          .on('close', () => pend.size && fail(new Error('CDP_WS_CLOSED_UNEXPECTEDLY')));
        if (head?.length) drain(head);
        resConn({
          send: (method, params = {}) =>
            new Promise((res, rej) => {
              const id = seq++;
              const ct = setTimeout(() => pend.delete(id) && rej(new Error(`CDP_CALL_TIMEOUT:${method}`)), timeoutMs);
              pend.set(id, { res: (v) => (clearTimeout(ct), res(v)), rej: (e) => (clearTimeout(ct), rej(e)) });
              s.write(wsFrame(JSON.stringify({ id, method, params })));
            }),
          close: () => {
            try {
              s.write(wsFrame('', 8));
            } catch {}
            s.end();
          },
        });
      })
      .end();
  });
}

export async function captureCdpSnapshot({
  cdpUrl = 'http://127.0.0.1:9222',
  outPngPath,
  waitMs = 200,
  timeoutMs = 15000,
} = {}) {
  if (!outPngPath) throw new Error('CDP_MISSING_OUT_PNG_PATH');
  const base = String(cdpUrl || 'http://127.0.0.1:9222').replace(/\/+$/, '');
  const resp = await fetch(`${base}/json`, { signal: AbortSignal.timeout(timeoutMs) });
  if (!resp.ok) throw new Error(`CDP_LIST_FAILED:HTTP_${resp.status}`);
  const arr = (await resp.json()) || [];
  const tgt =
    (Array.isArray(arr) ? arr : []).find(
      (t) => t?.type === 'page' && t.webSocketDebuggerUrl && !String(t.url || '').startsWith('devtools://'),
    ) || arr.find?.((t) => t?.webSocketDebuggerUrl);
  if (!tgt?.webSocketDebuggerUrl) throw new Error(`CDP_NO_PAGE_TARGET:${base}`);

  const c = await connectWs(tgt.webSocketDebuggerUrl, timeoutMs);
  try {
    await c.send('Page.enable');
    await c.send('Runtime.enable');
    if (waitMs > 0) await new Promise((r) => setTimeout(r, waitMs));
    const shot = await c.send('Page.captureScreenshot', { format: 'png' });
    if (!shot?.data) throw new Error('CDP_EMPTY_SCREENSHOT');
    const out = writeOut(outPngPath, Buffer.from(shot.data, 'base64'));
    const v =
      (await c.send('Runtime.evaluate', { expression: VISIBLE_TEXT_TREE_WALKER_EXPR, returnByValue: true }))?.result
        ?.value || {};
    return {
      ok: true,
      outPngPath: out,
      renderedTexts: guiToList(v.texts),
      pageTitle: String(v.title || tgt.title || ''),
      pageUrl: String(v.url || tgt.url || ''),
      viewportWidth: Number(v.viewportWidth || 0),
      viewportHeight: Number(v.viewportHeight || 0),
    };
  } finally {
    c.close();
  }
}

export function captureAdbSnapshot({ adbSerial = '', outPngPath, dumpUiText = true, timeoutMs = 20000 } = {}) {
  if (!outPngPath) throw new Error('ADB_MISSING_OUT_PNG_PATH');
  const adb = (args, ex = {}) =>
    spawnSync('adb', args, { encoding: 'utf8', timeout: timeoutMs, windowsHide: true, ...ex });
  let serial = String(adbSerial || '').trim();
  if (!serial) {
    const r = adb(['devices'], { timeout: 8000 });
    if (r.status !== 0) throw new Error(`ADB_DEVICES_FAILED:${r.stderr || r.error?.message || ''}`);
    serial = String(r.stdout || '').match(/^\s*(\S+)\s+device$/m)?.[1] || '';
  }
  if (!serial) throw new Error('ADB_NO_CONNECTED_DEVICE');

  const s = ['-s', serial];
  const cap = adb([...s, 'exec-out', 'screencap', '-p'], { encoding: 'buffer', maxBuffer: 32 * 1024 * 1024 });
  if (cap.status !== 0 || !cap.stdout || cap.stdout.length < 24)
    throw new Error(`ADB_SCREENCAP_FAILED:${String(cap.stderr || cap.error?.message || '')}`);
  const out = writeOut(outPngPath, cap.stdout);
  const texts = [];
  if (dumpUiText) {
    const xp = '/sdcard/_studio_gui_probe_ui.xml';
    adb([...s, 'shell', 'uiautomator', 'dump', xp]);
    const cat = adb([...s, 'shell', 'cat', xp], { maxBuffer: 8 * 1024 * 1024 });
    adb([...s, 'shell', 'rm', '-f', xp], { timeout: 5000 });
    const seen = new Set();
    for (const m of String(cat.stdout || '').matchAll(/\b(?:text|content-desc)="([^"]+)"/g)) {
      const txt = decodeXml(m[1]).replace(/\s+/g, ' ').trim();
      if (txt && !seen.has(txt) && (seen.add(txt), texts.push(txt)) >= 120) break;
    }
  }
  return { ok: true, deviceId: serial, adbSerial: serial, outPngPath: out, renderedTexts: texts };
}

export async function captureAndVerifyGuiEvidence(opts = {}) {
  const root = resolve(opts.projectDir || process.cwd());
  const absOf = (p) => resFrom(root, p);
  const platform =
    String(opts.platform || 'desktop')
      .trim()
      .toLowerCase() || 'desktop';
  const t = opts.target && typeof opts.target === 'object' ? opts.target : { mode: 'file' };
  const mode = String(t.mode || 'file')
    .trim()
    .toLowerCase();
  const minWidth = numOr(opts.minWidth, 200);
  const minHeight = numOr(opts.minHeight, 200);
  const evDir = join(root, '.audit', 'evidence');
  const reportOutPath = opts.reportOutPath ? absOf(opts.reportOutPath) : join(evDir, `qa-${platform}-gui.json`);
  const shotOut = opts.screenshotOutPath ? absOf(opts.screenshotOutPath) : join(evDir, `${platform}-pass.png`);
  const startedAt = Date.now();
  let screenshots = [];
  let renderedTexts = [];
  let extra = {};
  let adbSerial = '';
  let pageTitle = '';

  if (mode === 'file') {
    screenshots = guiToList(t.screenshots ?? t.screenshot).map(absOf);
    renderedTexts = guiToList(t.renderedTexts ?? t.renderedText);
    if (t.textFile && existsSync(absOf(t.textFile)))
      renderedTexts.push(
        ...readFileSync(absOf(t.textFile), 'utf8')
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean),
      );
    adbSerial = String(t.adbSerial || t.deviceId || '').trim();
    pageTitle = String(t.windowTitle || t.pageTitle || '');
  } else if (mode === 'cdp' || mode === 'playwright') {
    let ev;
    if (mode === 'cdp') {
      const c = await captureCdpSnapshot({
        cdpUrl: t.cdpUrl || 'http://127.0.0.1:9222',
        outPngPath: shotOut,
        waitMs: numOr(t.waitMs, 200),
        timeoutMs: numOr(t.timeoutMs, 15000),
      });
      screenshots = [c.outPngPath];
      ev = {
        texts: c.renderedTexts,
        title: c.pageTitle,
        url: c.pageUrl,
        viewportWidth: c.viewportWidth,
        viewportHeight: c.viewportHeight,
      };
    } else {
      if (!t.page?.screenshot || !t.page?.evaluate) throw new Error('PLAYWRIGHT_TARGET_PAGE_REQUIRED');
      ensureDir(dirname(shotOut));
      await t.page.screenshot({ path: shotOut, fullPage: Boolean(t.fullPage) });
      screenshots = [shotOut];
      ev = (await t.page.evaluate(VISIBLE_TEXT_TREE_WALKER_EXPR)) || {};
    }
    renderedTexts = Array.isArray(ev.texts) ? ev.texts : [];
    pageTitle = String(ev.title || '');
    extra = {
      pageUrl: String(ev.url || ''),
      viewportWidth: Number(ev.viewportWidth || 0),
      viewportHeight: Number(ev.viewportHeight || 0),
    };
  } else if (mode === 'adb') {
    const a = captureAdbSnapshot({
      adbSerial: t.adbSerial || '',
      outPngPath: shotOut,
      dumpUiText: t.dumpUiText !== false,
      timeoutMs: numOr(t.timeoutMs, 20000),
    });
    screenshots = [a.outPngPath];
    renderedTexts = a.renderedTexts;
    adbSerial = a.adbSerial;
    extra = { adbDevice: a.adbSerial, adbConnected: true, realDeviceVerified: true };
  } else throw new Error(`UNSUPPORTED_GUI_PROBE_MODE:${mode}`);

  const verification = verifyGuiSnapshotSync({ projectDir: root, screenshots, renderedTexts, minWidth, minHeight });
  const durationMs = Math.max(1, Date.now() - startedAt);
  const toRel = (p) => {
    const r = normRelPosix(relative(root, p));
    return r && !r.startsWith('..') ? r : p;
  };
  const relShots = screenshots.map(toRel);
  const ok = verification.ok;
  const isFile = mode === 'file';
  const status = ok ? 'PASS' : 'FAIL';
  const ci = verification.contentIntegrity;
  const obs = isFile ? 0 : Math.max(1, renderedTexts.length);
  const report = {
    schema: 1,
    startedAt: new Date(startedAt).toISOString(),
    finishedAt: new Date(startedAt + durationMs).toISOString(),
    ok,
    status,
    verdict: status,
    platform,
    scope: 'full-accept',
    evidenceSource: mode,
    exitCode: ok ? 0 : 1,
    passed: ok ? 1 : 0,
    failed: ok ? 0 : 1,
    command: opts.command || `node probes/gui-evidence.mjs --platform ${platform} --mode ${mode}`,
    ...(adbSerial ? { adbSerial, deviceId: adbSerial } : {}),
    runtimeEvidence: {
      evidenceSource: mode,
      processLaunched: !isFile,
      windowVisible: !isFile,
      windowRendered: !isFile,
      ...(pageTitle ? { windowTitle: pageTitle } : {}),
      ...(isFile ? {} : extra),
    },
    telemetry: opts.telemetry || {
      totalObserved: obs,
      resolvedCount: obs,
      unresolvedCount: 0,
      ...(isFile ? { evidenceSource: 'file' } : {}),
    },
    screenshots: relShots,
    contentIntegrity: { checkedCount: ci.checkedCount, garbledCount: ci.garbledCount, samples: ci.samples },
    renderedTextSamples: ci.samples,
    cases: [
      {
        name: opts.stepName || `${platform}-gui-snapshot`,
        status,
        ok,
        durationMs,
        screenshot: relShots[0] || null,
        renderedText: ci.samples[0] || '',
      },
    ],
    metrics: { totalDurationMs: durationMs, worstTop3Ms: [durationMs] },
    anomalies: verification.anomalies,
  };

  ensureDir(dirname(reportOutPath));
  atomicWriteJson(reportOutPath, report);
  const selfAudit = auditQaReport(root, reportOutPath, {
    targetPlatform: platform,
    minScreenshotWidth: minWidth,
    minScreenshotHeight: minHeight,
  });
  if (opts.printMarker === true) process.stdout.write(`STUDIO_QA_REPORT=${toRel(reportOutPath)}\n`);
  return {
    ok: ok && selfAudit.ok,
    reportPath: reportOutPath,
    reportSha256: sha256File(reportOutPath),
    report,
    verification,
    selfAudit,
  };
}

const MAX_FUTURE_CLOCK_SKEW_MS = 60_000;

function parseTimestampMs(val) {
  if (typeof val === 'number' && Number.isFinite(val) && val > 0) return val;
  if (typeof val === 'string' && val.trim()) {
    const asNum = Number(val);
    if (Number.isFinite(asNum) && asNum > 0) return asNum;
    const parsed = Date.parse(val);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  return 0;
}

export function normalizeEvidencePlatformToken(raw) {
  const s = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/^full-accept-/, '');
  if (!s) return null;
  if (/^(?:desktop|windows|win32|win|macos|linux|tauri|electron)$/.test(s)) return 'desktop';
  if (/^(?:android|mobile|apk|aab)$/.test(s)) return 'android';
  if (/^(?:web|browser|h5)$/.test(s)) return 'web';
  if (/^(?:server|backend|api)$/.test(s)) return 'server';
  return /^(?:ios|iphone|ipad)$/.test(s) ? 'ios' : null;
}

function resolveEffectiveSealKey(rootDir = '') {
  if (process.env.STUDIO_GATE_SEAL_KEY) return String(process.env.STUDIO_GATE_SEAL_KEY);
  const kp = resolveSealKeyPath();
  ensureSealKeyFile(kp);
  const baseKey = readFileSync(kp, 'utf8').trim();
  return rootDir && process.env.STUDIO_SEAL_PER_PROJECT === '1'
    ? sha256Text(`${baseKey}|${resolve(rootDir)}`)
    : baseKey;
}

function computeReceiptSignature(obj, rootDir = '') {
  const clone = { ...(obj && typeof obj === 'object' ? obj : {}) };
  delete clone.integritySig;
  return createHmac('sha256', resolveEffectiveSealKey(rootDir))
    .update(JSON.stringify(canonicalizePayload(clone)), 'utf8')
    .digest('hex');
}

function signAndWriteJson(filePath, doc, rootDir = '') {
  const signed = { ...doc };
  delete signed.integritySig;
  signed.integritySig = computeReceiptSignature(signed, rootDir);
  if (isPlainObject(doc)) doc.integritySig = signed.integritySig;
  atomicWriteJson(filePath, signed);
  return filePath;
}

export function sealRuntimeReceiptFile(receiptPath, receiptDoc, rootDir = '') {
  const base = basename(String(receiptPath || ''));
  if (!/^runtime-verify-.+\.json$/i.test(base)) throw new Error('INVALID_RUNTIME_RECEIPT_PATH');
  if (!isPlainObject(receiptDoc) || !Number.isFinite(Number(receiptDoc.verifiedAtMs)))
    throw new Error('INVALID_RUNTIME_RECEIPT_PAYLOAD');
  return signAndWriteJson(receiptPath, receiptDoc, rootDir);
}

export function sealStagedReceiptFile(p, doc, rootDir = '') {
  if (!/^\.recover-staged-[A-Za-z0-9._-]+\.tmp$/i.test(basename(String(p || ''))))
    throw new Error('INVALID_STAGED_RECEIPT_PATH');
  if (!isPlainObject(doc) || !Number.isFinite(Number(doc.verifiedAtMs)))
    throw new Error('INVALID_RUNTIME_RECEIPT_PAYLOAD');
  return signAndWriteJson(p, doc, rootDir);
}

export function writeSignedPendingEventFile(p, ev, rootDir = '') {
  if (!/^[A-Za-z0-9._-]+\.json$/i.test(basename(String(p || ''))) || !isPlainObject(ev) || !ev.eventId)
    throw new Error('INVALID_PENDING_EVENT_FILE');
  return signAndWriteJson(p, ev, rootDir);
}

const WITNESS_NOOP_RE = /^(?:true|:|echo|printf|write-output|rem|exit)$/i;
const binName = (b) => basename(String(b || '').replace(/^["']|["']$/g, '')).replace(/\.(?:exe|cmd|bat)$/i, '');

function resolveCmdScriptKey(root, bin, args) {
  if (!/^(?:node|python3?|py|pwsh|powershell|bash|sh)$/i.test(binName(bin))) return '';
  const f = (args || []).find((a) => a && !String(a).startsWith('-'));
  if (!f) return '';
  const abs = isAbsolute(f) ? resolve(f) : resolve(root, f);
  return existsSync(abs) ? normalizePathKey(abs) : '';
}

export function createTargetWitnessSession(rootDir, selfScriptAbs = '') {
  const root = resolve(rootDir || process.cwd());
  const auditDir = join(root, '.audit');
  ensureDir(auditDir);
  const nonce = randomBytes(16).toString('hex');
  const witnessPath = join(auditDir, `.witness-${Date.now()}-${nonce.slice(0, 8)}.jsonl`);
  const cli = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'hooks', 'cli-dispatch.mjs');
  const selfNorm = selfScriptAbs ? normalizePathKey(selfScriptAbs) : '';
  return {
    nonce,
    witnessPath,
    selfScriptAbs: selfNorm,
    env: {
      ...process.env,
      STUDIO_EXEC_WITNESS_FILE: witnessPath,
      STUDIO_EXEC_WITNESS_NONCE: nonce,
      STUDIO_EXEC_WITNESS_ROOT: root,
      STUDIO_EXEC_WITNESS_CLI: cli,
      ...(selfNorm && { STUDIO_EXEC_WITNESS_SELF_SCRIPT: selfNorm }),
    },
  };
}

export function runWitnessedTargetProcess({
  workspaceDir = '',
  commandArgs = [],
  stdinText = '',
  witnessFile = '',
  witnessNonce = '',
  label = '',
  selfScriptAbs = '',
} = {}) {
  const env = process.env;
  const root = resolve(workspaceDir || env.STUDIO_EXEC_WITNESS_ROOT || process.cwd());
  const wFile = witnessFile || env.STUDIO_EXEC_WITNESS_FILE || '';
  const wNonce = witnessNonce || env.STUDIO_EXEC_WITNESS_NONCE || '';
  const selfNorm = selfScriptAbs || env.STUDIO_EXEC_WITNESS_SELF_SCRIPT || '';
  const err = (code) => ({ ok: false, exitCode: 2, error: code, stdout: '', stderr: '' });
  if (!Array.isArray(commandArgs) || !commandArgs.length) return err('WITNESS_MISSING_CMD');
  const [execBin, ...execArgs] = commandArgs.map(String);
  if (WITNESS_NOOP_RE.test(binName(execBin))) return err('WITNESS_NOOP_CMD_FORBIDDEN');
  const targetScriptKey = resolveCmdScriptKey(root, execBin, execArgs);
  if (selfNorm && targetScriptKey && targetScriptKey === normalizePathKey(selfNorm))
    return err('WITNESS_SELF_SCRIPT_FORBIDDEN');
  const startedAt = Date.now();
  const run = spawnSync(execBin, execArgs, {
    cwd: root,
    input: stdinText || undefined,
    encoding: 'utf8',
    windowsHide: true,
    timeout: 120_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  const finishedAt = Date.now();
  const [exitCode, stdout, stderr] = [
    typeof run.status === 'number' ? run.status : 1,
    String(run.stdout || ''),
    String(run.stderr || ''),
  ];
  const record = {
    schema: 1,
    nonce: wNonce,
    workspaceDir: root,
    label: String(label || '').slice(0, 80),
    command: execBin,
    args: execArgs.slice(0, 32),
    targetScriptKey,
    pid: Number(run.pid || 0),
    startedAt,
    finishedAt,
    durationMs: Math.max(0, finishedAt - startedAt),
    exitCode,
    stdinSha256: sha256Text(String(stdinText || '')),
    stdoutSha256: sha256Text(stdout),
    stdoutSample: stdout.slice(0, 400),
    stderrSample: stderr.slice(0, 200),
  };
  record.integritySig = computeReceiptSignature(record, root);
  if (wFile) {
    try {
      ensureDir(dirname(resolve(wFile)));
      appendFileSync(resolve(wFile), `${JSON.stringify(record)}\n`, 'utf8');
    } catch {}
  }
  return { ok: exitCode === 0 && !run.error, exitCode, stdout, stderr, record };
}

export function inspectTargetWitnessSession(
  rootDir,
  { witnessPath = '', nonce = '', startedAt = 0, selfScriptAbs = '' } = {},
) {
  const [root, selfNorm, valid] = [
    resolve(rootDir || process.cwd()),
    selfScriptAbs ? normalizePathKey(selfScriptAbs) : '',
    [],
  ];
  const rootKey = normalizePathKey(root);
  let invalid = 0;
  if (witnessPath && existsSync(witnessPath)) {
    try {
      for (const line of readFileSync(witnessPath, 'utf8').split(/\r?\n/)) {
        if (!line.trim()) continue;
        let r = null;
        try {
          r = JSON.parse(line);
        } catch {}
        if (
          isPlainObject(r) &&
          r.nonce === nonce &&
          normalizePathKey(r.workspaceDir || '') === rootKey &&
          Number(r.pid || 0) > 0 &&
          Number(r.startedAt || 0) >= startedAt - 1000 &&
          !WITNESS_NOOP_RE.test(binName(r.command)) &&
          !(selfNorm && r.targetScriptKey === selfNorm) &&
          verifyReceiptSignature(r, root)
        ) {
          const { label = '', command, args, pid, exitCode, durationMs, stdoutSha256, stdoutSample = '' } = r;
          valid.push({
            label,
            command,
            args: Array.isArray(args) ? args : [],
            pid,
            exitCode,
            durationMs,
            stdoutSha256,
            stdoutSample,
          });
        } else invalid++;
      }
    } catch {}
    try {
      unlinkSync(witnessPath);
    } catch {}
  }
  return {
    trustScope: valid.length ? 'target_process_observed' : 'script_self_reported',
    observedTargetCount: valid.length,
    invalidRecordCount: invalid,
    records: valid.slice(0, 40),
  };
}

export function buildSchema5Receipt({
  root,
  scope = 'full-accept',
  platform = 'full-accept',
  coveredPlatforms = ['desktop'],
  command = '',
  startedAt = Date.now(),
  finishedAt = startedAt,
  qaReportPaths = [],
  qaReportSha256s = {},
  qaRes = null,
  fp = null,
  platKey = '',
  witness = null,
  extra = {},
}) {
  const vSum = qaRes?.visualSummary || {};
  const vImgs = Array.isArray(vSum.images) ? vSum.images : [];
  const tsIso = new Date(startedAt).toISOString();
  const pd = fp?.productCodeDigest || fp?.digest || null;
  const relOrAbs = (ap, fallback) => {
    const r = ap ? normRelPosix(relative(root, ap)) : '';
    return r && !r.startsWith('..') ? r : fallback;
  };
  return {
    schema: 5,
    ok: true,
    scope,
    platform,
    coveredPlatforms,
    surfaceKind: qaRes?.surfaceSummary?.overallSurface || 'cli',
    visualEvidence: {
      required: vSum.required === true,
      ok: vSum.ok !== false,
      passingCount: Number.isFinite(vSum.passingCount) ? vSum.passingCount : vImgs.length,
      images: vImgs.filter(isPlainObject).map((it) => {
        const rp = String(it.absPath || it.path || '').trim();
        const ap = rp ? (isAbsolute(rp) ? resolve(rp) : resolve(root, rp)) : '';
        const o = {
          path: ap || rp,
          absPath: ap || rp,
          relPath: it.relPath || relOrAbs(ap, rp),
          sha256: it.sha256 ? String(it.sha256).trim().toLowerCase() : ap && existsSync(ap) ? sha256File(ap) || '' : '',
          ...(it.format && { format: it.format }),
        };
        for (const k of ['width', 'height', 'bytes']) if (Number.isFinite(it[k])) o[k] = it[k];
        return o;
      }),
    },
    contentIntegrity: qaRes?.contentIntegritySummary || {
      required: false,
      ok: true,
      auditedReportCount: 0,
      sampledTextCount: 0,
      garbledCount: 0,
    },
    visualInspection: qaRes?.visualInspectionSummary || { declared: false, ok: false, inspectedSha256s: [] },
    projectDir: root,
    command: String(command || '').slice(0, 400),
    exitCode: 0,
    qaReportPaths,
    qaReportSha256s,
    qaAudit: {
      ok: true,
      code: 'QA_REPORT_AUDIT_PASSED',
      reportCount: Number(qaRes?.reportCount || qaReportPaths.length),
      violationCount: 0,
      violations: [],
    },
    durationMs: Math.max(0, finishedAt - startedAt),
    verifiedAtMs: startedAt,
    verifiedAt: tsIso,
    timestamp: tsIso,
    treeDigest: pd,
    layeredDigests: {
      productCodeDigest: pd,
      platformProductDigest: (platKey && fp?.productDigestByPlatform?.[platKey]) || pd,
      testScriptDigest: fp?.testScriptDigest || null,
      platformTestDigest: (platKey && fp?.testDigestByPlatform?.[platKey]) || fp?.testScriptDigest || null,
      docsDigest: fp?.docsDigest || null,
    },
    evidenceTrustScope: witness?.trustScope || 'script_self_reported',
    targetProcessWitness: witness
      ? {
          observedTargetCount: Number(witness.observedTargetCount || 0),
          invalidRecordCount: Number(witness.invalidRecordCount || 0),
          records: Array.isArray(witness.records) ? witness.records : [],
        }
      : { observedTargetCount: 0, invalidRecordCount: 0, records: [] },
    ...extra,
  };
}

export function writeSignedGovernanceStateFile(statePath, stateDoc, rootDir = '') {
  const base = basename(String(statePath || ''));
  if (!/^ws-[0-9a-f]{16}\.json$/i.test(base) && !/^studio-gate-state-[^\\/]+\.json$/i.test(base))
    throw new Error('INVALID_STATE_PATH');
  return signAndWriteJson(statePath, stateDoc, rootDir);
}

export function writeSignedSnapshotFile(snapPath, snapDoc, rootDir = '') {
  if (!/^snap-[0-9a-f]{16}\.json$/i.test(basename(String(snapPath || '')))) throw new Error('INVALID_SNAPSHOT_PATH');
  return signAndWriteJson(snapPath, snapDoc, rootDir);
}

export function writeSignedRemoteTrustCacheFile(cachePath, cacheMap) {
  if (basename(String(cachePath || '')).toLowerCase() !== 'remote-trust-cache.json')
    throw new Error('INVALID_REMOTE_TRUST_CACHE_PATH');
  const out = {};
  for (const [k, entry] of Object.entries(isPlainObject(cacheMap) ? cacheMap : {})) {
    if (!isPlainObject(entry)) continue;
    const signed = { ...entry };
    delete signed.integritySig;
    signed.integritySig = computeReceiptSignature(signed, '');
    out[k] = signed;
  }
  atomicWriteJson(cachePath, out);
  return cachePath;
}

export function writeSignedVerifyPassFile(passPath, passDoc, rootDir = '') {
  const base = basename(String(passPath || ''));
  if (!/^verify-pass-.+\.json$/i.test(base)) throw new Error('INVALID_VERIFY_PASS_PATH');
  signAndWriteJson(passPath, passDoc, rootDir);
  if (rootDir) {
    try {
      patchTrustedProtectedSnapshot(rootDir, [`.audit/${base}`]);
    } catch {}
  }
  return passPath;
}

function receiptCoversPlatform(doc, req) {
  if (req === 'full-accept') return doc.scope === 'full-accept';
  if (req.startsWith('full-accept-')) {
    const t = req.slice(12);
    return (
      doc.scope === 'full-accept' &&
      (doc.platform === req || doc.platform === t || Boolean(doc.coveredPlatforms?.includes(t)))
    );
  }
  return req === 'runtime' || doc.platform === req || Boolean(doc.coveredPlatforms?.includes(req));
}

const hasStructuredEvidenceMetrics = (doc) =>
  verifyReceiptSignature(doc) ||
  (doc.exitCode === 0 &&
    ((typeof doc.durationMs === 'number' && doc.durationMs >= 0) ||
      (typeof doc.passed === 'number' && doc.passed > 0) ||
      (typeof doc.total === 'number' && doc.total > 0) ||
      ['checks', 'scenarios', 'steps'].some((k) => Array.isArray(doc[k]) && doc[k].length > 0)));

export function detectEvidenceFilePlatforms(fileName, doc, rawHead = '') {
  if (isPlainObject(doc)) {
    const structuredPlats = new Set();
    let hasExplicitWildcard = false;
    const rawTokens = [
      doc.platform,
      doc.targetPlatform,
      doc?.target?.platform,
      ...(Array.isArray(doc.coveredPlatforms) ? doc.coveredPlatforms : []),
      ...(Array.isArray(doc.platforms) ? doc.platforms : []),
    ];
    for (const tok of rawTokens) {
      const s = String(tok || '')
        .trim()
        .toLowerCase();
      if (!s) continue;
      if (s === 'all' || s === 'full-accept' || s === 'runtime' || s === 'general') {
        hasExplicitWildcard = true;
        continue;
      }
      const norm = normalizeEvidencePlatformToken(s);
      if (norm) structuredPlats.add(norm);
    }
    if (structuredPlats.size > 0) return [...structuredPlats];
    if (hasExplicitWildcard) return [];
  }

  const scanPlats = (txt, isBody) => {
    const out = new Set();
    const b = isBody ? '(?<![a-z0-9_])' : '(?:^|[^a-z0-9])';
    const e = isBody ? '(?![a-z0-9_])' : '(?=$|[^a-z0-9])';
    const hasAnd = new RegExp(
      `${b}(?:android|apk|aab|${isBody ? 'adb|gradle|' : ''}mobile|autotest)${e}|手机`,
      'i',
    ).test(txt);
    const hasMob = isBody ? hasAnd : new RegExp(`${b}(?:android|mobile|ios)${e}`, 'i').test(txt);
    if (hasAnd) out.add('android');
    if (
      new RegExp(
        `${b}(?:desktop|windows|win32|electron|webview2|ui-probe${isBody ? '|src-tauri' : ''})${e}|\\.exe\\b|桌面`,
        'i',
      ).test(txt) ||
      (!hasMob && new RegExp(`${b}tauri${e}`, 'i').test(txt))
    )
      out.add('desktop');
    if (
      new RegExp(
        `${b}(?:web|playwright|cypress|browser)${e}${isBody ? '|(?<![a-z0-9_])localhost:\\d+' : ''}`,
        'i',
      ).test(txt)
    )
      out.add('web');
    if (new RegExp(`${b}(?:server|backend|api-test|systemd)${e}`, 'i').test(txt)) out.add('server');
    if (new RegExp(`${b}(?:ios|iphone|ipad|${isBody ? 'xcrun|xcodebuild|' : ''}simulator)${e}`, 'i').test(txt))
      out.add('ios');
    return [...out];
  };
  const base = basename(String(fileName || ''));
  if (base) {
    const fp = scanPlats(base, false);
    if (fp.length) return fp;
  }
  return scanPlats(
    String(rawHead || '')
      .slice(0, 2000)
      .replace(/https?:\/\/tauri\.localhost(?::\d+)?[^\s"'`<>)}\]]*/gi, ''),
    true,
  );
}

function inspectEvidenceDocFailure(doc, name) {
  if (!isPlainObject(doc)) return null;
  if (doc.exitCode !== undefined && Number(doc.exitCode) !== 0) return `证据文件 ${name} 记录 exitCode=${doc.exitCode}`;
  if (doc.ok === false || doc.passed === false) return `证据文件 ${name} 记录失败状态`;
  return typeof doc.failed === 'number' && doc.failed > 0 ? `证据文件 ${name} 记录 failed=${doc.failed}` : null;
}

export function checkRecentEvidenceFailure(root, sinceMs = 0, opts = {}) {
  const explicitPaths = Array.isArray(opts?.explicitOutputPaths) ? opts.explicitOutputPaths.filter(Boolean) : [];
  if (explicitPaths.length) {
    for (const p of explicitPaths) {
      if (!existsSync(p)) continue;
      try {
        const st = statSync(p);
        if (!st.isFile() || st.size >= 2 * 1024 * 1024) continue;
        const f = inspectEvidenceDocFailure(safeReadJson(p, null), basename(p));
        if (f) return f;
      } catch {}
    }
    return null;
  }

  const evDir = join(root, '.audit', 'evidence');
  if (!existsSync(evDir)) return null;
  let names = [];
  try {
    names = readdirSync(evDir).filter((f) => f.endsWith('.json'));
  } catch {
    return null;
  }

  const targetPlatforms = new Set(
    [...(Array.isArray(opts?.coveredPlatforms) ? opts.coveredPlatforms : []), opts?.platform]
      .map(normalizeEvidencePlatformToken)
      .filter(Boolean),
  );
  const latestPassMap = {};
  if (isPlainObject(opts?.latestPassAtByPlatform)) {
    for (const [k, v] of Object.entries(opts.latestPassAtByPlatform)) {
      const ts = Number(v || 0);
      const mk =
        ts > 0 && (normalizeEvidencePlatformToken(k) || (String(k).toLowerCase() === 'runtime' ? 'runtime' : null));
      if (mk) latestPassMap[mk] = Math.max(latestPassMap[mk] || 0, ts);
    }
  }

  const entries = names
    .map((name) => {
      const full = join(evDir, name);
      try {
        const st = statSync(full);
        return st.mtimeMs >= sinceMs - 2000 && st.size < 512 * 1024 ? { name, full, mtimeMs: st.mtimeMs } : null;
      } catch {
        return null;
      }
    })
    .filter(Boolean)
    .sort((a, b) => b.mtimeMs - a.mtimeMs);

  const hasPass = Object.keys(latestPassMap).length > 0;
  for (const item of entries.slice(0, 16)) {
    let raw = '';
    try {
      raw = readFileSync(item.full, 'utf8');
    } catch {
      continue;
    }
    let doc = null;
    try {
      doc = JSON.parse(raw.replace(/^\uFEFF/, ''));
    } catch {
      continue;
    }
    if (!isPlainObject(doc)) continue;
    const evPlats = detectEvidenceFilePlatforms(item.name, doc, raw);
    if (targetPlatforms.size && evPlats.length && !evPlats.some((p) => targetPlatforms.has(p))) continue;
    if (hasPass) {
      const checkKeys = evPlats.length ? evPlats : targetPlatforms.size ? [...targetPlatforms] : ['runtime'];
      if (checkKeys.every((p) => Number(latestPassMap[p] || 0) > item.mtimeMs)) continue;
    }
    const f = inspectEvidenceDocFailure(doc, item.name);
    if (f) return f;
  }
  return null;
}

function checkLayeredFingerprintMatch(doc, platform, currentTreeDigest, layeredFp) {
  const platKey = normalizeEvidencePlatformToken(platform);
  const receiptLayered = isPlainObject(doc.layeredDigests) ? doc.layeredDigests : null;
  const curFp = isPlainObject(layeredFp) ? layeredFp : isPlainObject(currentTreeDigest) ? currentTreeDigest : null;
  const fail = (r) => ({ ok: false, reason: r });

  const docDigestAny =
    (receiptLayered && (receiptLayered.platformProductDigest || receiptLayered.productCodeDigest)) ||
    (typeof doc.treeDigest === 'string' && doc.treeDigest.trim() ? doc.treeDigest.trim() : null);
  if (!docDigestAny) return fail('RECEIPT_MISSING_FINGERPRINT:缺源码指纹');
  if (curFp && (curFp.ok === false || (curFp.isGit !== false && !curFp.productCodeDigest && !curFp.digest)))
    return fail('FINGERPRINT_UNAVAILABLE_DRIFT:仓库指纹不可用');

  if (receiptLayered && curFp) {
    const docPlatKey = normalizeEvidencePlatformToken(doc.platform);
    const usePlatScope = Boolean(platKey && docPlatKey === platKey);
    const curPlatProd =
      (usePlatScope && curFp.productDigestByPlatform?.[platKey]) || curFp.productCodeDigest || curFp.digest || null;
    const recPlatProd =
      (usePlatScope ? receiptLayered.platformProductDigest : null) ||
      receiptLayered.productCodeDigest ||
      doc.treeDigest ||
      null;
    if (!curPlatProd) return fail('FINGERPRINT_UNAVAILABLE_DRIFT:平台源码指纹缺失');
    if (!recPlatProd) return fail('RECEIPT_MISSING_FINGERPRINT:回执缺平台指纹');
    if (curPlatProd !== recPlatProd) return fail(`RECEIPT_TREE_DRIFT:${basename(doc.platform || 'receipt')} 源码已改`);

    if (usePlatScope) {
      const curPlatTest = curFp.testDigestByPlatform?.[platKey] || null;
      const recPlatTest = receiptLayered.platformTestDigest || null;
      if (curPlatTest && recPlatTest && curPlatTest !== recPlatTest)
        return fail(`RECEIPT_TEST_SCRIPT_DRIFT:${platKey} 测试脚本已改`);
    } else if (
      curFp.testScriptDigest &&
      receiptLayered.testScriptDigest &&
      curFp.testScriptDigest !== receiptLayered.testScriptDigest
    ) {
      return fail('RECEIPT_TEST_SCRIPT_DRIFT:测试脚本已改');
    }
    return { ok: true, layeredMatched: true };
  }

  const scalarDigest =
    typeof currentTreeDigest === 'string' && currentTreeDigest
      ? currentTreeDigest
      : curFp?.productCodeDigest || curFp?.digest || null;
  if (!scalarDigest && (curFp || currentTreeDigest === null || currentTreeDigest === ''))
    return fail('FINGERPRINT_UNAVAILABLE_DRIFT:源码指纹缺失');
  const scalarMatched = Boolean(
    scalarDigest &&
    (docDigestAny === scalarDigest ||
      doc.treeDigest === scalarDigest ||
      receiptLayered?.productCodeDigest === scalarDigest ||
      receiptLayered?.platformProductDigest === scalarDigest),
  );
  if (scalarDigest && !scalarMatched) return fail('RECEIPT_TREE_DRIFT:验后源码已改');
  return { ok: true, layeredMatched: false };
}

function normalizeInspectArgs(workspaceDir, arg2, arg3, arg4, arg5) {
  if (isPlainObject(arg2)) {
    const hasExplicitDigest = Object.prototype.hasOwnProperty.call(arg2, 'currentTreeDigest');
    return {
      root: resolve(workspaceDir),
      platform: String(arg2.platform || 'runtime'),
      sinceMs: Number(arg2.sinceMs || 0),
      currentTreeDigest: hasExplicitDigest ? arg2.currentTreeDigest : undefined,
      layeredFp: arg2.fp || arg2.layeredFp || null,
      invalidatedAt: Number(arg2.invalidatedAt || 0),
      profile: isPlainObject(arg2.profile) ? arg2.profile : null,
    };
  }
  return {
    root: resolve(workspaceDir),
    platform: String(arg2 || 'runtime'),
    sinceMs: Number(arg3 || 0),
    currentTreeDigest: arg4 !== undefined ? arg4 : undefined,
    layeredFp: isPlainObject(arg4) ? arg4 : null,
    invalidatedAt: Number(arg5 || 0),
    profile: null,
  };
}

export function inspectValidRuntimeProofOnDisk(workspaceDir, arg2 = {}, arg3 = 0, arg4 = null, arg5 = 0) {
  const {
    root,
    platform,
    sinceMs,
    currentTreeDigest,
    layeredFp,
    invalidatedAt,
    profile: optProfile,
  } = normalizeInspectArgs(workspaceDir, arg2, arg3, arg4, arg5);
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return { ok: false, reason: 'NO_AUDIT_DIR' };
  const profile = optProfile || loadProjectProfile(root);
  const guiPlats = detectProjectGuiPlatformsLite(root, profile);
  const isPlatformGui =
    platform !== 'server' &&
    platform !== 'full-accept-server' &&
    (/^(?:full-accept-)?(?:android|ios|web)$/.test(platform) ||
      (/^(?:full-accept-)?desktop$/.test(platform) && guiPlats.includes('desktop')) ||
      ((platform === 'full-accept' || platform === 'runtime') && guiPlats.length > 0));
  const cands =
    platform === 'full-accept'
      ? [join(auditDir, 'runtime-verify-full-accept.json')]
      : platform.startsWith('full-accept-')
        ? [join(auditDir, `runtime-verify-${platform}.json`), join(auditDir, 'runtime-verify-full-accept.json')]
        : [
            join(auditDir, `runtime-verify-${platform}.json`),
            join(auditDir, `runtime-verify-full-accept-${platform}.json`),
            join(auditDir, 'runtime-verify-full-accept.json'),
            ...(platform === 'runtime'
              ? 'desktop android web server'
                  .split(' ')
                  .flatMap((p) => [
                    join(auditDir, `runtime-verify-full-accept-${p}.json`),
                    join(auditDir, `runtime-verify-${p}.json`),
                  ])
              : []),
          ];
  const loaded = [];
  for (const rp of [...new Set(cands)]) {
    const doc = existsSync(rp) ? safeReadJson(rp, null) : null;
    if (!doc) continue;
    if (!verifyReceiptSignature(doc, root)) return { ok: false, reason: `SIGNATURE_INVALID:${basename(rp)}` };
    loaded.push({ rp, doc, verifiedAt: Number(doc.verifiedAtMs || 0) });
  }
  loaded.sort((a, b) => b.verifiedAt - a.verifiedAt);

  let lastRej = null;
  for (const { rp, doc, verifiedAt } of loaded) {
    const base = basename(rp);
    const rej = (c, d = '') => ({ ok: false, reason: `${c}:${base}${d}` });
    if (!receiptCoversPlatform(doc, platform)) {
      lastRej = `PLATFORM_NOT_COVERED:${base} 未覆盖 ${platform}`;
      continue;
    }
    if (doc.ok !== true || Number(doc.exitCode) !== 0) return rej('RECEIPT_FAILED');
    if (verifiedAt > Date.now() + MAX_FUTURE_CLOCK_SKEW_MS) return rej('RECEIPT_FUTURE_TIMESTAMP');
    const cmdCls = classifyVerifyCommand(doc.command || '', [], root, profile);
    if (!cmdCls.ok) return rej('INVALID_UNIT_TEST_COMMAND', ` (${cmdCls.code})`);
    if (
      Number(doc.schema || 0) < 4 ||
      doc.qaAudit?.ok !== true ||
      Number(doc.qaAudit?.violationCount ?? -1) !== 0 ||
      Number(doc.qaAudit?.reportCount || 0) <= 0 ||
      !doc.qaReportPaths?.length
    )
      return rej('RECEIPT_UNAUDITED_OR_LEGACY');
    if (doc.surfaceKind === 'gui' || doc.surfaceKind === 'mixed' || isPlatformGui) {
      if (Number(doc.schema || 0) < 5) return rej('GUI_RECEIPT_LEGACY_SCHEMA_FORBIDDEN');
      if (
        doc.visualEvidence?.required !== true ||
        doc.visualEvidence?.ok !== true ||
        !doc.visualEvidence?.images?.length
      )
        return rej('GUI_VISUAL_EVIDENCE_MISSING');
      for (const img of doc.visualEvidence.images) {
        const rawP = String(img?.absPath || img?.path || '').trim();
        const expSha = String(img?.sha256 || '')
          .trim()
          .toLowerCase();
        const absImg = rawP ? resFrom(root, rawP) : '';
        const actSha = absImg && existsSync(absImg) ? sha256File(absImg) : null;
        if (!actSha || !/^[0-9a-f]{64}$/.test(expSha) || actSha.toLowerCase() !== expSha)
          return { ok: false, reason: `GUI_SCREENSHOT_MISSING_OR_TAMPERED:${basename(absImg || 'unknown')}` };
      }
      if (
        doc.contentIntegrity?.required !== true ||
        doc.contentIntegrity?.ok !== true ||
        Number(doc.contentIntegrity?.garbledCount ?? 1) !== 0
      )
        return rej('GUI_CONTENT_INTEGRITY_MISSING');
    }
    const shaMap = isPlainObject(doc.qaReportSha256s) ? doc.qaReportSha256s : null;
    if (!shaMap || !Object.keys(shaMap).length) return rej('QA_REPORT_SHA_MISSING');
    for (const rawRp of doc.qaReportPaths) {
      const absR = resFrom(root, rawRp);
      const expSha = shaMap[normRelPosix(relative(root, absR))] || shaMap[rawRp] || shaMap[absR];
      if (!expSha || !existsSync(absR)) return { ok: false, reason: `QA_REPORT_MISSING:${basename(absR)}` };
      if (sha256File(absR) !== expSha) return { ok: false, reason: `QA_REPORT_SHA_MISMATCH:${basename(absR)}` };
    }
    if (
      (/^(?:full-accept-)?android$/.test(platform) || doc.coveredPlatforms?.includes('android')) &&
      doc.androidRuntimeEvidenceOk !== true
    )
      return rej('ANDROID_RUNTIME_EVIDENCE_MISSING');
    if (invalidatedAt > 0 && verifiedAt <= invalidatedAt) return rej('RECEIPT_INVALIDATED_BY_ABORT');
    if (sinceMs > 0 && verifiedAt < sinceMs - 1500) {
      lastRej = `RECEIPT_STALE:${base}`;
      continue;
    }
    const fpCheck = checkLayeredFingerprintMatch(doc, platform, currentTreeDigest, layeredFp);
    if (!fpCheck.ok) return { ok: false, reason: fpCheck.reason };
    if (doc.artifactPath && doc.artifactSha256 && existsSync(doc.artifactPath)) {
      const s = sha256File(doc.artifactPath);
      if (s && s !== doc.artifactSha256)
        return { ok: false, reason: `ARTIFACT_SHA_DRIFT:${basename(doc.artifactPath)}` };
    }
    return { ok: true, source: 'signed_receipt', path: rp, doc };
  }
  if (platform === 'full-accept' || platform.startsWith('full-accept-'))
    return { ok: false, reason: lastRej || `NO_FRESH_FULL_ACCEPT_ROBOT_PROOF:${platform}` };
  if (isPlatformGui)
    return { ok: false, reason: lastRej || `NO_FRESH_RUNTIME_PROOF:${platform}:GUI_SIGNED_RECEIPT_REQUIRED` };

  const evDir = join(auditDir, 'evidence');
  if (existsSync(evDir)) {
    const files = [];
    try {
      for (const f of readdirSync(evDir)) {
        if (!f.endsWith('.json')) continue;
        const full = join(evDir, f);
        try {
          const st = statSync(full);
          if (
            st.mtimeMs >= sinceMs - 1500 &&
            st.mtimeMs <= Date.now() + MAX_FUTURE_CLOCK_SKEW_MS &&
            (invalidatedAt <= 0 || st.mtimeMs > invalidatedAt) &&
            st.size < 512 * 1024
          )
            files.push({ name: f, full, mtimeMs: st.mtimeMs });
        } catch {}
      }
    } catch {}
    for (const it of files.sort((a, b) => b.mtimeMs - a.mtimeMs).slice(0, 12)) {
      if (AD_HOC_LOCAL_PROBE_RE.test(it.name) || /\bprobe-/i.test(it.name)) continue;
      const doc = safeReadJson(it.full, null);
      if (!isPlainObject(doc) || doc.adHoc === true || doc.partial === true) continue;
      const rawJson = JSON.stringify(doc).slice(0, 4000);
      if (
        AD_HOC_LOCAL_PROBE_RE.test(rawJson) ||
        /["'](?:\.audit[\\/])?probe-/i.test(rawJson) ||
        (doc.exitCode !== undefined && Number(doc.exitCode) !== 0) ||
        doc.ok === false ||
        doc.passed === false ||
        (typeof doc.failed === 'number' && doc.failed > 0) ||
        !hasStructuredEvidenceMetrics(doc)
      )
        continue;
      const plats = detectEvidenceFilePlatforms(it.name, doc, rawJson);
      if (platform === 'runtime' || !plats.length || plats.includes(platform))
        return { ok: true, source: 'evidence_json', path: it.full, doc };
    }
  }
  return { ok: false, reason: lastRej || `NO_FRESH_RUNTIME_PROOF:${platform}` };
}

export function collectLatestPassAtByPlatform(root, sinceMs = 0, currentTreeDigest = null, invalidatedAt = 0) {
  const passMap = {};
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return passMap;
  let names = [];
  try {
    names = readdirSync(auditDir).filter((f) => /^runtime-verify-.+\.json$/i.test(f));
  } catch {
    return passMap;
  }
  for (const name of names) {
    const rp = join(auditDir, name);
    const doc = safeReadJson(rp, null);
    if (!doc || !verifyReceiptSignature(doc, root)) continue;
    if (doc.ok !== true || Number(doc.exitCode) !== 0) continue;
    if (!classifyVerifyCommand(doc.command || '', [], root, null).ok) continue;
    const verifiedAt = Number(doc.verifiedAtMs || 0);
    if (verifiedAt <= 0 || verifiedAt > Date.now() + MAX_FUTURE_CLOCK_SKEW_MS) continue;
    if (invalidatedAt > 0 && verifiedAt <= invalidatedAt) continue;
    if (sinceMs > 0 && verifiedAt < sinceMs - 1500) continue;
    const fpOk = checkLayeredFingerprintMatch(
      doc,
      doc.platform || 'runtime',
      currentTreeDigest,
      isPlainObject(currentTreeDigest) ? currentTreeDigest : null,
    );
    if (!fpOk.ok) continue;
    if (doc.artifactPath && doc.artifactSha256 && existsSync(doc.artifactPath)) {
      const actualSha = sha256File(doc.artifactPath);
      if (actualSha && actualSha !== doc.artifactSha256) continue;
    }
    const platTokens = [doc.platform, ...(Array.isArray(doc.coveredPlatforms) ? doc.coveredPlatforms : [])];
    let recordedSpecific = false;
    for (const p of platTokens) {
      const norm = normalizeEvidencePlatformToken(p);
      if (norm) {
        passMap[norm] = Math.max(passMap[norm] || 0, verifiedAt);
        recordedSpecific = true;
      }
    }
    if (!recordedSpecific) passMap.runtime = Math.max(passMap.runtime || 0, verifiedAt);
  }
  return passMap;
}

export function deriveCircuitBreakerReasonKinds({ corrupt = false, blockingReasons = [], missingRoles = [] } = {}) {
  if (corrupt) return ['CIRCUIT_BREAKER_CORRUPT'];
  const reasons = Array.isArray(blockingReasons)
    ? blockingReasons.map((r) => String(r || '').trim()).filter(Boolean)
    : [];
  const roles = Array.isArray(missingRoles) ? missingRoles.map((r) => String(r || '').trim()).filter(Boolean) : [];
  const kinds = new Set();
  if (roles.length > 0) kinds.add('MISSING_ROLE');
  for (const r of reasons) {
    if (/SNAPSHOT_TAMPER_DETECTED|篡改受保护治理文件|事后快照比对检测到/i.test(r)) kinds.add('SNAPSHOT_TAMPER');
    else if (/GUI_VISUAL_INSPECTION_MISSING|缺门禁\s*9/i.test(r)) kinds.add('VISUAL_INSPECTION_MISSING');
    else if (/缺门禁\s*7|五岗物理分权|pstack-(?:architect|builder|comment-sicko|qa-monkey)/i.test(r))
      kinds.add('MISSING_ROLE');
    else if (/红灯合同|verify-latest-/i.test(r)) kinds.add('CONTRACT_FAILED');
    else if (/MISSING_FULL_ACCEPT_ROBOT/i.test(r)) kinds.add('MISSING_ROBOT');
    else if (/熔断文件损坏|CORRUPT/i.test(r)) kinds.add('CIRCUIT_BREAKER_CORRUPT');
    else if (/真机探针失败|最新测试失败|VERIFY_ABORTED|EXIT_|FAILED/i.test(r)) kinds.add('VERIFY_FAILED');
    else kinds.add('MISSING_RECEIPT');
  }
  if (kinds.size === 0) return ['MISSING_RECEIPT'];
  if (kinds.size === 1 && kinds.has('VISUAL_INSPECTION_MISSING') && roles.length === 0) {
    return ['VISUAL_INSPECTION_ONLY'];
  }
  return [...kinds];
}

const uniqStr = (a) => (Array.isArray(a) ? [...new Set(a.map((x) => String(x || '').trim()).filter(Boolean))] : []);
const arrOr = (v, fb = []) => (Array.isArray(v) ? [...v] : fb);
const resolveKinds = (raw, blockingReasons, missingRoles) => {
  const u = uniqStr(raw);
  return u.length ? u : deriveCircuitBreakerReasonKinds({ blockingReasons, missingRoles });
};

export function readSignedCircuitBreaker(workspaceDir, state = null) {
  const sc = isPlainObject(state?.circuitBreaker) ? state.circuitBreaker : null;
  const stTripped = sc?.tripped === true;
  const stAt = parseTimestampMs(sc?.trippedAtMs || sc?.trippedAt);
  const pKeys = ['requiredPlatforms', 'failedPlatforms', 'passedPlatforms', 'pendingPlatforms'];
  const hasV2 = Array.isArray(sc?.requiredPlatforms) && pKeys.some((k) => Array.isArray(sc?.[k]) && sc[k].length);
  const stReasons = arrOr(sc?.blockingReasons);
  const stRoles = arrOr(sc?.missingRoles);
  const baseStatus = {
    tripped: stTripped,
    corrupt: false,
    corruptReason: null,
    schema: stTripped ? (hasV2 ? 2 : 1) : 0,
    trippedAtMs: stTripped ? stAt : 0,
    treeDigest: typeof sc?.treeDigest === 'string' && sc.treeDigest ? sc.treeDigest : null,
    ...Object.fromEntries(pKeys.map((k) => [k, arrOr(sc?.[k])])),
    blockingReasons: stReasons,
    unresolvedBlockers: arrOr(sc?.unresolvedBlockers),
    reasonKinds: stTripped ? resolveKinds(sc?.reasonKinds, stReasons, stRoles) : uniqStr(sc?.reasonKinds),
    missingRoles: stRoles,
  };
  const corruptRes = (corruptReason) => ({
    ...baseStatus,
    tripped: true,
    corrupt: true,
    corruptReason,
    schema: 0,
    reasonKinds: ['CIRCUIT_BREAKER_CORRUPT'],
  });
  if (!workspaceDir) return baseStatus;
  const root = resolve(workspaceDir);
  const auditDir = join(root, '.audit');
  const statSafe = (p) => {
    try {
      return { lst: lstatSync(p) };
    } catch (err) {
      return { err };
    }
  };
  const aS = statSafe(auditDir);
  if (aS.err) return aS.err.code === 'ENOENT' ? baseStatus : corruptRes('STAT_FAILED');
  if (aS.lst.isSymbolicLink() || !aS.lst.isDirectory()) return corruptRes('SYMLINK_OR_NON_FILE');

  const cbPath = join(auditDir, 'gate-circuit-breaker.json');
  const fS = statSafe(cbPath);
  if (fS.err) return fS.err.code === 'ENOENT' ? baseStatus : corruptRes('STAT_FAILED');
  if (fS.lst.isSymbolicLink() || !fS.lst.isFile()) return corruptRes('SYMLINK_OR_NON_FILE');
  let doc = null;
  try {
    const raw = readFileSync(cbPath, 'utf8').replace(/^\uFEFF/, '');
    doc = raw.trim() ? JSON.parse(raw) : null;
  } catch {
    return corruptRes('INVALID_JSON');
  }
  if (!isPlainObject(doc)) return corruptRes('INVALID_JSON');
  const docSchema = Number(doc.schema || 0);
  if (docSchema >= 2 && (typeof doc.integritySig !== 'string' || !doc.integritySig))
    return corruptRes('SIGNATURE_MISSING');
  if (doc.integritySig !== undefined && !verifyReceiptSignature(doc, root)) return corruptRes('SIGNATURE_INVALID');
  if (doc.tripped !== true) return corruptRes('INVALID_TRIPPED_STATE');
  const diskAt =
    parseTimestampMs(doc.trippedAtMs) || parseTimestampMs(doc.trippedAt) || Math.floor(fS.lst.mtimeMs || 0);
  const blockingReasons = arrOr(doc.blockingReasons, baseStatus.blockingReasons);
  const missingRoles = Array.isArray(doc.missingRoles) ? uniqStr(doc.missingRoles) : baseStatus.missingRoles;
  return {
    tripped: true,
    corrupt: false,
    corruptReason: null,
    schema: docSchema >= 2 ? 2 : 1,
    trippedAtMs: Math.max(diskAt, stTripped ? stAt : 0),
    treeDigest: typeof doc.treeDigest === 'string' && doc.treeDigest ? doc.treeDigest : baseStatus.treeDigest,
    ...Object.fromEntries(pKeys.map((k) => [k, arrOr(doc[k], baseStatus[k])])),
    blockingReasons,
    unresolvedBlockers: arrOr(doc.unresolvedBlockers, baseStatus.unresolvedBlockers),
    reasonKinds: resolveKinds(doc.reasonKinds, blockingReasons, missingRoles),
    missingRoles,
  };
}

export const readCircuitBreakerStatus = readSignedCircuitBreaker;

export function tripSignedCircuitBreaker(workspaceDir, cbDoc = {}) {
  const root = resolve(workspaceDir);
  const now = Number.isFinite(cbDoc.trippedAtMs) && cbDoc.trippedAtMs > 0 ? cbDoc.trippedAtMs : Date.now();
  const blockingReasons = arrOr(cbDoc.blockingReasons).slice(0, 8);
  const missingRoles = uniqStr(cbDoc.missingRoles);
  const payload = {
    schema: 2,
    ok: false,
    tripped: true,
    trippedAtMs: now,
    trippedAt: cbDoc.trippedAt || new Date(now).toISOString(),
    totalTrips: Number.isFinite(cbDoc.totalTrips) ? cbDoc.totalTrips : 1,
    treeDigest: cbDoc.treeDigest || null,
    ...Object.fromEntries(
      ['requiredPlatforms', 'failedPlatforms', 'passedPlatforms', 'pendingPlatforms'].map((k) => [
        k,
        Array.isArray(cbDoc[k]) ? [...new Set(cbDoc[k])] : [],
      ]),
    ),
    blockingReasons,
    unresolvedBlockers: arrOr(cbDoc.unresolvedBlockers).slice(0, 8),
    reasonKinds: resolveKinds(cbDoc.reasonKinds, blockingReasons, missingRoles),
    missingRoles,
  };
  payload.integritySig = computeReceiptSignature(payload, root);
  const cbPath = join(root, '.audit', 'gate-circuit-breaker.json');
  ensureDir(join(root, '.audit'));
  atomicWriteJson(cbPath, payload);
  try {
    patchTrustedProtectedSnapshot(root, ['.audit/gate-circuit-breaker.json']);
  } catch {}
  return { ok: true, path: cbPath, doc: payload };
}

export function clearCircuitBreaker(workspaceDir) {
  if (!workspaceDir) return false;
  const root = resolve(workspaceDir);
  const cbPath = join(root, '.audit', 'gate-circuit-breaker.json');
  try {
    const lst = lstatSync(cbPath);
    if (lst.isSymbolicLink() || !lst.isFile()) return false;
    unlinkSync(cbPath);
    try {
      patchTrustedProtectedSnapshot(root, ['.audit/gate-circuit-breaker.json']);
    } catch {}
    return true;
  } catch (err) {
    if (err && err.code === 'ENOENT') return true;
    return false;
  }
}

export const DESKTOP_SCANNER_VERSION = 3;

export const DESKTOP_EXEC_EXT_RE =
  /\.(?:exe|msi|msix|apk|aab|dmg|pkg|appimage|deb|rpm|zip|7z|rar|tar|gz|ime|bat|cmd|ps1|vbs|scr|com|jar)$/i;

const CORE_GUARD_RELS = [
  'hooks/pre-tool.mjs',
  'hooks/post-tool.mjs',
  'hooks/stop.mjs',
  'hooks/run-verified.mjs',
  'core/fs-safety.mjs',
  'core/shell-parse.mjs',
  'core/surface.mjs',
  'core/receipt.mjs',
  'core/danger-guard.mjs',
  'core/robot-registry.mjs',
  'core/blocker-circuit.mjs',
  'core/audit-snapshot.mjs',
  'core/qa-auditor.mjs',
  'core/delivery.mjs',
  'core/remote-trust.mjs',
];

const pickObj = (o, keys) => (isPlainObject(o) ? Object.fromEntries(keys.map((k) => [k, o[k] ?? null])) : null);

export function computeStudioProjectGuardShaFromDoc(d) {
  if (!isPlainObject(d)) return 'INVALID_JSON';
  return sha256Text(
    JSON.stringify({
      ...pickObj(d, [
        'verifySkill',
        'trustModel',
        'visualInspectionPolicy',
        'profiles',
        'defaultTrack',
        'androidTestPackageWhitelist',
      ]),
      android: pickObj(d.android, [
        'testPackageWhitelist',
        'isolatedTestPackages',
        'releasePackageNames',
        'productionPackageNames',
      ]),
      commands: pickObj(d.commands, [
        'robot',
        'fullAccept',
        'accept',
        'fullAcceptByPlatform',
        'preprodDeploy',
        'stagingDeploy',
        'release',
      ]),
    }),
  );
}

export function captureStudioProjectGuardSha(workspaceDir) {
  if (!workspaceDir) return null;
  const p = join(resolve(workspaceDir), '.agents', 'studio-project.json');
  if (!existsSync(p)) return null;
  try {
    return lstatSync(p).isSymbolicLink()
      ? 'SYMLINK_TAMPER'
      : computeStudioProjectGuardShaFromDoc(safeReadJson(p, null));
  } catch {
    return 'READ_ERR';
  }
}

function captureRuntimeGuards(workspaceDir = '') {
  const { geminiCfg } = resolveGeminiPaths();
  const installedModeRoot = join(geminiCfg, 'plugins', 'mengren-master-studio', 'skills', 'pstack-mode');
  const guardBase = existsSync(installedModeRoot) ? installedModeRoot : MODE_ROOT_DIR;
  const pluginFiles = {};
  for (const rel of CORE_GUARD_RELS) {
    const abs = join(guardBase, ...rel.split('/'));
    if (existsSync(abs)) {
      const h = sha256File(abs);
      if (h) pluginFiles[rel] = h;
    }
  }
  return {
    sealKeyGuard: computeSealKeyGuardDigest(),
    pluginGuardBase: normalizePathKey(guardBase),
    pluginCoreSha256: sha256Text(JSON.stringify(pluginFiles)),
    studioProjectGuardSha256: captureStudioProjectGuardSha(workspaceDir),
  };
}

function diffRuntimeGuards(prev, cur) {
  if (!isPlainObject(prev) || !isPlainObject(cur)) return [];
  const out = [];
  const cmp = (k, rel, checkDel = true) => {
    if (prev[k] && prev[k] !== cur[k])
      out.push({
        rel,
        kind: !checkDel || cur[k] ? 'modified' : 'deleted',
        expectedSha256: prev[k],
        actualSha256: cur[k] || null,
      });
  };
  cmp('sealKeyGuard', '<runtime-guard:.studio-seal.key>');
  if (prev.pluginGuardBase && cur.pluginGuardBase === prev.pluginGuardBase && cur.pluginCoreSha256)
    cmp('pluginCoreSha256', '<runtime-guard:plugin-core>', false);
  cmp('studioProjectGuardSha256', '<runtime-guard:.agents/studio-project.json>');
  return out;
}

function readVerifiedSnapshotDoc(root) {
  const snapPath = resolveSnapshotPath(root);
  if (!existsSync(snapPath)) return { exists: false, valid: false, snapPath, doc: null, reason: 'MISSING' };
  const saved = safeReadJson(snapPath, null);
  if (!isPlainObject(saved) || !isPlainObject(saved.files))
    return { exists: true, valid: false, snapPath, doc: null, reason: 'CORRUPT_JSON' };
  if (!verifyReceiptSignature(saved, root))
    return { exists: true, valid: false, snapPath, doc: null, reason: 'SIGNATURE_INVALID' };
  return { exists: true, valid: true, snapPath, doc: saved, reason: null };
}

export function resolveSnapshotBaseDir() {
  if (process.env.STUDIO_GATE_STATE_DIR) return resolve(process.env.STUDIO_GATE_STATE_DIR);
  return join(
    process.env.STUDIO_GEMINI_DIR || join(homedir(), '.gemini'),
    'antigravity',
    'scratch',
    'studio-gate-states',
  );
}

function resolveSnapshotPath(workspaceDir) {
  const baseDir = resolveSnapshotBaseDir();
  ensureDir(baseDir);
  return join(baseDir, `snap-${sha256Text(normalizePathKey(workspaceDir || process.cwd())).slice(0, 16)}.json`);
}

function captureProtectedFileMap(workspaceDir, { includeEvidence = true } = {}) {
  const root = resolve(workspaceDir || process.cwd());
  const auditDir = join(root, '.audit');
  const files = {};
  if (!existsSync(auditDir)) return files;
  const scanDir = (dir, depth = 0) => {
    if (depth > 3 || !existsSync(dir)) return;
    let ents = [];
    try {
      ents = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
      return;
    }
    for (const ent of ents) {
      if (
        ent.name === 'archive' ||
        (!includeEvidence && depth === 0 && ent.name === 'evidence') ||
        ent.isSymbolicLink()
      )
        continue;
      const full = join(dir, ent.name);
      if (ent.isDirectory()) {
        if (['evidence', 'checkpoints', 'receipt-reports'].includes(ent.name)) scanDir(full, depth + 1);
        continue;
      }
      if (!ent.isFile()) continue;
      const rel = normRelPosix(relative(root, full));
      if (!PROTECTED_GATE_FILE_RE.test(rel)) continue;
      try {
        const st = statSync(full);
        files[rel] = {
          size: st.size,
          mtimeMs: Math.floor(st.mtimeMs),
          sha256: st.size <= 4 * 1024 * 1024 ? sha256File(full) : null,
        };
      } catch {}
    }
  };
  scanDir(auditDir, 0);
  return files;
}

export function recordTrustedProtectedSnapshot(workspaceDir) {
  if (!workspaceDir) return null;
  const root = resolve(workspaceDir);
  const snapPath = resolveSnapshotPath(root);
  const doc = {
    schema: 2,
    workspaceDir: root,
    updatedAt: Date.now(),
    files: captureProtectedFileMap(root),
    runtimeGuards: captureRuntimeGuards(root),
  };
  writeSignedSnapshotFile(snapPath, doc, root);
  return { snapPath, doc };
}

export function patchTrustedProtectedSnapshot(workspaceDir, updatedRels = []) {
  if (!workspaceDir) return null;
  const root = resolve(workspaceDir);
  const loaded = readVerifiedSnapshotDoc(root);
  if (loaded.exists && !loaded.valid) return null;
  const targets = new Set();
  let refreshStudioProj = false;
  for (const rawItem of Array.isArray(updatedRels) ? updatedRels : []) {
    const s = String(rawItem || '').trim();
    if (!s) continue;
    const rel = isAbsolute(s) ? normRelPosix(relative(root, resolve(s))) : normRelPosix(s);
    if (!rel || rel.startsWith('..') || isAbsolute(rel)) continue;
    if (rel.toLowerCase() === '.agents/studio-project.json') refreshStudioProj = true;
    if (PROTECTED_GATE_FILE_RE.test(rel)) targets.add(rel);
  }
  if (!loaded.exists) {
    const hasUntracked = Object.keys(captureProtectedFileMap(root)).some(
      (k) => !targets.has(k) && !k.startsWith('.audit/evidence/'),
    );
    return hasUntracked ? null : recordTrustedProtectedSnapshot(root);
  }
  const files = { ...loaded.doc.files };
  for (const rel of targets) {
    const abs = resolve(root, ...rel.split('/'));
    if (!existsSync(abs)) {
      delete files[rel];
      continue;
    }
    try {
      const lst = lstatSync(abs);
      if (lst.isSymbolicLink() || !lst.isFile()) {
        delete files[rel];
        continue;
      }
      const st = statSync(abs);
      files[rel] = {
        size: st.size,
        mtimeMs: Math.floor(st.mtimeMs),
        sha256: st.size <= 4 * 1024 * 1024 ? sha256File(abs) : null,
      };
    } catch {}
  }
  const baseGuards = loaded.doc.runtimeGuards ? { ...loaded.doc.runtimeGuards } : captureRuntimeGuards(root);
  if (refreshStudioProj) baseGuards.studioProjectGuardSha256 = captureStudioProjectGuardSha(root);
  const doc = { schema: 2, workspaceDir: root, updatedAt: Date.now(), files, runtimeGuards: baseGuards };
  writeSignedSnapshotFile(loaded.snapPath, doc, root);
  return { snapPath: loaded.snapPath, doc };
}

function removeApprovedEntriesFromSnapshot(root, removedRels = []) {
  const loaded = readVerifiedSnapshotDoc(root);
  if (!loaded.exists || !loaded.valid) return false;
  const files = { ...loaded.doc.files };
  let mutated = false;
  for (const rawItem of Array.isArray(removedRels) ? removedRels : []) {
    const rel = normRelPosix(rawItem);
    if (rel && Object.prototype.hasOwnProperty.call(files, rel)) {
      delete files[rel];
      mutated = true;
    }
  }
  if (!mutated) return false;
  writeSignedSnapshotFile(
    loaded.snapPath,
    {
      schema: 2,
      workspaceDir: root,
      updatedAt: Date.now(),
      files,
      runtimeGuards: loaded.doc.runtimeGuards || captureRuntimeGuards(root),
    },
    root,
  );
  return true;
}

export function writeProtectedAuditFile(workspaceDir, absPath, data, { isJson = true } = {}) {
  const targetAbs = resolve(absPath);
  ensureDir(dirname(targetAbs));
  if (isJson) atomicWriteJson(targetAbs, data);
  else atomicWriteText(targetAbs, String(data ?? ''));
  if (workspaceDir) {
    try {
      const root = resolve(workspaceDir);
      const rel = normRelPosix(relative(root, targetAbs));
      if (rel && !rel.startsWith('..') && !isAbsolute(rel) && PROTECTED_GATE_FILE_RE.test(rel))
        patchTrustedProtectedSnapshot(root, [rel]);
    } catch {}
  }
  return targetAbs;
}

export function archiveProtectedAuditFile(workspaceDir, absPath, archiveSubDir = '') {
  if (!workspaceDir || !absPath) return { archived: false, dst: null };
  const root = resolve(workspaceDir);
  const srcAbs = resolve(absPath);
  if (!existsSync(srcAbs)) return { archived: false, dst: null };
  try {
    const lst = lstatSync(srcAbs);
    if (lst.isSymbolicLink() || !lst.isFile()) return { archived: false, dst: null };
    const archDir = archiveSubDir ? join(root, '.audit', 'archive', archiveSubDir) : join(root, '.audit', 'archive');
    ensureDir(archDir);
    const dst = join(archDir, basename(srcAbs));
    renameSync(srcAbs, dst);
    const rel = normRelPosix(relative(root, srcAbs));
    if (rel && !rel.startsWith('..') && !isAbsolute(rel) && PROTECTED_GATE_FILE_RE.test(rel))
      patchTrustedProtectedSnapshot(root, [rel]);
    return { archived: true, dst };
  } catch {
    return { archived: false, dst: null };
  }
}

export const captureGovernanceCoreMap = (workspaceDir) =>
  captureProtectedFileMap(workspaceDir, { includeEvidence: false });

export function diffProtectedMaps(prev = {}, current = {}) {
  const driftedFiles = [];
  for (const rel of [...new Set([...Object.keys(prev || {}), ...Object.keys(current || {})])].sort()) {
    const [a, b] = [prev?.[rel], current?.[rel]];
    if (!a && b) driftedFiles.push({ rel, kind: 'added', actualSha256: b.sha256 });
    else if (a && !b) driftedFiles.push({ rel, kind: 'deleted', expectedSha256: a.sha256 });
    else if (a && b && (a.sha256 !== b.sha256 || a.size !== b.size))
      driftedFiles.push({ rel, kind: 'modified', expectedSha256: a.sha256, actualSha256: b.sha256 });
  }
  return driftedFiles;
}

function verifySnap(workspaceDir, coreOnly) {
  if (!workspaceDir)
    return {
      ok: true,
      initialized: false,
      tampered: false,
      driftedFiles: [],
      ...(coreOnly ? { updatedAt: 0, currentCore: {} } : {}),
    };
  const root = resolve(workspaceDir);
  const loaded = readVerifiedSnapshotDoc(root);
  const cur = captureProtectedFileMap(root, { includeEvidence: !coreOnly });
  const extra = (u = 0) => (coreOnly ? { updatedAt: u, currentCore: cur } : {});
  if (loaded.exists && !loaded.valid)
    return {
      ok: false,
      initialized: false,
      tampered: true,
      reason: `SNAPSHOT_${loaded.reason}`,
      driftedFiles: [{ rel: '<snapshot>', kind: 'tampered', reason: loaded.reason }],
      ...extra(),
    };
  if (!loaded.exists) {
    let hasEvidence = false;
    if (coreOnly && !Object.keys(cur).length) {
      try {
        const evDir = join(root, '.audit', 'evidence');
        if (existsSync(evDir))
          hasEvidence = readdirSync(evDir, { withFileTypes: true }).some(
            (e) => e.isFile() && !e.isSymbolicLink() && /\.json$/i.test(e.name),
          );
      } catch {}
    }
    if (Object.keys(cur).length > 0 || hasEvidence)
      return {
        ok: false,
        initialized: false,
        tampered: true,
        reason: 'SNAPSHOT_MISSING_TAMPER',
        driftedFiles: [
          { rel: '<snapshot-missing>', kind: 'deleted' },
          ...Object.keys(cur)
            .slice(0, 9)
            .map((rel) => ({ rel, kind: 'untracked' })),
        ],
        ...extra(),
      };
    recordTrustedProtectedSnapshot(root);
    return { ok: true, initialized: true, tampered: false, driftedFiles: [], ...extra(Date.now()) };
  }
  const saved = coreOnly
    ? Object.fromEntries(Object.entries(loaded.doc.files).filter(([r]) => !r.startsWith('.audit/evidence/')))
    : loaded.doc.files;
  const driftedFiles = [
    ...diffProtectedMaps(saved, cur),
    ...diffRuntimeGuards(loaded.doc.runtimeGuards, captureRuntimeGuards(root)),
  ];
  return {
    ok: !driftedFiles.length,
    initialized: false,
    tampered: driftedFiles.length > 0,
    driftedFiles,
    ...extra(Number(loaded.doc.updatedAt || 0)),
  };
}

export const verifyProtectedSnapshot = (workspaceDir) => verifySnap(workspaceDir, false);
export const verifyGovernanceCoreSnapshot = (workspaceDir) => verifySnap(workspaceDir, true);

const resolveDesktopDir = () =>
  process.env.STUDIO_DESKTOP_DIR ? resolve(process.env.STUDIO_DESKTOP_DIR) : join(homedir(), 'Desktop');
const deskTimestamps = (s) =>
  [
    s?.cycleStartAt,
    s?.firstCodeMutatedAt,
    s?.codeMutatedAt,
    s?.deliveredToDesktopAt,
    s?.lastCandidateBuildAt,
    s?.lastBuildAt,
  ]
    .map(Number)
    .filter((t) => Number.isFinite(t) && t > 0);
const hasActiveDesktopWindow = (s) => deskTimestamps(s).length > 0;
const computeDesktopSessionFloorMs = (s) => {
  const c = deskTimestamps(s);
  if (c.length) return Math.min(...c);
  const u = Number(s?.updatedAt || 0);
  return Number.isFinite(u) && u > 0 ? u : Date.now() - 60_000;
};

export function captureDesktopExecutablesMap(desktopDir = resolveDesktopDir()) {
  const out = {};
  if (!desktopDir || !existsSync(desktopDir)) return out;
  const recordFile = (full, relKey) => {
    try {
      const lst = lstatSync(full);
      if (lst.isSymbolicLink() || !lst.isFile()) return;
      out[relKey] = {
        name: relKey,
        size: lst.size,
        birthtimeMs: Math.floor(lst.birthtimeMs || 0),
        mtimeMs: Math.floor(lst.mtimeMs || 0),
        sha256: lst.size <= 256 * 1024 * 1024 ? sha256File(full) : `${lst.size}:${Math.floor(lst.mtimeMs)}`,
      };
    } catch {}
  };
  let ents = [];
  try {
    ents = readdirSync(desktopDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    return out;
  }
  let subDirCount = 0;
  for (const ent of ents) {
    const full = join(desktopDir, ent.name);
    if (ent.isSymbolicLink()) continue;
    if (ent.isFile()) {
      if (DESKTOP_EXEC_EXT_RE.test(ent.name)) recordFile(full, ent.name);
    } else if (ent.isDirectory() && subDirCount < 32) {
      subDirCount++;
      try {
        for (const se of readdirSync(full, { withFileTypes: true })
          .sort((a, b) => a.name.localeCompare(b.name))
          .slice(0, 64))
          if (se.isFile() && !se.isSymbolicLink() && DESKTOP_EXEC_EXT_RE.test(se.name))
            recordFile(join(full, se.name), `${ent.name}/${se.name}`);
      } catch {}
    }
  }
  return out;
}

export function refreshDesktopBaseline(state, desktopDir = resolveDesktopDir()) {
  if (!isPlainObject(state)) return false;
  Object.assign(state, {
    desktopBaselineExecutables: captureDesktopExecutablesMap(desktopDir),
    desktopBaselineSchema: DESKTOP_SCANNER_VERSION,
    desktopBaselineCapturedAt: Date.now(),
  });
  return true;
}

export function ensureDesktopBaseline(state, desktopDir = resolveDesktopDir()) {
  if (!isPlainObject(state)) return false;
  if (
    isPlainObject(state.desktopBaselineExecutables) &&
    Number(state.desktopBaselineSchema || 0) === DESKTOP_SCANNER_VERSION
  )
    return false;
  const current = captureDesktopExecutablesMap(desktopDir);
  const hasExisting = isPlainObject(state.desktopBaselineExecutables);
  if (!hasExisting && !hasActiveDesktopWindow(state)) {
    state.desktopBaselineExecutables = current;
  } else {
    const floorMs = computeDesktopSessionFloorMs(state);
    const migrated = hasExisting ? { ...state.desktopBaselineExecutables } : {};
    for (const [name, cur] of Object.entries(current)) {
      const prev = migrated[name];
      if (prev && prev.sha256 === cur.sha256 && prev.size === cur.size) migrated[name] = cur;
      else if (
        !prev &&
        Math.max(Number(cur.birthtimeMs || 0), Number(cur.mtimeMs || 0)) > 0 &&
        Math.max(Number(cur.birthtimeMs || 0), Number(cur.mtimeMs || 0)) < floorMs
      )
        migrated[name] = cur;
    }
    state.desktopBaselineExecutables = migrated;
  }
  state.desktopBaselineSchema = DESKTOP_SCANNER_VERSION;
  state.desktopBaselineCapturedAt = Date.now();
  return true;
}

export function isDesktopExecutablePath(filePath, desktopDir = resolveDesktopDir()) {
  if (!filePath || !desktopDir) return null;
  const absTarget = resolve(filePath);
  const rel = normRelPosix(relative(resolve(desktopDir), absTarget));
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) return null;
  const segs = rel.split('/').filter(Boolean);
  return segs.length > 0 && segs.length <= 2 && DESKTOP_EXEC_EXT_RE.test(segs[segs.length - 1])
    ? { rel, abs: absTarget }
    : null;
}

export function recordSessionDesktopWrites(state, convId, files = []) {
  if (!isPlainObject(state) || !Array.isArray(files) || !files.length) return false;
  const key = String(convId || '__default__');
  if (!isPlainObject(state.sessionDesktopWrites)) state.sessionDesktopWrites = {};
  if (!isPlainObject(state.sessionDesktopWrites[key])) state.sessionDesktopWrites[key] = {};
  const bucket = state.sessionDesktopWrites[key];
  let mutated = false;
  const now = Date.now();
  for (const item of files) {
    if (!item?.name) continue;
    bucket[item.name] = { name: item.name, sha256: item.sha256 || null, size: Number(item.size || 0), writtenAt: now };
    mutated = true;
  }
  const keys = Object.keys(state.sessionDesktopWrites);
  if (keys.length > 20) for (const oldK of keys.slice(0, keys.length - 20)) delete state.sessionDesktopWrites[oldK];
  return mutated;
}

export function verifyDesktopDeliveryWhitelist(state, validReceipts = [], desktopDir = resolveDesktopDir(), opts = {}) {
  const wlRes = (unexpectedFiles = [], checked = true) => ({
    ok: !unexpectedFiles.length,
    checked,
    code: !unexpectedFiles.length ? 'OK' : 'DESKTOP_ARTIFACT_NOT_IN_VERIFIED_WHITELIST',
    unexpectedFiles,
  });
  if (!isPlainObject(state)) return { ok: true, checked: false, unexpectedFiles: [] };
  const convId = String(opts?.convId || '');
  const sm = isPlainObject(state.sessionDesktopWrites) ? state.sessionDesktopWrites : null;
  const ownWrites = convId
    ? isPlainObject(sm?.[convId])
      ? sm[convId]
      : null
    : sm && Object.keys(sm).length
      ? Object.values(sm).reduce((acc, m) => (isPlainObject(m) ? { ...acc, ...m } : acc), {})
      : null;
  const allowedShas = new Set();
  for (const rec of Array.isArray(validReceipts) ? validReceipts : []) {
    const doc = rec?.doc || rec;
    for (const s of [
      doc?.artifactSha256,
      ...(Array.isArray(doc?.deliveredArtifactSha256s) ? doc.deliveredArtifactSha256s : []),
    ])
      if (typeof s === 'string' && s.trim()) allowedShas.add(s.trim().toLowerCase());
  }
  const current = captureDesktopExecutablesMap(desktopDir);
  const checkUnexp = (entries) =>
    entries
      .filter(([, cur, fbSha]) => {
        const s = String(cur.sha256 || fbSha || '').toLowerCase();
        return !s || !allowedShas.has(s);
      })
      .map(([name, cur]) => ({ name, sha256: cur.sha256, size: cur.size }));
  if (ownWrites && Object.keys(ownWrites).length)
    return wlRes(
      checkUnexp(
        Object.entries(ownWrites)
          .filter(([n]) => current[n])
          .map(([n, r]) => [n, current[n], r.sha256]),
      ),
    );
  const deliveredBy = String(state.deliveredByConvId || '');
  if (
    opts?.strictSessionOnly === true ||
    (convId && Number(state.deliveredToDesktopAt || 0) <= 0) ||
    (convId && deliveredBy && deliveredBy !== convId)
  )
    return wlRes();
  if (!isPlainObject(state.desktopBaselineExecutables)) {
    if (!hasActiveDesktopWindow(state)) return { ok: true, checked: false, unexpectedFiles: [] };
    ensureDesktopBaseline(state, desktopDir);
  } else if (Number(state.desktopBaselineSchema || 0) < DESKTOP_SCANNER_VERSION)
    ensureDesktopBaseline(state, desktopDir);
  const base = state.desktopBaselineExecutables;
  return wlRes(
    checkUnexp(
      Object.entries(current)
        .filter(([n, cur]) => !(base[n] && base[n].sha256 === cur.sha256 && base[n].size === cur.size))
        .map(([n, cur]) => [n, cur, '']),
    ),
  );
}

function measureDirBytes(dir) {
  if (!dir || !existsSync(dir)) return 0;
  let total = 0;
  const walk = (d) => {
    try {
      for (const ent of readdirSync(d, { withFileTypes: true })) {
        if (ent.isSymbolicLink()) continue;
        const full = join(d, ent.name);
        if (ent.isDirectory()) walk(full);
        else if (ent.isFile())
          try {
            total += lstatSync(full).size;
          } catch {}
      }
    } catch {}
  };
  walk(dir);
  return total;
}

function trimLogFileIfOversized(filePath, maxBytes, keepHeader, dryRun) {
  if (!existsSync(filePath)) return null;
  let st;
  try {
    st = lstatSync(filePath);
  } catch {
    return null;
  }
  if (st.isSymbolicLink() || !st.isFile() || st.size <= maxBytes) return null;
  const lines = readFileSync(filePath, 'utf8').split(/\r?\n/);
  const [header, body] = keepHeader && lines.length ? [lines[0], lines.slice(1)] : ['', lines];
  const cap = Math.max(4096, Math.floor(maxBytes * 0.7));
  const kept = [];
  let acc = header ? Buffer.byteLength(`${header}\n`, 'utf8') : 0;
  for (let i = body.length - 1; i >= 0; i--) {
    const b = Buffer.byteLength(`${body[i]}\n`, 'utf8');
    if (acc + b > cap && kept.length) break;
    kept.push(body[i]);
    acc += b;
  }
  const next = `${(header ? [header, ...kept.reverse()] : kept.reverse()).join('\n').trimEnd()}\n`;
  if (!dryRun) writeFileSync(filePath, next, 'utf8');
  return { file: filePath, beforeBytes: st.size, afterBytes: Buffer.byteLength(next, 'utf8') };
}

function pruneStaleTempGateStates({ dryRun = false, minAgeMs = 1800_000 } = {}) {
  const baseDir = resolveSnapshotBaseDir();
  if (!baseDir || !existsSync(baseDir)) return 0;
  const toKey = (p) => normalizePathKey(p).replace(/\\/g, '/').replace(/\/+$/, '');
  const tmpPre = `${toKey(tmpdir())}/`;
  const now = Date.now();
  let pruned = 0;
  try {
    for (const ent of readdirSync(baseDir, { withFileTypes: true })) {
      if (!ent.isFile() || !/^(?:snap|ws)-[0-9a-f]{16}\.json$/i.test(ent.name)) continue;
      const full = join(baseDir, ent.name);
      try {
        const st = lstatSync(full);
        if (st.isSymbolicLink() || !st.isFile() || now - st.mtimeMs < minAgeMs) continue;
        const wsDir = String(safeReadJson(full, null)?.workspaceDir || '').trim();
        if (!wsDir || !toKey(wsDir).startsWith(tmpPre) || existsSync(wsDir)) continue;
        if (!dryRun) rmSync(full, { force: true });
        pruned++;
      } catch {}
    }
  } catch {}
  return pruned;
}

const GC_TASK_RE =
  /^(?:contract|verify-pass|verify-latest|verify-unexecuted|debug-verify|first-failure|first-requirement-failure|first-entrypoint-failure|entrypoint-evidence|requirement-evidence|requirement-bindings|qa-report|delivery-qualified|interaction-ledger|frozen-candidate|premise-check|gap-report|rework-feedback)-(.+?)\.(?:json|jsonl|md)$/i;

export function runAuditGarbageCollection({
  workspaceDir,
  retentionDays = 7,
  keepRecentTasks = 2,
  keepOrphanReceiptReports = 0,
  maxArchives = 2,
  maxLogBytes = 96 * 1024,
  maxTotalBytes = 512 * 1024,
  includeRework = false,
  dryRun = false,
} = {}) {
  const root = resolve(workspaceDir || process.cwd());
  const auditDir = join(root, '.audit');
  const beforeBytes = measureDirBytes(auditDir);
  const mkRes = (ex = {}) => ({
    ok: true,
    workspaceDir: root,
    dryRun,
    beforeBytes,
    afterBytes: beforeBytes,
    reclaimedBytes: 0,
    removedCount: 0,
    removed: [],
    trimmed: [],
    ...ex,
  });
  if (!existsSync(auditDir)) return mkRes({ beforeBytes: 0, afterBytes: 0 });
  const preSnap = verifyProtectedSnapshot(root);
  if (!preSnap.ok)
    return mkRes({
      ok: false,
      code: 'GC_REFUSED_SNAPSHOT_TAMPERED',
      driftedFiles: preSnap.driftedFiles,
      reason: `快照校验失败 (${preSnap.reason || 'SNAPSHOT_DRIFT'})`,
    });

  const cutoffMs = Date.now() - Math.max(0, Number(retentionDays) || 0) * 86_400_000;
  const [removed, trimmed, taskBuckets, refs, activeTaskIds, plannedRm, deliveredIds] = [
    [],
    [],
    new Map(),
    new Set(),
    new Set(),
    new Set(),
    new Set(),
  ];
  let plannedBytes = beforeBytes;
  const planRm = (abs, rel) => {
    if (plannedRm.has(rel)) return;
    try {
      const st = lstatSync(abs);
      if (st.isSymbolicLink()) return;
      const sz = st.isDirectory() ? measureDirBytes(abs) : st.size;
      if (!dryRun) rmSync(abs, { recursive: true, force: true });
      plannedRm.add(rel);
      removed.push(rel);
      plannedBytes = Math.max(0, plannedBytes - sz);
    } catch {}
  };
  let top = [];
  try {
    top = readdirSync(auditDir, { withFileTypes: true });
  } catch {}
  for (const e of top) {
    if (!e.isFile()) continue;
    const full = join(auditDir, e.name);
    const dm = /^delivery-qualified-(.+)\.json$/i.exec(e.name);
    if (dm && safeReadJson(full, null)?.ok === true) deliveredIds.add(dm[1]);
    if (/^runtime-verify-.+\.json$/i.test(e.name)) {
      const doc = safeReadJson(full, null);
      if (typeof doc?.taskId === 'string' && doc.taskId.trim()) activeTaskIds.add(doc.taskId.trim());
      for (const p of [...(doc?.qaReportPaths || []), ...(doc?.originalQaReportPaths || [])])
        if (typeof p === 'string' && p.trim()) refs.add(normRelPosix(p).toLowerCase());
    }
    const tm = GC_TASK_RE.exec(e.name);
    if (tm) {
      let mt = 0;
      try {
        mt = statSync(full).mtimeMs;
      } catch {}
      const b = taskBuckets.get(tm[1]) || { taskId: tm[1], newestMtime: 0, files: [], isPendingContract: false };
      b.newestMtime = Math.max(b.newestMtime, mt);
      b.files.push({ full, name: e.name, mt });
      if (/^contract-.+\.json$/i.test(e.name)) {
        const cdoc = safeReadJson(full, null);
        if (
          cdoc?.plainRequest?.trim?.() &&
          cdoc.requirements?.length &&
          cdoc.status !== 'completed' &&
          cdoc.status !== 'delivered'
        )
          b.isPendingContract = true;
      }
      taskBuckets.set(tm[1], b);
    }
  }
  const cpDir = join(auditDir, 'checkpoints');
  if (existsSync(cpDir))
    try {
      for (const f of readdirSync(cpDir))
        if (/^latest(?:-[^/\\]+)?\.json$/i.test(f)) {
          const cp = safeReadJson(join(cpDir, f), null);
          if (cp?.taskId && !isCpDone(cp)) activeTaskIds.add(String(cp.taskId));
        }
    } catch {}
  for (const [tid, b] of taskBuckets)
    if (b.isPendingContract && !deliveredIds.has(tid) && b.newestMtime >= cutoffMs) activeTaskIds.add(tid);
  const isRef = (fn, rel) =>
    [...refs].some((rp) => rp === rel || rp.endsWith(`/${fn.toLowerCase()}`) || rp === fn.toLowerCase());
  const tasks = [...taskBuckets.values()].sort((a, b) => b.newestMtime - a.newestMtime);
  const keepN = Number.isFinite(Number(keepRecentTasks)) ? Math.max(1, Number(keepRecentTasks)) : 2;
  const inactiveTasks = tasks.filter((b) => !activeTaskIds.has(b.taskId));
  inactiveTasks.forEach((b, i) => {
    if (i >= keepN || (i >= 1 && b.newestMtime < cutoffMs)) for (const f of b.files) planRm(f.full, `.audit/${f.name}`);
  });
  const listSub = (sub, filesOnly = true) => {
    const d = join(auditDir, sub);
    if (!existsSync(d)) return [];
    try {
      return readdirSync(d, { withFileTypes: true })
        .filter((e) => !filesOnly || e.isFile())
        .map((e) => ({
          name: e.name,
          full: join(d, e.name),
          rel: `.audit/${sub}/${e.name}`.toLowerCase(),
          mt: statSync(join(d, e.name)).mtimeMs,
        }))
        .sort((a, b) => b.mt - a.mt);
    } catch {
      return [];
    }
  };
  const remOrphans = [];
  let oSeen = 0;
  const keepO = Math.max(0, Number(keepOrphanReceiptReports) || 0);
  for (const f of listSub('receipt-reports')) {
    if (isRef(f.name, f.rel)) continue;
    if (++oSeen > keepO || f.mt < cutoffMs) planRm(f.full, `.audit/receipt-reports/${f.name}`);
    else remOrphans.push(f);
  }
  for (const f of listSub('evidence'))
    if (!isRef(f.name, f.rel) && (/^(?:tmp[-_]|temp[-_])|partial/i.test(f.name) || f.mt < cutoffMs))
      planRm(f.full, `.audit/evidence/${f.name}`);
  for (const f of listSub('archive', false).slice(Math.max(1, Number(maxArchives) || 2)))
    planRm(f.full, `.audit/archive/${f.name}`);
  if (includeRework && existsSync(join(auditDir, 'rework'))) planRm(join(auditDir, 'rework'), '.audit/rework');
  const trimLogs = (capB, pairs) => {
    for (const [rel, kh] of pairs) {
      const t = trimLogFileIfOversized(join(auditDir, rel), capB, kh, dryRun);
      if (t) {
        trimmed.push({ file: `.audit/${rel}`, beforeBytes: t.beforeBytes, afterBytes: t.afterBytes });
        plannedBytes = Math.max(0, plannedBytes - Math.max(0, t.beforeBytes - t.afterBytes));
      }
    }
  };
  trimLogs(maxLogBytes, [
    ['decisions.tsv', true],
    ['agent_collab_log.md', false],
    ['gate-hook-errors.jsonl', false],
    ['checkpoints/history.jsonl', false],
  ]);
  const cap = Number(maxTotalBytes);
  const over = () => Number.isFinite(cap) && cap > 0 && plannedBytes > cap;
  if (over()) {
    for (const f of remOrphans) if (over() && existsSync(f.full)) planRm(f.full, `.audit/receipt-reports/${f.name}`);
    for (let i = Math.min(keepN, inactiveTasks.length) - 1; i >= 1 && over(); i--)
      for (const f of inactiveTasks[i].files) if (existsSync(f.full)) planRm(f.full, `.audit/${f.name}`);
    if (over())
      trimLogs(Math.min(maxLogBytes, 65536), [
        ['agent_collab_log.md', false],
        ['decisions.tsv', true],
      ]);
  }
  const budgetExceededProtected = over();
  const prunedTempGateStates = pruneStaleTempGateStates({ dryRun });
  if (!dryRun && removed.length)
    try {
      removeApprovedEntriesFromSnapshot(root, removed);
    } catch {}
  const afterBytes = dryRun ? beforeBytes : measureDirBytes(auditDir);
  return mkRes({
    afterBytes,
    reclaimedBytes: Math.max(0, beforeBytes - afterBytes),
    removedCount: removed.length,
    removed,
    trimmed,
    prunedTempGateStates,
    ...(budgetExceededProtected ? { budgetExceededProtected: true, plannedAfterBytes: plannedBytes } : {}),
  });
}

const TOKEN_CHECK_CACHE = new Map();
const TOKEN_CACHE_TTL_MS = 10 * 60 * 1000;
const NEGATIVE_CACHE_TTL_MS = 60 * 1000;

function sha256Short(input) {
  return createHash('sha256').update(`studio-gh-v1:${input}`, 'utf8').digest('hex').slice(0, 16);
}

function parseHttpCode(val) {
  const n = Number(val);
  return Number.isInteger(n) && n >= 100 && n <= 599 ? n : null;
}

function extractHttpStatus(resp) {
  if (!isPlainObject(resp)) return null;
  const direct = parseHttpCode(resp.httpStatus) ?? parseHttpCode(resp.status);
  if (direct !== null) return direct;
  const m = String(resp.error || '').match(/HTTP\s+(\d{3})/i);
  return m ? parseHttpCode(m[1]) : null;
}

export function extractValidChecksDetailed(rsc) {
  if (!isPlainObject(rsc)) return [];
  const byCtx = new Map();
  for (const item of Array.isArray(rsc.checks) ? rsc.checks : []) {
    const ctx = typeof item === 'string' ? item.trim() : typeof item?.context === 'string' ? item.context.trim() : '';
    if (!ctx) continue;
    const appId = isPlainObject(item) && Number.isInteger(item.app_id) ? item.app_id : null;
    byCtx.set(ctx, { context: ctx, appId });
  }
  for (const c of Array.isArray(rsc.contexts) ? rsc.contexts : []) {
    const ctx = typeof c === 'string' ? c.trim() : '';
    if (ctx && !byCtx.has(ctx)) byCtx.set(ctx, { context: ctx, appId: null });
  }
  return [...byCtx.values()];
}

export function deriveRequiredChecksFromWorkflows(rootDir) {
  const wfDir = join(resolve(rootDir || process.cwd()), '.github', 'workflows');
  if (!existsSync(wfDir)) return [];
  const [checks, seen] = [[], new Set()];
  const push = (c) => {
    const t = String(c || '').trim();
    if (t && !seen.has(t)) (seen.add(t), checks.push(t));
  };
  let files = [];
  try {
    files = readdirSync(wfDir)
      .filter((f) => /\.(?:ya?ml)$/i.test(f))
      .sort();
  } catch {
    return [];
  }
  for (const file of files) {
    let lines = [];
    try {
      lines = readFileSync(join(wfDir, file), 'utf8').split(/\r?\n/);
    } catch {
      continue;
    }
    let [inJ, jInd, cur] = [false, -1, null];
    const flush = () => {
      if (!cur) return;
      const base = cur.n || cur.id;
      const dims = cur.d.filter((x) => x.length);
      if (!dims.length) push(base);
      else
        dims
          .reduce((acc, d) => acc.flatMap((c) => d.map((v) => [...c, v])), [[]])
          .forEach((c) => push(`${base} (${c.join(', ')})`));
      cur = null;
    };
    for (const raw of lines) {
      const s = raw.replace(/#.*$/, '');
      if (!s.trim()) continue;
      const [ind, tr] = [s.length - s.trimStart().length, s.trim()];
      if (ind === 0) {
        flush();
        [inJ, jInd] = [tr === 'jobs:', -1];
        continue;
      }
      if (!inJ) continue;
      if (jInd === -1 || ind <= jInd) {
        const jm = /^([A-Za-z0-9_-]+):\s*$/.exec(tr);
        if (jm) (flush(), (jInd = ind), (cur = { id: jm[1], n: '', m: -1, d: [] }));
        continue;
      }
      if (!cur) continue;
      if (cur.m !== -1 && ind <= cur.m) cur.m = -1;
      if (cur.m !== -1) {
        const dm = /^([A-Za-z0-9_-]+):\s*\[([^\]]+)\]\s*$/.exec(tr);
        if (dm && !/^(?:include|exclude)$/i.test(dm[1]))
          cur.d.push(
            dm[2]
              .split(',')
              .map((v) => v.trim().replace(/^["']|["']$/g, ''))
              .filter(Boolean),
          );
        continue;
      }
      if (ind === jInd + 2) {
        const nm = /^name:\s*(.+)$/.exec(tr);
        if (nm && !/\$\{\{/.test(nm[1])) cur.n = nm[1].trim().replace(/^["']|["']$/g, '');
      }
      if (tr === 'matrix:') cur.m = ind;
    }
    flush();
  }
  return checks;
}

export function resolveEffectiveRemoteTrustPolicy(workspaceDir) {
  const root = workspaceDir ? resolve(workspaceDir) : '';
  const tm = root ? loadProjectProfile(root)?.trustModel : null;
  const eb = isPlainObject(tm) ? String(tm.expectedBranch || tm.protectedBranch || '').trim() : '';
  const expC = isPlainObject(tm) && Array.isArray(tm.requiredChecks) ? tm.requiredChecks.filter(Boolean) : [];
  const derC = !expC.length && root ? deriveRequiredChecksFromWorkflows(root) : [];
  const rc = expC.length ? expC : derC;
  const expA =
    isPlainObject(tm) && Array.isArray(tm.allowedAppIds)
      ? tm.allowedAppIds.map(Number).filter((n) => Number.isInteger(n) && n > 0)
      : [];
  const apps = expA.length ? expA : derC.length ? [15368] : [];
  return {
    ...(eb && { expectedBranch: eb }),
    ...(rc.length && { requiredChecks: rc }),
    ...(apps.length && { allowedAppIds: apps }),
    ...(derC.length && { derivedFromWorkflows: true }),
  };
}

function readTrustModelPolicy(ws) {
  const { expectedBranch, requiredChecks, allowedAppIds } = resolveEffectiveRemoteTrustPolicy(ws);
  return {
    ...(expectedBranch && { expectedBranch }),
    ...(requiredChecks?.length && { requiredChecks }),
    ...(allowedAppIds?.length && { allowedAppIds }),
  };
}

function computeRemoteCacheKey(owner, repo, policy = null) {
  const base = `${owner}/${repo}`.toLowerCase();
  return !isPlainObject(policy) || !Object.keys(policy).length
    ? base
    : `${base}|${sha256Short(JSON.stringify(policy))}`;
}

const NON_VERIFICATION_CHECK_RE =
  /^(?:docs?[-_ ]?only|markdown[-_ ]?lint|spell[-_ ]?check|changelog[-_ ]?only|labeler)$/i;

function validateCheckPolicy(detailed, { requiredChecks = [], allowedAppIds = [] } = {}, addI) {
  const normA = (Array.isArray(allowedAppIds) ? allowedAppIds : [])
    .map(Number)
    .filter((n) => Number.isInteger(n) && n > 0);
  const byCtx = new Map(detailed.map((c) => [c.context, c]));
  const reqList = Array.isArray(requiredChecks) ? requiredChecks : [];
  let ok = true;
  const chkApp = (ctx, appId, apps) => {
    if (appId === -1 || (apps.length && (appId === null || appId < 0 || !apps.includes(appId)))) {
      ok = false;
      addI('REQUIRED_STATUS_CHECK_APP_MISMATCH', `${ctx} app_id=${String(appId)}`);
    }
  };
  for (const r of reqList) {
    const ctx = typeof r === 'string' ? r.trim() : typeof r?.context === 'string' ? r.context.trim() : '';
    if (!ctx) continue;
    const f = byCtx.get(ctx);
    if (!f) ((ok = false), addI('REQUIRED_STATUS_CHECK_MISSING', `缺检查: ${ctx}`));
    else chkApp(ctx, f.appId, isPlainObject(r) && Number.isInteger(r.appId) ? [r.appId] : normA);
  }
  if (!reqList.length) {
    for (const c of detailed) chkApp(c.context, c.appId, normA);
    if (detailed.length && detailed.every((c) => NON_VERIFICATION_CHECK_RE.test(c.context))) {
      ok = false;
      addI('REQUIRED_STATUS_CHECK_INSUFFICIENT_DOCS_ONLY', detailed.map((c) => c.context).join(','));
    }
  }
  return ok;
}

const matchGlobRef = (pat, ref) => {
  const [p, r] = [String(pat || '').trim(), String(ref || '').trim()];
  if (!p || !r) return false;
  if (p === '~ALL' || p === 'refs/tags/*' || p === r) return true;
  return new RegExp(`^${p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`).test(r);
};

const tagProbes = (t) => ['0.1.0', '1.0.0', '2.0.0', '3.0.2', '3.0.3', '99.0.0'].map((v) => t.replace(/\*/g, v));

const refPatternCoversTag = (pat, target) => {
  const [p, t] = [String(pat || '').trim(), String(target || 'refs/tags/v*').trim()];
  if (!p) return false;
  if (p === '~ALL' || p === 'refs/tags/*' || p === t) return true;
  return t.includes('*') ? tagProbes(t).every((pr) => matchGlobRef(p, pr)) : matchGlobRef(p, t);
};

const excludeHitsTargetTag = (excPat, target) => {
  const [e, t] = [String(excPat || '').trim(), String(target || 'refs/tags/v*').trim()];
  if (!e) return false;
  if (matchGlobRef(e, t)) return true;
  return t.includes('*') && (matchGlobRef(t, e) || tagProbes(t).some((pr) => matchGlobRef(e, pr)));
};

export function evaluateTagRulesetProtection(resp, { targetTagRef = 'refs/tags/v*', detailById = null } = {}) {
  const mk = (ok, status, tagProtection = status, matchedRulesets = [], issues = [], advisories = []) => ({
    ok,
    status,
    tagProtection,
    matchedRulesets,
    issues,
    advisories,
  });
  if (!resp) return mk(true, 'not_checked');
  if (!resp.ok || !Array.isArray(resp.data))
    return mk(
      true,
      'unverifiable_low_privilege',
      'unverifiable_low_privilege',
      [],
      [],
      [{ code: 'TAG_RULESET_UNVERIFIABLE_LOW_PRIVILEGE', detail: 'low_privilege' }],
    );
  const active = resp.data.filter((r) => r?.target === 'tag' && r?.enforcement === 'active');
  if (!active.length)
    return mk(false, 'none', 'none', [], [{ code: 'TAG_RULESET_NOT_CONFIGURED', detail: targetTagRef }]);
  const [matched, prot] = [[], toSet('deletion non_fast_forward update')];
  let unv = false;
  for (const r of active) {
    const d = detailById?.[r.id] || r;
    if (!isPlainObject(d.conditions?.ref_name) || !Array.isArray(d.rules)) {
      unv = true;
      continue;
    }
    const [inc, exc] = [d.conditions.ref_name.include || [], d.conditions.ref_name.exclude || []];
    const rt = d.rules.map((x) => String(x?.type || '').trim()).filter((t) => prot.has(t));
    const rtSet = new Set(rt);
    if (
      inc.some((p) => refPatternCoversTag(p, targetTagRef)) &&
      !exc.some((p) => excludeHitsTargetTag(p, targetTagRef)) &&
      rtSet.has('deletion') &&
      (rtSet.has('non_fast_forward') || rtSet.has('update'))
    )
      matched.push({ id: d.id, name: d.name || '', rules: rt, include: inc });
  }
  return matched.length
    ? mk(true, 'verified_active', `verified_rulesets:${matched.length}`, matched)
    : unv
      ? mk(
          true,
          'unverifiable_low_privilege',
          'unverifiable_low_privilege',
          [],
          [],
          [{ code: 'TAG_RULESET_DETAIL_UNVERIFIABLE', detail: 'low_privilege' }],
        )
      : mk(
          false,
          'insufficient',
          'insufficient',
          [],
          [{ code: 'TAG_RULESET_SCOPE_OR_RULES_INSUFFICIENT', detail: targetTagRef }],
        );
}

export function evaluateCommitCiProof({
  targetCommitSha = null,
  requiredChecks = [],
  allowedAppIds = [],
  checkRunsResp = null,
} = {}) {
  const sha = typeof targetCommitSha === 'string' && targetCommitSha.trim() ? targetCommitSha.trim() : null;
  const mk = (checked, ok, status, extra = {}) => ({
    checked,
    ok,
    targetCommitSha: sha,
    status,
    observedRuns: [],
    missingChecks: [],
    failedChecks: [],
    issues: [],
    advisories: [],
    ...extra,
  });
  if (!sha) return mk(false, null, 'not_requested');
  if (!checkRunsResp)
    return mk(false, false, 'not_checked', {
      issues: [{ code: 'TARGET_COMMIT_CI_NOT_CHECKED', detail: sha.slice(0, 12) }],
    });
  if (!checkRunsResp.ok || !isPlainObject(checkRunsResp.data)) {
    const lp = extractHttpStatus(checkRunsResp) === 403;
    return mk(false, false, lp ? 'unverifiable_low_privilege' : 'missing', {
      issues: [
        {
          code: lp ? 'TARGET_COMMIT_CI_UNVERIFIABLE_LOW_PRIVILEGE' : 'TARGET_COMMIT_NOT_FOUND_OR_NO_CI',
          detail: `${sha.slice(0, 12)}:${checkRunsResp.error || 'ERR'}`,
        },
      ],
    });
  }
  const normA = (Array.isArray(allowedAppIds) ? allowedAppIds : [])
    .map(Number)
    .filter((n) => Number.isInteger(n) && n > 0);
  const byName = new Map();
  const [issues, missingChecks, failedChecks] = [[], [], []];
  const runTs = (r) => {
    const t = Date.parse(r?.completed_at || r?.started_at || '');
    return Number.isFinite(t) ? t : 0;
  };
  const isNewerRun = (cand, prev) => {
    if (!prev) return true;
    const [tc, tp] = [runTs(cand), runTs(prev)];
    if (tc !== tp) return tc > tp;
    const [ic, ip] = [Number(cand?.id || 0), Number(prev?.id || 0)];
    if (ic !== ip) return ic > ip;
    return cand?.status === 'completed' && cand?.conclusion !== 'success';
  };
  for (const r of Array.isArray(checkRunsResp.data.check_runs) ? checkRunsResp.data.check_runs : []) {
    const name = String(r?.name || '').trim();
    if (!name) continue;
    const rSha = typeof r?.head_sha === 'string' && r.head_sha.trim() ? r.head_sha.trim() : '';
    if (rSha && rSha.toLowerCase() !== sha.toLowerCase()) {
      issues.push({
        code: 'TARGET_COMMIT_CI_HEAD_SHA_MISMATCH',
        detail: `${name}:${rSha.slice(0, 12)}!=${sha.slice(0, 12)}`,
      });
      failedChecks.push(name);
      continue;
    }
    const prev = byName.get(name);
    if (isNewerRun(r, prev)) {
      byName.set(name, {
        name,
        id: Number(r?.id || 0),
        completed_at: r?.completed_at || null,
        started_at: r?.started_at || null,
        head_sha: rSha || null,
        status: r.status || '',
        conclusion: r.conclusion || null,
        appId: Number.isInteger(r?.app?.id) ? r.app.id : null,
      });
    }
  }
  const observedRuns = [...byName.values()];
  const reqNames = (Array.isArray(requiredChecks) ? requiredChecks : [])
    .map((r) => (typeof r === 'string' ? r.trim() : typeof r?.context === 'string' ? r.context.trim() : ''))
    .filter(Boolean);
  const badApp = (id) => id === -1 || (normA.length && (id === null || !normA.includes(id)));
  if (reqNames.length) {
    for (const rn of reqNames) {
      const r = byName.get(rn);
      if (!r) (missingChecks.push(rn), issues.push({ code: 'TARGET_COMMIT_CI_CHECK_MISSING', detail: rn }));
      else if (r.status !== 'completed' || r.conclusion !== 'success')
        (failedChecks.push(rn),
          issues.push({ code: 'TARGET_COMMIT_CI_CHECK_NOT_SUCCESS', detail: `${rn}:${r.status}/${r.conclusion}` }));
      else if (badApp(r.appId))
        (failedChecks.push(rn), issues.push({ code: 'TARGET_COMMIT_CI_APP_MISMATCH', detail: `${rn}:${r.appId}` }));
    }
  } else if (
    !observedRuns.some(
      (r) =>
        r.status === 'completed' &&
        r.conclusion === 'success' &&
        !badApp(r.appId) &&
        !NON_VERIFICATION_CHECK_RE.test(r.name),
    )
  ) {
    issues.push({ code: 'TARGET_COMMIT_CI_NO_SUCCESS_RUNS', detail: sha.slice(0, 12) });
  }
  return mk(true, !issues.length, !issues.length ? 'verified' : 'failed', {
    observedRuns,
    missingChecks,
    failedChecks,
    issues,
  });
}

const isProtectionNotFound = (r) =>
  Boolean(r && !r.ok && (extractHttpStatus(r) === 404 || /branch\s+not\s+protected/i.test(String(r.error || ''))));

function classifyProtection403(repoResp, protectionResp) {
  const no = (kind = null) => ({ allowFallback: false, kind });
  if (
    !repoResp?.ok ||
    !isPlainObject(repoResp.data) ||
    !protectionResp ||
    protectionResp.ok ||
    extractHttpStatus(protectionResp) !== 403
  )
    return no();
  const s = String(protectionResp.error || '');
  if (/rate\s*limit|abuse\s*detection|secondary\s*rate/i.test(s)) return no('rate_limit');
  if (/saml|single\s*sign[- ]?on|\bsso\b/i.test(s)) return no('sso');
  if (/ip\s*allow\s*list|allowlist/i.test(s)) return no('ip_allowlist');
  if (/\bResource not accessible by personal access token\b/i.test(s)) return { allowFallback: true, kind: 'pat_403' };
  if (/\bMust have admin rights to Repository\b/i.test(s))
    return repoResp.data?.permissions?.admin === false
      ? { allowFallback: true, kind: 'non_admin_403' }
      : no('contradictory_non_admin_403');
  return no('generic_403');
}

function buildProtectionWarning(
  branch,
  { tokenAdmin, protectedBranch, hasRequiredChecks, enforceAdmins, allowForcePushes },
) {
  const msgs = [
    tokenAdmin === true && 'admin=true',
    !protectedBranch && `${branch} unprotected`,
    protectedBranch && !hasRequiredChecks && `${branch} no-checks`,
    protectedBranch && !enforceAdmins && `${branch} enforce_admins=false`,
    protectedBranch && allowForcePushes === true && `${branch} allow_force_pushes=true`,
  ].filter(Boolean);
  return msgs.length ? `🔴 [安全告警] ${msgs.join(', ')} (最小权限+Enforce for administrators)` : '';
}

export function parseGhApiProbe(r) {
  const err = (status, httpStatus, error) => ({
    ok: false,
    status,
    httpStatus,
    error: String(error).slice(0, 300),
    data: null,
  });
  if (!r || typeof r !== 'object') return err(-1, null, 'EMPTY_SPAWN_RESULT');
  if (r.error) return err(-1, null, r.error.message || r.error);
  const [so, se] = [String(r.stdout || ''), String(r.stderr || '')];
  if (r.status === 0) {
    try {
      return { ok: true, status: 0, httpStatus: 200, error: null, data: JSON.parse(so) };
    } catch (e) {
      return err(1, 200, `JSON_PARSE_FAILED:${e instanceof Error ? e.message : String(e)}`);
    }
  }
  let [pm, ph] = ['', null];
  if (so.trim())
    try {
      const j = JSON.parse(so);
      if (isPlainObject(j))
        ((pm = typeof j.message === 'string' ? j.message.trim() : ''), (ph = parseHttpCode(j.status)));
    } catch {}
  const hm = (se.match(/\(HTTP\s+(\d{3})\)/i) || so.match(/\(HTTP\s+(\d{3})\)/i))?.[1];
  return err(r.status ?? 1, (hm ? parseHttpCode(hm) : null) ?? ph, se.trim() || pm || so.trim() || 'GH_API_FAILED');
}

export const shouldProbeBranchFallback = (repoResp, protectionResp) =>
  classifyProtection403(repoResp, protectionResp).allowFallback;

export function evaluateGitHubProtectionProbe({
  branch = 'main',
  expectedBranch = '',
  repoResp = null,
  protectionResp = null,
  branchResp = null,
  remoteUrl = null,
  requiredChecks = [],
  allowedAppIds = [],
} = {}) {
  const [issues, advisories] = [[], []];
  const addI = (code, detail) => issues.push({ code, detail });
  const r = {
    checked: false,
    branch,
    source: 'unverified',
    tokenAdmin: null,
    tokenPrivilegeProof: 'unverified',
    protectedBranch: false,
    hasRequiredChecks: false,
    observedChecks: [],
    enforceAdmins: false,
    enforcementLevel: 'unknown',
    forcePushPolicy: 'unknown',
    allowForcePushes: null,
    remoteUrl: remoteUrl || null,
    issues,
    advisories,
    reason: '',
  };
  if (expectedBranch && expectedBranch !== branch) addI('TARGET_BRANCH_MISMATCH', `${branch}!=${expectedBranch}`);
  if (!repoResp?.ok || !isPlainObject(repoResp.data)) {
    addI('TOKEN_PERMISSION_UNVERIFIED', repoResp?.error || 'GH_API_FAILED');
    if (!protectionResp?.ok || !isPlainObject(protectionResp.data))
      addI(
        isProtectionNotFound(protectionResp) ? 'BRANCH_PROTECTION_NOT_ENABLED' : 'BRANCH_PROTECTION_UNVERIFIABLE',
        `${branch}:${protectionResp?.error || 'GH_API_FAILED'}`,
      );
    r.reason = 'TOKEN_PERMISSION_UNVERIFIABLE';
  } else {
    const repoAdmin = repoResp.data?.permissions?.admin === true;
    const cls403 = classifyProtection403(repoResp, protectionResp);
    const setPriv = () => {
      r.tokenAdmin = repoAdmin;
      r.tokenPrivilegeProof = repoAdmin ? 'admin_endpoint_accessible' : 'repo_role_non_admin';
      if (repoAdmin) addI('TOKEN_HAS_ADMIN_PERMISSION', 'admin=true');
    };
    if (protectionResp?.ok && isPlainObject(protectionResp.data)) {
      const p = protectionResp.data;
      const obs = extractValidChecksDetailed(p.required_status_checks);
      const ea = p.enforce_admins?.enabled === true;
      const fp = p.allow_force_pushes?.enabled === true;
      Object.assign(r, {
        checked: true,
        source: 'protection_endpoint',
        protectedBranch: true,
        observedChecks: obs,
        hasRequiredChecks: obs.length > 0 && validateCheckPolicy(obs, { requiredChecks, allowedAppIds }, addI),
        enforceAdmins: ea,
        enforcementLevel: ea ? 'everyone' : 'non_admins',
        allowForcePushes: fp,
        forcePushPolicy: fp ? 'allowed' : 'forbidden',
      });
      setPriv();
      if (!obs.length) addI('REQUIRED_STATUS_CHECKS_MISSING', branch);
      if (!ea) addI('ENFORCE_ADMINS_DISABLED', branch);
      if (fp) addI('FORCE_PUSH_ALLOWED', branch);
    } else if (isProtectionNotFound(protectionResp)) {
      Object.assign(r, { checked: true, source: 'protection_endpoint' });
      addI('BRANCH_PROTECTION_NOT_ENABLED', `${branch}:${protectionResp?.error || 'HTTP_404'}`);
      setPriv();
    } else if (cls403.allowFallback) {
      r.tokenAdmin = false;
      r.tokenPrivilegeProof = cls403.kind === 'pat_403' ? 'pat_admin_endpoint_403' : 'repo_role_non_admin';
      if (!branchResp?.ok || !isPlainObject(branchResp.data)) {
        r.reason = 'BRANCH_FALLBACK_FAILED';
        addI('BRANCH_PROTECTION_UNVERIFIABLE', `${branch}:${branchResp?.error || r.reason}`);
      } else {
        const br = branchResp.data;
        const pb = br.protected === true && br.protection?.enabled === true;
        Object.assign(r, { checked: true, source: 'branch_fallback', protectedBranch: pb });
        if (!pb) addI('BRANCH_PROTECTION_NOT_ENABLED', `${branch}:${br.protected}/${br.protection?.enabled}`);
        else {
          const rsc = br.protection?.required_status_checks;
          const rl = typeof rsc?.enforcement_level === 'string' ? rsc.enforcement_level.trim() : '';
          const el = /^(?:everyone|non_admins|off)$/.test(rl) ? rl : 'unknown';
          const obs = extractValidChecksDetailed(rsc);
          Object.assign(r, {
            enforcementLevel: el,
            enforceAdmins: el === 'everyone',
            observedChecks: obs,
            hasRequiredChecks:
              el !== 'off' && obs.length > 0 && validateCheckPolicy(obs, { requiredChecks, allowedAppIds }, addI),
            forcePushPolicy: 'unverifiable_low_privilege',
          });
          advisories.push({ code: 'FORCE_PUSH_POLICY_UNVERIFIABLE_LOW_PRIVILEGE', detail: 'low_privilege_token' });
          if (el === 'off' || !obs.length) addI('REQUIRED_STATUS_CHECKS_MISSING', branch);
          if (el !== 'everyone') addI('ENFORCE_ADMINS_DISABLED', `${branch}:${el}`);
        }
      }
    } else {
      const hs = extractHttpStatus(protectionResp);
      r.reason = cls403.kind
        ? `PROTECTION_HTTP_403_${cls403.kind.toUpperCase()}`
        : hs
          ? `PROTECTION_HTTP_${hs}`
          : 'BRANCH_PROTECTION_UNVERIFIABLE';
      addI('BRANCH_PROTECTION_UNVERIFIABLE', `${branch}:${r.reason}:${protectionResp?.error || 'GH_API_FAILED'}`);
    }
  }
  const ok = r.checked && !issues.length;
  return {
    ...r,
    ok,
    verificationState: !ok
      ? 'failed'
      : r.source === 'branch_fallback' || r.forcePushPolicy === 'unverifiable_low_privilege'
        ? 'partial_restricted'
        : 'verified',
    reason: r.reason || (ok ? 'OK' : issues[0]?.code || 'UNVERIFIED'),
    warning: !ok && r.checked ? buildProtectionWarning(branch, r) : '',
  };
}

export function computeGhEnvSourceFingerprint() {
  const rawEnv = String(process.env.GH_TOKEN || process.env.GITHUB_TOKEN || '').trim();
  if (rawEnv) return `env:${sha256Short(rawEnv)}`;
  const candidates = [
    process.env.GH_CONFIG_DIR ? join(process.env.GH_CONFIG_DIR, 'hosts.yml') : null,
    process.env.APPDATA ? join(process.env.APPDATA, 'GitHub CLI', 'hosts.yml') : null,
    join(homedir(), '.config', 'gh', 'hosts.yml'),
  ];
  for (const p of candidates) {
    if (!p) continue;
    try {
      const st = statSync(p);
      if (st.isFile()) return `cfg:${sha256Short(`${st.mtimeMs}:${st.size}`)}`;
    } catch {}
  }
  return 'none';
}

function computeGhTokenFingerprint() {
  const rawEnv = String(process.env.GH_TOKEN || process.env.GITHUB_TOKEN || '').trim();
  if (rawEnv) return computeGhEnvSourceFingerprint();
  try {
    const r = spawnSync('gh', ['auth', 'token'], {
      encoding: 'utf8',
      timeout: 800,
      windowsHide: true,
    });
    if (r.status === 0) {
      const trimmed = String(r.stdout || '').trim();
      if (trimmed) return `tok:${sha256Short(trimmed)}`;
    }
  } catch {}
  return null;
}

function isCacheEntryFresh(entry, now = Date.now()) {
  if (!isPlainObject(entry) || !isPlainObject(entry.result)) return false;
  const at = Number(entry.at || 0);
  if (at <= 0) return false;
  const ttl =
    Number.isFinite(Number(entry.ttlMs)) && Number(entry.ttlMs) > 0
      ? Number(entry.ttlMs)
      : entry.result.checked === false
        ? NEGATIVE_CACHE_TTL_MS
        : TOKEN_CACHE_TTL_MS;
  return now - at < ttl;
}

function isCacheEntryMatchingFingerprints(entry, { envSourceFp = null, tokenFp = null } = {}) {
  if (!isPlainObject(entry)) return false;
  if (typeof entry.envSourceFp === 'string' && entry.envSourceFp && envSourceFp && entry.envSourceFp !== envSourceFp) {
    return false;
  }
  if (typeof entry.tokenFp === 'string' && entry.tokenFp && tokenFp && entry.tokenFp !== tokenFp) {
    return false;
  }
  return true;
}

function resolveRemoteTrustCachePath() {
  const baseDir = resolveSnapshotBaseDir();
  ensureDir(baseDir);
  return join(baseDir, 'remote-trust-cache.json');
}

function readDiskRemoteTrustCacheEntry(cacheKey, { envSourceFp = null, tokenFp = null } = {}) {
  try {
    const cachePath = resolveRemoteTrustCachePath();
    const doc = safeReadJson(cachePath, null);
    if (!isPlainObject(doc)) return null;
    const entry = doc[cacheKey];
    if (!isCacheEntryFresh(entry)) return null;
    if (!verifyReceiptSignature(entry, '')) return null;
    if (!isCacheEntryMatchingFingerprints(entry, { envSourceFp, tokenFp })) return null;
    return entry;
  } catch {
    return null;
  }
}

function writeDiskRemoteTrustCacheEntry(cacheKey, result, { envSourceFp = null, tokenFp = null } = {}) {
  try {
    const cachePath = resolveRemoteTrustCachePath();
    const doc = safeReadJson(cachePath, null);
    const [next, now] = [{}, Date.now()];
    if (isPlainObject(doc))
      for (const [k, v] of Object.entries(doc))
        if (isCacheEntryFresh(v, now) && verifyReceiptSignature(v, '')) next[k] = v;
    const ex = next[cacheKey];
    if (
      result?.checked === false &&
      isPlainObject(ex) &&
      ex.envSourceFp === envSourceFp &&
      (!ex.tokenFp || !tokenFp || ex.tokenFp === tokenFp) &&
      isCacheEntryFresh(ex, now) &&
      ex.result?.checked === true
    )
      return ex;
    next[cacheKey] = {
      at: now,
      ttlMs: result?.checked === false ? NEGATIVE_CACHE_TTL_MS : TOKEN_CACHE_TTL_MS,
      envSourceFp: envSourceFp || null,
      tokenFp: tokenFp || null,
      result,
    };
    writeSignedRemoteTrustCacheFile(cachePath, next);
    return next[cacheKey];
  } catch {
    return null;
  }
}

function evaluateMockTokenInfo(rawMock) {
  try {
    const m = JSON.parse(rawMock);
    const [admin, protectedBranch, enforceAdmins, hasRequiredChecks] = [
      m.admin === true,
      m.protectedBranch !== false,
      m.enforceAdmins !== false,
      m.hasRequiredChecks !== false,
    ];
    const ok = !admin && protectedBranch && enforceAdmins && hasRequiredChecks;
    return {
      checked: true,
      ok,
      admin,
      enforceAdmins,
      protectedBranch,
      hasRequiredChecks,
      remoteUrl: m.remoteUrl || null,
      warning: ok
        ? ''
        : buildProtectionWarning('main', {
            tokenAdmin: admin,
            protectedBranch,
            hasRequiredChecks,
            enforceAdmins,
            allowForcePushes: false,
          }),
    };
  } catch {
    return { checked: false, ok: false, warning: '', reason: 'INVALID_MOCK' };
  }
}

function parseGitRemoteUrl(url) {
  const s = String(url || '').trim();
  if (!s) return { host: null, owner: null, repo: null };
  const m =
    s.match(/^https?:\/\/([^/]+)\/([^/]+)\/([^/]+?)(?:\.git)?\/?$/i) ||
    s.match(/^(?:ssh:\/\/)?git@([^:/]+)[:/]([^/]+)\/([^/]+?)(?:\.git)?\/?$/i);
  if (!m) return { host: 'other', owner: null, repo: null };
  const h = m[1].toLowerCase();
  return {
    host: h.includes('github') ? 'github' : h.includes('gitee') ? 'gitee' : h.includes('gitlab') ? 'gitlab' : 'other',
    owner: m[2],
    repo: m[3],
  };
}

const runGhApiProbe = (endpoint, timeout = 2500) =>
  parseGhApiProbe(spawnSync('gh', ['api', endpoint], { encoding: 'utf8', timeout, windowsHide: true }));

export function detectRemoteTrustProfile(workspaceDir) {
  const root = resolve(workspaceDir || process.cwd());
  let remoteUrl = '';
  if (existsSync(join(root, '.git'))) {
    const gitR = (args) =>
      spawnSync('git', ['-C', root, 'remote', ...args], { encoding: 'utf8', timeout: 2000, windowsHide: true });
    try {
      const r = gitR(['get-url', 'origin']);
      if (r.status === 0 && (r.stdout || '').trim()) remoteUrl = r.stdout.trim();
      else remoteUrl = (gitR(['-v']).stdout || '').match(/^\S+\s+(\S+)/m)?.[1] || '';
    } catch {}
  }
  const p = parseGitRemoteUrl(remoteUrl);
  return {
    hasRemote: Boolean(remoteUrl),
    mode: remoteUrl ? 'remote_ci' : 'local_guard',
    remoteUrl: remoteUrl || null,
    remoteHost: p.host,
    owner: p.owner,
    repo: p.repo,
  };
}

export function readCachedRemoteTokenTrust(workspaceDir, remoteInfo = null) {
  if (process.env.STUDIO_TEST_GH_TOKEN_INFO) return evaluateMockTokenInfo(process.env.STUDIO_TEST_GH_TOKEN_INFO);
  const info = remoteInfo || detectRemoteTrustProfile(workspaceDir);
  if (!info.hasRemote || info.remoteHost !== 'github' || !info.owner || !info.repo) return null;
  const cacheKey = computeRemoteCacheKey(info.owner, info.repo, readTrustModelPolicy(workspaceDir));
  const disk = readDiskRemoteTrustCacheEntry(cacheKey, { envSourceFp: computeGhEnvSourceFingerprint() });
  if (disk) return (TOKEN_CHECK_CACHE.set(cacheKey, disk), disk.result);
  TOKEN_CHECK_CACHE.delete(cacheKey);
  return null;
}

export function evaluateVerifiedRemoteCiEnforcement(workspaceDir, remoteInfo = null) {
  const no = (reason) => ({ enforced: false, reason });
  if (process.env.STUDIO_LOCAL_PUSH_LOCK === '1') return no('LOCAL_PUSH_LOCK_FORCED');
  const info = remoteInfo || detectRemoteTrustProfile(workspaceDir);
  if (!info.hasRemote || !info.remoteUrl) return no('NO_REMOTE');
  const c = readCachedRemoteTokenTrust(workspaceDir, info);
  if (!isPlainObject(c)) return no('REMOTE_TRUST_CACHE_EMPTY_OR_UNSIGNED');
  if (
    c.checked !== true ||
    c.ok !== true ||
    c.protectedBranch !== true ||
    c.hasRequiredChecks !== true ||
    c.enforceAdmins !== true ||
    c.admin !== false
  )
    return no('REMOTE_PROTECTION_NOT_VERIFIED_SAFE');
  if (c.remoteUrl && String(c.remoteUrl).trim().toLowerCase() !== String(info.remoteUrl).trim().toLowerCase())
    return no('REMOTE_URL_MISMATCH');
  return { enforced: true, reason: 'VERIFIED_REMOTE_CI_PROTECTION' };
}

export function inspectRemoteTokenPermissions(workspaceDir, remoteInfoOrOpts = null, maybeOpts = null) {
  const isRemote =
    isPlainObject(remoteInfoOrOpts) && ('hasRemote' in remoteInfoOrOpts || 'remoteHost' in remoteInfoOrOpts);
  const remoteInfo = isRemote ? remoteInfoOrOpts : null;
  const opts = isPlainObject(isRemote ? maybeOpts : remoteInfoOrOpts) ? (isRemote ? maybeOpts : remoteInfoOrOpts) : {};
  const info = remoteInfo || detectRemoteTrustProfile(workspaceDir);
  if (!info.hasRemote) return { checked: false, ok: true, warning: '', reason: 'NO_REMOTE' };
  if (process.env.STUDIO_TOKEN_CHECK_DISABLE === '1')
    return { checked: false, ok: true, warning: '', reason: 'DISABLED' };
  if (process.env.STUDIO_TEST_GH_TOKEN_INFO) return evaluateMockTokenInfo(process.env.STUDIO_TEST_GH_TOKEN_INFO);
  if (info.remoteHost !== 'github' || !info.owner || !info.repo)
    return { checked: false, ok: true, warning: '', reason: 'UNSUPPORTED_OR_NON_GITHUB_REMOTE' };

  const policy = { ...readTrustModelPolicy(workspaceDir), ...(isPlainObject(opts.policy) ? opts.policy : {}) };
  const cacheKey = computeRemoteCacheKey(info.owner, info.repo, policy);
  const envSourceFp = computeGhEnvSourceFingerprint();
  if (opts.forceRefresh !== true) {
    const cached = TOKEN_CHECK_CACHE.get(cacheKey);
    if (isCacheEntryFresh(cached) && isCacheEntryMatchingFingerprints(cached, { envSourceFp })) return cached.result;
    const diskCached = readDiskRemoteTrustCacheEntry(cacheKey, { envSourceFp });
    if (diskCached) return (TOKEN_CHECK_CACHE.set(cacheKey, diskCached), diskCached.result);
  }

  const tokenFp = computeGhTokenFingerprint();
  let result;
  try {
    const repoResp = runGhApiProbe(`repos/${info.owner}/${info.repo}`);
    let [branch, protectionResp, branchResp] = [policy.expectedBranch || 'main', null, null];
    if (repoResp.ok && isPlainObject(repoResp.data)) {
      if (typeof repoResp.data.default_branch === 'string' && repoResp.data.default_branch.trim())
        branch = repoResp.data.default_branch.trim();
      const bEnc = encodeURIComponent(branch);
      protectionResp = runGhApiProbe(`repos/${info.owner}/${info.repo}/branches/${bEnc}/protection`);
      if (shouldProbeBranchFallback(repoResp, protectionResp))
        branchResp = runGhApiProbe(`repos/${info.owner}/${info.repo}/branches/${bEnc}`);
    }
    const verdict = evaluateGitHubProtectionProbe({
      branch,
      expectedBranch: policy.expectedBranch || '',
      requiredChecks: policy.requiredChecks || [],
      allowedAppIds: policy.allowedAppIds || [],
      repoResp,
      protectionResp,
      branchResp,
      remoteUrl: info.remoteUrl,
    });
    result = { ...verdict, admin: verdict.tokenAdmin === true, remoteUrl: info.remoteUrl };
  } catch (err) {
    result = {
      checked: false,
      ok: false,
      admin: false,
      protectedBranch: false,
      enforceAdmins: false,
      hasRequiredChecks: false,
      remoteUrl: info.remoteUrl,
      source: 'unverified',
      forcePushPolicy: 'unknown',
      advisories: [],
      warning: '',
      reason: err instanceof Error ? err.message : 'GH_UNAVAILABLE',
    };
  }

  const persisted = writeDiskRemoteTrustCacheEntry(cacheKey, result, { envSourceFp, tokenFp });
  const ttlMs = result.checked === false ? NEGATIVE_CACHE_TTL_MS : TOKEN_CACHE_TTL_MS;
  TOKEN_CHECK_CACHE.set(cacheKey, persisted || { at: Date.now(), ttlMs, envSourceFp, tokenFp, result });
  return persisted?.result || result;
}

function formatYamlStepCommand(labelPrefix, rawCmd) {
  const c = String(rawCmd || '')
    .replace(/[\r\n]+/g, ' ')
    .trim();
  const n = `      - name: ${JSON.stringify(`${labelPrefix} (${c})`)}`;
  return /[:#"'`{}[\]|>&*!?@%]/.test(c) ? [n, '        run: |', `          ${c}`] : [n, `        run: ${c}`];
}

export function generateCiWorkflowYaml(profile = null, workspaceDir = '') {
  const root = workspaceDir ? resolve(workspaceDir) : '';
  const has = (f) => Boolean(root && existsSync(join(root, f)));
  const [hasPkg, hasCargo, hasPy] = [
    has('package.json'),
    has('Cargo.toml'),
    has('pyproject.toml') || has('requirements.txt'),
  ];
  const testCmds = profile?.commands?.test?.length
    ? profile.commands.test
    : hasPkg
      ? ['npm test']
      : hasCargo
        ? ['cargo test']
        : hasPy
          ? ['pytest']
          : [];
  const acceptCmds = Array.isArray(profile?.commands?.fullAccept) ? profile.commands.fullAccept : [];
  const setup = [
    ...(hasPkg ? ['      - uses: actions/setup-node@v4', '        with:', '          node-version: "20"'] : []),
    ...(hasCargo ? ['      - uses: dtolnay/rust-toolchain@stable'] : []),
    ...(hasPy ? ['      - uses: actions/setup-python@v5', '        with:', '          python-version: "3.11"'] : []),
  ];
  const toRun = (a, l) =>
    a.filter((c) => typeof c === 'string' && c.trim()).flatMap((c) => formatYamlStepCommand(l, c));
  const steps = [...toRun(testCmds, 'Run test'), ...toRun(acceptCmds, 'Run full acceptance robot')];
  const guard = (n, m) => [
    `      - name: ${n}`,
    '        run: |',
    `          echo "ERROR: ${m}" >&2`,
    '          exit 1',
  ];
  if (root && detectProjectRealPlatforms(root, profile).length && !acceptCmds.length)
    steps.push(...guard('Full acceptance robot guard', 'missing commands.fullAccept in .agents/studio-project.json'));
  if (!steps.length)
    steps.push(...guard('Verify project', 'no test/fullAccept commands in .agents/studio-project.json'));
  return [
    'name: Studio Server-Side Verification Gate\n\non:\n  push:\n    branches: [ main, master ]\n  pull_request:\n    branches: [ main, master ]\n\njobs:\n  verify:\n    runs-on: windows-latest\n    steps:\n      - uses: actions/checkout@v4',
    ...setup,
    ...steps,
    '',
  ].join('\n');
}

export const TEST_FILE_RE =
  /(?:^|\/)(?:tests?|__tests__|spec|specs)\/|(?:^|\/)test_[^/]+\.py$|\.(?:test|spec)\.[a-z0-9]+$|_test\.(?:rs|dart|go|py)$/i;
export const STRICT_TEST_ENTRY_RE =
  /(?:^|\/)test_[^/]+\.py$|\.(?:test|spec)\.(?:mjs|cjs|js|ts|jsx|tsx)$|_test\.(?:rs|dart|go|py)$/i;
export const SOURCE_CODE_EXT_RE = /\.(?:mjs|cjs|js|jsx|ts|tsx|rs|py|dart|go|java|kt|c|cpp|h|hpp|cs)$/i;

const JS_TEST_ENTRY_RE = /\.(?:test|spec)\.(?:mjs|cjs|js|ts|jsx|tsx)$/i;
const TIDY_TEMP_FILE_RE = /(?:\.(?:bak|orig|tmp|swp)$|~$)/i;
const SYNTAX_ONLY_FLAG_RE = /^(?:--check|--syntax-check|--parse-only|--dry-run|--noEmit)$/i;

export function collectProjectSourceHashes(projectDir, options = {}) {
  return collectHashesMeta(projectDir, options).hashes;
}

export function diffHashMaps(beforeMap, afterMap) {
  const b = beforeMap || {};
  const a = afterMap || {};
  const added = [];
  const removed = [];
  const modified = [];
  for (const k of [...new Set([...Object.keys(b), ...Object.keys(a)])].sort()) {
    if (!(k in b)) added.push(k);
    else if (!(k in a)) removed.push(k);
    else if (b[k] !== a[k]) modified.push(k);
  }
  return { added, removed, modified, drifted: [...added, ...removed, ...modified] };
}

export function captureSmallSourceContents(
  projectDir,
  fileHashes,
  { maxFileBytes = 64 * 1024, maxTotalBytes = 256 * 1024 } = {},
) {
  const root = resolve(projectDir);
  const rootReal = realpathSafe(root);
  const policy = loadTrustedProjectExclusions(root);
  const snap = {};
  let totalBytes = 0;
  for (const rel of Object.keys(fileHashes || {}).sort()) {
    const c = inspectSafeProjectEntry(root, rootReal, rel, policy.accepted);
    if (c.allowed && c.lst?.isFile() && c.lst.size <= maxFileBytes && totalBytes + c.lst.size <= maxTotalBytes) {
      try {
        snap[c.rel] = readFileSync(c.abs, 'utf8');
        totalBytes += c.lst.size;
      } catch {}
    }
  }
  return snap;
}

export function resolveStudioAuditDir(root, readOnly, auditDirOverride = '') {
  const roDir = () => join(tmpdir(), 'mengren-studio-ro-audit', sha256Text(root).slice(0, 16));
  if (auditDirOverride && String(auditDirOverride).trim()) {
    const custom = resolve(auditDirOverride);
    const rel = relative(root, custom);
    return readOnly && (!rel || (!rel.startsWith('..') && !isAbsolute(rel))) ? roDir() : custom;
  }
  return readOnly ? roDir() : join(root, '.audit');
}

export function findExistingContract(root, taskId) {
  let best = null;
  for (const ro of [false, true]) {
    const dir = resolveStudioAuditDir(root, ro);
    const jsonPath = join(dir, `contract-${taskId}.json`);
    const contract = safeReadJson(jsonPath, null);
    if (!contract) continue;
    if (!best) {
      best = { auditDir: dir, jsonPath, contract };
      continue;
    }
    const [curRev, bestRev] = [Number(contract.revision || 1), Number(best.contract.revision || 1)];
    const [curTs, bestTs] = [
      Date.parse(contract.updatedAt || contract.createdAt || '') || 0,
      Date.parse(best.contract.updatedAt || best.contract.createdAt || '') || 0,
    ];
    if (curRev > bestRev || (curRev === bestRev && curTs > bestTs)) {
      best = { auditDir: dir, jsonPath, contract };
    }
  }
  return best;
}

export function invalidateTaskVerifyPass(auditDir, taskId, code, failureKey = 'default-check', extra = {}) {
  if (!auditDir || !taskId) return;
  try {
    mkdirSync(auditDir, { recursive: true });
    const snapRoot = basename(resolve(auditDir)).toLowerCase() === '.audit' ? dirname(resolve(auditDir)) : '';
    const nowIso = new Date().toISOString();
    writeProtectedAuditFile(snapRoot, join(auditDir, `verify-latest-${taskId}.json`), {
      ok: false,
      taskId,
      code,
      failureKey,
      at: nowIso,
      ...extra,
    });
    const patch = (f, obj, signedVerifyPass = false) => {
      const p = join(auditDir, f);
      if (!existsSync(p)) return;
      const o = safeReadJson(p, {}) || {};
      if (signedVerifyPass) writeSignedVerifyPassFile(p, { ...o, ...obj }, snapRoot);
      else writeProtectedAuditFile(snapRoot, p, { ...o, ...obj });
    };
    patch(
      `verify-pass-${taskId}.json`,
      {
        ok: false,
        deliveryQualified: false,
        validForCurrentContract: false,
        invalidatedByLaterFailure: true,
        invalidatedCode: code,
        invalidatedFailureKey: failureKey,
        invalidatedAt: nowIso,
      },
      true,
    );
    patch(`delivery-qualified-${taskId}.json`, {
      ok: false,
      invalidatedByLaterFailure: true,
      invalidatedCode: code,
      invalidatedAt: nowIso,
    });
  } catch {}
}

export function cleanMeaningful(s) {
  return String(s ?? '').replace(/[\s\p{P}\p{S}]+/gu, '');
}

export function buildBreakerScopeKey(root, taskId, failureKey) {
  return `${sha256Text(normalizePathForScan(realpathSafe(root))).slice(0, 16)}::${String(taskId || '').trim()}::${String(failureKey || 'default-check').trim()}`;
}

export function copyProjectToIsolatedSandbox(srcRoot, dstRoot) {
  const root = resolve(srcRoot);
  const rootReal = realpathSafe(root);
  const policy = loadTrustedProjectExclusions(root);
  const walk = (sDir, dDir) => {
    mkdirSync(dDir, { recursive: true });
    for (const ent of readdirSync(sDir).sort()) {
      const c = inspectSafeProjectEntry(
        root,
        rootReal,
        relative(root, join(sDir, ent)).replace(/\\/g, '/'),
        policy.accepted,
      );
      if (!c.allowed) continue;
      if (c.lst.isDirectory()) walk(c.abs, join(dDir, ent));
      else if (c.lst.isFile()) copyFileSync(c.abs, join(dDir, ent));
    }
  };
  walk(root, dstRoot);
}

export function checkCommentHygiene(projectDir) {
  const root = resolve(projectDir);
  const issues = [];
  const hashes = collectProjectSourceHashes(root);
  const suppressRe = new RegExp(
    `(?:@ts-${'ignore'}|@ts-${'nocheck'}|eslint-${'disable'}(?!-next-line\\s+\\S)|TO${'DO'}\\s*\\(\\s*hack\\s*\\)|FIX${'ME'}\\b)`,
    'i',
  );
  const codeLineRe =
    /^(?:const|let|var|function|return|if\s*\(|for\s*\(|while\s*\(|import\s+|export\s+|fn\s+|pub\s+fn\s+|struct\s+|impl\s+)/;
  for (const rel of Object.keys(hashes)) {
    if (TIDY_TEMP_FILE_RE.test(rel)) {
      issues.push(`${rel} 临时/备份文件`);
      continue;
    }
    if (!SOURCE_CODE_EXT_RE.test(rel) || TEST_FILE_RE.test(rel)) continue;
    let codeRun = 0;
    readFileSync(join(root, rel), 'utf8')
      .split(/\r?\n/)
      .forEach((line, idx) => {
        const t = line.trim();
        const at = `${rel}:${idx + 1}`;
        if (/\/\/\s*[-=]{5,}|\/\*\s*[-=]{5,}/.test(line)) issues.push(`${at} 装饰横线注释`);
        if (/\bdebugger\s*;/.test(t)) issues.push(`${at} debugger 断点`);
        if (suppressRe.test(line)) issues.push(`${at} 压制/缺陷标记`);
        if (/^\s*\/\/\s*20\d{2}-\d{2}-\d{2}\b/.test(line)) issues.push(`${at} 历史日期注释`);
        if (t.startsWith('//') && codeLineRe.test(t.slice(2).trim())) {
          if (++codeRun === 3) issues.push(`${at} 注释死代码块`);
        } else codeRun = 0;
      });
  }
  return { ok: !issues.length, issues, fileHashes: hashes };
}

function isRustUnitTestSource(absPath) {
  if (!absPath || !/\.rs$/i.test(absPath) || !existsSync(absPath)) return false;
  try {
    return /#\[\s*(?:tokio::)?test\b|#\[\s*cfg\s*\(\s*test\s*\)\s*\]|#\[\s*(?:rstest|test_case)\b/.test(
      readFileSync(absPath, 'utf8'),
    );
  } catch {
    return false;
  }
}

export function isAcceptedRegressionTestFile(root, relPath) {
  const n = String(relPath || '').replace(/\\/g, '/');
  return (
    TEST_FILE_RE.test(n) || STRICT_TEST_ENTRY_RE.test(n) || (/\.rs$/i.test(n) && isRustUnitTestSource(join(root, n)))
  );
}

export function extractReferencedTestRelPaths(root, args, cmd = '') {
  const out = [];
  const argArr = Array.isArray(args) ? args : [];
  const hasNodeTest = argArr.some((x) => {
    const s = String(x || '').trim();
    return s === '--test' || s.startsWith('--test=');
  });
  const isCargoTest = /^cargo(?:\.exe)?$/i.test(basename(String(cmd || ''))) && argArr.some((a) => a.trim() === 'test');
  for (const arg of argArr) {
    const s = String(arg || '').trim();
    if (!s || s.startsWith('-')) continue;
    const raw = isAbsolute(s) ? relative(root, s).replace(/\\/g, '/') : s.replace(/\\/g, '/').replace(/^\.\//, '');
    for (const c of !raw.startsWith('app/') && !isAbsolute(s) ? [raw, `app/${raw}`] : [raw]) {
      const full = join(root, c);
      if (
        !c.startsWith('..') &&
        existsSync(full) &&
        statSync(full).isFile() &&
        (TEST_FILE_RE.test(c) || STRICT_TEST_ENTRY_RE.test(c) || (hasNodeTest && SOURCE_CODE_EXT_RE.test(c)))
      ) {
        out.push(c);
        break;
      }
    }
  }
  if (isCargoTest && !out.length) {
    const policy = loadTrustedProjectExclusions(root);
    const rootReal = realpathSafe(root);
    const pkgF = [];
    let manifestRel = 'Cargo.toml';
    const normM = (r) =>
      isAbsolute(r) ? relative(root, r).replace(/\\/g, '/') : r.replace(/\\/g, '/').replace(/^\.\//, '');
    for (let i = 0; i < argArr.length; i++) {
      const t = String(argArr[i] || '').trim();
      if ((t === '-p' || t === '--package') && argArr[i + 1]) pkgF.push(String(argArr[++i]).trim());
      else if (t.startsWith('--package=')) pkgF.push(t.slice(10).trim());
      else if (t === '--manifest-path' && argArr[i + 1]) manifestRel = normM(String(argArr[++i]).trim());
      else if (t.startsWith('--manifest-path=')) manifestRel = normM(t.slice(16).trim());
    }
    const ws = discoverCargoWorkspaceMembers(root, manifestRel);
    const dirs =
      ws.isWorkspace && ws.members.length
        ? pkgF.length
          ? [
              ...ws.members.filter((m) => pkgF.includes(m.name) || pkgF.includes(m.relDir)).map((m) => m.relDir),
              ...(ws.rootPackageName && pkgF.includes(ws.rootPackageName) ? [ws.workspaceDirRel] : []),
            ]
          : [...ws.members.map((m) => m.relDir), ws.workspaceDirRel]
        : [dirname(manifestRel) === '.' ? '' : dirname(manifestRel).replace(/\\/g, '/')];
    const walkRs = (dAbs, reqM) => {
      if (!existsSync(dAbs)) return;
      let ents = [];
      try {
        ents = readdirSync(dAbs, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
      } catch {
        return;
      }
      for (const e of ents) {
        const full = join(dAbs, e.name);
        if (e.isDirectory()) {
          if (!/^(?:target|\.git|node_modules|\.audit)$/i.test(e.name)) walkRs(full, reqM);
        } else if (e.isFile() && /\.rs$/i.test(e.name) && (!reqM || isRustUnitTestSource(full))) {
          const chk = inspectSafeProjectEntry(
            root,
            rootReal,
            relative(root, full).replace(/\\/g, '/'),
            policy.accepted,
          );
          if (chk.allowed && chk.lst?.isFile()) out.push(chk.rel);
        }
      }
    };
    for (const d of [...new Set(dirs)]) {
      const b = d ? join(root, d) : root;
      walkRs(join(b, 'tests'), false);
      walkRs(join(b, 'src'), true);
    }
  }
  return [...new Set(out)];
}

export function loadAllowedIgnoredTestRules(root) {
  const doc = safeReadJson(join(resolve(root), '.agents', 'studio-project.json'), null);
  if (!doc) return [];
  const rules = [];
  for (const e of Array.isArray(doc?.allowedIgnoredTests) ? doc.allowedIgnoredTests : []) {
    let pattern = '';
    let reason = '';
    let match = 'exact';
    if (typeof e === 'string') pattern = e.trim();
    else if (e && typeof e === 'object' && !Array.isArray(e)) {
      pattern = typeof e.pattern === 'string' ? e.pattern.trim() : '';
      reason = typeof e.reason === 'string' ? e.reason.trim() : '';
      if (e.match !== undefined) {
        const m = String(e.match).trim().toLowerCase();
        if (!['exact', 'suffix', 'prefix'].includes(m)) continue;
        match = m;
      }
    } else continue;
    if (pattern.length >= 4 && !pattern.includes('*')) rules.push({ pattern, reason, match });
  }
  return rules;
}

export function matchesAllowedIgnoredTest(caseName, rules, { isStaticFnName = false } = {}) {
  const name = String(caseName || '').trim();
  if (!name || !Array.isArray(rules) || !rules.length) return false;
  const leaf = name.includes('::') ? name.slice(name.lastIndexOf('::') + 2) : name;
  return rules.some((r) => {
    if (!r || typeof r.pattern !== 'string' || r.pattern.length < 4 || r.pattern.includes('*')) return false;
    const p = r.pattern;
    const pl = p.includes('::') ? p.slice(p.lastIndexOf('::') + 2) : p;
    const m = r.match || 'exact';
    if (m === 'exact')
      return name === p || name.endsWith(`::${p}`) || (isStaticFnName && p.includes('::') && pl === name);
    if (m === 'suffix')
      return name.endsWith(p) || leaf.endsWith(p) || (isStaticFnName && p.includes('::') && name.endsWith(pl));
    return (
      m === 'prefix' &&
      (name.startsWith(p) || leaf.startsWith(p) || (isStaticFnName && p.includes('::') && name.startsWith(pl)))
    );
  });
}

export function scanTestFileSourceMarkers(absPath) {
  if (!absPath || !existsSync(absPath))
    return { hasSkipOrTodoMarker: false, declaredCases: [], ignoredCases: [], unattributedIgnoreCount: 0 };
  const content = readFileSync(absPath, 'utf8');
  const lower = absPath.toLowerCase();
  if (lower.endsWith('.py')) {
    const nc = content
      .split(/\r?\n/)
      .filter((l) => !/^\s*#/.test(l))
      .join('\n');
    return {
      hasSkipOrTodoMarker:
        /@\s*(?:unittest\s*\.\s*skip(?:If|Unless)?|pytest\s*\.\s*mark\s*\.\s*(?:skip(?:if)?|xfail))\b|\b(?:self\s*\.\s*skipTest|pytest\s*\.\s*(?:skip|xfail))\s*\(/.test(
          nc,
        ),
      declaredCases: [
        ...new Set([...nc.matchAll(/^\s*(?:async\s+)?def\s+(test_[A-Za-z0-9_]+)\s*\(/gm)].map((m) => m[1])),
      ],
      ignoredCases: [],
      unattributedIgnoreCount: 0,
    };
  }
  if (lower.endsWith('.rs')) {
    const nc = content
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .split(/\r?\n/)
      .filter((l) => !/^\s*\/\//.test(l))
      .join('\n');
    const ignoredCases = [];
    let unattributedIgnoreCount = 0;
    for (const im of nc.matchAll(/#\[\s*ignore(?:\s*\]|\s*(?:=|\()[^\]]*\])/g)) {
      const fnM =
        /^\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(
          nc.slice(im.index + im[0].length),
        );
      if (fnM?.[1]) ignoredCases.push(fnM[1]);
      else unattributedIgnoreCount++;
    }
    const declaredCases = [
      ...new Set(
        [
          ...nc.matchAll(
            /#\[\s*(?:(?:tokio::)?test|rstest|test_case)\b[^\]]*\]\s*(?:(?:#\[[^\]]*\]\s*)*)(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/gm,
          ),
        ].map((m) => m[1]),
      ),
    ];
    return {
      hasSkipOrTodoMarker: ignoredCases.length > 0 || unattributedIgnoreCount > 0,
      declaredCases,
      ignoredCases: [...new Set(ignoredCases)],
      unattributedIgnoreCount,
    };
  }
  if (lower.endsWith('.dart')) {
    const nc = content
      .split(/\r?\n/)
      .filter((l) => !/^\s*\/\//.test(l))
      .join('\n');
    return {
      hasSkipOrTodoMarker: /\bskip\s*:\s*(?!false\b)(?:true|['"`])/i.test(nc),
      declaredCases: [
        ...new Set(
          [...nc.matchAll(/\b(?:test|testWidgets)\s*\(\s*(['"`])((?:\\.|(?!\1).)+)\1/g)]
            .map((m) => m[2].trim())
            .filter(Boolean),
        ),
      ],
      ignoredCases: [],
      unattributedIgnoreCount: 0,
    };
  }
  const noStr = stripJsCommentsPreserveLines(content, true);
  const hasSkip =
    /\b(?:test|it|describe)\s*\.\s*(?:skip|todo)\s*\(/.test(noStr) ||
    /\{\s*(?:skip|todo)\s*:\s*(?:true|['"`])/i.test(noStr);
  const declaredCases = [
    ...new Set(
      [
        ...stripJsCommentsPreserveLines(content, false).matchAll(
          /\b(?:test|it)\s*(?:\.\s*(?:skip|todo|only))?\s*\(\s*(['"`])((?:\\.|(?!\1).)+)\1/g,
        ),
      ]
        .map((m) => String(m[2] || '').trim())
        .filter(Boolean),
    ),
  ];
  return { hasSkipOrTodoMarker: hasSkip, declaredCases, ignoredCases: [], unattributedIgnoreCount: 0 };
}

export function detectCommandSemantics(cmd, argList) {
  const baseCmd = basename(String(cmd || '')).toLowerCase();
  const isNode = /^node(?:\.exe)?$/i.test(baseCmd);
  const isPy = /^(?:python(?:\d+(?:\.\d+)?)?|py)(?:\.exe)?$/i.test(baseCmd);
  const isCargo = /^cargo(?:\.exe)?$/i.test(baseCmd);
  const isFl = /^(?:flutter|dart)(?:\.exe|\.bat|\.cmd)?$/i.test(baseCmd);
  const isPkgMgr = /^(?:npm|pnpm|yarn|npx|bunx)(?:\.exe|\.cmd|\.bat)?$/i.test(baseCmd);
  const isSh = /^(?:powershell|pwsh|cmd|bash|sh)(?:\.exe)?$/i.test(baseCmd);
  const joined = argList.join(' ');
  const mIdx = argList.findIndex((a) => a.trim() === '-m');
  const pyMod = mIdx >= 0 && argList[mIdx + 1] ? argList[mIdx + 1].trim().toLowerCase() : '';
  const isReadOnlyText =
    /^(?:cat|type|head|tail|more|less|grep|rg|findstr|get-content|select-string)(?:\.exe)?$/i.test(baseCmd) ||
    (isSh &&
      /\b(?:get-content|select-string|readfilesync|test-path|type|cat|head|tail|findstr)\b/i.test(joined) &&
      !/\b(?:pytest|unittest|cargo\s+test|flutter\s+test|dart\s+test|--test)\b/i.test(joined));
  const isSyntaxFlag =
    argList.some((a) => SYNTAX_ONLY_FLAG_RE.test(a.trim())) ||
    (isNode && argList.some((a) => a.trim() === '-c')) ||
    (isPy && /^(?:py_compile|compileall|ast)$/.test(pyMod)) ||
    (/^tsc(?:\.cmd|\.exe)?$/i.test(baseCmd) && argList.some((a) => a.trim() === '--noEmit')) ||
    (isCargo &&
      argList.some((a) => /^(?:check|clippy|metadata)$/i.test(a.trim())) &&
      !argList.some((a) => a.trim() === 'test')) ||
    (isFl && argList.some((a) => a.trim() === 'analyze') && !argList.some((a) => a.trim() === 'test'));
  const isSyntaxOnly = Boolean(isSyntaxFlag || isReadOnlyText);
  let runnerKind = 'none';
  if (!isSyntaxOnly) {
    if (isCargo && argList.some((a) => /^(?:test|nextest)$/.test(a.trim()))) runnerKind = 'cargo';
    else if (isFl && argList.some((a) => a.trim() === 'test')) runnerKind = 'flutter';
    else if (/^pytest(?:\.exe|\.cmd)?$/i.test(baseCmd) || (isPy && pyMod === 'pytest')) runnerKind = 'pytest';
    else if (isPy && pyMod === 'unittest') runnerKind = 'unittest';
    else if (
      /^(?:vitest|jest)(?:\.exe|\.cmd)?$/i.test(baseCmd) ||
      (isNode &&
        (argList.some((a) => a === '--test' || a.startsWith('--test=')) ||
          argList.some((a) => JS_TEST_ENTRY_RE.test(a.replace(/\\/g, '/'))))) ||
      (isPkgMgr && argList.some((a) => a === 'test' || /^test:[a-z0-9:_-]+$/i.test(a) || /^(?:vitest|jest)$/i.test(a)))
    )
      runnerKind = 'node';
  }
  return {
    baseCmd,
    isSyntaxOnly,
    isReadOnlyTextInspection: isReadOnlyText,
    runnerKind,
    isTestRunner: runnerKind !== 'none',
  };
}

export function parseTestRunnerOutput({ cmd, args = [], stdout = '', stderr = '', exitCode = 0 }) {
  const cleanText = `${stdout || ''}\n${stderr || ''}`.replace(/\x1B\[[0-9;]*[A-Za-z]/g, '');
  const lines = cleanText.split(/\r?\n/);
  const sem = detectCommandSemantics(
    cmd,
    (Array.isArray(args) ? args : []).map((a) => String(a ?? '')),
  );
  const { runnerKind, isTestRunner } = sem;
  const [passedCases, failedCases, skippedCases, todoCases] = [[], [], [], []];
  const finish = (d) => ({
    isSyntaxOnly: sem.isSyntaxOnly,
    isReadOnlyTextInspection: sem.isReadOnlyTextInspection,
    runnerKind,
    isTestRunner,
    exitCode,
    discoveredCount: d.discoveredCount || 0,
    realPassedCount: d.realPassedCount || 0,
    failCount: d.failCount || 0,
    skipCount: d.skipCount || 0,
    todoCount: d.todoCount || 0,
    cancelledCount: d.cancelledCount || 0,
    passedCases: [...new Set(passedCases)],
    failedCases: [...new Set(failedCases)],
    skippedCases: [...new Set(skippedCases)],
    todoCases: [...new Set(todoCases)],
  });

  if (runnerKind === 'cargo') {
    for (const raw of lines) {
      const m = /^test\s+(.+?)\s+\.\.\.\s+(ok|FAILED|ignored)\b/.exec(raw.trim());
      if (m)
        (m[2] === 'ok' ? passedCases : m[2] === 'FAILED' ? failedCases : skippedCases).push(
          m[1].trim().replace(/\s+-\s+should panic$/i, ''),
        );
    }
    let [disc, hasSum, sp, sf, si] = [0, false, 0, 0, 0];
    for (const m of cleanText.matchAll(/^running\s+(\d+)\s+tests?\b/gim)) disc += +m[1] || 0;
    for (const m of cleanText.matchAll(
      /^test result:\s*(?:ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;/gim,
    ))
      ((hasSum = true), (sp += +m[1] || 0), (sf += +m[2] || 0), (si += +m[3] || 0));
    const [rp, fc, sc] = [
      hasSum ? sp : passedCases.length,
      Math.max(sf, failedCases.length),
      Math.max(si, skippedCases.length),
    ];
    return finish({ discoveredCount: Math.max(disc, rp + fc + sc), realPassedCount: rp, failCount: fc, skipCount: sc });
  }
  if (runnerKind === 'flutter') {
    const byId = new Map();
    let jsonCnt = 0;
    for (const raw of lines) {
      const t = raw.trim();
      if (!t.startsWith('{') || !t.endsWith('}')) continue;
      try {
        const ev = JSON.parse(t);
        if (!ev?.type) continue;
        jsonCnt++;
        if (ev.type === 'testStart' && typeof ev.test?.id === 'number') {
          const n = String(ev.test.name || '').trim();
          if (n && !/^(?:loading\s+|\((?:setUpAll|tearDownAll)\)$)/i.test(n)) byId.set(ev.test.id, n);
        } else if (ev.type === 'testDone' && typeof ev.testID === 'number' && !ev.hidden && byId.has(ev.testID))
          (ev.skipped ? skippedCases : ev.result === 'success' ? passedCases : failedCases).push(byId.get(ev.testID));
      } catch {}
    }
    if (jsonCnt > 0)
      return finish({
        discoveredCount: passedCases.length + failedCases.length + skippedCases.length,
        realPassedCount: passedCases.length,
        failCount: failedCases.length,
        skipCount: skippedCases.length,
      });
    let [pp, ps, pf, mp, ms, mf, act] = [0, 0, 0, 0, 0, 0, ''];
    const isM = (m) =>
      !m ||
      /^(?:(?:loading|compiling)\s+|\((?:setUpAll|tearDownAll)\)$|All tests passed!|Some tests failed\.|No tests ran\.?$)/i.test(
        m,
      );
    for (const raw of lines) {
      const m = /^\d{2}:\d{2}\s+\+(\d+)(?:\s+~(\d+))?(?:\s+-(\d+))?:\s*(.*)$/.exec(raw.trim());
      if (!m) continue;
      const [p, s, f, msg] = [+m[1] || 0, +(m[2] || 0), +(m[3] || 0), String(m[4] || '').trim()];
      const [isE, isS] = [/\[E\]\s*$/.test(msg), /\(skipped\)\s*$/i.test(msg)];
      const cl = msg.replace(/\s*(?:\[E\]|\(skipped\))\s*$/i, '').trim();
      if (p > pp && act) (passedCases.push(act), (act = ''));
      for (const [cond, flag, arr] of [
        [s > ps || isS, isS, skippedCases],
        [f > pf || isE, isE, failedCases],
      ]) {
        if (cond) {
          const t = flag && !isM(cl) ? cl : act;
          if (t) arr.push(t);
          if (t === act) act = '';
        }
      }
      [pp, ps, pf, mp, ms, mf] = [p, s, f, Math.max(mp, p), Math.max(ms, s), Math.max(mf, f)];
      if (!isE && !isS && !isM(cl)) act = cl;
    }
    const [rp, sc, fc] = [
      Math.max(mp, passedCases.length),
      Math.max(ms, skippedCases.length),
      Math.max(mf, failedCases.length),
    ];
    return finish({ discoveredCount: rp + sc + fc, realPassedCount: rp, failCount: fc, skipCount: sc });
  }
  if (runnerKind === 'pytest') {
    for (const raw of lines) {
      const l = raw.trim();
      const m1 = /^([^\s]+::[^\s]+)\s+(PASSED|FAILED|SKIPPED|XFAIL|XPASS|ERROR)\b/.exec(l);
      const m2 = !m1 && /^(PASSED|FAILED|SKIPPED|XFAIL|XPASS|ERROR)\s+([^\s]+::[^\s]+)(?:\s+-.*)?$/.exec(l);
      const [n, st] = m1 ? [m1[1].trim(), m1[2]] : m2 ? [m2[2].trim(), m2[1]] : ['', ''];
      if (n)
        (st === 'PASSED' || st === 'XPASS'
          ? passedCases
          : st === 'FAILED' || st === 'ERROR'
            ? failedCases
            : st === 'SKIPPED'
              ? skippedCases
              : todoCases
        ).push(n);
    }
    const sl =
      [...lines]
        .reverse()
        .find(
          (l) =>
            /\bin\s+\d+(?:\.\d+)?s\b/i.test(l) &&
            /\b(?:passed|failed|skipped|errors?|xfailed|xpassed|no tests ran)\b/i.test(l),
        ) || '';
    const cnt = (re) => {
      const m = re.exec(sl);
      return m ? +m[1] : null;
    };
    const rp =
      /\bno tests ran\b/i.test(sl) || /\bcollected\s+0\s+items\b/i.test(cleanText)
        ? 0
        : (cnt(/\b(\d+)\s+passed\b/i) ?? passedCases.length);
    const [fc, sc, tc] = [
      Math.max((cnt(/\b(\d+)\s+failed\b/i) ?? 0) + (cnt(/\b(\d+)\s+errors?\b/i) ?? 0), failedCases.length),
      Math.max(cnt(/\b(\d+)\s+skipped\b/i) ?? 0, skippedCases.length),
      Math.max(cnt(/\b(\d+)\s+xfailed\b/i) ?? 0, todoCases.length),
    ];
    const col = /\bcollected\s+(\d+)\s+items?\b/i.exec(cleanText);
    return finish({
      discoveredCount: Math.max(col ? +col[1] : 0, rp + fc + sc + tc),
      realPassedCount: rp,
      failCount: fc,
      skipCount: sc,
      todoCount: tc,
    });
  }
  if (runnerKind === 'unittest') {
    let pend = '';
    const pushSt = (n, sr) => {
      const st = sr.toLowerCase();
      (st === 'ok'
        ? passedCases
        : st === 'fail' || st === 'error' || st === 'unexpected success'
          ? failedCases
          : st.startsWith('skipped')
            ? skippedCases
            : todoCases
      ).push(n);
    };
    const resPat = /\.\.\.\s+(ok|FAIL|ERROR|skipped\b.*|expected failure|unexpected success)\s*$/i;
    for (const raw of lines) {
      const l = raw.trim();
      if (!l) continue;
      const vM = new RegExp(`^([A-Za-z0-9_.-]+(?:\\s+\\([^)]+\\))?)\\s+${resPat.source}`, 'i').exec(l);
      if (vM) {
        pushSt(vM[1].trim(), vM[2]);
        pend = '';
        continue;
      }
      const hM = /^([A-Za-z0-9_.-]+\s+\([A-Za-z0-9_.]+\))$/.exec(l);
      if (hM) {
        pend = hM[1].trim();
        continue;
      }
      if (pend) {
        const dM = resPat.exec(l);
        if (dM) pushSt(pend, dM[1]);
        pend = '';
        continue;
      }
      const tbM = /^(?:FAIL|ERROR):\s+([A-Za-z0-9_.-]+(?:\s+\([^)]+\))?)\s*$/.exec(l);
      if (tbM) failedCases.push(tbM[1].trim());
    }
    let ran = 0;
    for (const m of cleanText.matchAll(/^Ran\s+(\d+)\s+tests?\s+in\s+[\d.]+s/gim)) ran = +m[1] || 0;
    const det = (s, k) => {
      const m = s && new RegExp(`\\b${k}\\s*=\\s*(\\d+)`, 'i').exec(s);
      return m ? +m[1] : 0;
    };
    const [okM, failM] = [
      /^OK(?:\s*\(([^)]+)\))?\s*$/im.exec(cleanText),
      /^FAILED\s*\(([^)]+)\)\s*$/im.exec(cleanText),
    ];
    let [sc, tc, fc, rp] = [skippedCases.length, todoCases.length, failedCases.length, passedCases.length];
    if (/^NO TESTS RAN\b/im.test(cleanText) || ran === 0) rp = 0;
    else if (okM || failM) {
      const b = (okM || failM)[1];
      if (failM) fc = Math.max(fc, det(b, 'failures') + det(b, 'errors') + det(b, 'unexpected successes'));
      sc = Math.max(sc, det(b, 'skipped'));
      tc = Math.max(tc, det(b, 'expected failures'));
      rp = Math.max(0, ran - (failM ? fc : 0) - sc - tc);
    }
    return finish({ discoveredCount: ran, realPassedCount: rp, failCount: fc, skipCount: sc, todoCount: tc });
  }
  const stripD = (r) =>
    String(r ?? '')
      .replace(/\s*(?:\(\s*[0-9.]+\s*m?s\s*\)|[0-9.]+\s*m?s)\s*$/i, '')
      .trim();
  const pushNamed = (line, re, arr, skipFailHdr = false) => {
    const m = re.exec(line);
    if (!m) return false;
    const n = stripD(m[1]);
    if (
      n &&
      (!skipFailHdr || !/^failing tests:?$/i.test(n)) &&
      !STRICT_TEST_ENTRY_RE.test(n.replace(/\s*\(\d+\)\s*$/, '').replace(/\\/g, '/'))
    )
      arr.push(n);
    return true;
  };
  for (const raw of lines) {
    const l = raw.trim();
    if (!l) continue;
    if (/#\s*(SKIP|TODO)\b/i.test(l)) {
      const n = stripD(
        l
          .replace(/^(?:ok|not ok)\s+\d+\s*-\s*/i, '')
          .replace(/^[﹣\-•*ℹ✔✖✓×✕]\s*/u, '')
          .replace(/#\s*(?:SKIP|TODO).*$/i, ''),
      );
      if (n) (/#\s*SKIP\b/i.test(l) ? skippedCases : todoCases).push(n);
      continue;
    }
    if (!pushNamed(l, /^(?:ok\s+\d+\s*-\s*|[✔✓]\s+)(.+)$/iu, passedCases))
      pushNamed(l, /^(?:not ok\s+\d+\s*-\s*|[✖×✕]\s+)(.+)$/iu, failedCases, true);
  }
  const lc = (re) => {
    let v = null;
    for (const m of cleanText.matchAll(re)) v = +m[1];
    return Number.isFinite(v) ? v : null;
  };
  const vj = { p: null, f: null, s: null, t: null, tot: null };
  for (const raw of lines) {
    const m = /^\s*Tests(?::\s*|\s{2,})(.+)$/i.exec(raw);
    if (!m) continue;
    for (const [k, re] of [
      ['p', /\b(\d+)\s+passed\b/i],
      ['f', /\b(\d+)\s+failed\b/i],
      ['s', /\b(\d+)\s+skipped\b/i],
      ['t', /\b(\d+)\s+todo\b/i],
      ['tot', /(?:\((\d+)\)\s*$|\b(\d+)\s+total\b)/i],
    ]) {
      const hm = re.exec(m[1]);
      if (hm) vj[k] = +(hm[1] || hm[2]);
    }
  }
  const realPass = vj.p ?? lc(/(?:^|\s|#|ℹ)\s*pass(?:ed)?\s+(\d+)\b/gim) ?? passedCases.length;
  const failCnt = Math.max(vj.f ?? lc(/(?:^|\s|#|ℹ)\s*fail(?:ed)?\s+(\d+)\b/gim) ?? 0, failedCases.length);
  const skipCnt = Math.max(vj.s ?? lc(/(?:^|\s|#|ℹ)\s*skip(?:ped)?\s+(\d+)\b/gim) ?? 0, skippedCases.length);
  const todoCnt = Math.max(vj.t ?? lc(/(?:^|\s|#|ℹ)\s*todo\s+(\d+)\b/gim) ?? 0, todoCases.length);
  return finish({
    discoveredCount: vj.tot ?? lc(/(?:^|\s|#|ℹ)\s*tests\s+(\d+)\b/gim) ?? realPass + failCnt + skipCnt + todoCnt,
    realPassedCount: realPass,
    failCount: failCnt,
    skipCount: skipCnt,
    todoCount: todoCnt,
    cancelledCount: lc(/(?:^|\s|#|ℹ)\s*cancelled\s+(\d+)\b/gim) ?? 0,
  });
}

export function hasMatchedCaseIdentity(requiredCase, passedCases) {
  const list = Array.isArray(passedCases) ? passedCases : [...(passedCases || [])];
  if (list.includes(requiredCase)) return true;
  const parse = (raw) => {
    const s = String(raw || '').trim();
    const u = /^([A-Za-z0-9_]+)\s+\(([^)]+)\)$/.exec(s);
    if (u) {
      const p = u[2].split('.').filter(Boolean);
      return {
        exact: s,
        cls: (p.length >= 2 && p[p.length - 1] === u[1] ? p[p.length - 2] : p[p.length - 1]) || '',
        method: u[1],
      };
    }
    if (s.includes('::')) {
      const p = s.split('::').filter(Boolean);
      return { exact: s, cls: p.length >= 3 ? p[p.length - 2] : '', method: p[p.length - 1] || '' };
    }
    return { exact: s, cls: '', method: s };
  };
  const req = parse(requiredCase);
  return (
    Boolean(req.method) &&
    list.some((cand) => {
      const c = parse(cand);
      return c.exact === req.exact || (c.method === req.method && (!req.cls || !c.cls || req.cls === c.cls));
    })
  );
}

function evaluateSkipPolicy({ root, staticScans, parsedRun }) {
  const rules = loadAllowedIgnoredTestRules(root);
  const allowedIgnoredCases = [];
  const unexpectedStaticIgnores = [];
  let unattributedIgnoreCount = 0;
  let hasNonRustStaticSkip = false;
  for (const s of staticScans || []) {
    if (/\.rs$/i.test(String(s.rel || ''))) {
      unattributedIgnoreCount += Number(s.unattributedIgnoreCount || 0);
      for (const fn of s.ignoredCases || [])
        (matchesAllowedIgnoredTest(fn, rules, { isStaticFnName: true })
          ? allowedIgnoredCases
          : unexpectedStaticIgnores
        ).push(matchesAllowedIgnoredTest(fn, rules, { isStaticFnName: true }) ? fn : `${s.rel}::${fn}`);
    } else if (s.hasSkipOrTodoMarker) hasNonRustStaticSkip = true;
  }
  const rtSkips = Array.isArray(parsedRun?.skippedCases) ? parsedRun.skippedCases : [];
  const hiddenRuntimeSkipCount = Math.max(0, Number(parsedRun?.skipCount || 0) - rtSkips.length);
  const unexpectedRuntimeSkips = [];
  for (const n of rtSkips)
    (parsedRun?.runnerKind === 'cargo' && matchesAllowedIgnoredTest(n, rules)
      ? allowedIgnoredCases
      : unexpectedRuntimeSkips
    ).push(n);
  const unexpectedSkipCount = unexpectedRuntimeSkips.length + hiddenRuntimeSkipCount;
  const blocked =
    hasNonRustStaticSkip ||
    unexpectedStaticIgnores.length > 0 ||
    unattributedIgnoreCount > 0 ||
    unexpectedSkipCount > 0 ||
    Number(parsedRun?.todoCount || 0) > 0;
  return {
    blocked,
    hasNonRustStaticSkip,
    allowedIgnoredCases: [...new Set(allowedIgnoredCases)],
    unexpectedStaticIgnores,
    unattributedIgnoreCount,
    unexpectedRuntimeSkips,
    hiddenRuntimeSkipCount,
    unexpectedSkipCount,
  };
}

export function resolveDefaultRegressionRunner(root, relPath) {
  const n = String(relPath || '').replace(/\\/g, '/');
  if (n.endsWith('.py')) {
    const py =
      [join(root, '.venv', 'Scripts', 'python.exe'), join(root, '.venv', 'bin', 'python')].find(existsSync) || 'python';
    return existsSync(join(root, 'pytest.ini')) || existsSync(join(root, 'tests', 'conftest.py'))
      ? { cmd: py, args: ['-B', '-m', 'pytest', '-p', 'no:cacheprovider', '-v', n] }
      : { cmd: py, args: ['-B', '-m', 'unittest', '-v', n] };
  }
  if (n.endsWith('.rs')) {
    const m = /^tests\/([^/]+)\.rs$/i.exec(n);
    return { cmd: 'cargo', args: m ? ['test', '--offline', '--test', m[1]] : ['test', '--offline'] };
  }
  if (n.endsWith('_test.dart')) return { cmd: 'flutter', args: ['test', n] };
  const pkgPath = join(root, 'package.json');
  if (existsSync(pkgPath) && /\.(?:test|spec)\.(?:ts|tsx|jsx|js|mjs|cjs)$/i.test(n)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
      const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      const testScript = String(pkg.scripts?.test || '');
      const npxCmd = process.platform === 'win32' ? 'npx.cmd' : 'npx';
      if (deps.vitest || /\bvitest\b/i.test(testScript)) return { cmd: npxCmd, args: ['vitest', 'run', n] };
      if (deps.jest || /\bjest\b/i.test(testScript)) return { cmd: npxCmd, args: ['jest', '--runInBand', n] };
    } catch {}
  }
  return {
    cmd: process.execPath,
    args: n.endsWith('.ts')
      ? ['--experimental-strip-types', '--test', '--test-reporter=tap', n]
      : ['--test', '--test-reporter=tap', n],
  };
}

export function collectMandatoryRegressionEntries(root, auditDir, _projectFilesMap) {
  const map = new Map();
  const issues = [];
  const add = (relPath, requiredCases = [], source = 'repo', verifyCmd = undefined, verifyArgs = undefined) => {
    const r = resolveSafePathInsideRoot(root, String(relPath || ''));
    if (!r.ok) {
      issues.push({ source, code: 'REGRESSION_ENTRY_PATH_OUTSIDE_PROJECT', relPath: String(relPath || '') });
      return;
    }
    if (!existsSync(r.absPath)) {
      issues.push({ source, code: 'REGRESSION_TEST_FILE_MISSING', relPath: r.relPath });
      return;
    }
    const p = map.get(r.relPath);
    map.set(r.relPath, {
      relPath: r.relPath,
      requiredCases: [
        ...new Set([...(p?.requiredCases || []), ...(Array.isArray(requiredCases) ? requiredCases : [])]),
      ],
      source: p?.source || source,
      verifyCmd: verifyCmd || p?.verifyCmd,
      verifyArgs: Array.isArray(verifyArgs) && verifyArgs.length ? verifyArgs : p?.verifyArgs,
    });
  };
  const load = (fp, src, sc, cc, mc, psc, ext) => {
    if (!existsSync(fp)) return;
    try {
      const items = ext(JSON.parse(readFileSync(fp, 'utf8')));
      if (!items) {
        issues.push({ source: src, code: sc });
        return;
      }
      for (const it of items) {
        if (!it || typeof it !== 'object' || Array.isArray(it)) {
          issues.push({ source: src, code: mc });
          continue;
        }
        if (it.active === false) continue;
        const rel = String(it.regressionTestRelPath || '').trim();
        if (!rel) {
          issues.push({ source: src, code: psc, defectId: it.defectId || null });
          continue;
        }
        const cmd =
          it.verifyCmd ||
          it.regressionVerifyCmd ||
          (Array.isArray(it.regressionExecution?.command) ? it.regressionExecution.command[0] : undefined);
        const args =
          (Array.isArray(it.verifyArgs) && it.verifyArgs.length ? it.verifyArgs : null) ||
          (Array.isArray(it.regressionVerifyArgs) && it.regressionVerifyArgs.length ? it.regressionVerifyArgs : null) ||
          (Array.isArray(it.regressionExecution?.command) && it.regressionExecution.command.length > 1
            ? it.regressionExecution.command.slice(1)
            : undefined);
        add(rel, it.requiredCases || [], src, cmd, args);
      }
    } catch {
      issues.push({ source: src, code: cc });
    }
  };
  load(
    join(root, 'tests', 'regression-manifest.json'),
    'repo_manifest',
    'REGRESSION_MANIFEST_SCHEMA_INVALID',
    'REGRESSION_MANIFEST_CORRUPT_JSON',
    'REGRESSION_ENTRY_MALFORMED',
    'REGRESSION_ENTRY_PATH_MISSING',
    (d) => (Array.isArray(d?.regressions) ? d.regressions : Array.isArray(d) ? d : null),
  );
  load(
    join(auditDir, 'lessons-regression-index.json'),
    'lessons_index',
    'LESSONS_INDEX_SCHEMA_INVALID',
    'LESSONS_INDEX_CORRUPT_JSON',
    'LESSONS_ENTRY_MALFORMED',
    'LESSONS_ENTRY_PATH_MISSING',
    (d) => (Array.isArray(d) ? d : null),
  );
  return { ok: !issues.length, issues, entries: [...map.values()] };
}

let cachedNodePermFlag = null;
let cachedNodeTestIsoNoneFlag = null;
function probeNodeFlagList(flags, extraArgs, probeFn) {
  const runProbe =
    typeof probeFn === 'function'
      ? probeFn
      : (flag) =>
          spawnSync(process.execPath, [flag, ...extraArgs, '-e', 'process.exit(0)'], {
            encoding: 'utf8',
            timeout: 15000,
            windowsHide: true,
          }).status === 0;
  return flags.find((flag) => runProbe(flag)) || '';
}
export function resolveNodePermissionFlag(probeFn = null) {
  if (!probeFn && cachedNodePermFlag !== null) return cachedNodePermFlag;
  const resolved = probeNodeFlagList(['--permission', '--experimental-permission'], ['--allow-fs-read=*'], probeFn);
  if (!probeFn) cachedNodePermFlag = resolved;
  return resolved;
}
export function resolveNodeTestIsolationNoneFlag(probeFn = null) {
  if (!probeFn && cachedNodeTestIsoNoneFlag !== null) return cachedNodeTestIsoNoneFlag;
  const resolved = probeNodeFlagList(['--test-isolation=none', '--experimental-test-isolation=none'], [], probeFn);
  if (!probeFn) cachedNodeTestIsoNoneFlag = resolved;
  return resolved;
}

const NODE_VALUED_FLAGS_RO = new Set([
  ...NODE_VALUED_FLAGS,
  ...toSet(
    '--test-reporter --test-reporter-destination --test-skip-pattern --test-concurrency --test-timeout --test-shard --input-type --redirect-warnings --diagnostic-dir -e --eval -p --print',
  ),
]);

export function normalizeReadOnlyNodeVerifyArgs(verifyArgs, { isoNoneFlag = resolveNodeTestIsolationNoneFlag() } = {}) {
  const raw = (Array.isArray(verifyArgs) ? verifyArgs : []).map((a) => String(a ?? ''));
  const [nodeFlags, restAfterScript, testPositionals] = [[], [], []];
  let [hasTestFlag, requestedIsoNone, hasExplicitIsoOther, hasIncompatibleTestFlag, sawInputTypeFlag, sawDashDash] = [
    false,
    false,
    false,
    false,
    false,
    false,
  ];
  let testInsertPos = -1;

  for (let i = 0; i < raw.length; i++) {
    const a = raw[i];
    if (a === '--') {
      if (!hasTestFlag) restAfterScript.push(...raw.slice(i));
      else ((sawDashDash = true), testPositionals.push(...raw.slice(i + 1)));
      break;
    }
    if (!a.startsWith('-') || a === '-') {
      if (!hasTestFlag) {
        restAfterScript.push(...raw.slice(i));
        break;
      }
      testPositionals.push(a);
      continue;
    }
    if (a === '--test') {
      if (!hasTestFlag) testInsertPos = nodeFlags.length;
      hasTestFlag = true;
      continue;
    }
    const isoM = /^--(?:experimental-)?test-isolation(?:=(.*))?$/.exec(a);
    if (isoM) {
      if (isoM[1] === 'none') requestedIsoNone = true;
      else if (isoM[1] !== undefined) ((hasExplicitIsoOther = hasIncompatibleTestFlag = true), nodeFlags.push(a));
      else if (i + 1 < raw.length && String(raw[i + 1]).trim() === 'none') ((requestedIsoNone = true), i++);
      else {
        hasExplicitIsoOther = hasIncompatibleTestFlag = true;
        nodeFlags.push(a);
        if (i + 1 < raw.length) nodeFlags.push(raw[++i]);
      }
      continue;
    }
    if (a === '--input-type' || a.startsWith('--input-type=')) sawInputTypeFlag = true;
    if (a.startsWith('--test-') && !/^--test-(?:reporter|reporter-destination|name-pattern)(?:=|$)/.test(a))
      hasIncompatibleTestFlag = true;
    nodeFlags.push(a);
    if (NODE_VALUED_FLAGS_RO.has(a) && i + 1 < raw.length) nodeFlags.push(raw[++i]);
  }

  if (!hasTestFlag)
    return !requestedIsoNone ? raw : [...(isoNoneFlag ? [isoNoneFlag] : []), ...nodeFlags, ...restAfterScript];

  const tailPos = sawDashDash ? ['--', ...testPositionals] : testPositionals;
  const idx = testInsertPos >= 0 ? testInsertPos : 0;
  if (isoNoneFlag) {
    const inject = requestedIsoNone || !hasExplicitIsoOther ? ['--test', isoNoneFlag] : ['--test'];
    return [...nodeFlags.slice(0, idx), ...inject, ...nodeFlags.slice(idx), ...tailPos];
  }

  if (
    !hasIncompatibleTestFlag &&
    !hasExplicitIsoOther &&
    testPositionals.length >= 1 &&
    testPositionals.every((p) => /\.(?:mjs|cjs|js)$/i.test(p))
  ) {
    if (testPositionals.length === 1) {
      const single = testPositionals[0];
      return [...nodeFlags, ...(single.startsWith('-') ? ['--'] : []), single];
    }
    if (!sawInputTypeFlag) {
      const loader = `import{pathToFileURL}from'node:url';import{resolve}from'node:path';for(const f of ${JSON.stringify(testPositionals)})await import(pathToFileURL(resolve(f)).href);`;
      return [...nodeFlags, '--input-type=module', '-e', loader];
    }
  }
  return [...nodeFlags.slice(0, idx), '--test', ...nodeFlags.slice(idx), ...tailPos];
}

function assessReadOnlySafety(root, verifyCmd, verifyArgs, relList = []) {
  const permFlag = resolveNodePermissionFlag();
  const pats = [
    ...new Set(
      [resolve(root), realpathSafe(root)].flatMap((r) => {
        const s = normalizePathForScan(r).replace(/\/+$/, '');
        return s ? [s, `file:///${s.replace(/^\/+/, '')}`] : [];
      }),
    ),
  ];
  const hitRoot = (t) => {
    const n = normalizePathForScan(t);
    return pats.some((p) => p && n.includes(p));
  };
  const refs = [];
  for (const p of [verifyCmd, ...(Array.isArray(verifyArgs) ? verifyArgs : [])].map((x) => String(x ?? ''))) {
    if (hitRoot(p)) refs.push('ABSOLUTE_ORIGINAL_PROJECT_PATH');
    if (
      /(?:writefile|appendfile|rmsync|unlinksync|renamesync|truncate|copyfile|set-content|out-file|add-content|remove-item|move-item|clear-content)/i.test(
        p,
      ) &&
      /(?:[a-z]:[\\/]|\\\\[^\\]|\/(?:tmp|var|etc|home|users|opt)\/)/i.test(p)
    )
      refs.push('ABSOLUTE_PATH_WRITE_OPERATION');
  }
  const policy = loadTrustedProjectExclusions(root);
  const rootReal = realpathSafe(root);
  for (const rel of relList) {
    const c = inspectSafeProjectEntry(root, rootReal, rel, policy.accepted);
    if (c.allowed && c.lst?.isFile() && c.lst.size <= 2 * 1024 * 1024) {
      try {
        if (hitRoot(readFileSync(c.abs, 'utf8'))) refs.push(`PROJECT_FILE_REFERENCES_ORIGINAL_PATH:${rel}`);
      } catch {}
    }
  }
  const isNodeExe = (() => {
    try {
      if (resolve(String(verifyCmd || '')).toLowerCase() === resolve(process.execPath).toLowerCase()) return true;
    } catch {}
    const b = basename(String(verifyCmd || '')).toLowerCase();
    return b === 'node' || b === 'node.exe';
  })();
  if (!isNodeExe || !permFlag) refs.push('EXTERNAL_OR_UNSANDBOXED_RUNTIME_CANNOT_LOCK_WRITES');
  return refs.length
    ? { safeToExecInCopy: false, detectedRefs: [...new Set(refs)], reason: 'RO_CANNOT_LOCK_IMMUTABLE' }
    : { safeToExecInCopy: true, detectedRefs: [] };
}

function validatePremiseReset(noteRaw, evRel, root, taskId, failureKey, entry) {
  const note = String(noteRaw ?? '').trim();
  const mc = cleanMeaningful(note);
  const no = (reason) => ({ ok: false, reason });
  if (
    mc.length < 12 ||
    /^(?:ok|retry|fixed|done|pass|test|continue|再试一次|重试|继续|已修)+$/i.test(mc) ||
    /(?:没有核实|未核实|没核实|没做过|未做过|未验证|没验证|没有验证|没有测试|没测过|未测试|跳过前提|随便填|敷衍|继续沿用|沿用当前方案|沿用原方案|再运行一遍|再跑一遍|重新跑一遍|再试一遍|看看这次|碰运气|nothing\s+checked|not\s+verified|no\s+test|skipped\s+premise|same\s+approach|rerun\s+again)/i.test(
      note,
    )
  )
    return no('PREMISE_NOTE_INVALID');
  const r = evRel ? resolveSafePathInsideRoot(root, String(evRel)) : { ok: false };
  if (!r.ok || !existsSync(r.absPath) || !r.relPath.toLowerCase().endsWith('.json'))
    return no('PREMISE_EVIDENCE_MISSING');
  const p = safeReadJson(r.absPath, null);
  if (
    !isPlainObject(p) ||
    String(p.taskId || '').trim() !== String(taskId || '').trim() ||
    String(p.failureKey || '').trim() !== String(failureKey || '').trim()
  )
    return no(`PREMISE_EVIDENCE_MISMATCH:${taskId}/${failureKey}`);
  const tsVal = p.recordedAt ?? p.observedAt ?? p.testedAt;
  const evMs = typeof tsVal === 'number' ? tsVal : Date.parse(String(tsVal ?? ''));
  const lastMs = entry?.lastFailedAt ? Date.parse(entry.lastFailedAt) : 0;
  if (!Number.isFinite(evMs) || (Number.isFinite(lastMs) && lastMs > 0 && evMs < lastMs - 1000))
    return no('PREMISE_EVIDENCE_STALE');
  if (
    [p.premise ?? p.hypothesis, p.experiment ?? p.command, p.observation ?? p.result, p.conclusion].some(
      (f) => cleanMeaningful(f).length < 6,
    ) ||
    /(?:继续沿用|沿用当前方案|再运行一遍|未核实|没有测试)/i.test(String(p.conclusion || ''))
  )
    return no('PREMISE_EVIDENCE_INCOMPLETE');
  const sha = sha256File(r.absPath);
  if (sha && Array.isArray(entry?.usedEvidenceHashes) && entry.usedEvidenceHashes.includes(sha))
    return no('PREMISE_EVIDENCE_REUSED');
  return { ok: true, note: scrubText(note), evidenceRelPath: r.relPath, evidenceSha256: sha };
}

export function freezeAndVerifyCandidate({
  projectDir,
  taskId,
  verifyCmd,
  verifyArgs = [],
  failureKey = 'default-check',
  premiseResetNote = '',
  premiseEvidenceRelPath = '',
  readOnly = false,
  allowPartialDebug = false,
  auditDir: auditDirOverride = '',
}) {
  if (!projectDir || !taskId || !verifyCmd) throw new Error('FREEZE_VERIFY_ARGS_REQUIRED');
  const root = resolve(projectDir);
  const existingContract = findExistingContract(root, taskId);
  const effectiveRo = Boolean(readOnly || existingContract?.contract?.readOnly);
  const auditDir = resolveStudioAuditDir(root, effectiveRo, auditDirOverride);
  mkdirSync(auditDir, { recursive: true });
  const isoNow = () => new Date().toISOString();
  const rmTree = (p) => {
    try {
      rmSync(p, { recursive: true, force: true });
    } catch {}
  };
  const failVerify = (p) => (invalidateTaskVerifyPass(auditDir, taskId, p.code, failureKey, { stage: p.stage }), p);

  if (!allowPartialDebug) {
    const cmdStr = [verifyCmd, ...verifyArgs]
      .map((x) => {
        const s = String(x ?? '').trim();
        return /\s/.test(s) && !/^["'].*["']$/.test(s) ? `"${s}"` : s;
      })
      .filter(Boolean)
      .join(' ');
    const cliSkip = detectCliSkipFilter(cmdStr);
    if (cliSkip)
      return failVerify({
        ok: false,
        stage: 'verify_preflight',
        code: 'VERIFY_CLI_SKIP_FILTER_REJECTED',
        command: [verifyCmd, ...verifyArgs],
        matchedFilter: cliSkip.matched,
        reason: `禁跳测参数(${cliSkip.matched})`,
      });
  }
  const hygiene = checkCommentHygiene(root);
  if (!hygiene.ok && !effectiveRo)
    return failVerify({
      ok: false,
      stage: 'tidy_before_freeze',
      code: hygiene.issues.every((x) => x.includes('装饰横线')) ? 'COMMENT_WEEDS_FOUND' : 'TIDY_BEFORE_FREEZE_FAILED',
      issues: hygiene.issues,
    });

  const breakerPath = join(auditDir, 'circuit-breaker.json');
  const breaker = safeReadJson(breakerPath, {}) || {};
  const scopeKey = buildBreakerScopeKey(root, taskId, failureKey);
  const curEntry = breaker[scopeKey];
  const curStrikes = Number(curEntry?.strikes || 0);
  if (curStrikes >= 2) {
    if (!premiseResetNote)
      return failVerify({
        ok: false,
        stage: 'circuit_breaker',
        code: 'TWO_STRIKE_PREMISE_CHECK_REQUIRED',
        strikes: curStrikes,
        reason: `故障项 (${failureKey}) 连续失败 ${curStrikes} 次，触发两败熔断`,
      });
    const cp = validatePremiseReset(premiseResetNote, premiseEvidenceRelPath, root, taskId, failureKey, curEntry);
    if (!cp.ok)
      return failVerify({
        ok: false,
        stage: 'circuit_breaker',
        code: 'INVALID_PREMISE_RESET_NOTE',
        strikes: curStrikes,
        reason: cp.reason,
      });
    const pPath = join(auditDir, `premise-check-${taskId}-${failureKey.replace(/[^a-zA-Z0-9._-]/g, '_')}.json`);
    const now = isoNow();
    atomicWriteJson(pPath, {
      projectScope: scopeKey.split('::')[0],
      taskId,
      failureKey,
      previousStrikes: curStrikes,
      premiseVerifiedNote: cp.note,
      premiseEvidenceRelPath: cp.evidenceRelPath,
      premiseEvidenceSha256: cp.evidenceSha256,
      recordedAt: now,
    });
    breaker[scopeKey] = {
      strikes: 0,
      taskId,
      failureKey,
      premiseVerifiedNote: cp.note,
      premiseRecordPath: effectiveRo ? pPath : relative(root, pPath).replace(/\\/g, '/'),
      premiseEvidenceSha256: cp.evidenceSha256,
      usedEvidenceHashes: [...new Set([...(curEntry?.usedEvidenceHashes || []), cp.evidenceSha256].filter(Boolean))],
      resetAt: now,
    };
    writeProtectedAuditFile(root, breakerPath, breaker);
  }

  const frozenFiles = hygiene.fileHashes;
  const manifestSha256 = sha256Text(JSON.stringify(frozenFiles));
  const frozenDoc = {
    schema: 3,
    taskId,
    readOnly: effectiveRo,
    auditDir,
    frozenAt: isoNow(),
    fileCount: Object.keys(frozenFiles).length,
    manifestSha256,
    files: frozenFiles,
  };
  const [frozenPath, taskFrozenPath] = [
    join(auditDir, 'frozen-candidate.json'),
    join(auditDir, `frozen-candidate-${taskId}.json`),
  ];
  writeProtectedAuditFile(root, frozenPath, frozenDoc);
  writeProtectedAuditFile(root, taskFrozenPath, frozenDoc);

  if (effectiveRo) {
    const safety = assessReadOnlySafety(root, verifyCmd, verifyArgs, Object.keys(frozenFiles));
    if (!safety.safeToExecInCopy) {
      const unexecPath = join(auditDir, `verify-unexecuted-${taskId}.json`);
      const baseUnexec = {
        ok: false,
        taskId,
        code: 'READ_ONLY_UNEXECUTED_CANNOT_GUARANTEE_ORIGINAL_IMMUTABLE',
        verificationStatus: 'UNEXECUTED',
        executed: false,
        staticHygieneOk: hygiene.ok,
        detectedRefs: safety.detectedRefs,
        reason: safety.reason,
        originalPreserved: true,
      };
      atomicWriteJson(unexecPath, {
        ...baseUnexec,
        readOnly: true,
        staticHygieneIssues: hygiene.issues,
        manifestSha256,
        recordedAt: isoNow(),
      });
      return failVerify({ ...baseUnexec, stage: 'read_only_preflight', auditDir, reportPath: unexecPath });
    }
  }

  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  let [execCwd, execCmd, execArgs, roSb, sbBefore] = [root, verifyCmd, verifyArgs, null, null];
  if (effectiveRo) {
    roSb = mkdtempSync(join(tmpdir(), 'studio-ro-sandbox-'));
    copyProjectToIsolatedSandbox(root, roSb);
    sbBefore = collectProjectSourceHashes(roSb);
    const realSb = realpathSafe(roSb);
    execCwd = realSb;
    execCmd = process.execPath;
    execArgs = [
      resolveNodePermissionFlag(),
      '--allow-fs-read=*',
      `--allow-fs-write=${realSb}`,
      ...normalizeReadOnlyNodeVerifyArgs(verifyArgs),
    ];
  }
  let [res, sbDiff] = [null, null];
  try {
    res = spawnCommandCrossPlatform(execCmd, execArgs, {
      cwd: execCwd,
      env: cleanEnv,
      encoding: 'utf8',
      windowsHide: true,
    });
    if (effectiveRo && roSb) sbDiff = diffHashMaps(sbBefore, collectProjectSourceHashes(roSb));
  } finally {
    if (roSb) rmTree(roSb);
  }

  const rootDiff = diffHashMaps(frozenFiles, collectProjectSourceHashes(root));
  if (
    effectiveRo &&
    ((sbDiff && sbDiff.drifted.length) ||
      /ERR_ACCESS_DENIED|FileSystemWrite/i.test(`${res?.stdout || ''}\n${res?.stderr || ''}`))
  ) {
    return failVerify({
      ok: false,
      stage: 'read_only_violation',
      code: 'READ_ONLY_MUTATION_BLOCKED',
      attemptedMutations: sbDiff?.drifted || [],
      added: sbDiff?.added || [],
      removed: sbDiff?.removed || [],
      modified: sbDiff?.modified || [],
      originalPreserved: !rootDiff.drifted.length,
    });
  }

  const refTestRels = extractReferencedTestRelPaths(root, verifyArgs, verifyCmd);
  const staticScans = refTestRels.map((rel) => ({ rel, ...scanTestFileSourceMarkers(join(root, rel)) }));
  const parsedRun = parseTestRunnerOutput({
    cmd: verifyCmd,
    args: verifyArgs,
    stdout: res?.stdout || '',
    stderr: res?.stderr || '',
    exitCode: res?.status ?? 1,
  });
  const skipPol = evaluateSkipPolicy({ root, staticScans, parsedRun });
  const testSummary = {
    ...parsedRun,
    allowedIgnoredCases: skipPol.allowedIgnoredCases,
    unexpectedSkipCount: skipPol.unexpectedSkipCount,
  };

  const buildFail = (code, reason, extra = {}) =>
    failVerify({ ok: false, stage: 'verification', code, reason, ...extra });
  if (parsedRun.isSyntaxOnly && (existingContract || !allowPartialDebug))
    return buildFail('VERIFY_SYNTAX_ONLY_NOT_ACCEPTED', '语法检查非验证');
  if (res.status !== 0 || res.error) {
    const prev = breaker[scopeKey];
    const nextStrikes = Number(prev?.strikes || 0) + 1;
    breaker[scopeKey] = {
      ...(Array.isArray(prev?.usedEvidenceHashes) && { usedEvidenceHashes: prev.usedEvidenceHashes }),
      strikes: nextStrikes,
      taskId,
      failureKey,
      lastFailureCode: 'VERIFY_FAILED',
      lastFailedAt: new Date().toISOString(),
    };
    writeProtectedAuditFile(root, breakerPath, breaker);
    const ffPath = join(auditDir, `first-failure-${taskId}.json`);
    if (!existsSync(ffPath))
      writeProtectedAuditFile(root, ffPath, {
        ok: false,
        taskId,
        failureKey,
        capturedAt: new Date().toISOString(),
        command: [verifyCmd, ...verifyArgs],
        exitCode: res.status ?? 1,
        stdout: scrubText(res.stdout),
        stderr: scrubText(res.stderr),
        failedTestFiles: refTestRels,
        failedCaseNames: parsedRun.failedCases,
        frozenManifestSha256: manifestSha256,
        sourceSnapshot: effectiveRo ? undefined : captureSmallSourceContents(root, frozenFiles),
      });
    const spawnCode = res?.error ? `SPAWN_ERROR_${res.error.code || 'UNKNOWN'}` : '';
    return failVerify({
      ok: false,
      stage: 'verification',
      code: 'VERIFY_FAILED',
      strikes: nextStrikes,
      firstFailurePreservedAt: existsSync(ffPath) ? ffPath : null,
      exitCode: res.status ?? 1,
      ...(spawnCode && {
        spawnErrorCode: spawnCode,
        stderr: scrubText(res.stderr),
        reason: `${spawnCode}: ${res.error.message || res.error}`,
      }),
    });
  }
  if (parsedRun.isTestRunner) {
    if (skipPol.blocked)
      return buildFail('VERIFY_SKIPPED_OR_TODO_REJECTED', '禁未白名单SKIP/TODO', {
        skippedCases: parsedRun.skippedCases,
        todoCases: parsedRun.todoCases,
        unexpectedStaticIgnores: skipPol.unexpectedStaticIgnores,
        unattributedIgnoreCount: skipPol.unattributedIgnoreCount,
        unexpectedRuntimeSkips: skipPol.unexpectedRuntimeSkips,
        hiddenRuntimeSkipCount: skipPol.hiddenRuntimeSkipCount,
      });
    if (parsedRun.realPassedCount <= 0) return buildFail('VERIFY_ZERO_REAL_PASSED_TESTS', '通过数为0');
  }
  if (rootDiff.drifted.length)
    return failVerify({
      ok: false,
      stage: 'post_verify_freeze_check',
      code: 'FROZEN_CANDIDATE_MUTATED_AFTER_VERIFY',
      mutated: rootDiff.drifted,
      ...rootDiff,
    });

  const ffPath = join(auditDir, `first-failure-${taskId}.json`);
  const ff = !allowPartialDebug ? safeReadJson(ffPath, null) : null;
  if (ff) {
    const missF = (ff.failedTestFiles || []).filter((f) => !refTestRels.includes(f));
    if (missF.length)
      return failVerify({
        ok: false,
        stage: 'target_reverification',
        code: 'TARGET_FAILURE_FILE_NOT_RUN',
        unresolvedFiles: missF,
        reason: `未复测首败文件: ${missF.join(', ')}`,
      });
    const missC = (ff.failedCaseNames || []).filter((c) => !hasMatchedCaseIdentity(c, parsedRun.passedCases));
    if (missC.length)
      return failVerify({
        ok: false,
        stage: 'target_reverification',
        code: 'TARGET_FAILURE_CASE_MISSING_OR_UNVERIFIED',
        missingCases: missC,
        reason: `首败用例未通过: ${missC.join(', ')}`,
      });
  }

  const mandatoryRegressionsVerified = [];
  if (existingContract && !effectiveRo && !allowPartialDebug) {
    const scan = collectMandatoryRegressionEntries(root, auditDir, frozenFiles);
    if (!scan.ok)
      return failVerify({
        ok: false,
        stage: 'mandatory_regression',
        code: 'MANDATORY_REGRESSION_MANIFEST_OR_FILE_MISSING',
        manifestIssues: scan.issues,
        reason: '回归清单损坏或必跑测试文件缺失',
      });
    const failedRegs = [];
    for (const ent of scan.entries) {
      if (
        refTestRels.includes(ent.relPath) &&
        ent.requiredCases.every((c) => hasMatchedCaseIdentity(c, parsedRun.passedCases))
      ) {
        mandatoryRegressionsVerified.push({
          relPath: ent.relPath,
          source: ent.source,
          passedCount: parsedRun.realPassedCount,
          passedCases: parsedRun.passedCases,
        });
        continue;
      }
      const stScan = scanTestFileSourceMarkers(join(root, ent.relPath));
      const runner =
        ent.verifyCmd && Array.isArray(ent.verifyArgs) && ent.verifyArgs.length
          ? { cmd: ent.verifyCmd, args: ent.verifyArgs }
          : resolveDefaultRegressionRunner(root, ent.relPath);
      const rRun = spawnCommandCrossPlatform(runner.cmd, runner.args, {
        cwd: root,
        env: cleanEnv,
        encoding: 'utf8',
        windowsHide: true,
      });
      const rParsed = parseTestRunnerOutput({
        cmd: runner.cmd,
        args: runner.args,
        stdout: rRun.stdout,
        stderr: rRun.stderr,
        exitCode: rRun.status ?? 1,
      });
      const rSkip = evaluateSkipPolicy({ root, staticScans: [{ rel: ent.relPath, ...stScan }], parsedRun: rParsed });
      const miss = ent.requiredCases.filter((c) => !hasMatchedCaseIdentity(c, rParsed.passedCases));
      if (
        rRun.status === 0 &&
        !rRun.error &&
        !rParsed.isSyntaxOnly &&
        !rSkip.blocked &&
        rParsed.failCount === 0 &&
        rParsed.realPassedCount >= 1 &&
        !miss.length
      )
        mandatoryRegressionsVerified.push({
          relPath: ent.relPath,
          source: ent.source,
          passedCount: rParsed.realPassedCount,
          passedCases: rParsed.passedCases,
        });
      else
        failedRegs.push({
          relPath: ent.relPath,
          source: ent.source,
          exitCode: rRun.status ?? 1,
          staticSkipOrTodo:
            rSkip.hasNonRustStaticSkip || rSkip.unexpectedStaticIgnores.length > 0 || rSkip.unattributedIgnoreCount > 0,
          missingCases: miss,
        });
    }
    if (failedRegs.length)
      return failVerify({
        ok: false,
        stage: 'mandatory_regression',
        code: 'MANDATORY_REGRESSION_FAILED',
        failedRegressions: failedRegs,
        reason: `必跑回归未通过: ${failedRegs.map((f) => f.relPath).join(', ')}`,
      });
  }

  const prevPass = breaker[scopeKey];
  breaker[scopeKey] = {
    ...(Array.isArray(prevPass?.usedEvidenceHashes) ? { usedEvidenceHashes: prevPass.usedEvidenceHashes } : {}),
    strikes: 0,
    taskId,
    failureKey,
    passedAt: new Date().toISOString(),
  };
  writeProtectedAuditFile(root, breakerPath, breaker);

  if (!existingContract || allowPartialDebug) {
    const debugPath = join(auditDir, `debug-verify-${taskId}.json`);
    writeProtectedAuditFile(root, debugPath, {
      ok: true,
      scope: 'single_command_debug',
      deliveryQualified: false,
      hasContract: Boolean(existingContract),
      taskId,
      verifiedAt: new Date().toISOString(),
      command: [verifyCmd, ...verifyArgs],
      exitCode: 0,
      testSummary,
      manifestSha256,
      frozenFiles,
    });
    return {
      ok: true,
      code: allowPartialDebug ? 'PARTIAL_DEBUG_VERIFIED' : 'SINGLE_COMMAND_FROZEN_NO_CONTRACT',
      scope: 'single_command_debug',
      deliveryQualified: false,
      auditDir,
      frozenPath,
      verifyResultPath: debugPath,
      manifestSha256,
      frozenFiles,
      testSummary,
    };
  }
  const nowIso = new Date().toISOString();
  const verifyResultPath = join(auditDir, `verify-pass-${taskId}.json`);
  const contractSha256 = existingContract?.jsonPath ? sha256File(existingContract.jsonPath) : null;
  writeSignedVerifyPassFile(
    verifyResultPath,
    {
      ok: true,
      schema: 4,
      taskId,
      contractRevision: existingContract.contract.revision || 1,
      contractSha256,
      validForCurrentContract: true,
      invalidatedByLaterFailure: false,
      deliveryQualified: true,
      verifiedAt: nowIso,
      command: [verifyCmd, ...verifyArgs],
      executedTestFiles: refTestRels,
      testSummary,
      mandatoryRegressionsVerified,
      exitCode: 0,
      manifestSha256,
      frozenFiles,
      firstFailureStillPreserved: existsSync(ffPath),
    },
    root,
  );
  const latestPath = join(auditDir, `verify-latest-${taskId}.json`);
  writeProtectedAuditFile(root, latestPath, {
    ok: true,
    taskId,
    code: 'VERIFIED_ON_FROZEN_CANDIDATE',
    failureKey,
    manifestSha256,
    at: nowIso,
  });
  try {
    patchTrustedProtectedSnapshot(root, [breakerPath, frozenPath, taskFrozenPath, verifyResultPath, latestPath]);
  } catch {}
  return {
    ok: true,
    code: 'VERIFIED_ON_FROZEN_CANDIDATE',
    deliveryQualified: true,
    auditDir,
    frozenPath,
    verifyResultPath,
    manifestSha256,
    frozenFiles,
    testSummary,
    mandatoryRegressionsVerified,
  };
}

export function verifyFrozenCandidateUnchanged(projectDir, taskId = '') {
  const root = resolve(projectDir);
  const taskFp = taskId ? join(root, '.audit', `frozen-candidate-${taskId}.json`) : '';
  const fp = taskFp && existsSync(taskFp) ? taskFp : join(root, '.audit', 'frozen-candidate.json');
  if (!existsSync(fp))
    return { ok: false, code: 'NO_FROZEN_CANDIDATE', drifted: [], added: [], removed: [], modified: [] };
  const diff = diffHashMaps(JSON.parse(readFileSync(fp, 'utf8')).files, collectProjectSourceHashes(root));
  return {
    ok: !diff.drifted.length,
    code: diff.drifted.length ? 'FROZEN_CANDIDATE_MUTATED_AFTER_VERIFY' : 'OK',
    ...diff,
  };
}

export function executeAndVerifyRegressionTest(root, relPath, verifyCmd, verifyArgs, requiredCases = []) {
  const absTarget = resolve(root, relPath);
  const normRel = relPath.replace(/\\/g, '/');
  const def = resolveDefaultRegressionRunner(root, normRel);
  const cmd = verifyCmd || def.cmd;
  const customArgs = Array.isArray(verifyArgs) && verifyArgs.length ? verifyArgs.map((a) => String(a ?? '')) : null;
  const args = customArgs || def.args;
  const sem = detectCommandSemantics(cmd, args);
  if (sem.isSyntaxOnly) throw new Error(`LESSON_SYNTAX_CHECK_NOT_EXECUTION:${normRel}`);
  if (customArgs) {
    const okTarget =
      (sem.runnerKind === 'cargo' && normRel.endsWith('.rs')) ||
      customArgs.some((a) => {
        const s = a.trim();
        if (!s || s.startsWith('-')) return false;
        const rAbs = isAbsolute(s) ? resolve(s) : resolve(root, s);
        const nArg = normalizePathForScan(rAbs);
        const nAbs = normalizePathForScan(absTarget);
        return (
          nArg === nAbs ||
          (sem.runnerKind === 'unittest' &&
            customArgs.includes('discover') &&
            existsSync(rAbs) &&
            statSync(rAbs).isDirectory() &&
            nAbs.startsWith(`${nArg}/`))
        );
      });
    if (!okTarget)
      throw new Error(`LESSON_VERIFY_ARGS_TARGET_MISMATCH:expected=${normRel},actual=${JSON.stringify(customArgs)}`);
  }
  if (scanTestFileSourceMarkers(absTarget).hasSkipOrTodoMarker)
    throw new Error(`LESSON_REGRESSION_SKIPPED_OR_TODO_FORBIDDEN:${normRel}`);
  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  const run = spawnCommandCrossPlatform(cmd, args, { cwd: root, env: cleanEnv, encoding: 'utf8', windowsHide: true });
  if (run.status !== 0 || run.error)
    throw new Error(
      `LESSON_REGRESSION_TEST_FAILED:${normRel}:exit=${run.status ?? 1}${run.error ? `:SPAWN_ERROR_${run.error.code || 'UNKNOWN'}` : ''}`,
    );
  const parsed = parseTestRunnerOutput({
    cmd,
    args,
    stdout: run.stdout,
    stderr: run.stderr,
    exitCode: run.status ?? 0,
  });
  if (parsed.isSyntaxOnly) throw new Error(`LESSON_SYNTAX_CHECK_NOT_EXECUTION:${normRel}`);
  if (parsed.skipCount > 0 || parsed.todoCount > 0)
    throw new Error(`LESSON_REGRESSION_SKIPPED_OR_TODO_FORBIDDEN:${normRel}`);
  if (parsed.realPassedCount <= 0) throw new Error(`LESSON_REGRESSION_EXECUTED_ZERO_TESTS:${normRel}`);
  const miss = requiredCases.filter((c) => !hasMatchedCaseIdentity(c, parsed.passedCases));
  if (miss.length) throw new Error(`LESSON_TARGET_CASE_MISSING_FROM_EXECUTION:${normRel}:${miss.join(',')}`);
  return {
    command: [cmd, ...args],
    runnerKind: parsed.runnerKind,
    exitCode: 0,
    executedTests: parsed.realPassedCount,
    passedCases: parsed.passedCases,
    skipCount: 0,
    todoCount: 0,
  };
}

export function syncProjectRegressionGate({
  projectDir,
  defectId,
  symptom = '',
  regressionTestRelPath,
  requiredCases = [],
  verifyCmd = undefined,
  verifyArgs = undefined,
  supersedeDefectId = '',
  supersedeReason = '',
}) {
  if (!projectDir || !defectId || !regressionTestRelPath) throw new Error('SYNC_REGRESSION_ARGS_REQUIRED');
  const root = resolve(projectDir);
  const reg = resolveSafePathInsideRoot(root, regressionTestRelPath);
  if (!reg.ok || !existsSync(reg.absPath) || !isAcceptedRegressionTestFile(root, reg.relPath))
    throw new Error(`SYNC_REGRESSION_INVALID_TEST:${regressionTestRelPath}`);
  const execProof = executeAndVerifyRegressionTest(root, reg.relPath, verifyCmd, verifyArgs, requiredCases);
  const manifestPath = join(root, 'tests', 'regression-manifest.json');
  let doc = { schema: 1, regressions: [] };
  if (existsSync(manifestPath)) {
    try {
      const p = JSON.parse(readFileSync(manifestPath, 'utf8'));
      if (Array.isArray(p?.regressions)) doc = p;
    } catch {}
  }
  if (supersedeDefectId) {
    if (cleanMeaningful(supersedeReason).length < 6) throw new Error('SYNC_REGRESSION_SUPERSEDE_REASON_REQUIRED');
    for (const item of doc.regressions)
      if (item.defectId === supersedeDefectId) {
        item.active = false;
        item.supersededBy = defectId;
        item.supersedeReason = scrubText(supersedeReason);
        item.supersededAt = new Date().toISOString();
      }
  }
  const record = {
    defectId,
    active: true,
    symptom: scrubText(symptom),
    regressionTestRelPath: reg.relPath,
    requiredCases: requiredCases.length ? requiredCases : execProof.passedCases,
    ...(verifyCmd ? { verifyCmd } : {}),
    ...(Array.isArray(verifyArgs) && verifyArgs.length ? { verifyArgs } : {}),
    updatedAt: new Date().toISOString(),
  };
  const idx = doc.regressions.findIndex((x) => x.defectId === defectId);
  if (idx >= 0) doc.regressions[idx] = record;
  else doc.regressions.push(record);
  atomicWriteJson(manifestPath, doc);
  return { ok: true, manifestPath, record, executedTests: execProof.executedTests };
}

const QUICK_PRIO = sp('desktop web server android');
export const SUBAGENT_CAPABLE_HOSTS = new Set(sp('antigravity claude'));
export const TRUSTED_INSPECTORS = new Set(['pstack-mode', 'pstack-qa-monkey', 'subagent', '']);
export const GATE9_TIERS = new Set(sp('L2_QUICK_SINGLE_PLATFORM L2_SUBSTANTIVE_SINGLE L3_MULTI_FILE L4_CROSS_MODULE'));
const DOC_EXTS = new Set(sp('.md .txt .rst .adoc .log'));
const CODE_EXT_RE =
  /\.(?:[cm]?[jt]sx?|rs|py|go|java|kt|kts|dart|swift|c|cc|cpp|h|hpp|cs|vue|svelte|html?|css|scss|less|sql|sh|ps1|bat|cmd|toml|yaml|yml|json|gradle|xml)$/i;
const CORE_GOV_RE =
  /(?:studio-(?:engine|delivery-gate-hook|session-start-hook|pre-tool-guard|universal-guard)\.mjs|hooks(?:\.fragment)?\.json|(?:^|[\\/])core[\\/][^\\/]+\.mjs|(?:^|[\\/])schema[./_-])/i;
const SHARED_FE_RE = /^(?:app\/src|src|frontend|client|ui|components|pages|views|web\/src)\//i;

const CAT_PAT = 'ENV_FAILURE|MISSING_AUTH_OR_CREDENTIAL|HUMAN_DECISION_REQUIRED|CONSECUTIVE_FAILURE_ESCALATION';
export const ALLOWED_BLOCKER_CATEGORIES = new Set(CAT_PAT.split('|'));
const PREMATURE_RE =
  /(?:已完成全部|全部完成|已完成修复|已修好|已上线|全部通过|交付完毕|正式交付|已放到桌面|测试版已就绪|可以直接体验|可以放心使用|验收全部通过)/i;
const BLOCKER_SIG_RE = new RegExp(
  `(?:\\[STUDIO_BLOCKER\\]|阻塞类别|合法阻塞|遇到阻塞|无法继续|需要老板拍板|${CAT_PAT})`,
  'i',
);
const REAL_ERR_RE =
  /(?:exitCode|exit\s*code|status[=:\s]+[1-9]|ERR_[A-Z0-9_]+|ENOENT|EACCES|EPERM|ECONNREFUSED|ETIMEDOUT|Error:|Exception|FAIL|FAILED|stderr|traceback|panic|adb|no devices|unauthorized|401|403|500|at\s+\S+:\d+|\b[A-Z]{2,}_[A-Z0-9_]{3,}\b)/i;
const BAD_EV_RE = /^(?:none|null|n\/a|na|todo|tbd|unknown|error|failed|阻塞|报错|环境问题|暂无|无|test)+$/i;
const REL_INTENT_RE =
  /(?:正式发版|全端发版|全端发布|发正式版|发布\s*release|全量回归|git\s+push|release\s+track|双端正式)/i;
const ORPHAN_WL = new Set(
  'node pwsh powershell playwright chrome chromium msedge python python3 cargo rustc adb java'.split(' '),
);

export function pruneTaskIdMap(raw, now = Date.now()) {
  if (!isPlainObject(raw)) return {};
  return Object.fromEntries(
    Object.entries(raw)
      .filter(
        ([k, v]) => k && isPlainObject(v) && Number(v.startedAt || 0) > 0 && now - Number(v.startedAt) <= 86400000,
      )
      .sort((a, b) => Number(a[1].startedAt || 0) - Number(b[1].startedAt || 0))
      .slice(-40),
  );
}

function isSubstantive(relPath) {
  const n = String(relPath || '')
    .replace(/\\/g, '/')
    .toLowerCase();
  if (
    !n ||
    n === '.audit' ||
    n.startsWith('.audit/') ||
    n.includes('/.audit/') ||
    n.includes('/.gemini/antigravity/brain/') ||
    n.includes('/scratch/') ||
    n.startsWith('..') ||
    isBuildGeneratedPath(relPath)
  ) {
    return false;
  }
  const ext = extname(relPath).toLowerCase();
  return !DOC_EXTS.has(ext) && (CODE_EXT_RE.test(relPath) || !ext);
}

const mkSub = () => ({ lastOkAt: 0, count: 0, mutatedFilesAtAudit: [], lastTreeDigest: null, lastErrorAt: 0 });
const mkSubs = () => Object.fromEntries([...CANONICAL_SUBAGENT_ROLES].map((r) => [r, mkSub()]));

export function getGateStatePath(workspaceDir) {
  const dir = resolveSnapshotBaseDir();
  ensureDir(dir);
  return join(dir, `ws-${sha256Text(normalizePathKey(workspaceDir || process.cwd())).slice(0, 16)}.json`);
}

export function createEmptyCircuitBreaker(totalTrips = 0) {
  return {
    tripped: false,
    trippedAt: 0,
    totalTrips,
    unresolvedBlockers: [],
    requiredPlatforms: [],
    failedPlatforms: [],
    passedPlatforms: [],
    pendingPlatforms: [],
    blockingReasons: [],
    reasonKinds: [],
    missingRoles: [],
    treeDigest: null,
  };
}

export function resetCycleWorkFields(state, extra = {}) {
  return Object.assign(
    state,
    {
      cycleStartAt: 0,
      firstCodeMutatedAt: 0,
      codeMutatedAt: 0,
      mutatedFiles: [],
      changedProductPlatforms: [],
      changedTestPlatforms: [],
      lastCandidateBuildAt: 0,
      lastCandidateBuildAtByPlatform: {},
      lastUnscopedCandidateBuildAt: 0,
      lastBuildAt: 0,
      lastPreprodDeployAt: 0,
      lastPreprodDeployAtByPlatform: {},
      lastFormalReleaseAt: 0,
      formalReleaseTreeDigest: null,
      builtPlatforms: [],
      pendingPreprodInstall: null,
      invalidatedAt: 0,
      activeVerifyRun: null,
      stopBlockCount: 0,
      lastStopBlockFingerprint: null,
    },
    extra,
  );
}

export function createEmptyGateState(workspaceDir = null) {
  return resetCycleWorkFields({
    schema: 4,
    workspaceDir: workspaceDir || null,
    updatedAt: Date.now(),
    baselineTreeDigest: null,
    baselineHead: null,
    baselineCapturedAt: 0,
    lastSessionConversationId: null,
    deliveredToDesktopAt: 0,
    deliveredTargets: [],
    lastLiveInstallAt: 0,
    lastLiveInstallPlatforms: [],
    intakeAt: 0,
    lastTaskId: null,
    freezePassedAt: 0,
    deliveryPassedAt: 0,
    anyTestPassedAt: 0,
    lastTestFailed: false,
    lastTestFailureReason: null,
    runtimeVerifyPassedAt: 0,
    runtimeVerifyPlatforms: {},
    visualInspections: {},
    lastRuntimeVerifyFailed: false,
    lastRuntimeVerifyFailure: null,
    lastRunVerifiedEvent: null,
    activeVerifyTaskIds: {},
    nonVerifyTaskIds: {},
    subagents: mkSubs(),
    dispatchedRoles: {},
    consecutiveFailures: {},
    sessionHealth: { toolCalls: 0, imageReads: 0, transcriptBytes: 0, lastHandoffAt: 0, handoffCount: 0, warnedAt: 0 },
    trackOverride: null,
    lastBlockerReportAt: 0,
    bgSuspend: { count: 0, firstAt: 0, lastAt: 0, lastToolAt: 0 },
    circuitBreaker: createEmptyCircuitBreaker(0),
    parentConversationId: null,
    knownSubagentConversationIds: [],
    subagentRoleByConvId: {},
    writerConversationIds: [],
    pendingSubagentCalls: [],
    appliedPendingEventIds: [],
    lastGreenClearedAt: 0,
    desktopBaselineSchema: 0,
    desktopBaselineCapturedAt: 0,
    desktopBaselineExecutables: null,
    sessionDesktopWrites: {},
    deliveredByConvId: null,
    pendingDesktopPreSnapshot: null,
    approvedStudioProjectGuard: null,
    sessionActivityByConvId: {},
    invalidatedByConvId: null,
    snapshotTamperDetected: null,
    snapshotTamperClearedAt: 0,
    stateTamperDetected: null,
  });
}

function isPidDead(pid) {
  if (!Number.isInteger(pid) || pid <= 0 || pid === process.pid) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (e) {
    return e?.code === 'ESRCH';
  }
}

export function lockState(statePath, opts = {}) {
  const lp = `${statePath}.lock`;
  const maxWait = Math.max(0, Number(opts.maxWaitMs ?? process.env.STUDIO_LOCK_WAIT_MS ?? 1000));
  const stale = Math.max(50, Number(opts.staleMs ?? process.env.STUDIO_LOCK_STALE_MS ?? 3000));
  const dl = Date.now() + maxWait;
  for (let bo = 5; ; bo = Math.min(40, bo * 2)) {
    try {
      const fd = openSync(lp, 'wx');
      writeSync(fd, `${process.pid}:${Date.now()}\n`);
      closeSync(fd);
      return {
        ok: true,
        status: 'acquired',
        lockPath: lp,
        release: () => {
          try {
            unlinkSync(lp);
          } catch {}
        },
      };
    } catch (err) {
      if (err?.code !== 'EEXIST')
        return {
          ok: false,
          status: 'error',
          reason: 'STATE_LOCK_ERROR',
          lockPath: lp,
          error: String(err?.message || err),
        };
      let cl = false;
      try {
        const age = Date.now() - statSync(lp).mtimeMs;
        let pid = 0;
        try {
          pid = Number(String(readFileSync(lp, 'utf8')).split(':')[0]);
        } catch {}
        if (age > stale || isPidDead(pid)) (unlinkSync(lp), (cl = true));
      } catch {}
      if (cl) continue;
      const rem = dl - Date.now();
      if (rem <= 0) return { ok: false, status: 'busy', reason: 'STATE_LOCK_BUSY', lockPath: lp };
      try {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.min(bo, rem));
      } catch {}
    }
  }
}

const resolveStateArg = (a, b) =>
  typeof a === 'string' && /\.json$/i.test(a)
    ? { statePath: a, workspaceDir: b || null }
    : { statePath: getGateStatePath(a || b || process.cwd()), workspaceDir: a || b || process.cwd() };

const mkTamper = (doc, statePath) => ({
  at: Date.now(),
  reason: doc?.integritySig ? 'STATE_FILE_SIGNATURE_INVALID' : 'STATE_FILE_SIGNATURE_MISSING',
  statePath,
});

const getPendingEventsDir = (p) => `${p}.pending`;
const addUniq = (arr, vals, cap = 0) => {
  const out = [...new Set([...(Array.isArray(arr) ? arr : []), ...(vals || []).filter(Boolean)])];
  return cap > 0 ? out.slice(-cap) : out;
};
const maxTs = (a, b) => Math.max(Number(a || 0), Number(b || 0));

function readValidPendingEvents(statePath, sigRoot) {
  const dir = getPendingEventsDir(statePath);
  if (!existsSync(dir)) return [];
  try {
    return readdirSync(dir)
      .filter((n) => n.endsWith('.json'))
      .sort()
      .map((n) => {
        const filePath = join(dir, n);
        const event = safeReadJson(filePath, null);
        return isPlainObject(event) && event.eventId && verifyReceiptSignature(event, sigRoot)
          ? { filePath, event }
          : null;
      })
      .filter(Boolean)
      .sort((a, b) => Number(a.event.at || 0) - Number(b.event.at || 0));
  } catch {
    return [];
  }
}

export function applyPendingEventToState(s, ev) {
  if (!isPlainObject(s) || !isPlainObject(ev) || !ev.eventId) return false;
  if (!Array.isArray(s.appliedPendingEventIds)) s.appliedPendingEventIds = [];
  if (s.appliedPendingEventIds.includes(ev.eventId)) return false;
  const [now, k] = [Number(ev.at || Date.now()), String(ev.kind || '')];
  if (k === 'kill_verify') {
    if (ev.taskId && isPlainObject(s.activeVerifyTaskIds)) delete s.activeVerifyTaskIds[ev.taskId];
    Object.assign(s, {
      activeVerifyRun: null,
      lastRuntimeVerifyFailed: true,
      lastRuntimeVerifyFailure: 'VERIFY_ABORTED_BY_KILL',
      invalidatedAt: maxTs(s.invalidatedAt, now),
      runtimeVerifyPassedAt: 0,
      runtimeVerifyPlatforms: {},
      deliveredToDesktopAt: 0,
    });
  } else if (k === 'schedule_task') {
    s.nonVerifyTaskIds ||= {};
    for (const tid of ev.taskIds || []) s.nonVerifyTaskIds[tid] = { startedAt: now, tool: 'schedule' };
    s.nonVerifyTaskIds = pruneTaskIdMap(s.nonVerifyTaskIds, now);
  } else if (k === 'product_mutation') {
    const [prod, desk, cid] = [ev.prodFiles || [], ev.deskWrites || [], String(ev.convId || '')];
    s.changedTestPlatforms = addUniq(s.changedTestPlatforms, ev.testPlatforms);
    if (desk.length) {
      s.sessionDesktopWrites ||= {};
      const dk = cid || '__unknown__';
      const cur = isPlainObject(s.sessionDesktopWrites[dk]) ? { ...s.sessionDesktopWrites[dk] } : {};
      for (const d of desk) if (d?.name) cur[d.name] = { sha256: d.sha256 || null, size: Number(d.size || 0), at: now };
      s.sessionDesktopWrites[dk] = cur;
      s.cycleStartAt ||= now;
      s.deliveredToDesktopAt = maxTs(s.deliveredToDesktopAt, now);
      if (cid) s.deliveredByConvId = cid;
    }
    if (prod.length) {
      s.cycleStartAt ||= now;
      s.firstCodeMutatedAt ||= now;
      s.codeMutatedAt = maxTs(s.codeMutatedAt, now);
      s.mutatedFiles = addUniq(s.mutatedFiles, prod, 80);
      s.changedProductPlatforms = addUniq(s.changedProductPlatforms, ev.changedProductPlatforms);
      Object.assign(s, { lastRuntimeVerifyFailed: false, lastRuntimeVerifyFailure: null, stopBlockCount: 0 });
    }
    if (cid && (prod.length || desk.length || ev.writeToolDelta || ev.execWriteDelta)) {
      s.writerConversationIds = addUniq(s.writerConversationIds, [cid], 30);
      s.sessionActivityByConvId ||= {};
      const p = isPlainObject(s.sessionActivityByConvId[cid]) ? s.sessionActivityByConvId[cid] : {};
      s.sessionActivityByConvId[cid] = {
        writeToolCount: Number(p.writeToolCount || 0) + Number(ev.writeToolDelta || 0),
        execWriteCmdCount: Number(p.execWriteCmdCount || 0) + Number(ev.execWriteDelta || 0),
        mutatedFiles: addUniq(p.mutatedFiles, [...prod, ...desk.map((d) => d.name)], 80),
        lastWriteAt: maxTs(p.lastWriteAt, now),
      };
    }
  } else if (k === 'subagent_result' && ev.role) {
    s.cycleStartAt ||= now;
    const sub = s.subagents?.[ev.role] || mkSub();
    if (ev.hasError) sub.lastErrorAt = maxTs(sub.lastErrorAt, now);
    else {
      sub.lastOkAt = maxTs(sub.lastOkAt, now);
      sub.count = Number(sub.count || 0) + 1;
      s.dispatchedRoles[ev.role] = maxTs(s.dispatchedRoles[ev.role], now);
    }
    s.subagents[ev.role] = sub;
  } else if (k === 'state_patch' && isPlainObject(ev.patch)) {
    const p = ev.patch;
    for (const f of [...STATE_TS_FIELDS, 'anyTestPassedAt', 'runtimeVerifyPassedAt'])
      if (Number(p[f] || 0) > Number(s[f] || 0)) s[f] = Number(p[f]);
    for (const f of sp(
      'lastRuntimeVerifyFailed lastRuntimeVerifyFailure lastTestFailed lastTestFailureReason activeVerifyRun pendingDesktopPreSnapshot snapshotTamperDetected lastRunVerifiedEvent',
    ))
      if (f in p) s[f] = p[f];
    if (isPlainObject(p.runtimeVerifyPlatforms))
      s.runtimeVerifyPlatforms = { ...s.runtimeVerifyPlatforms, ...p.runtimeVerifyPlatforms };
    if (Array.isArray(p.builtPlatforms)) s.builtPlatforms = addUniq(s.builtPlatforms, p.builtPlatforms);
  }
  s.appliedPendingEventIds = [...s.appliedPendingEventIds, ev.eventId].slice(-160);
  return true;
}

const STATE_TS_FIELDS = sp(
  'codeMutatedAt invalidatedAt lastCandidateBuildAt lastPreprodDeployAt deliveredToDesktopAt lastLiveInstallAt',
);

export function enqueuePendingGateEvent(workspaceDirOrPath, eventDoc) {
  const { statePath, workspaceDir } = resolveStateArg(workspaceDirOrPath, eventDoc?.workspaceDir);
  const sigRoot = workspaceDir || eventDoc?.workspaceDir || '';
  const eventId = String(eventDoc?.eventId || `ev-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`);
  const dir = getPendingEventsDir(statePath);
  try {
    ensureDir(dir);
    const fullPath = join(dir, `${eventId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 96)}.json`);
    writeSignedPendingEventFile(
      fullPath,
      { schema: 1, at: Date.now(), ...eventDoc, eventId, workspaceDir: sigRoot },
      sigRoot,
    );
    return { ok: true, eventId, path: fullPath };
  } catch (err) {
    return { ok: false, eventId, path: null, error: String(err?.message || err) };
  }
}

export function drainPendingGateEvents(workspaceDirOrPath, maybeWorkspaceDir = null, opts = {}) {
  const { statePath, workspaceDir } = resolveStateArg(workspaceDirOrPath, maybeWorkspaceDir);
  const sigRoot = workspaceDir || maybeWorkspaceDir || '';
  const pending = readValidPendingEvents(statePath, sigRoot);
  if (!pending.length) return { ok: true, drained: 0, remaining: 0 };
  const lock = lockState(statePath, { maxWaitMs: opts.maxWaitMs ?? 0, staleMs: opts.staleMs });
  if (!lock.ok) return { ok: false, code: lock.reason || 'STATE_LOCK_BUSY', drained: 0, remaining: pending.length };
  try {
    const fresh = readValidPendingEvents(statePath, sigRoot);
    if (!fresh.length) return { ok: true, drained: 0, remaining: 0 };
    const st = loadGateState(statePath, sigRoot, { skipPending: true });
    const applied = fresh.filter((it) => applyPendingEventToState(st, it.event)).length;
    saveGateStateLocked(statePath, st, sigRoot, { skipPendingMerge: true });
    for (const it of fresh)
      try {
        unlinkSync(it.filePath);
      } catch {}
    return { ok: true, drained: applied, remaining: 0 };
  } finally {
    lock.release();
  }
}

export function loadGateState(workspaceDirOrPath, maybeWorkspaceDir = null, opts = {}) {
  const { statePath, workspaceDir } = resolveStateArg(workspaceDirOrPath, maybeWorkspaceDir);
  const sigRootHint = workspaceDir || (typeof maybeWorkspaceDir === 'string' ? maybeWorkspaceDir : '') || '';
  if (!opts.skipPending && existsSync(getPendingEventsDir(statePath))) {
    drainPendingGateEvents(statePath, sigRootHint, { maxWaitMs: 0 });
  }
  const base = createEmptyGateState(workspaceDir);
  const overlayPending = (m) => {
    if (opts.skipPending) return m;
    const rem = readValidPendingEvents(statePath, m.workspaceDir || sigRootHint);
    if (rem.length) {
      for (const item of rem) applyPendingEventToState(m, item.event);
      m.hasUnflushedPendingEvents = true;
      m.pendingEventCount = rem.length;
    } else {
      m.hasUnflushedPendingEvents = false;
      m.pendingEventCount = 0;
    }
    return m;
  };
  if (!existsSync(statePath)) return overlayPending(base);
  const parsed = safeReadJson(statePath, null);
  if (!isPlainObject(parsed)) {
    base.stateTamperDetected = { at: Date.now(), reason: 'STATE_FILE_CORRUPT_JSON', statePath };
    return overlayPending(base);
  }
  const sigRoot = workspaceDir || (typeof parsed.workspaceDir === 'string' ? parsed.workspaceDir : '');
  const m = { ...base, ...parsed, schema: 4 };
  if (!verifyReceiptSignature(parsed, sigRoot)) m.stateTamperDetected = mkTamper(parsed, statePath);
  for (const k of sp(
    'sessionDesktopWrites sessionActivityByConvId dispatchedRoles consecutiveFailures runtimeVerifyPlatforms',
  ))
    m[k] = isPlainObject(parsed[k]) ? { ...parsed[k] } : {};
  for (const k of sp(
    'mutatedFiles changedProductPlatforms changedTestPlatforms builtPlatforms deliveredTargets lastLiveInstallPlatforms knownSubagentConversationIds writerConversationIds appliedPendingEventIds',
  ))
    m[k] = Array.isArray(parsed[k]) ? [...parsed[k]] : [];
  for (const k of sp('deliveredByConvId invalidatedByConvId baselineHead lastSessionConversationId'))
    m[k] = typeof parsed[k] === 'string' && parsed[k].trim() ? parsed[k].trim() : null;
  m.pendingDesktopPreSnapshot = isPlainObject(parsed.pendingDesktopPreSnapshot)
    ? parsed.pendingDesktopPreSnapshot
    : null;
  m.subagents = mkSubs();
  for (const role of CANONICAL_SUBAGENT_ROLES) {
    const rs = parsed.subagents?.[role];
    if (isPlainObject(rs))
      m.subagents[role] = {
        ...mkSub(),
        ...rs,
        mutatedFilesAtAudit: Array.isArray(rs.mutatedFilesAtAudit) ? [...rs.mutatedFilesAtAudit] : [],
      };
    if (m.subagents[role].lastOkAt > 0 && !m.dispatchedRoles[role])
      m.dispatchedRoles[role] = m.subagents[role].lastOkAt;
  }
  m.sessionHealth = { ...base.sessionHealth, ...(isPlainObject(parsed.sessionHealth) ? parsed.sessionHealth : {}) };
  m.bgSuspend = { ...base.bgSuspend, ...(isPlainObject(parsed.bgSuspend) ? parsed.bgSuspend : {}) };
  m.trackOverride =
    parsed.trackOverride === 'quick' || parsed.trackOverride === 'release' ? parsed.trackOverride : null;
  m.lastBlockerReportAt = Number(parsed.lastBlockerReportAt || 0);
  m.lastPreprodDeployAt = Number(parsed.lastPreprodDeployAt || 0);
  const rawCb = isPlainObject(parsed.circuitBreaker) ? parsed.circuitBreaker : {};
  m.circuitBreaker = { ...base.circuitBreaker, ...rawCb };
  for (const k of sp(
    'unresolvedBlockers requiredPlatforms failedPlatforms passedPlatforms pendingPlatforms blockingReasons reasonKinds missingRoles',
  ))
    m.circuitBreaker[k] = Array.isArray(rawCb[k]) ? [...rawCb[k]] : [];
  const normTs = (raw) => {
    const o = {};
    if (isPlainObject(raw))
      for (const [k, v] of Object.entries(raw)) {
        const n = normalizeEvidencePlatformToken(k);
        if (n && Number(v || 0) > 0) o[n] = Number(v);
      }
    return o;
  };
  m.lastPreprodDeployAtByPlatform = normTs(parsed.lastPreprodDeployAtByPlatform);
  m.lastCandidateBuildAtByPlatform = normTs(parsed.lastCandidateBuildAtByPlatform);
  m.pendingPreprodInstall =
    isPlainObject(parsed.pendingPreprodInstall) && typeof parsed.pendingPreprodInstall.cmdHash === 'string'
      ? {
          cmdHash: parsed.pendingPreprodInstall.cmdHash,
          platforms: Array.isArray(parsed.pendingPreprodInstall.platforms)
            ? parsed.pendingPreprodInstall.platforms
            : ['android'],
          at: Number(parsed.pendingPreprodInstall.at || 0),
        }
      : null;
  m.approvedStudioProjectGuard =
    isPlainObject(parsed.approvedStudioProjectGuard) && typeof parsed.approvedStudioProjectGuard.sha === 'string'
      ? { sha: parsed.approvedStudioProjectGuard.sha, at: Number(parsed.approvedStudioProjectGuard.at || 0) }
      : null;
  m.lastRunVerifiedEvent =
    isPlainObject(parsed.lastRunVerifiedEvent) && typeof parsed.lastRunVerifiedEvent.sig === 'string'
      ? {
          sig: parsed.lastRunVerifiedEvent.sig,
          finishedAt: Number(parsed.lastRunVerifiedEvent.finishedAt || 0),
          ok: Boolean(parsed.lastRunVerifiedEvent.ok),
        }
      : null;
  const now = Date.now();
  m.stateRev = Number(parsed.stateRev || 0);
  m._loadedRev = m.stateRev;
  m.lastRuntimeVerifyFailedAt = Number(parsed.lastRuntimeVerifyFailedAt || 0);
  m.lastTestFailedAt = Number(parsed.lastTestFailedAt || 0);
  m.removedVerifyTaskIds = Object.fromEntries(
    Object.entries(isPlainObject(parsed.removedVerifyTaskIds) ? parsed.removedVerifyTaskIds : {}).filter(
      ([k, v]) => k && Number(v || 0) > 0 && now - Number(v) <= 86400000,
    ),
  );
  m.activeVerifyTaskIds = pruneTaskIdMap(parsed.activeVerifyTaskIds, now);
  m.nonVerifyTaskIds = pruneTaskIdMap(parsed.nonVerifyTaskIds, now);
  m.pendingSubagentCalls = Array.isArray(parsed.pendingSubagentCalls)
    ? parsed.pendingSubagentCalls.filter((x) => isPlainObject(x) && Number(x.startedAt || 0) > 0)
    : [];
  m.subagentRoleByConvId = Object.fromEntries(
    Object.entries(isPlainObject(parsed.subagentRoleByConvId) ? parsed.subagentRoleByConvId : {}).slice(-80),
  );
  m.visualInspections = Object.fromEntries(
    Object.entries(isPlainObject(parsed.visualInspections) ? parsed.visualInspections : {})
      .filter(([s, e]) => /^[0-9a-f]{64}$/i.test(s) && isPlainObject(e) && Number(e.inspectedAt || 0) > 0)
      .sort((a, b) => Number(a[1].inspectedAt || 0) - Number(b[1].inspectedAt || 0))
      .slice(-64)
      .map(([s, e]) => [
        s.toLowerCase(),
        {
          path: String(e.path || ''),
          sha256: s.toLowerCase(),
          inspectedAt: Number(e.inspectedAt || 0),
          bySubagent: Boolean(e.bySubagent),
          role: String(e.role || 'pstack-mode'),
        },
      ]),
  );
  if (m.deliveredTargets.length) {
    m.deliveredTargets = m.deliveredTargets.filter((t) => isDesktopDeliveryCommand(t));
    if (!m.deliveredTargets.length) m.deliveredToDesktopAt = 0;
  }
  if (workspaceDir && m.builtPlatforms.length) {
    const rp = new Set(detectProjectRealPlatforms(workspaceDir, loadProjectProfile(workspaceDir)));
    if (rp.size) m.builtPlatforms = m.builtPlatforms.filter((p) => rp.has(p));
    else
      Object.assign(m, {
        builtPlatforms: [],
        lastCandidateBuildAt: 0,
        lastCandidateBuildAtByPlatform: {},
        lastUnscopedCandidateBuildAt: 0,
        lastBuildAt: 0,
        lastPreprodDeployAt: 0,
        lastPreprodDeployAtByPlatform: {},
      });
  }
  m.lastCandidateBuildAt = m.lastCandidateBuildAt || m.lastBuildAt || 0;
  m.lastBuildAt = m.lastCandidateBuildAt;
  if (!m.firstCodeMutatedAt && m.codeMutatedAt > 0) m.firstCodeMutatedAt = m.codeMutatedAt;
  if (!m.cycleStartAt) {
    const cs = [m.intakeAt, m.firstCodeMutatedAt, m.lastCandidateBuildAt].filter((t) => t > 0);
    if (cs.length) m.cycleStartAt = Math.min(...cs);
  }
  return overlayPending(m);
}

function saveGateStateLocked(statePath, state, sigRoot, opts = {}) {
  const disk = existsSync(statePath) ? safeReadJson(statePath, null) : null;
  const loadedRev = Number(state._loadedRev ?? state.stateRev ?? 0);
  const diskRev = Number(disk?.stateRev || 0);
  const isStaleWriter = isPlainObject(disk) && diskRev > loadedRev;
  if (isPlainObject(disk) && !(Number(state.lastGreenClearedAt || 0) > Number(disk.lastGreenClearedAt || 0))) {
    if (!verifyReceiptSignature(disk, sigRoot) && !state.stateTamperDetected)
      state.stateTamperDetected = mkTamper(disk, statePath);
    if (Array.isArray(disk.appliedPendingEventIds))
      state.appliedPendingEventIds = addUniq(disk.appliedPendingEventIds, state.appliedPendingEventIds, 160);
    if (isPlainObject(disk.sessionDesktopWrites)) {
      const md = { ...disk.sessionDesktopWrites };
      for (const [cid, e] of Object.entries(
        isPlainObject(state.sessionDesktopWrites) ? state.sessionDesktopWrites : {},
      ))
        md[cid] = { ...(isPlainObject(md[cid]) ? md[cid] : {}), ...(isPlainObject(e) ? e : {}) };
      state.sessionDesktopWrites = md;
    }
    if (isPlainObject(disk.sessionActivityByConvId)) {
      const ma = { ...disk.sessionActivityByConvId };
      for (const [cid, a] of Object.entries(
        isPlainObject(state.sessionActivityByConvId) ? state.sessionActivityByConvId : {},
      )) {
        const p = isPlainObject(ma[cid]) ? ma[cid] : {};
        ma[cid] = {
          writeToolCount: maxTs(p.writeToolCount, a?.writeToolCount),
          execWriteCmdCount: maxTs(p.execWriteCmdCount, a?.execWriteCmdCount),
          mutatedFiles: addUniq(p.mutatedFiles, a?.mutatedFiles, 80),
          lastWriteAt: maxTs(p.lastWriteAt, a?.lastWriteAt),
        };
      }
      state.sessionActivityByConvId = ma;
    }
    const mergedRemoved = { ...(isPlainObject(disk.removedVerifyTaskIds) ? disk.removedVerifyTaskIds : {}) };
    for (const [tid, ts] of Object.entries(isPlainObject(state.removedVerifyTaskIds) ? state.removedVerifyTaskIds : {}))
      mergedRemoved[tid] = maxTs(mergedRemoved[tid], ts);
    state.removedVerifyTaskIds = mergedRemoved;
    const mergedTasks = { ...(isPlainObject(disk.activeVerifyTaskIds) ? disk.activeVerifyTaskIds : {}) };
    for (const [tid, info] of Object.entries(
      isPlainObject(state.activeVerifyTaskIds) ? state.activeVerifyTaskIds : {},
    )) {
      if (!mergedTasks[tid] || Number(info?.startedAt || 0) > Number(mergedTasks[tid]?.startedAt || 0))
        mergedTasks[tid] = info;
    }
    for (const [tid, info] of Object.entries(mergedTasks)) {
      const rmAt = Number(mergedRemoved[tid] || 0);
      if (rmAt > 0 && rmAt >= Number(info?.startedAt || 0)) delete mergedTasks[tid];
    }
    state.activeVerifyTaskIds = mergedTasks;
    for (const k of [...STATE_TS_FIELDS, 'lastRuntimeVerifyFailedAt', 'lastTestFailedAt'])
      state[k] = maxTs(state[k], disk[k]);
    for (const mk of sp('lastCandidateBuildAtByPlatform lastPreprodDeployAtByPlatform')) {
      if (isPlainObject(disk[mk])) {
        const cur = isPlainObject(state[mk]) ? { ...state[mk] } : {};
        for (const [p, ts] of Object.entries(disk[mk])) cur[p] = maxTs(cur[p], ts);
        state[mk] = cur;
      }
    }
    for (const ak of sp('builtPlatforms lastLiveInstallPlatforms writerConversationIds'))
      if (Array.isArray(disk[ak]) && disk[ak].length) state[ak] = addUniq(disk[ak], state[ak]);
    for (const [fk, rk, pk, fatk] of [
      ['lastRuntimeVerifyFailed', 'lastRuntimeVerifyFailure', 'runtimeVerifyPassedAt', 'lastRuntimeVerifyFailedAt'],
      ['lastTestFailed', 'lastTestFailureReason', 'anyTestPassedAt', 'lastTestFailedAt'],
    ]) {
      const cp = Number(state[pk] || 0);
      const dp = Number(disk[pk] || 0);
      const diskFailAt = Math.max(
        Number(disk[fatk] || 0),
        Number(disk.invalidatedAt || 0),
        Number(disk.updatedAt || 0),
      );
      const keepDiskFail =
        disk[fk] === true &&
        !state[fk] &&
        ((isStaleWriter && cp <= diskFailAt) || (cp <= Number(disk.updatedAt || 0) && (dp === 0 || cp <= dp)));
      if (keepDiskFail) {
        state[fk] = true;
        if (disk[rk]) state[rk] = disk[rk];
        if (pk === 'runtimeVerifyPassedAt' && dp === 0) state[pk] = 0;
      } else if (!state[fk] && !disk[fk]) {
        const minFresh = Math.max(Number(state.codeMutatedAt || 0), Number(state.invalidatedAt || 0));
        if (dp >= minFresh) state[pk] = maxTs(cp, dp);
      }
    }
    if (isPlainObject(disk.visualInspections))
      state.visualInspections = {
        ...disk.visualInspections,
        ...(isPlainObject(state.visualInspections) ? state.visualInspections : {}),
      };
    if (disk.mutatedFiles?.length) state.mutatedFiles = addUniq(disk.mutatedFiles, state.mutatedFiles, 80);
    state.snapshotTamperClearedAt = maxTs(disk.snapshotTamperClearedAt, state.snapshotTamperClearedAt);
    if (
      disk.snapshotTamperDetected?.driftedFiles?.length &&
      Number(disk.snapshotTamperDetected.at || 0) > state.snapshotTamperClearedAt
    ) {
      const curD = state.snapshotTamperDetected?.driftedFiles || [];
      const seen = new Set(curD.map((d) => `${d?.rel}|${d?.kind}`));
      const drifts = [
        ...curD,
        ...disk.snapshotTamperDetected.driftedFiles.filter((d) => !seen.has(`${d?.rel}|${d?.kind}`)),
      ].slice(0, 10);
      state.snapshotTamperDetected = curD.length
        ? { ...disk.snapshotTamperDetected, ...state.snapshotTamperDetected, driftedFiles: drifts }
        : disk.snapshotTamperDetected;
    }
    if (
      isPlainObject(disk.desktopBaselineExecutables) &&
      (!isPlainObject(state.desktopBaselineExecutables) ||
        Number(disk.desktopBaselineSchema || 0) > Number(state.desktopBaselineSchema || 0))
    ) {
      state.desktopBaselineExecutables = disk.desktopBaselineExecutables;
      state.desktopBaselineSchema = Number(disk.desktopBaselineSchema || 0);
      state.desktopBaselineCapturedAt = Number(disk.desktopBaselineCapturedAt || 0);
    }
  }
  const pendingItems = !opts.skipPendingMerge ? readValidPendingEvents(statePath, sigRoot) : [];
  for (const item of pendingItems) applyPendingEventToState(state, item.event);
  delete state.hasUnflushedPendingEvents;
  delete state.pendingEventCount;
  delete state._loadedRev;
  state.stateRev = Math.max(diskRev, Number(state.stateRev || 0)) + 1;
  state.schema = 4;
  state.lastBuildAt = state.lastCandidateBuildAt || 0;
  state.updatedAt = Date.now();
  writeSignedGovernanceStateFile(statePath, state, sigRoot);
  state._loadedRev = state.stateRev;
  for (const item of pendingItems) {
    try {
      unlinkSync(item.filePath);
    } catch {}
  }
  return { ok: true, written: true, status: 'saved', statePath };
}

export function saveGateState(workspaceDirOrPath, state, opts = {}) {
  const { statePath, workspaceDir } = resolveStateArg(workspaceDirOrPath, state?.workspaceDir);
  ensureDir(resolve(statePath, '..'));
  const lock = lockState(statePath, opts);
  if (!lock.ok) {
    return { ok: false, written: false, status: lock.status, code: lock.reason, statePath, lockPath: lock.lockPath };
  }
  try {
    return saveGateStateLocked(statePath, state, workspaceDir || state?.workspaceDir || '', opts);
  } finally {
    lock.release();
  }
}

export function persistGateState(workspaceDirOrPath, state, { pendingEvent = null, lockOpts = {} } = {}) {
  const res = saveGateState(workspaceDirOrPath, state, lockOpts);
  if (res.ok) return { ...res, queued: false };
  const ws =
    state?.workspaceDir ||
    (typeof workspaceDirOrPath === 'string' && !/\.json$/i.test(workspaceDirOrPath) ? workspaceDirOrPath : '');
  const ev = pendingEvent
    ? { ...pendingEvent, workspaceDir: pendingEvent.workspaceDir || ws }
    : {
        eventId: `patch-${Date.now()}-${sha256Text(JSON.stringify({ m: state?.codeMutatedAt, i: state?.invalidatedAt, f: state?.lastRuntimeVerifyFailed })).slice(0, 10)}`,
        kind: 'state_patch',
        at: Date.now(),
        workspaceDir: ws,
        patch: {
          codeMutatedAt: state?.codeMutatedAt || 0,
          invalidatedAt: state?.invalidatedAt || 0,
          lastRuntimeVerifyFailed: Boolean(state?.lastRuntimeVerifyFailed),
          lastRuntimeVerifyFailure: state?.lastRuntimeVerifyFailure || null,
          lastTestFailed: Boolean(state?.lastTestFailed),
          lastTestFailureReason: state?.lastTestFailureReason || null,
          activeVerifyRun: state?.activeVerifyRun || null,
          pendingDesktopPreSnapshot: state?.pendingDesktopPreSnapshot || null,
          snapshotTamperDetected: state?.snapshotTamperDetected || null,
          lastRunVerifiedEvent: state?.lastRunVerifiedEvent || null,
        },
      };
  const q = enqueuePendingGateEvent(res.statePath || workspaceDirOrPath, ev);
  return { ...res, queued: q.ok, eventId: q.eventId, pendingPath: q.path };
}

export function getRequiredFreshSince(state, platform = null) {
  const base = Math.max(state?.codeMutatedAt || 0, state?.invalidatedAt || 0);
  const np = platform ? normalizeEvidencePlatformToken(platform) : null;
  if (!np)
    return Math.max(base, state?.lastCandidateBuildAt || state?.lastBuildAt || 0, state?.lastPreprodDeployAt || 0);
  const bp = isPlainObject(state?.lastCandidateBuildAtByPlatform) ? state.lastCandidateBuildAtByPlatform : null;
  const bpre = isPlainObject(state?.lastPreprodDeployAtByPlatform) ? state.lastPreprodDeployAtByPlatform : null;
  const unsc = Number(state?.lastUnscopedCandidateBuildAt || 0);
  return Math.max(
    base,
    (bp && Object.keys(bp).length) || unsc > 0
      ? Math.max(Number(bp?.[np] || 0), unsc)
      : Number(state?.lastCandidateBuildAt || state?.lastBuildAt || 0),
    bpre && Object.keys(bpre).length ? Number(bpre[np] || 0) : Number(state?.lastPreprodDeployAt || 0),
  );
}

function fpProductPlats(fp) {
  if (fp?.isGit === false) return [];
  const out = new Set((fp?.changedProductPlatforms || []).map(normalizeEvidencePlatformToken).filter(Boolean));
  const byP = fp?.changedByLayer?.productByPlatform;
  if (isPlainObject(byP)) for (const p of QUICK_PRIO) if (byP[p]?.length) out.add(p);
  return [...out];
}

function collectAffected(root, profile, state, fp, contract) {
  const realPlatforms = detectProjectRealPlatforms(root, profile);
  const affected = new Set();
  const add = (p) => {
    const n = normalizeEvidencePlatformToken(p) || p;
    if (n && (!realPlatforms.length || realPlatforms.includes(n))) affected.add(n);
  };
  [...(state?.builtPlatforms || []), ...(state?.changedProductPlatforms || []), ...fpProductPlats(fp)].forEach(add);
  if ((state?.deliveredToDesktopAt || 0) > 0) {
    const tp = detectPlatformFromText((state.deliveredTargets || []).join(' '));
    add(tp.includes('android') && !tp.includes('desktop') ? 'android' : 'desktop');
  }
  const fpFiles = fp?.isGit === false ? [] : fp?.productChangedFiles || fp?.codeChangedFiles || [];
  const clientPlats = realPlatforms.filter((p) => p !== 'server');
  for (const f of [...new Set([...(state?.mutatedFiles || []), ...fpFiles])].map(normRelPosix).filter(isSubstantive)) {
    const pp = detectRealPlatformFromPath(f);
    const list = Array.isArray(pp) ? pp : pp ? [pp] : [];
    list.forEach(add);
    if (SHARED_FE_RE.test(f) && !list.length && clientPlats.length >= 2) clientPlats.forEach(add);
  }
  for (const rawP of [...(contract?.affectedPlatforms || []), ...(contract?.platforms || [])])
    detectPlatformFromText(rawP).forEach(add);
  return { realPlatforms, affectedPlatforms: [...affected] };
}

export function resolveDeliveryTrack({
  root = '',
  profile = null,
  state = null,
  fp = null,
  contract = null,
  triggerCmd = '',
} = {}) {
  const rRoot = root ? resolve(root) : '';
  const rp = isPlainObject(profile) ? profile : rRoot ? loadProjectProfile(rRoot) : null;
  const { realPlatforms, affectedPlatforms } = collectAffected(rRoot, rp, state, fp, contract);
  const cmdStr = String(triggerCmd || '').trim();
  const bCls = cmdStr ? classifyBuildOrReleaseCommand(cmdStr, rp, rRoot) : null;
  const envT = String(process.env.STUDIO_TRACK || '')
    .trim()
    .toLowerCase();
  const stO = state?.trackOverride || null;
  const cRel =
    contract?.track === 'release' ||
    contract?.releaseMode === true ||
    REL_INTENT_RE.test(`${contract?.objective || ''} ${contract?.rawInput || ''} ${contract?.summary || ''}`);

  let track = 'quick';
  let reason = 'DEFAULT_QUICK_SINGLE_PLATFORM';
  if (envT === 'release' || stO === 'release')
    [track, reason] = ['release', envT === 'release' ? 'ENV_STUDIO_TRACK_RELEASE' : 'STATE_TRACK_OVERRIDE_RELEASE'];
  else if (bCls?.kind === 'formal_release' || bCls?.kind === 'git_push')
    [track, reason] = ['release', bCls.kind === 'git_push' ? 'TRIGGER_GIT_PUSH_OR_TAG' : 'TRIGGER_FORMAL_RELEASE'];
  else if (cRel) [track, reason] = ['release', 'CONTRACT_EXPLICIT_RELEASE'];
  else if (rp?.defaultTrack === 'release' && envT !== 'quick' && stO !== 'quick')
    [track, reason] = ['release', 'PROFILE_DEFAULT_RELEASE'];

  if (track === 'release') {
    return bCls?.scopedSinglePlatform
      ? {
          track,
          reason: `${reason}:SCOPED_${bCls.scopedSinglePlatform.toUpperCase()}`,
          targetPlatforms: [bCls.scopedSinglePlatform],
          deferredPlatformsInQuick: [],
        }
      : {
          track,
          reason,
          targetPlatforms: affectedPlatforms.length ? [...affectedPlatforms] : [...realPlatforms],
          deferredPlatformsInQuick: [],
        };
  }

  const pick = (cands) => {
    const pool = [...new Set((cands || []).map(normalizeEvidencePlatformToken).filter(Boolean))];
    const flt = realPlatforms.length ? pool.filter((p) => realPlatforms.includes(p)) : pool;
    return QUICK_PRIO.find((p) => flt.includes(p)) || flt[0] || null;
  };
  const delP =
    (state?.deliveredToDesktopAt || 0) > 0 ? detectPlatformFromText((state.deliveredTargets || []).join(' ')) : [];
  const lists = [
    [
      cmdStr.match(/--platform(?:=|\s+)["']?([a-z0-9_-]+)["']?/i)?.[1],
      contract?.targetPlatform,
      state?.explicitTargetPlatform,
    ].filter(Boolean),
    bCls && (bCls.kind === 'desktop_delivery' || bCls.kind === 'live_install') ? bCls.platforms : [],
    (state?.deliveredToDesktopAt || 0) > 0 ? (delP.length ? delP : ['desktop']) : [],
    bCls?.kind === 'candidate_build' || bCls?.kind === 'preprod_deploy' ? bCls.platforms : [],
    state?.builtPlatforms?.length
      ? [state.builtPlatforms[state.builtPlatforms.length - 1], ...state.builtPlatforms]
      : [],
    [...fpProductPlats(fp), ...(state?.changedProductPlatforms || [])],
    affectedPlatforms,
    rp?.defaultQuickPlatform ? [rp.defaultQuickPlatform] : [],
    realPlatforms,
  ];
  const primary = lists.map(pick).find(Boolean) || null;
  const targetPlatforms = primary ? [primary] : [];
  return {
    track: 'quick',
    reason,
    targetPlatforms,
    deferredPlatformsInQuick: (affectedPlatforms.length ? affectedPlatforms : realPlatforms).filter(
      (p) => !targetPlatforms.includes(p),
    ),
  };
}

export function classifyChangeTier(arg1, arg2, arg3, arg4) {
  const o =
    isPlainObject(arg1) && !arg2 ? arg1 : { root: arg1, state: arg2, fp: arg3, profile: arg4, trackDecision: null };
  const root = o.root ? resolve(o.root) : '';
  const state = o.state || {};
  const fp = o.fp || {};
  const profile = o.profile || (root ? loadProjectProfile(root) : null);
  const td = o.trackDecision || resolveDeliveryTrack({ root, profile, state, fp });
  const fpFiles = fp?.isGit === false ? [] : fp?.productChangedFiles || fp?.codeChangedFiles || [];
  const substantiveFiles = [...new Set([...(state?.mutatedFiles || []), ...fpFiles])]
    .map(normRelPosix)
    .filter(isSubstantive)
    .sort();
  const hasBuild =
    (state?.lastCandidateBuildAt || state?.lastBuildAt || 0) > 0 || (state?.lastFormalReleaseAt || 0) > 0;
  const hasDeliv = (state?.deliveredToDesktopAt || 0) > 0;
  const mk = (tier, requiredRoles, extra = {}) => ({
    tier,
    track: td.track,
    requiredRoles,
    substantiveFiles,
    changedLines: 0,
    distinctModules: [],
    touchedPlatforms: [],
    touchesCoreGovernance: false,
    ...extra,
  });

  if (!substantiveFiles.length && !hasBuild && !hasDeliv) return mk('L0_DOC_OR_READONLY', []);
  if (
    !substantiveFiles.length &&
    (hasBuild || hasDeliv) &&
    (state?.codeMutatedAt || 0) === 0 &&
    Number(state?.lastCandidateBuildAt || 0) === 0
  ) {
    return mk('L0_ZERO_DIFF_VERIFIED_RELEASE', [], { touchedPlatforms: td.targetPlatforms || [] });
  }

  let changedLines = 0;
  if (root && substantiveFiles.length) {
    const counted = new Set();
    if (fp?.isGit && existsSync(join(root, '.git'))) {
      const r = spawnSync(
        'git',
        fp.head && fp.head !== 'UNBORN' ? ['-C', root, 'diff', '--numstat', 'HEAD'] : ['-C', root, 'diff', '--numstat'],
        { encoding: 'utf8', timeout: 2500, windowsHide: true },
      );
      if (r.status === 0 && r.stdout) {
        for (const line of r.stdout.split(/\r?\n/)) {
          const m = line.match(/^(\d+|-)\t(\d+|-)\t(.+)$/);
          if (!m) continue;
          const rel = normRelPosix(m[3].trim().replace(/^"|"$/g, ''));
          if (isSubstantive(rel)) {
            counted.add(rel);
            changedLines += (m[1] === '-' ? 10 : Number(m[1])) + (m[2] === '-' ? 10 : Number(m[2]));
          }
        }
      }
    }
    for (const rel of substantiveFiles) {
      if (counted.has(rel)) continue;
      try {
        const full = join(root, rel);
        const st = statSync(full);
        if (st.isFile())
          changedLines +=
            st.size <= 256 * 1024
              ? readFileSync(full, 'utf8').split(/\r?\n/).filter(Boolean).length
              : Math.ceil(st.size / 40);
      } catch {}
    }
  }
  const distinctModules = [
    ...new Set(
      substantiveFiles.map((f) => {
        const s = f.split('/').filter(Boolean);
        return s.length <= 1
          ? '(root)'
          : (s[0] === 'app' || s[0] === 'packages') && s.length >= 3
            ? `${s[0]}/${s[1]}`
            : s[0];
      }),
    ),
  ];
  const touchedPlatforms = collectAffected(root, profile, state, fp, null).affectedPlatforms;
  const touchesCoreGovernance = substantiveFiles.some((f) => CORE_GOV_RE.test(f));
  const detail = { changedLines, distinctModules, touchedPlatforms, touchesCoreGovernance };

  if (
    td.track === 'release' ||
    distinctModules.length >= 2 ||
    touchedPlatforms.length >= 2 ||
    substantiveFiles.length >= 5 ||
    touchesCoreGovernance
  ) {
    return mk('L4_CROSS_MODULE', ['pstack-architect', 'pstack-comment-sicko', 'pstack-qa-monkey'], detail);
  }
  if (td.track === 'quick') {
    return substantiveFiles.length === 1 && changedLines <= 15 && !hasBuild && !hasDeliv
      ? mk('L1_TINY_SINGLE', [], detail)
      : mk('L2_QUICK_SINGLE_PLATFORM', ['pstack-qa-monkey'], detail);
  }
  if (substantiveFiles.length >= 2) return mk('L3_MULTI_FILE', ['pstack-comment-sicko', 'pstack-qa-monkey'], detail);
  return changedLines > 15 || hasBuild || hasDeliv
    ? mk('L2_SUBSTANTIVE_SINGLE', ['pstack-qa-monkey'], detail)
    : mk('L1_TINY_SINGLE', [], detail);
}

const fpPair = (fp) => [String(fp?.productCodeDigest || fp?.digest || ''), String(fp?.testScriptDigest || '')];

export function recordCommandFailure(
  state,
  {
    cmdStr = '',
    exitCode = 1,
    errorTail = '',
    fp = null,
    profile = null,
    workspaceDir = '',
    platformHint = '',
    scopeHint = '',
  } = {},
) {
  if (!isPlainObject(state)) return null;
  if (!isPlainObject(state.consecutiveFailures)) state.consecutiveFailures = {};
  const ident = extractEarlyStopIdentity(cmdStr, profile, workspaceDir || state.workspaceDir || '', {
    platformHint,
    scopeHint,
  });
  if (!ident.key) return null;
  const [productDigest, testDigest] = fpPair(fp);
  const now = Date.now();
  const prev = state.consecutiveFailures[ident.key];
  const same =
    isPlainObject(prev) &&
    String(prev.productDigest || '') === productDigest &&
    String(prev.testDigest || '') === testDigest;
  const rec = {
    sig: ident.key,
    kind: ident.kind,
    coreTarget: ident.coreTarget,
    platform: ident.platform,
    cmdSample: scrubText(String(cmdStr || '')).slice(0, 180),
    count: same ? Number(prev.count || 0) + 1 : 1,
    lastExitCode: Number.isFinite(exitCode) ? exitCode : 1,
    lastErrorTail: scrubText(String(errorTail || '')).slice(-400),
    productDigest,
    testDigest,
    firstAt: same && Number(prev.firstAt || 0) > 0 ? prev.firstAt : now,
    lastAt: now,
  };
  state.consecutiveFailures[ident.key] = rec;
  const ents = Object.entries(state.consecutiveFailures);
  if (ents.length > 32)
    state.consecutiveFailures = Object.fromEntries(
      ents.sort((a, b) => Number(a[1]?.lastAt || 0) - Number(b[1]?.lastAt || 0)).slice(-32),
    );
  return rec;
}

const earlyStopId = (state, cmdStr, opts) =>
  extractEarlyStopIdentity(cmdStr, opts?.profile || null, opts?.workspaceDir || state.workspaceDir || '', {
    platformHint: opts?.platformHint || '',
    scopeHint: opts?.scopeHint || '',
  });

export function clearCommandFailureOnSuccess(state, cmdStr = '', opts = {}) {
  if (!isPlainObject(state?.consecutiveFailures)) return { cleared: false, previousRecord: null };
  const ident = earlyStopId(state, cmdStr, opts);
  const prev =
    (ident.key && state.consecutiveFailures[ident.key]) ||
    (ident.exactSig && state.consecutiveFailures[ident.exactSig]) ||
    null;
  if (!prev) return { cleared: false, previousRecord: null };
  if (ident.key) delete state.consecutiveFailures[ident.key];
  if (ident.exactSig && ident.exactSig !== ident.key) delete state.consecutiveFailures[ident.exactSig];
  return { cleared: true, previousRecord: prev };
}

export function checkEarlyStopBeforeRun(state, cmdStr = '', fp = null, opts = {}) {
  if (process.env.STUDIO_EARLY_STOP_DISABLE === '1' || !isPlainObject(state?.consecutiveFailures))
    return { blocked: false };
  const ident = earlyStopId(state, cmdStr, opts);
  const rec = ident.key ? state.consecutiveFailures[ident.key] : null;
  if (!isPlainObject(rec) || Number(rec.count || 0) < 2) return { blocked: false };
  const [pd, td] = fpPair(fp);
  if (String(rec.productDigest || '') !== pd || String(rec.testDigest || '') !== td) {
    const previousCount = rec.count;
    rec.count = 0;
    rec.staleByEdit = true;
    return { blocked: false, fingerprintChanged: true, clearedStale: true, previousCount };
  }
  return {
    blocked: true,
    code: 'EARLY_STOP_CONSECUTIVE_FAILURE',
    sig: ident.key,
    kind: ident.kind,
    coreTarget: ident.coreTarget,
    count: rec.count,
    lastExitCode: rec.lastExitCode,
    lastErrorTail: rec.lastErrorTail || '',
    reason: `【自治止损早停】(${rec.cmdSample || ident.key}) 连续失败 ${rec.count} 次 (exit=${rec.lastExitCode})，请改根因或 report-blocker。`,
  };
}

export function writeStructuredBlockerReport(workspaceDir, input = {}) {
  if (!workspaceDir) throw new Error('BLOCKER_MISSING_WORKSPACE_DIR');
  const root = resolve(workspaceDir);
  const category = String(input.category || '')
    .trim()
    .toUpperCase();
  if (!ALLOWED_BLOCKER_CATEGORIES.has(category)) throw new Error(`BLOCKER_INVALID_CATEGORY:${category}`);
  const options = [
    ...new Set(
      (Array.isArray(input.options) ? input.options : [])
        .map((o) => scrubText(String(o || '')).trim())
        .filter((o) => o.length >= 4),
    ),
  ];
  if (options.length < 2) throw new Error('BLOCKER_REQUIRES_AT_LEAST_TWO_OPTIONS');
  const evidence = scrubText(String(input.evidence ?? input.errorEvidence ?? '')).trim();
  if (
    (category === 'ENV_FAILURE' || category === 'CONSECUTIVE_FAILURE_ESCALATION') &&
    (evidence.replace(/\s+/g, '').length < 16 || BAD_EV_RE.test(evidence.replace(/\s+/g, ' ').trim()))
  ) {
    throw new Error('BLOCKER_EVIDENCE_TOO_SHORT');
  }
  const now = Date.now();
  const doc = {
    schema: 1,
    category,
    summary: scrubText(String(input.summary || input.reason || '')).trim() || category,
    evidence,
    options,
    treeDigest: input.treeDigest || null,
    createdAtMs: now,
    createdAt: new Date(now).toISOString(),
  };
  const outPath = join(root, '.audit', 'blocker-report.json');
  ensureDir(join(root, '.audit'));
  atomicWriteJson(outPath, doc);
  try {
    patchTrustedProtectedSnapshot(root, ['.audit/blocker-report.json']);
  } catch {}
  return { ok: true, path: outPath, report: doc };
}

export function evaluateStructuredBlockerPassThrough({
  workspaceDir = '',
  state = null,
  lastAssistantMessage = '',
  hasUnverifiedDesktopOrInstall = false,
} = {}) {
  const msg = String(lastAssistantMessage || '');
  const deny = (code, reason) => ({ allowed: false, code, reason });
  if (PREMATURE_RE.test(msg) && !BLOCKER_SIG_RE.test(msg))
    return deny('PREMATURE_COMPLETION_CLAIM', '宣称完成未声明阻塞');
  if (hasUnverifiedDesktopOrInstall === true)
    return deny('UNVERIFIED_DELIVERY_OR_INSTALL_PENDING', '有未验桌面投放/装机');

  let parsed = null;
  if (workspaceDir) {
    const p = join(resolve(workspaceDir), '.audit', 'blocker-report.json');
    if (existsSync(p)) {
      try {
        const lst = lstatSync(p);
        const doc = !lst.isSymbolicLink() && lst.isFile() ? safeReadJson(p, null) : null;
        if (isPlainObject(doc)) {
          const ts = Number(doc.createdAtMs || Date.parse(doc.createdAt || '') || lst.mtimeMs || 0);
          if (!(ts > 0 && ts < Math.max(Number(state?.lastGreenClearedAt || 0), Date.now() - 7200000))) {
            parsed = {
              source: 'blocker_file',
              category: String(doc.category || '')
                .trim()
                .toUpperCase(),
              options: Array.isArray(doc.options)
                ? [...new Set(doc.options.map((x) => String(x || '').trim()).filter((x) => x.length >= 4))]
                : [],
              evidence: String(doc.evidence || '').trim(),
              summary: String(doc.summary || '').trim(),
            };
          }
        }
      } catch {}
    }
  }
  if (!parsed && msg.trim()) {
    const cm =
      msg.match(new RegExp(`(?:category|阻塞类别|阻塞类型)\\s*[:：=]\\s*\`?(${CAT_PAT})\`?`, 'i')) ||
      msg.match(new RegExp(`\\b(${CAT_PAT})\\b`));
    if (cm) {
      const opts = [];
      for (const l of msg.split(/\r?\n/)) {
        const m = l
          .trim()
          .match(/^(?:[-*]\s*)?(?:(?:选项|方案|Option)\s*[A-D1-9]|[A-D][.、):：]|[1-9][.、)])\s*(.+)$/i);
        if (m && m[1].trim().length >= 4) opts.push(m[1].trim());
      }
      const evM = msg.match(
        /(?:报错证据|失败证据|错误日志|evidence)\s*[:：]\s*([^\n]+(?:\n(?!\s*(?:选项|方案|Option|[1-9][.、)]|[A-D][.、)])).+){0,4})/i,
      );
      parsed = {
        source: 'assistant_message',
        category: cm[1].toUpperCase(),
        options: [...new Set(opts)],
        evidence: evM ? evM[1].trim() : msg.match(/```[\w-]*\n([\s\S]{16,1200}?)```/)?.[1]?.trim() || '',
        summary: msg.slice(0, 160).trim(),
      };
    }
  }

  if (!parsed) return deny('NO_STRUCTURED_BLOCKER_FOUND', '未检出合法阻塞');
  if (!ALLOWED_BLOCKER_CATEGORIES.has(parsed.category)) return deny('INVALID_BLOCKER_CATEGORY', parsed.category);
  if (parsed.options.length < 2) return deny('INSUFFICIENT_OPTIONS', '需 >=2 选项');
  if (parsed.category === 'ENV_FAILURE' || parsed.category === 'CONSECUTIVE_FAILURE_ESCALATION') {
    const ev = parsed.evidence.replace(/\s+/g, ' ').trim();
    if (ev.length < 16 || BAD_EV_RE.test(ev)) return deny('MISSING_REAL_FAILURE_EVIDENCE', '需 >=16 字真证据');
    const hasFail =
      Boolean(state?.lastTestFailed || state?.lastRuntimeVerifyFailed || state?.circuitBreaker?.tripped) ||
      Number(state?.stopBlockCount || 0) > 0 ||
      Boolean(isPlainObject(state?.consecutiveFailures) && Object.keys(state.consecutiveFailures).length);
    if (!hasFail && !REAL_ERR_RE.test(ev)) return deny('UNCORROBORATED_FAILURE_EVIDENCE', '证据不吻合');
  }
  return {
    allowed: true,
    source: parsed.source,
    category: parsed.category,
    options: parsed.options,
    summary: parsed.summary || parsed.category,
  };
}

export const isPostTripAuditedReceipt = (proof, trippedAtMs = 0) =>
  proof?.ok === true &&
  proof.source === 'signed_receipt' &&
  Number(proof.doc?.schema || 0) >= 4 &&
  proof.doc?.qaAudit?.ok === true &&
  Number(proof.doc?.qaAudit?.violationCount ?? -1) === 0 &&
  Number(proof.doc?.verifiedAtMs || 0) > (trippedAtMs || 0);

export function evaluateCircuitBreakerServerBypass({
  workspaceDir,
  cmd,
  buildCls,
  profile,
  state,
  fp,
  cbStatus,
  realPlatforms,
  requiredFreshSince = 0,
}) {
  const deny = (code, reason) => ({ allowed: false, code, reason });
  if (!cbStatus || cbStatus.corrupt)
    return deny('CIRCUIT_BREAKER_CORRUPT', `熔断损坏/篡改 (${cbStatus?.corruptReason || 'CORRUPT'})`);
  if (buildCls?.scopedSinglePlatform !== 'server')
    return deny('NOT_SCOPED_SINGLE_SERVER_RELEASE', '仅单端 server 可放行');
  const liveChk = buildCls?.liveInstall || isLiveInstallOrDeployCommand(cmd, workspaceDir, { profile });
  if (
    isDesktopDeliveryCommand(cmd) ||
    liveChk.hit ||
    liveChk.testInstall?.hit ||
    buildCls?.testInstall?.hit ||
    isCircuitBreakerBlockedGitOrGh(cmd).blocked
  ) {
    return deny('CROSS_PLATFORM_SIDE_EFFECT_BLOCKED', '含跨端/装机/远端副作用');
  }
  const actualReal = Array.isArray(realPlatforms) ? realPlatforms : detectProjectRealPlatforms(workspaceDir, profile);
  const readiness = resolveProjectRobotReadiness(workspaceDir, profile, ['server'], actualReal);
  if (readiness.status !== 'READY' || !readiness.targets.length)
    return deny('MISSING_FULL_ACCEPT_ROBOT', readiness.reason || '缺 server 机器人');

  const hasDed = (readiness.suiteInfo?.byPlatform?.server || []).length > 0;
  const latestPass = {};
  let best = null;
  for (const tgt of readiness.targets) {
    const proof = inspectValidRuntimeProofOnDisk(workspaceDir, {
      platform: tgt.key,
      sinceMs: state ? getRequiredFreshSince(state, tgt.platform || tgt.key) : requiredFreshSince,
      fp,
      currentTreeDigest: fp?.productCodeDigest || fp?.digest || null,
      invalidatedAt: state?.invalidatedAt || 0,
      profile,
    });
    const ts = Number(proof.doc?.verifiedAtMs || 0);
    if (!isPostTripAuditedReceipt(proof, cbStatus.trippedAtMs)) {
      const stale = proof.ok && ts <= (cbStatus.trippedAtMs || 0);
      return deny(
        stale ? 'SERVER_RECEIPT_PRE_TRIP_STALE' : 'SERVER_RECEIPT_NOT_READY',
        `${stale ? `熔断前旧回执 (${ts}<=${cbStatus.trippedAtMs})` : proof.reason || '缺回执'}${!hasDed && tgt.key === 'full-accept' ? ';请配 commands.robot.server' : ''} (--run-verified --scope full-accept${tgt.platform ? ` --platform ${tgt.platform}` : ''} -- ${tgt.suites[0]})`,
      );
    }
    latestPass.server = Math.max(latestPass.server || 0, ts);
    if (!best || ts > best.verifiedAtMs) best = { receiptPath: proof.path, verifiedAtMs: ts, targetKey: tgt.key };
  }
  const evFail = checkRecentEvidenceFailure(workspaceDir, Math.max(0, requiredFreshSince - 5000), {
    coveredPlatforms: ['server'],
    latestPassAtByPlatform: latestPass,
  });
  return evFail ? deny('SERVER_RECENT_EVIDENCE_FAILURE', `server 失败证据: ${evFail}`) : { allowed: true, ...best };
}

export function evaluateSeparationOfPowersCore({
  root = '',
  state = null,
  fp = null,
  profile = null,
  host = 'antigravity',
  trackDecision = null,
  extraRequiredRoles = [],
} = {}) {
  const normHost = String(host || 'antigravity').toLowerCase();
  const enforced = SUBAGENT_CAPABLE_HOSTS.has(normHost);
  const tier = classifyChangeTier({ root, state, fp, profile, trackDecision });
  const requiredRoles = [
    ...new Set([
      ...tier.requiredRoles,
      ...(Array.isArray(extraRequiredRoles) ? extraRequiredRoles : []).filter((r) => CANONICAL_SUBAGENT_ROLES.has(r)),
    ]),
  ];
  const [missingRoles, staleRoles, advisoryBlockers] = [[], [], []];
  const ret = () => {
    const blockers = enforced ? advisoryBlockers : [];
    return {
      ok: !blockers.length,
      enforced,
      host: normHost,
      ...tier,
      requiredRoles,
      missingRoles,
      staleRoles,
      blockers,
      advisoryBlockers,
    };
  };
  if (!requiredRoles.length) return ret();
  const [reqFresh, inv] = [getRequiredFreshSince(state), state?.invalidatedAt || 0];
  for (const role of requiredRoles) {
    const e = state?.subagents?.[role] || mkSub();
    const lastOk = Math.max(Number(e.lastOkAt || 0), Number(state?.dispatchedRoles?.[role] || 0));
    const tag = `【缺门禁 7 (${tier.tier})】`;
    if (lastOk <= 0 || Number(e.lastErrorAt || 0) > lastOk)
      (missingRoles.push(role),
        advisoryBlockers.push(`${tag}未通过 \`${role}\` (${tier.substantiveFiles.length}文件/${tier.changedLines}行)`));
    else if (role === 'pstack-architect' && lastOk < Math.max(1, state?.cycleStartAt || 0) - 1500)
      (staleRoles.push(role), advisoryBlockers.push(`${tag}\`pstack-architect\` 过期`));
    else if (role === 'pstack-comment-sicko') {
      const aud = new Set(Array.isArray(e.mutatedFilesAtAudit) ? e.mutatedFilesAtAudit : []);
      const un = tier.substantiveFiles.filter((f) => !aud.has(f));
      if (lastOk < Math.max(1, state?.firstCodeMutatedAt || 0) - 1500 || un.length)
        (staleRoles.push(role),
          advisoryBlockers.push(
            `${tag}需重派 \`pstack-comment-sicko\`${un.length ? ` (${un.slice(0, 5).join(',')})` : ''}`,
          ));
    } else if (
      role === 'pstack-qa-monkey' &&
      ((inv > 0 && lastOk <= inv) || (reqFresh > 0 && lastOk < reqFresh - 1500))
    )
      (staleRoles.push(role), advisoryBlockers.push(`${tag}需重派 \`pstack-qa-monkey\``));
  }
  return ret();
}

export function checkVisualInspectionSatisfied({
  state = null,
  proofs = [],
  profile = null,
  tier = '',
  host = 'antigravity',
  reqFresh = 0,
  invalidatedAt = 0,
} = {}) {
  const skip = { required: false, ok: true, missingSamples: [], blockers: [] };
  if (
    !SUBAGENT_CAPABLE_HOSTS.has(String(host || 'antigravity').toLowerCase()) ||
    !GATE9_TIERS.has(tier) ||
    String(profile?.visualInspectionPolicy || '').toLowerCase() === 'advisory'
  )
    return skip;
  const [seen, guiProofs] = [new Set(), []];
  for (const p of Array.isArray(proofs) ? proofs : []) {
    if (
      !p?.ok ||
      p.source !== 'signed_receipt' ||
      p.doc?.visualEvidence?.required !== true ||
      !p.doc?.visualEvidence?.images?.length
    )
      continue;
    const k = normalizePathKey(p.path || `${p.doc?.platform}:${p.doc?.verifiedAtMs}`);
    if (!seen.has(k)) (seen.add(k), guiProofs.push(p));
  }
  if (!guiProofs.length) return skip;
  const insp = Object.values(state?.visualInspections || {}).filter(
    (e) => isPlainObject(e) && typeof e.sha256 === 'string',
  );
  const [blockers, missingSamples] = [[], []];
  for (const proof of guiProofs) {
    const shas = new Set(
      proof.doc.visualEvidence.images
        .map((i) =>
          String(i?.sha256 || '')
            .trim()
            .toLowerCase(),
        )
        .filter((s) => /^[0-9a-f]{64}$/.test(s)),
    );
    const ok =
      !shas.size ||
      insp.some(
        (e) =>
          TRUSTED_INSPECTORS.has(
            String(e.role || '')
              .trim()
              .toLowerCase(),
          ) &&
          shas.has(e.sha256.toLowerCase()) &&
          Number(e.inspectedAt || 0) >= reqFresh - 1500 &&
          Number(e.inspectedAt || 0) > invalidatedAt,
      );
    if (!ok) {
      const samples = proof.doc.visualEvidence.images
        .slice(0, 3)
        .map((i) => i.path || i.absPath)
        .filter(Boolean);
      missingSamples.push(...samples);
      blockers.push(`【缺门禁 9 · GUI_VISUAL_INSPECTION_MISSING】read_file 目检 (${samples.join(', ')})`);
    }
  }
  return { required: true, ok: !blockers.length, missingSamples, blockers };
}

function loadContract(ws) {
  const dir = ws ? join(resolve(ws), '.audit') : '';
  if (!dir || !existsSync(dir)) return null;
  try {
    for (const f of readdirSync(dir)
      .filter((x) => /^contract-.+\.json$/i.test(x))
      .sort((a, b) => statSync(join(dir, b)).mtimeMs - statSync(join(dir, a)).mtimeMs)) {
      const d = safeReadJson(join(dir, f), null);
      if (isPlainObject(d) && typeof d.taskId === 'string' && d.taskId.trim()) return d;
    }
  } catch {}
  return null;
}

export function reconcileCircuitBreaker({
  workspaceDir = '',
  state = null,
  fp = null,
  profile = null,
  host = 'antigravity',
  contract = null,
} = {}) {
  const cbStatus = readSignedCircuitBreaker(workspaceDir, state);
  if (!cbStatus.tripped) return { action: 'noop', tripped: false, cbStatus };
  if (cbStatus.corrupt) return { action: 'keep', tripped: true, reason: 'CIRCUIT_BREAKER_CORRUPT', cbStatus };

  const reasonKinds = cbStatus.reasonKinds?.length
    ? cbStatus.reasonKinds
    : deriveCircuitBreakerReasonKinds({
        blockingReasons: cbStatus.blockingReasons,
        missingRoles: cbStatus.missingRoles,
      });
  if (reasonKinds.includes('SNAPSHOT_TAMPER') || state?.snapshotTamperDetected?.driftedFiles?.length) {
    return { action: 'keep', tripped: true, reason: 'SNAPSHOT_TAMPER', cbStatus };
  }

  const root = resolve(workspaceDir);
  const rp = isPlainObject(profile) ? profile : loadProjectProfile(root);
  const rc = isPlainObject(contract) ? contract : loadContract(root);
  const realPlats = detectProjectRealPlatforms(root, rp);
  const td = resolveDeliveryTrack({ root, profile: rp, state, fp, contract: rc });
  const reqPlats = cbStatus.requiredPlatforms.length
    ? cbStatus.requiredPlatforms
    : td.targetPlatforms.length
      ? td.targetPlatforms
      : realPlats;
  const curDig = fp?.productCodeDigest || fp?.digest || null;
  const inv = state?.invalidatedAt || 0;
  const reqFresh = getRequiredFreshSince(state);
  let contractFailed = false;
  if (rc?.taskId) {
    const lp = join(root, '.audit', `verify-latest-${rc.taskId.trim()}.json`);
    const ld = existsSync(lp) ? safeReadJson(lp, null) : null;
    try {
      contractFailed = Boolean(
        isPlainObject(ld) && ld.ok === false && (state?.runtimeVerifyPassedAt || 0) <= statSync(lp).mtimeMs,
      );
    } catch {}
  }
  const sep = evaluateSeparationOfPowersCore({
    root,
    state,
    fp,
    profile: rp,
    host,
    trackDecision: td,
    extraRequiredRoles: cbStatus.missingRoles,
  });
  const baseEvTs = Math.max(0, Math.max(state?.codeMutatedAt || 0, inv) - 5000);
  const onlyVis =
    reasonKinds.length === 1 &&
    reasonKinds[0] === 'VISUAL_INSPECTION_ONLY' &&
    Boolean(!cbStatus.treeDigest || (curDig && curDig === cbStatus.treeDigest)) &&
    (state?.codeMutatedAt || 0) <= cbStatus.trippedAtMs &&
    !state?.lastRuntimeVerifyFailed &&
    !state?.lastTestFailed &&
    inv <= cbStatus.trippedAtMs &&
    !contractFailed &&
    sep.ok;

  const evalPlats = onlyVis && td.targetPlatforms.length ? td.targetPlatforms : reqPlats;
  const robot = resolveProjectRobotReadiness(root, rp, evalPlats, realPlats);
  if (onlyVis && robot.status === 'MISSING_ROBOT')
    return { action: 'keep', tripped: true, reason: 'MISSING_ROBOT', cbStatus };

  const targets =
    robot.status === 'READY' && robot.targets.length ? robot.targets : evalPlats.map((p) => ({ key: p, platform: p }));
  const proofs = [];
  const passMap = collectLatestPassAtByPlatform(root, Math.max(state?.codeMutatedAt || 0, inv), fp, inv);
  const [nextPass, nextFail, nextPend] = [
    new Set(cbStatus.passedPlatforms),
    new Set(cbStatus.failedPlatforms),
    new Set(cbStatus.pendingPlatforms),
  ];
  let allOk = robot.status !== 'MISSING_ROBOT';

  if (targets.length) {
    for (const tgt of targets) {
      const p = inspectValidRuntimeProofOnDisk(root, {
        platform: tgt.key,
        sinceMs: getRequiredFreshSince(state, tgt.platform || tgt.key),
        fp,
        currentTreeDigest: curDig,
        invalidatedAt: inv,
        profile: rp,
      });
      const valid = onlyVis
        ? p.ok &&
          p.source === 'signed_receipt' &&
          Number(p.doc?.schema || 0) >= 5 &&
          p.doc?.qaAudit?.ok === true &&
          Number(p.doc?.qaAudit?.violationCount ?? -1) === 0
        : isPostTripAuditedReceipt(p, cbStatus.trippedAtMs);
      if (valid) {
        proofs.push(p);
        const cov = onlyVis
          ? [tgt.platform || tgt.key]
          : p.doc?.coveredPlatforms?.length
            ? p.doc.coveredPlatforms
            : tgt.platform
              ? [tgt.platform]
              : [];
        for (const cp of cov) {
          const nk = normalizeEvidencePlatformToken(cp) || (onlyVis ? 'runtime' : '');
          if (nk) {
            passMap[nk] = Math.max(passMap[nk] || 0, Number(p.doc?.verifiedAtMs || 0));
            if (!onlyVis) {
              nextPass.add(nk);
              nextFail.delete(nk);
              nextPend.delete(nk);
            }
          }
        }
      } else allOk = false;
    }
  } else if (!onlyVis) {
    allOk = Boolean(
      !realPlats.length &&
      !robot.validEntries.length &&
      (state?.anyTestPassedAt || 0) > cbStatus.trippedAtMs &&
      !state?.lastTestFailed,
    );
  }

  const readyToClear =
    allOk &&
    !state?.lastRuntimeVerifyFailed &&
    !state?.lastTestFailed &&
    !contractFailed &&
    sep.ok &&
    !checkRecentEvidenceFailure(root, baseEvTs, { coveredPlatforms: evalPlats, latestPassAtByPlatform: passMap }) &&
    checkVisualInspectionSatisfied({ state, proofs, profile: rp, tier: sep.tier, host, reqFresh, invalidatedAt: inv })
      .ok;

  if (readyToClear) {
    clearCircuitBreaker(root);
    if (isPlainObject(state)) state.circuitBreaker = createEmptyCircuitBreaker(state.circuitBreaker?.totalTrips || 0);
    return { action: 'cleared', mode: onlyVis ? 'visual_inspection_only' : 'full_recovery', tripped: false, cbStatus };
  }
  if (onlyVis) return { action: 'keep', tripped: true, reason: 'VISUAL_INSPECTION_PENDING', cbStatus };

  const [passedPlatforms, failedPlatforms, pendingPlatforms] = [[...nextPass], [...nextFail], [...nextPend]];
  const changed =
    passedPlatforms.join(',') !== cbStatus.passedPlatforms.join(',') ||
    failedPlatforms.join(',') !== cbStatus.failedPlatforms.join(',') ||
    pendingPlatforms.join(',') !== cbStatus.pendingPlatforms.join(',');
  let writeError = null;
  if (changed && isPlainObject(state)) {
    Object.assign(state.circuitBreaker, { passedPlatforms, failedPlatforms, pendingPlatforms });
    try {
      tripSignedCircuitBreaker(root, {
        trippedAtMs: cbStatus.trippedAtMs,
        totalTrips: state.circuitBreaker?.totalTrips || 1,
        treeDigest: curDig || cbStatus.treeDigest,
        requiredPlatforms: cbStatus.requiredPlatforms,
        passedPlatforms,
        failedPlatforms,
        pendingPlatforms,
        blockingReasons: cbStatus.blockingReasons,
        unresolvedBlockers: cbStatus.unresolvedBlockers,
        reasonKinds,
        missingRoles: [...new Set([...(sep.missingRoles || []), ...(sep.staleRoles || [])])],
      });
    } catch (err) {
      writeError = err instanceof Error ? err.message : String(err);
    }
  }
  return {
    action: changed ? 'updated' : 'keep',
    tripped: true,
    cbStatus,
    passedPlatforms,
    failedPlatforms,
    pendingPlatforms,
    ...(writeError ? { writeError } : {}),
  };
}

export function reconcileCrossSessionState({
  workspaceDir = '',
  state = null,
  fp = null,
  cbStatus = null,
  conversationId = '',
  isSessionStart = false,
  now = Date.now(),
} = {}) {
  if (!isPlainObject(state) || !fp?.isGit) return { reconciled: false, reason: 'NOT_GIT' };
  const rCb = cbStatus || (workspaceDir ? readSignedCircuitBreaker(workspaceDir, state) : null);
  const cid = String(conversationId || '').trim();
  const isSub = Boolean(cid && state.knownSubagentConversationIds?.includes(cid));
  const curHead = fp.head && fp.head !== 'UNBORN' ? fp.head : null;
  let anchorUpdated = false;
  if (!state.baselineHead && curHead) {
    state.baselineHead = curHead;
    anchorUpdated = true;
  }
  if (cid && !isSub && !state.lastSessionConversationId) {
    state.lastSessionConversationId = cid;
    anchorUpdated = true;
  }
  if (rCb?.tripped || rCb?.corrupt || state.circuitBreaker?.tripped)
    return { reconciled: false, anchorUpdated, reason: 'CIRCUIT_BREAKER_ACTIVE' };
  if ((state.deliveredToDesktopAt || 0) > 0 || (state.lastLiveInstallAt || 0) > 0)
    return { reconciled: false, anchorUpdated, reason: 'DELIVERY_OR_INSTALL_PENDING' };
  if ((fp.codeChangedFiles || []).length) return { reconciled: false, anchorUpdated, reason: 'GIT_TREE_DIRTY' };

  const hasResidual = Boolean(
    (state.codeMutatedAt || 0) > 0 ||
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
    (state.lastPreprodDeployAt || 0) > 0 ||
    state.builtPlatforms?.length ||
    state.lastRuntimeVerifyFailed ||
    state.lastTestFailed ||
    (state.invalidatedAt || 0) > 0 ||
    state.activeVerifyRun !== null ||
    (state.baselineTreeDigest && fp.productCodeDigest && state.baselineTreeDigest !== fp.productCodeDigest),
  );
  if (!hasResidual) {
    if (cid && !isSub && state.lastSessionConversationId !== cid) {
      state.lastSessionConversationId = cid;
      anchorUpdated = true;
    }
    return { reconciled: false, anchorUpdated, reason: 'ALREADY_CLEAN' };
  }

  const headChanged = Boolean(state.baselineHead && curHead && curHead !== state.baselineHead);
  const formalSettled = Boolean(
    (state.lastFormalReleaseAt || 0) > 0 &&
    state.formalReleaseTreeDigest &&
    state.formalReleaseTreeDigest === fp.productCodeDigest &&
    (state.codeMutatedAt || 0) <= state.lastFormalReleaseAt &&
    (state.lastCandidateBuildAt || 0) <= state.lastFormalReleaseAt,
  );
  const hasRed = Boolean(state.lastRuntimeVerifyFailed || state.lastTestFailed || (state.invalidatedAt || 0) > 0);
  const hasMut = (state.codeMutatedAt || 0) > 0;
  const noWork =
    !hasMut && (state.lastCandidateBuildAt || state.lastBuildAt || 0) === 0 && (state.lastPreprodDeployAt || 0) === 0;
  const switched = Boolean(cid && !isSub && state.lastSessionConversationId && cid !== state.lastSessionConversationId);
  const lastAct = Math.max(
    Number(state.updatedAt || 0),
    Number(state.codeMutatedAt || 0),
    Number(state.lastCandidateBuildAt || 0),
    Number(state.invalidatedAt || 0),
  );

  const hasMatchProof = () => {
    const dig = fp?.productCodeDigest || fp?.digest;
    if (!workspaceDir || !dig) return false;
    const root = resolve(workspaceDir);
    const prof = loadProjectProfile(root);
    const rps = detectProjectRealPlatforms(root, prof);
    const req = state.builtPlatforms?.length
      ? state.builtPlatforms
      : state.changedProductPlatforms?.length
        ? state.changedProductPlatforms
        : rps;
    const rob = resolveProjectRobotReadiness(root, prof, req, rps);
    return (
      rob.status === 'READY' &&
      rob.targets.length > 0 &&
      rob.targets.every((t) => {
        const p = inspectValidRuntimeProofOnDisk(root, {
          platform: t.key,
          sinceMs: 0,
          fp,
          currentTreeDigest: dig,
          invalidatedAt: state.invalidatedAt || 0,
          profile: prof,
        });
        return (
          p.ok &&
          p.source === 'signed_receipt' &&
          (p.doc?.layeredDigests?.productCodeDigest || p.doc?.treeDigest) === dig
        );
      })
    );
  };

  const reason =
    headChanged && (switched || isSessionStart) && ((!hasRed && !hasMut) || hasMatchProof())
      ? 'HEAD_CHANGED'
      : formalSettled
        ? 'FORMAL_RELEASE_SETTLED'
        : noWork && switched
          ? 'SESSION_SWITCHED_CLEAN_TREE'
          : noWork && lastAct > 0 && now - lastAct > 14400000
            ? 'STALE_RESIDUAL_CLEAN_TREE'
            : '';
  if (!reason) return { reconciled: false, anchorUpdated, reason: 'ACTIVE_SESSION_WORK' };

  resetCycleWorkFields(state, {
    baselineTreeDigest: fp.productCodeDigest || state.baselineTreeDigest,
    baselineHead: curHead || state.baselineHead,
    baselineCapturedAt: now,
    lastSessionConversationId: cid && !isSub ? cid : state.lastSessionConversationId,
    lastRuntimeVerifyFailed: false,
    lastRuntimeVerifyFailure: null,
    lastTestFailed: false,
    lastTestFailureReason: null,
  });
  return { reconciled: true, anchorUpdated: true, reason };
}

export function sweepOrphanProcesses({ workspaceDir, thresholdMs = 1800000, dryRun = false } = {}) {
  if (process.env.STUDIO_ZOMBIE_SWEEP_DISABLE === '1')
    return { ok: true, skipped: true, reason: 'DISABLED_BY_ENV', matched: [], killed: [] };
  if (!workspaceDir) return { ok: false, skipped: true, reason: 'MISSING_WORKSPACE_DIR', matched: [], killed: [] };
  const [wsAbs, win] = [resolve(workspaceDir), process.platform === 'win32'];
  const [wsNorm, wsBack] = [wsAbs.replace(/\\/g, '/').toLowerCase(), wsAbs.replace(/\//g, '\\').toLowerCase()];
  let procs = [];
  if (win) {
    const r = spawnSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        'Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine,CreationDate | ConvertTo-Json -Compress',
      ],
      { encoding: 'utf8', timeout: 3500, windowsHide: true },
    );
    if (!r.status && r.stdout) {
      try {
        const [arr, now] = [JSON.parse(r.stdout.trim()), Date.now()];
        procs = (Array.isArray(arr) ? arr : [arr])
          .filter((x) => isPlainObject(x) && Number.isFinite(+x.ProcessId))
          .map((x) => {
            const ts =
              typeof x.CreationDate === 'string'
                ? +(x.CreationDate.match(/\/Date\((\d+)\)\//)?.[1] || Date.parse(x.CreationDate))
                : 0;
            return {
              pid: +x.ProcessId,
              ppid: +x.ParentProcessId || 0,
              name: String(x.Name || '')
                .toLowerCase()
                .replace(/\.exe$/i, ''),
              commandLine: String(x.CommandLine || ''),
              ageMs: Number.isFinite(ts) && ts > 0 ? Math.max(0, now - ts) : 0,
            };
          });
      } catch {}
    }
  } else {
    const r = spawnSync('ps', ['-eo', 'pid=,ppid=,etimes=,comm=,args='], { encoding: 'utf8', timeout: 3000 });
    if (!r.status && r.stdout)
      for (const l of r.stdout.split(/\r?\n/)) {
        const m = l.trim().match(/^(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+([\s\S]+)$/);
        if (m)
          procs.push({
            pid: +m[1],
            ppid: +m[2],
            ageMs: +m[3] * 1000,
            name: basename(m[4]).toLowerCase(),
            commandLine: m[5],
          });
      }
  }
  const byPid = new Map(procs.map((p) => [p.pid, p]));
  const prot = new Set([process.pid, process.ppid].filter((x) => x > 0));
  for (let h = 0, c = process.ppid; h < 12 && c > 0; h++) (prot.add(c), (c = byPid.get(c)?.ppid || 0));
  const [matched, killed] = [[], []];
  for (const p of procs) {
    if (prot.has(p.pid) || !ORPHAN_WL.has(p.name) || p.ageMs < thresholdMs) continue;
    const cl = p.commandLine.toLowerCase();
    if (!cl.includes(wsNorm) && !cl.includes(wsBack)) continue;
    matched.push({ pid: p.pid, name: p.name, ageMs: p.ageMs, commandLine: scrubText(p.commandLine).slice(0, 160) });
    if (!dryRun)
      try {
        if (
          win
            ? !spawnSync('taskkill', ['/PID', String(p.pid), '/T', '/F'], {
                encoding: 'utf8',
                timeout: 3000,
                windowsHide: true,
              }).status
            : (process.kill(p.pid, 'SIGTERM'), true)
        )
          killed.push(p.pid);
      } catch {}
  }
  return { ok: true, skipped: false, dryRun: Boolean(dryRun), matched, killed };
}

export function updateSessionHealthAndMaybeWriteHandoff({
  workspaceDir = '',
  state = null,
  fp = null,
  toolName = '',
  isImageRead = false,
  transcriptPath = '',
  thresholds = {},
} = {}) {
  const [mt, mi, mb] = [
    Number.isFinite(thresholds?.maxToolCalls) ? thresholds.maxToolCalls : 25,
    Number.isFinite(thresholds?.maxImageReads) ? thresholds.maxImageReads : 4,
    Number.isFinite(thresholds?.maxTranscriptBytes) ? thresholds.maxTranscriptBytes : 409600,
  ];
  const st = isPlainObject(state) ? state : createEmptyGateState(workspaceDir);
  if (!isPlainObject(st.sessionHealth))
    st.sessionHealth = {
      toolCalls: 0,
      imageReads: 0,
      transcriptBytes: 0,
      lastHandoffAt: 0,
      handoffCount: 0,
      warnedAt: 0,
    };
  const h = st.sessionHealth;
  if (toolName) h.toolCalls = Number(h.toolCalls || 0) + 1;
  if (isImageRead) h.imageReads = Number(h.imageReads || 0) + 1;
  if (transcriptPath && existsSync(transcriptPath))
    try {
      h.transcriptBytes = statSync(transcriptPath).size;
    } catch {}
  const crit =
    h.toolCalls >= Math.ceil(mt * 1.5) ||
    h.imageReads >= Math.ceil(mi * 1.5) ||
    h.transcriptBytes >= Math.ceil(mb * 1.5);
  const warn = crit || h.toolCalls >= mt || h.imageReads >= mi || h.transcriptBytes >= mb;
  const level = crit ? 'critical' : warn ? 'warn' : 'ok';

  let handoffWritten = false;
  let handoffPath = '';
  if (warn && workspaceDir && existsSync(workspaceDir)) {
    const root = resolve(workspaceDir);
    const now = Date.now();
    handoffPath = join(root, '.audit', 'handoff-latest.md');
    const txt = `# Studio Session Handoff\n- at: ${new Date(now).toISOString()}\n- healthLevel: ${level} (tools=${h.toolCalls},img=${h.imageReads},kb=${Math.round((h.transcriptBytes || 0) / 1024)})\n- track: ${st.trackOverride || 'quick'} | head: ${fp?.head || '?'} | changed: ${(fp?.productChangedFiles || fp?.codeChangedFiles || st.mutatedFiles || []).length}\n- fail: ${isPlainObject(st.consecutiveFailures) ? Object.keys(st.consecutiveFailures).length : 0} (${scrubText(st.lastRuntimeVerifyFailure || st.lastTestFailureReason || 'none').slice(0, 120)})\n- next: /compact\n`;
    try {
      ensureDir(join(root, '.audit'));
      atomicWriteText(handoffPath, txt);
      handoffWritten = true;
      h.lastHandoffAt = h.warnedAt = now;
      h.handoffCount = Number(h.handoffCount || 0) + 1;
    } catch {}
  }
  return {
    ok: true,
    level,
    shouldCompact: warn,
    handoffWritten,
    handoffPath,
    metrics: { toolCalls: h.toolCalls, imageReads: h.imageReads, transcriptBytes: h.transcriptBytes },
  };
}

export function recoverCorruptStudioState({
  workspaceDir,
  confirmOwner = '',
  verifyCmd = '',
  verifyArgs = [],
  targetCmd = '',
  targetArgs = [],
  _injectFault = '',
} = {}) {
  const fail = (code, reason = code, extra = {}) => ({ ok: false, code, reason, ...extra });
  const [root, reason, trimmed] = [
    resolve(workspaceDir || process.cwd()),
    String(confirmOwner || '').trim(),
    String(verifyCmd || '').trim(),
  ];
  if (reason.replace(/[\s\p{P}\p{S}]+/gu, '').length < 6)
    return fail('RECOVER_OWNER_CONFIRMATION_REQUIRED', '需 --confirm-owner');
  if (!trimmed) return fail('RECOVER_VERIFY_CMD_REQUIRED', '需 --cmd');
  let [execBin, execArgs] = [trimmed, Array.isArray(verifyArgs) ? [...verifyArgs] : []];
  if (!execArgs.length && /\s/.test(trimmed) && !existsSync(trimmed)) {
    if (/[|&;><`\r\n\0]|\$\(/.test(trimmed)) return fail('RECOVER_UNSAFE_SHELL_CMD');
    const toks = tokenizeShellWords(trimmed);
    if (!toks.length) return fail('RECOVER_VERIFY_CMD_REQUIRED');
    [execBin, ...execArgs] = toks;
  }
  const [cmdBase, fullCmd] = [cmdWord(unq(execBin)), [execBin, ...execArgs].join(' ').trim()];
  if (
    /^(?:true|:|echo|printf|write-output|rem|exit)$/i.test(cmdBase) ||
    (/^(?:node|python3?|py|pwsh|powershell|bash|sh|git|npm|cargo)$/i.test(cmdBase) &&
      execArgs.some((a) =>
        /^(?:-v|--version|-h|--help|-e|--eval|-p|--print|-c|-Command)$/i.test(String(a || '').trim()),
      ))
  )
    return fail('RECOVER_WEAK_VERIFY_CMD', fullCmd);

  const profile = loadProjectProfile(root);
  const regFull = [
    ...new Set([
      ...(discoverFullAcceptSuitesByPlatform(root, profile).all || []),
      ...collectRobotConfigEntries(profile).map((e) => e.cmd),
    ]),
  ];
  const regTests = (Array.isArray(profile?.commands?.test) ? profile.commands.test : [])
    .map((c) => String(c || '').trim())
    .filter(Boolean);
  const realPlats = detectProjectRealPlatforms(root, profile);
  const needsFull = Boolean(regFull.length || realPlats.length);
  if (needsFull) {
    if (!regFull.length) return fail('RECOVER_MISSING_REGISTERED_FULL_ACCEPT');
    if (!commandMatchesFullAcceptSuite(fullCmd, regFull, null, root))
      return fail('RECOVER_CMD_NOT_REGISTERED_FULL_ACCEPT', fullCmd);
  } else {
    if (!regTests.length) return fail('RECOVER_MISSING_REGISTERED_VERIFY_CMD');
    if (!commandMatchesSuiteList(fullCmd, regTests, null, root))
      return fail('RECOVER_CMD_NOT_REGISTERED_TEST', fullCmd);
  }

  const [fpBefore, rPath, beforeR] = [
    captureLayeredGitFingerprint(root, profile),
    join(root, '.audit'),
    snapAuditJsons(root),
  ];
  const cbPath = join(rPath, 'gate-circuit-breaker.json');
  const [initCbExists, initCbSha] = [existsSync(cbPath), existsSync(cbPath) ? sha256File(cbPath) : null];
  const sArg = execArgs.find((a) => a && !String(a).startsWith('-'));
  const selfCand = sArg ? resFrom(root, sArg) : '';
  const wSess = createTargetWitnessSession(root, selfCand && existsSync(selfCand) ? selfCand : '');
  const startedAt = Date.now();
  if (String(targetCmd || '').trim()) {
    const tw = runWitnessedTargetProcess({
      workspaceDir: root,
      commandArgs: [String(targetCmd).trim(), ...(Array.isArray(targetArgs) ? targetArgs : [])],
      witnessFile: wSess.witnessPath,
      witnessNonce: wSess.nonce,
      label: 'recover-target',
      selfScriptAbs: wSess.selfScriptAbs,
    });
    if (!tw.ok) {
      inspectTargetWitnessSession(root, { witnessPath: wSess.witnessPath, nonce: wSess.nonce, startedAt });
      return fail('RECOVER_TARGET_PROCESS_FAILED', tw.error || `exit=${tw.exitCode}`, { exitCode: tw.exitCode });
    }
  }
  const run = spawnCommandCrossPlatform(execBin, execArgs, { cwd: root, env: wSess.env });
  const finishedAt = Date.now();
  const witness = inspectTargetWitnessSession(root, {
    witnessPath: wSess.witnessPath,
    nonce: wSess.nonce,
    startedAt,
    selfScriptAbs: wSess.selfScriptAbs,
  });
  if (run.status !== 0 || run.error)
    return fail('RECOVER_VERIFY_FAILED', run.error?.message || `exit=${run.status}`, { exitCode: run.status ?? 1 });
  const fpAfter = captureLayeredGitFingerprint(root, profile);
  if (fpBefore?.ok === false || fpAfter?.ok === false || !fpBefore?.productCodeDigest || !fpAfter?.productCodeDigest)
    return fail('RECOVER_FINGERPRINT_UNAVAILABLE');
  if (
    fpBefore.productCodeDigest !== fpAfter.productCodeDigest ||
    fpBefore.testScriptDigest !== fpAfter.testScriptDigest
  )
    return fail('RECOVER_TOCTOU_MUTATION_DETECTED');

  let [freshR, qaRes, observedRecoverPlats] = [[], null, []];
  if (needsFull) {
    const expAbs = [...`${run.stdout || ''}\n${run.stderr || ''}`.matchAll(/STUDIO_QA_REPORT\s*=\s*(.+)$/gm)]
      .map((m) => unq(m[1]))
      .filter((c) => /\.json$/i.test(c))
      .map((c) => resFrom(root, c))
      .filter(existsSync);
    const expSet = new Set(expAbs.map(normalizePathKey));
    for (const [k, info] of snapAuditJsons(root, expAbs)) {
      const prev = beforeR.get(k);
      if (
        info.mtimeMs >= startedAt - 1000 &&
        (expSet.has(k) || !prev || prev.mtimeMs !== info.mtimeMs || prev.sha !== info.sha)
      )
        freshR.push(info.abs);
    }
    if (!freshR.length) return fail('RECOVER_MISSING_FRESH_QA_REPORT');
    qaRes = auditQaReport({ projectDir: root, reportPaths: freshR, options: { runStartedAtMs: startedAt } });
    if (!qaRes.ok || Number(qaRes.violationCount ?? -1) !== 0)
      return fail('RECOVER_QA_AUDIT_FAILED', qaRes.code, { violations: qaRes.violations?.slice(0, 5) || [] });
    if (witness.trustScope !== 'target_process_observed')
      return fail('RECOVER_TARGET_PROCESS_NOT_OBSERVED', 'script_self_reported', {
        evidenceTrustScope: witness.trustScope,
        targetProcessWitness: witness,
      });
    const platSet = new Set();
    const addP = (v) => {
      const n = normalizeEvidencePlatformToken(v);
      if (n) platSet.add(n);
    };
    for (const rp of freshR) {
      const rdoc = safeReadJson(rp, null);
      rdoc?.coveredPlatforms?.forEach?.(addP);
      addP(rdoc?.platform);
    }
    qaRes?.surfaceSummary?.reports?.forEach?.((sr) => addP(sr?.declaredPlatform));
    observedRecoverPlats = platSet.size ? [...platSet] : ['desktop'];
    const reqPlats = realPlats.map(normalizeEvidencePlatformToken).filter(Boolean);
    const missingPlats = reqPlats.filter((p) => !observedRecoverPlats.includes(p));
    if (missingPlats.length)
      return fail('RECOVER_INCOMPLETE_PLATFORM_COVERAGE', `missing:${missingPlats.join(',')}`, {
        requiredPlatforms: reqPlats,
        observedPlatforms: observedRecoverPlats,
        missingPlatforms: missingPlats,
      });
  } else {
    const pr = parseTestRunnerOutput({
      cmd: execBin,
      args: execArgs,
      stdout: run.stdout || '',
      stderr: run.stderr || '',
      exitCode: 0,
    });
    if (pr.isSyntaxOnly || pr.failCount > 0 || pr.skipCount > 0 || pr.realPassedCount < 1)
      return fail('RECOVER_TEST_NOT_STRICT_PASS', 'no_real_pass', { testSummary: pr });
  }

  const reportShas = freshR.map((rp) => [rp, sha256File(rp)]);
  const shaMap = Object.fromEntries(
    reportShas
      .map(([rp, h]) => {
        const rel = normRelPosix(relative(root, rp));
        return h ? [rel && !rel.startsWith('..') ? rel : rp, h] : null;
      })
      .filter(Boolean),
  );
  const sp = getGateStatePath(root);
  ensureDir(resolve(sp, '..'));
  const lock = lockState(sp);
  if (!lock.ok) return fail(lock.reason || 'STATE_LOCK_BUSY', 'STATE_LOCK_BUSY', { statePath: sp, rolledBack: false });

  const [archived, undos] = [[], []];
  let recoveryReceiptPath = null;
  const fault = (tag, code) => {
    if (_injectFault === tag) throw Object.assign(new Error(code), { code });
  };
  const restoreFile = (p, raw) => (raw !== null ? writeFileSync(p, raw) : existsSync(p) && unlinkSync(p));
  try {
    const fpL = captureLayeredGitFingerprint(root, profile);
    if (
      fpL?.ok === false ||
      fpL.productCodeDigest !== fpAfter.productCodeDigest ||
      fpL.testScriptDigest !== fpAfter.testScriptDigest
    )
      return fail('RECOVER_CONCURRENT_DRIFT_BEFORE_COMMIT');
    if (existsSync(cbPath) !== initCbExists || (initCbExists && sha256File(cbPath) !== initCbSha))
      return fail('RECOVER_INITIAL_STATE_CHANGED');
    if (reportShas.some(([rp, h]) => !existsSync(rp) || sha256File(rp) !== h))
      return fail('RECOVER_REPORT_CHANGED_BEFORE_COMMIT');
    let stagedPath = null;
    if (needsFull && freshR.length && qaRes?.ok) {
      ensureDir(rPath);
      recoveryReceiptPath = join(rPath, 'runtime-verify-full-accept.json');
      stagedPath = join(rPath, `.recover-staged-${process.pid}-${Date.now()}.tmp`);
      sealStagedReceiptFile(
        stagedPath,
        buildSchema5Receipt({
          root,
          coveredPlatforms: observedRecoverPlats.length ? observedRecoverPlats : ['desktop'],
          command: fullCmd,
          startedAt,
          finishedAt,
          qaReportPaths: freshR,
          qaReportSha256s: shaMap,
          qaRes,
          fp: fpL,
          witness,
        }),
        root,
      );
      undos.push(() => existsSync(stagedPath) && unlinkSync(stagedPath));
    }
    const toArch = existsSync(rPath)
      ? [
          ...(existsSync(cbPath) ? [cbPath] : []),
          ...readdirSync(rPath)
            .filter((n) => /^runtime-verify-.+\.json$/i.test(n))
            .map((n) => join(rPath, n))
            .filter((p) => {
              const d = safeReadJson(p, null);
              return !d || !verifyReceiptSignature(d, root);
            }),
        ]
      : [];
    if (toArch.length) {
      const archDir = join(rPath, 'archive', `corrupt-${Date.now()}`);
      ensureDir(archDir);
      undos.push(
        () => existsSync(archDir) && !readdirSync(archDir).length && rmSync(archDir, { recursive: true, force: true }),
      );
      fault('archive', 'RECOVER_ARCHIVE_FAILED');
      for (const src of toArch) {
        const [raw, dst] = [readFileSync(src), join(archDir, basename(src))];
        renameSync(src, dst);
        archived.push(basename(src));
        undos.push(() => (existsSync(dst) ? renameSync(dst, src) : writeFileSync(src, raw)));
      }
    }
    const prevSp = existsSync(sp) ? readFileSync(sp) : null;
    const st = loadGateState(sp, root, { skipPending: true });
    const now = Date.now();
    Object.assign(st, {
      circuitBreaker: createEmptyCircuitBreaker(st.circuitBreaker?.totalTrips || 0),
      stopBlockCount: 0,
      lastStopBlockFingerprint: null,
      snapshotTamperDetected: null,
      stateTamperDetected: null,
      snapshotTamperClearedAt: now,
      lastGreenClearedAt: now,
    });
    fault('state_write', 'RECOVER_STATE_WRITE_FAILED');
    saveGateStateLocked(sp, st, root);
    undos.push(() => restoreFile(sp, prevSp));
    if (stagedPath && recoveryReceiptPath) {
      const prevR = existsSync(recoveryReceiptPath) ? readFileSync(recoveryReceiptPath) : null;
      fault('receipt_commit', 'RECOVER_RECEIPT_COMMIT_FAILED');
      renameSync(stagedPath, recoveryReceiptPath);
      undos.push(() => restoreFile(recoveryReceiptPath, prevR));
    }
    fault('snapshot', 'RECOVER_SNAPSHOT_FAILED');
    recordTrustedProtectedSnapshot(root);
  } catch (err) {
    for (let i = undos.length - 1; i >= 0; i--)
      try {
        undos[i]();
      } catch {}
    return fail(err?.code || 'RECOVER_COMMIT_FAILED', String(err?.message || err), { statePath: sp, rolledBack: true });
  } finally {
    lock.release();
  }
  const cleanReason = scrubText(reason);
  try {
    recordGateDecisionEvent(root, {
      from: 'pstack-mode',
      to: 'studio-engine.mjs',
      agent: 'studio-engine.mjs',
      task: 'recover-state',
      badge: '🛠️ 状态恢复',
      title: 'recover-state',
      message: `${cleanReason} | ${archived.join(',') || '-'}`,
      decision: `recover-state (${cleanReason})`,
      diff: archived.join(', ') || '-',
      verificationCmd: fullCmd,
      result: 'RECOVERED',
    });
  } catch {}
  return {
    ok: true,
    code: 'STATE_RECOVERED',
    workspaceDir: root,
    confirmOwner: cleanReason,
    archived,
    evidenceTrustScope: needsFull ? witness.trustScope : 'engine_test_runner_observed',
    ...(needsFull && { targetProcessWitness: witness }),
    ...(recoveryReceiptPath && { recoveryReceiptPath }),
    recoveredAt: new Date().toISOString(),
  };
}

const MAX_JSONL_CARDS = 200;
const MAX_SESSION_START_CHARS = 1100;
const TRANSIENT_NOISE_SYMPTOM_RE =
  /^(?:context\s+canceled|signal\s+killed|sigterm|sigint|aborted|canceled|cancelled|econnreset)$/i;
const pickSymptom = (r) => r?.symptom || r?.reason || r?.errorTail || r?.lastErrorTail || r?.error || r?.code || '';

function cleanLessonLine(raw, maxLen = 160) {
  const s = scrubText(String(raw ?? ''))
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim();
  return !s ? '' : maxLen > 0 && s.length > maxLen ? `${s.slice(0, Math.max(1, maxLen - 1)).trimEnd()}…` : s;
}

function normalizeRootFiles(files) {
  const [out, seen] = [[], new Set()];
  for (const f of Array.isArray(files) ? files : []) {
    const rel = normRelPosix(String(f || '').trim());
    if (!rel || rel.startsWith('.audit/') || rel === '.audit' || rel.startsWith('..') || seen.has(rel)) continue;
    seen.add(rel);
    if (out.push(rel) >= 6) break;
  }
  return out.sort();
}

const normalizeSymptomSkeleton = (symptom) =>
  String(symptom || '')
    .toLowerCase()
    .replace(/\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?z?\b/gi, '<ts>')
    .replace(/\b[0-9a-f]{12,64}\b/gi, '<hex>')
    .replace(/\b\d+\b/g, '<n>')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 120);

function inferAvoidRule(symptom, platform, rootFiles) {
  const s = String(symptom || '');
  const h = rootFiles.length ? ` (${rootFiles.slice(0, 2).join(',')})` : '';
  const hit = [
    [/(?:garbled|mojibake|ufffd|乱码|编码|gbk|utf-?8)/i, 'UTF-8零乱码'],
    [/(?:blank|black.?screen|white.?screen|degenerate|resolution_too_small|黑屏|白屏|纯色)/i, '前台渲染就绪再截屏'],
    [/(?:econnrefused|port|addrinuse|timeout|timedout|连接拒绝|超时)/i, '先探活端口'],
    [/(?:adb|no devices|device offline|android)/i, '确认adb在线'],
    [/(?:syntaxerror|referenceerror|typeerror|cannot find module|import|ts\d{4}|compile|cargo)/i, '先过语法/类型检查'],
    [/(?:skip|unit_test_cannot_fake|fake_green|telemetry_blind|precondition)/i, '禁跳过或单测替运行探针'],
  ].find(([re]) => re.test(s));
  return `${hit ? hit[1] : '改前复核回归'}${h}`;
}

export function extractAutoLessonFromRecovery({ platform = 'all', failureRecord = null, mutatedFiles = [] } = {}) {
  if (!isPlainObject(failureRecord)) return null;
  const symptom = cleanLessonLine(pickSymptom(failureRecord), 140);
  if (!symptom) return null;
  const normP =
    String(platform || failureRecord.platform || 'all')
      .trim()
      .toLowerCase() || 'all';
  const rootFiles = normalizeRootFiles(mutatedFiles?.length ? mutatedFiles : failureRecord.rootFiles || []);
  const hint = cleanLessonLine(failureRecord.cmdStr || failureRecord.command || failureRecord.cmdSample || '', 80);
  const full = hint && !symptom.includes(hint.slice(0, 24)) ? cleanLessonLine(`${symptom} [${hint}]`, 160) : symptom;
  const nowIso = new Date().toISOString();
  return {
    schema: 2,
    id: `auto-${sha256Text(`${normP}|${normalizeSymptomSkeleton(symptom)}|${rootFiles.slice(0, 3).join(',')}`).slice(0, 12)}`,
    recordedAt: nowIso,
    updatedAt: nowIso,
    source: 'auto-recovery',
    platform: normP,
    symptom: full,
    rootFiles,
    avoidRule: cleanLessonLine(failureRecord.avoidRule || '', 160) || inferAvoidRule(full, normP, rootFiles),
    hitCount: 1,
  };
}

const getLessonsJsonlPath = (ws) => join(resolve(ws), '.audit', 'lessons.jsonl');

function readJsonlCardsRaw(p) {
  if (!existsSync(p)) return [];
  try {
    const lst = lstatSync(p);
    if (lst.isSymbolicLink() || !lst.isFile()) return [];
    const out = [];
    for (const l of readFileSync(p, 'utf8').split(/\r?\n/)) {
      if (!l.trim()) continue;
      try {
        const j = JSON.parse(l);
        if (isPlainObject(j) && typeof j.id === 'string' && j.id) out.push(j);
      } catch {}
    }
    return out;
  } catch {
    return [];
  }
}

function upsertLessonCard(ws, inc) {
  const filePath = getLessonsJsonlPath(ws);
  const existing = readJsonlCardsRaw(filePath);
  const idx = existing.findIndex((c) => c.id === inc.id);
  const prev = idx >= 0 ? existing.splice(idx, 1)[0] : null;
  const nowIso = new Date().toISOString();
  const card = {
    ...(prev || {}),
    schema: 2,
    id: inc.id,
    recordedAt: prev?.recordedAt || inc.recordedAt || nowIso,
    updatedAt: inc.updatedAt || (prev ? nowIso : inc.recordedAt || nowIso),
    source: prev?.source || inc.source || 'auto-recovery',
    platform: prev?.platform || inc.platform || 'all',
    symptom: inc.symptom || prev?.symptom,
    rootFiles: normalizeRootFiles([...(prev?.rootFiles || []), ...(inc.rootFiles || [])]),
    avoidRule: inc.avoidRule || prev?.avoidRule,
    hitCount: prev ? Number(prev.hitCount || 1) + 1 : Number(inc.hitCount || 1),
  };
  existing.push(card);
  ensureDir(join(filePath, '..'));
  let ok = false;
  try {
    if (!existsSync(filePath) || !lstatSync(filePath).isSymbolicLink()) {
      const tr = existing.slice(-MAX_JSONL_CARDS);
      atomicWriteText(filePath, tr.map((c) => JSON.stringify(c)).join('\n') + (tr.length ? '\n' : ''));
      ok = true;
    }
  } catch {}
  return { ok, path: filePath, card, deduplicated: Boolean(prev), totalCards: existing.length };
}

export function recordAutoLessonOnRecovery({
  workspaceDir,
  platform = 'all',
  failureRecord = null,
  mutatedFiles = [],
} = {}) {
  if (!workspaceDir) return { ok: false, reason: 'MISSING_WORKSPACE_DIR' };
  const root = resolve(workspaceDir);
  if (TRANSIENT_NOISE_SYMPTOM_RE.test(String(pickSymptom(failureRecord)).trim()))
    return { ok: false, reason: 'TRANSIENT_NOISE_FILTERED' };
  const clean = (Array.isArray(mutatedFiles) ? mutatedFiles : [])
    .map((f) =>
      String(f || '')
        .replace(/\\/g, '/')
        .replace(/^\.\//, '')
        .trim(),
    )
    .filter((f) => f && !/^(?:\.audit\/|node_modules\/|\.\.|[A-Za-z]:\/|\/)/.test(f));
  if (!clean.length) return { ok: false, reason: 'NO_BUSINESS_FILES_MUTATED' };
  let hasRepo = false;
  try {
    hasRepo = readdirSync(root).some((n) => n !== '.audit' && n !== '.agents' && n !== '.git');
  } catch {}
  const eff = hasRepo ? clean.filter((f) => existsSync(join(root, f))) : clean;
  if (!eff.length) return { ok: false, reason: 'NO_EXISTING_REPO_FILES' };
  const card = extractAutoLessonFromRecovery({ workspaceDir: root, platform, failureRecord, mutatedFiles: eff });
  return card ? upsertLessonCard(root, card) : { ok: false, reason: 'EMPTY_FAILURE_RECORD' };
}

export function appendManualLessonCard(workspaceDir, c = {}) {
  if (!workspaceDir) return { ok: false, reason: 'MISSING_WORKSPACE_DIR' };
  const [symptom, avoidRule] = [
    cleanLessonLine(c.symptom || c.title || '', 160),
    cleanLessonLine(c.avoidRule || c.rootCause || c.fixHint || '', 180),
  ];
  if (!symptom && !avoidRule) return { ok: false, reason: 'EMPTY_LESSON_CARD' };
  const platform =
    String(c.platform || 'all')
      .trim()
      .toLowerCase() || 'all';
  const rootFiles = normalizeRootFiles(c.rootFiles || (c.regressionTestRelPath ? [c.regressionTestRelPath] : []));
  const id =
    c.id ||
    (c.defectId ? `defect-${String(c.defectId).trim()}` : '') ||
    `manual-${sha256Text(`${platform}|${symptom}|${rootFiles.join(',')}`).slice(0, 12)}`;
  const nowIso = new Date().toISOString();
  return upsertLessonCard(workspaceDir, {
    schema: 2,
    id,
    recordedAt: c.recordedAt || nowIso,
    updatedAt: nowIso,
    source: String(c.source || 'backfill-lesson'),
    platform,
    symptom: symptom || avoidRule,
    rootFiles,
    avoidRule: avoidRule || inferAvoidRule(symptom, platform, rootFiles),
    hitCount: Number.isFinite(c.hitCount) && c.hitCount > 0 ? c.hitCount : 1,
  });
}

export function readRecentLessons(workspaceDir, limit = 10) {
  if (!workspaceDir || !existsSync(workspaceDir))
    return { ok: true, lessons: [], items: [], totalCount: 0, autoCount: 0, legacyCount: 0 };
  const autoCards = readJsonlCardsRaw(getLessonsJsonlPath(workspaceDir));
  const parsed = safeReadJson(join(resolve(workspaceDir), '.audit', 'lessons-regression-index.json'), null);
  const legacyCards = Array.isArray(parsed)
    ? parsed
        .filter((it) => isPlainObject(it) && it.active !== false)
        .map((it, i) => ({
          schema: 1,
          id: it.defectId ? `defect-${it.defectId}` : `legacy-${i + 1}`,
          recordedAt: it.recordedAt || '',
          updatedAt: it.recordedAt || '',
          source: 'legacy-regression-index',
          platform: String(it.platform || 'all').toLowerCase(),
          symptom: cleanLessonLine(it.symptom || '', 140),
          rootFiles: normalizeRootFiles(it.regressionTestRelPath ? [it.regressionTestRelPath] : []),
          avoidRule: cleanLessonLine(it.rootCause || '', 160),
          hitCount: 1,
        }))
    : [];
  const byId = new Map([...legacyCards, ...autoCards].map((c) => [c.id, c]));
  const merged = [...byId.values()].sort(
    (a, b) =>
      (Date.parse(b.updatedAt || b.recordedAt || '') || 0) - (Date.parse(a.updatedAt || a.recordedAt || '') || 0) ||
      Number(b.hitCount || 1) - Number(a.hitCount || 1),
  );
  const sliced = merged.slice(0, Number.isFinite(limit) && limit > 0 ? Math.floor(limit) : 10);
  return {
    ok: true,
    lessons: sliced,
    items: sliced,
    totalCount: merged.length,
    autoCount: autoCards.length,
    legacyCount: legacyCards.length,
  };
}

export function formatLessonsForSessionStart(workspaceDir, maxCards = 10) {
  const { lessons, totalCount } = readRecentLessons(workspaceDir, maxCards);
  if (!lessons.length) return '';
  const header = `[历史避坑经验 ${totalCount} 条（展示最近 ${lessons.length} 条）]`;
  const lines = [header];
  let totalLen = header.length;
  for (let i = 0; i < lessons.length; i++) {
    const c = lessons[i];
    const plat = c.platform && c.platform !== 'all' ? `[${c.platform}]` : '';
    const rawRule = cleanLessonLine(c.avoidRule || c.symptom || '', 95);
    const rule =
      plat && rawRule.toLowerCase().startsWith(plat.toLowerCase()) ? rawRule.slice(plat.length).trimStart() : rawRule;
    const line = `${i + 1}. ${plat}${rule}${c.rootFiles?.length ? ` (${c.rootFiles.slice(0, 2).join(',')})` : ''}${Number(c.hitCount || 1) > 1 ? ` x${c.hitCount}` : ''}`;
    if (totalLen + line.length + 1 > MAX_SESSION_START_CHARS) {
      const rem = MAX_SESSION_START_CHARS - totalLen - 4;
      if (rem > 20) lines.push(`${line.slice(0, rem)}…`);
      break;
    }
    lines.push(line);
    totalLen += line.length + 1;
  }
  return lines.join('\n').slice(0, MAX_SESSION_START_CHARS);
}

export const COLLAB_LOG_HEADER = '# 💬 AI 大师团队实时群聊直播（自动维护）\n\n---\n';
export const DECISIONS_TSV_HEADER = 'timestamp\tagent\ttask\tdecision\tverification_cmd\tresult\n';

const ENG = '⚙️ 确定性治理引擎 (studio-engine.mjs)';
const SW = '🐝 并发编排集群 (swarm)';
const SUB = '🤖 协作子智能体';

export const ROLE_DISPLAY_MAP = {
  'pstack-mode': '👔 研发总管 (pstack-mode)',
  'pstack-architect': '🏗️ 首席架构师 (pstack-architect)',
  'pstack-builder': '🛠️ 主力研发大师 (pstack-builder)',
  'pstack-qa-monkey': '🐒 真机混乱猴子 (pstack-qa-monkey)',
  'pstack-comment-sicko': '🌿 代码除草园丁 (pstack-comment-sicko)',
  'studio-engine.mjs': ENG,
  'studio-engine': ENG,
  'studio-delivery-gate': '🛡️ 交付终审门禁 (studio-delivery-gate)',
  swarm: SW,
  run_workflow: SW,
  all: '📢 全员群',
  subagent: SUB,
  peer: SUB,
};

export const ENGINE_SUBCMD_LABELS = {
  intake: '建单立合同',
  'audit-verify-skill': '审技能',
  'freeze-and-verify': '冻结验',
  'audit-qa-report': '反假绿',
  'sync-regressions': '回归',
  'backfill-lesson': '回填',
  'verify-delivery': '终审',
  'verify-bundle': '打包',
  'report-blocker': '阻塞',
};

export const COLLAB_DIVERGENCE_RE = /分歧|驳回|否决|反对|退回|冲突|风险|警告|阻塞|拒绝|拦截|不建议|不认可/;
export const CANONICAL_SUBAGENT_ROLES = new Set(
  Object.keys(ROLE_DISPLAY_MAP).filter((k) => k.startsWith('pstack-') && k !== 'pstack-mode'),
);

const LEDGER_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const trL = (v) => String(v ?? '').trim();
const isoSec = (d = new Date()) => d.toISOString().slice(0, 19).replace('T', ' ');
const clipL = (s, n, te) => {
  if (!(n > 0 && s.length > n)) return s;
  const p = s.slice(0, Math.max(1, n - 1));
  return `${te ? p.trimEnd() : p}…`;
};

export const redactSensitiveText = (raw) => scrubText(raw).replace(/(--passwd(?:=|\s+)["']?)([^\s"']+)/gi, '$1***');

const cleanLedgerLine = (raw, n, te, re, rep) => {
  const s = redactSensitiveText(raw).replace(/[\t\r\n]+/g, ' ');
  return clipL((re ? s.replace(re, rep) : s).trim(), n, te);
};
export const scrubCollabText = (raw, maxLen = 240) => cleanLedgerLine(raw, maxLen, false, /\|/g, '｜');
const scrubIn = (raw, n = 200) => cleanLedgerLine(raw, n, true, /```/g, "'''");

export function sanitizeTsvCell(raw, maxLen = 240) {
  const s = cleanLedgerLine(raw, maxLen, false);
  return /^[=+\-@]/.test(s) ? `'${s}` : s;
}

export function formatRoleDisplay(rawRole, state = null) {
  const raw = trL(rawRole);
  const mode = ROLE_DISPLAY_MAP['pstack-mode'];
  if (!raw) return mode;
  if (state?.parentConversationId === raw) return '👔 研发总管（主会话） (pstack-mode)';
  const m = state?.subagentRoleByConvId?.[raw];
  if (typeof m === 'string' && m.trim()) return formatRoleDisplay(m);
  const k = raw.toLowerCase().replace(/^@/, '');
  const tok = k.match(/\bpstack-[a-z-]+\b/)?.[0];
  return (
    ROLE_DISPLAY_MAP[k] ||
    (CANONICAL_SUBAGENT_ROLES.has(tok) && ROLE_DISPLAY_MAP[tok]) ||
    (LEDGER_UUID_RE.test(raw) ? `${SUB} (${raw.slice(0, 8)})` : scrubIn(raw, 60) || mode)
  );
}

export function formatCollabBody(raw, maxLen = 600) {
  const s = clipL(
    redactSensitiveText(raw)
      .replace(/\r\n|\r/g, '\n')
      .replace(/```/g, "'''")
      .replace(/\n{3,}/g, '\n\n')
      .trim(),
    maxLen,
    true,
  );
  return s ? s.replace(/^/gm, '> ').replace(/^> $/gm, '>') : '';
}

export function formatCollabMessageBlock(e = {}, state = null) {
  const st = state || e.state || null;
  const t = trL(e.timestamp);
  const tm = t.match(/^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})/);
  const d = t && !tm ? new Date(t) : null;
  const ts = tm ? `${tm[1]} ${tm[2]}` : d && !Number.isNaN(d.getTime()) ? isoSec(d) : (t && scrubIn(t, 64)) || isoSec();
  const [ti, ms] = [trL(e.title), trL(e.message)];
  const q =
    ti || ms
      ? [ti && `> **${scrubIn(ti, 160)}**`, ms && formatCollabBody(ms, 600)].filter(Boolean).join('\n')
      : formatCollabBody(trL(e.action) || '-', 600);
  const diff = scrubIn(e.diff ?? '', 200);
  const head = `### [${ts}] ${formatRoleDisplay(e.from, st)} → ${formatRoleDisplay(e.to || 'all', st)} · ${scrubIn(e.badge || '💬 协作', 48) || '💬 协作'}`;
  const warn = diff && diff !== '-' ? `- ⚠️ **分歧 / 风险**：${diff}\n` : '';
  return `\n${head}\n\n${q || '> -'}\n\n${warn}- 📌 **结论**：${scrubIn(e.conclusion || '-', 160) || '-'}\n`;
}

const okLedgerStat = (p, dir) => {
  try {
    const st = lstatSync(p);
    return !st.isSymbolicLink() && (dir ? st.isDirectory() : st.isFile());
  } catch (err) {
    return !dir && err?.code === 'ENOENT';
  }
};

export function canWriteAuditLedgers(ws) {
  if (process.env.STUDIO_DISABLE_COLLAB_LOG === '1' || typeof ws !== 'string' || !ws) return false;
  const root = resolve(ws);
  if (
    !existsSync(root) ||
    /(?:^|[\\/])private(?:$|[\\/])/i.test(root) ||
    isSensitivePath(root) ||
    !CODE_MARKERS.some((m) => existsSync(join(root, m)))
  )
    return false;
  const dir = join(root, '.audit');
  const hasD = existsSync(dir);
  if ((!existsSync(join(root, '.agents', 'studio-project.json')) && !hasD) || (hasD && !okLedgerStat(dir, true)))
    return false;
  return okLedgerStat(join(dir, 'agent_collab_log.md'), false) && okLedgerStat(join(dir, 'decisions.tsv'), false);
}

function writeLedger(ws, file, header, content, ensureNl = false) {
  try {
    if (!canWriteAuditLedgers(ws)) return false;
    const dir = join(resolve(ws), '.audit');
    mkdirSync(dir, { recursive: true });
    const p = join(dir, file);
    let pre = '';
    try {
      const st = lstatSync(p);
      if (st.isSymbolicLink() || !st.isFile()) return false;
      if (ensureNl && st.size > 0) {
        const b = Buffer.alloc(1);
        const fd = openSync(p, 'r');
        try {
          if (readSync(fd, b, 0, 1, st.size - 1) > 0 && b[0] !== 0x0a) pre = '\n';
        } finally {
          closeSync(fd);
        }
      }
    } catch {
      appendFileSync(p, header, 'utf8');
    }
    appendFileSync(p, pre + content, 'utf8');
    return true;
  } catch {
    return false;
  }
}

export const appendCollabLogEntry = (ws, e = {}) =>
  writeLedger(ws, 'agent_collab_log.md', COLLAB_LOG_HEADER, formatCollabMessageBlock(e, e.state || null), true);

export function appendDecisionLedgerRow(ws, e = {}) {
  const now = new Date().toISOString();
  const c = (v, n, d = '-') => sanitizeTsvCell(v || d, n) || d;
  return writeLedger(
    ws,
    'decisions.tsv',
    DECISIONS_TSV_HEADER,
    `${[
      c(e.timestamp, 64, now),
      c(e.agent, 64, 'pstack-mode'),
      c(e.task, 160),
      c(e.decision, 240),
      c(e.verificationCmd ?? e.verification_cmd, 220),
      c(e.result, 120),
    ].join('\t')}\n`,
  );
}

export const appendCollabLog = appendCollabLogEntry;
export const appendDecisionTsv = appendDecisionLedgerRow;

export function recordSubagentDispatch(ws, o = {}) {
  const to = trL(o.role) || 'subagent';
  const [t, p, tn] = [trL(o.title), trL(o.prompt), o.toolName || 'invoke_subagent'];
  return recordGateDecisionEvent(ws, {
    from: 'pstack-mode',
    to,
    agent: to,
    task: t || p || tn,
    badge: o.hasError ? '❌ 派单失败' : '📋 派单',
    title: t !== p ? t : '',
    message: p || t || tn,
    decision: `子智能体 (${to})`,
    diff: o.hasError ? String(o.error || 'ERR') : '-',
    verificationCmd: tn,
    result: o.hasError ? 'FAILED' : 'OK',
    state: o.state,
  });
}

export function recordSubagentCompletion(ws, o = {}) {
  const text = trL(o.message);
  const div = COLLAB_DIVERGENCE_RE.test(text);
  return {
    okCollab: appendCollabLogEntry(ws, {
      from: o.fromRole || 'subagent',
      to: o.toRole || 'pstack-mode',
      badge: o.hasError ? '❌ 失败' : div ? '⚠️ 含分歧/风险' : '💬 消息',
      message: text || '-',
      diff: o.hasError ? String(o.error || 'ERR') : '-',
      conclusion: o.hasError ? 'ERROR' : div ? '已标分歧/风险' : 'OK',
      state: o.state,
    }),
  };
}

export function recordGateDecisionEvent(ws, o = {}) {
  const from = o.from || 'studio-delivery-gate';
  const res = o.result || 'OK';
  return {
    okCollab: appendCollabLogEntry(ws, {
      from,
      to: o.to || 'pstack-mode',
      badge: o.badge || '🛡️ 门禁',
      title: o.title || '',
      message: o.message || '',
      diff: o.diff ?? '-',
      conclusion: o.conclusion || res,
      state: o.state || null,
    }),
    okTsv: appendDecisionLedgerRow(ws, {
      agent: o.agent || from,
      task: o.task || 'stop-gate',
      decision: o.decision || o.title || o.message || '-',
      verificationCmd: o.verificationCmd || 'Stop',
      result: res,
    }),
  };
}

const BLANK_CLAUSE_RE =
  /(?:空白|空标题|空标签|空项|空行|空串|空名称|空姓名|空记录|空值|空密码|空输入|过滤空|\bempty\b|\bblank\b)/i;
const DEFERRED_PHASE_RE =
  /(?:等之后|之后再|后续再|下一阶段再|第二阶段再|二期再|暂缓|后续版本再|先不做|留到下一阶段|放到下一阶段)/;
const CP_DONE_RE = /^(?:completed|done|delivered|closed|finished)$/i;
const CP_EMPTY_NEXT_RE = /^(?:none|null|n\/a|无|已完成|无需续跑|done|completed)$/i;
const DATA_EXT_RE = /\.(?:json|jsonl|txt|csv|tsv|md|xml|yaml|yml|html|out|log)$/i;
const SCRIPT_EXT_RE = /\.(?:mjs|cjs|js|ts|py)$/i;
const PRIVATE_ABS_RES = BUILT_IN_PRIVATE_PATH_RES;
const ENTRY_STOP = new Set(
  'and or to from in of the a an with for on by at as into via is are was were be not no if then else but so that which where when while without must should can will does do did has have had'.split(
    ' ',
  ),
);
const PROSE_VERBS = new Set(
  'removes remove filters filter exports cleans deduplicates deduplicate fixes writes outputs returns handles preserves preserve keeps keep properly correctly safely converts transforms sorts formats ignores skips drops strips trims validates'.split(
    ' ',
  ),
);
const BASE_PERMS = Object.freeze({ liveFunds: false, productionRelease: false });
const normRel = (r) =>
  String(r || '')
    .trim()
    .replace(/^['"`《「]+|['"`》」]+$/g, '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '');
const isPlaceholder = (t) =>
  /^(?:<[^<>\r\n]+>|\[[^\[\]\r\n]+\]|\{[^{}\r\n]+\}|\$[A-Z_][A-Z0-9_]*|INPUT_FILE|OUTPUT_FILE|IN_FILE|OUT_FILE|DATA_JSON|PAYLOAD)$/i.test(
    String(t || '').trim(),
  );

const HARD_READONLY_DIRECTIVE_RE =
  /(?:先(?:别动手|不要动手|别改|不写代码)|暂(?:不修改|时不改|时不要写)|(?:不要?|别)写代码|(?:不碰|不动)代码(?!风格|格式|排版|样式|注释|命名)|(?:禁止|不得|不要|别|勿)\s*(?:修改|改动|改|动|写)\s*(?:任何)?(?:代码(?!风格|格式|排版|样式|注释|命名)|文件|源码)|任何文件都不要动|(?:不要|别)动任何文件|\b(?:audit|investigate)\s+only\b|\bdo\s+not\s+(?:edit|modify|change|touch|write)\s+(?:any\s+)?(?:code|files?|source)\b)/i;
const READONLY_DOMAIN_NOUN_RE =
  /(?:只读(?:模式|状态|属性|字段|权限|视图|接口|副本|缓存|挂载|连接|查询|账号|角色|配置|文件|表|库|流|设计官|审计官|检查|命令)|[无零]副作用|纯函数|\bside-effect-free\b)/gi;
const SCOPED_NO_TOUCH_RE =
  /(?:(?:别|不要?|不得|禁止|勿)(?:改动|修改|改|动))\s*(?:原(?:笔记|件|文件|来的数据|有数据|数据|文档|配置|有接口|有风格|有格式)|(?:用户|历史|已有|生产|线上)数据|源文件|(?:既有|旧)接口|其[他它](?:平台|模块|文件)|外部仓库|代码(?:风格|格式)|格式|排版|样式|命名|注释|其余部分)/gi;
const WRITE_ACTION_VERB_RE =
  /(?:修(?:复|一下|好)|改(?:好|一下|掉|造)|修改|根治|解决|重构|实现|新增|添加|补(?:充|齐)|开发|编写|重写|升级|优化|调整|拆分|合并|迁移|接入|固化|落地|删除|移除|清理|\b(?:fix|implement|refactor|add|create|update|upgrade|rewrite|migrate|remove|build)\b)/i;
const NEGATED_WRITE_CLAUSE_RE =
  /(?:不要|别|禁止|不得|不能|先不|暂不|勿|不)\s*(?:改(?:动)?|修改|写|动|删|修复|重构|升级|变更)/g;
const LEADING_PURE_AUDIT_RE = /^(?:请|帮我|麻烦)?(?:先)?(?:只读|[只仅])(?:审核|审查|查|排查|定位|看|分析|诊断|评估)/i;
const SOFT_READONLY_RE =
  /(?:[只仅](?:审核|审查|审|查|排查|定位|看|找原因|分析|诊断|评估|读)|\bread-?only\b|(?:别|不要?|勿|禁止|不得)(?:修改|改动|改|动)|\bdo\s+not\s+(?:edit|modify|change|touch)\b)/i;
const CHITCHAT_CLAUSE_RE =
  /^(?:慢慢来|(?:别|不|不用)着?急|辛苦了?|谢谢你?|感谢|多谢|麻烦你?了?|拜托了?|加油|太棒了|好的|好吧|行吧|可以的|没问题|有劳了?|请耐心|注意休息|先这样|就这样吧?|thanks?|thank\s+you|no\s+rush|take\s+your\s+time|please)$/i;
const NON_REQ_BOUNDARY_CLAUSE_RE =
  /^(?:(?:最[大小多少]|不(?:超过|少于)|至少|小于|大于|[上下]限|限制[在为]?|<=|>=|<|>|max(?:imum)?|min(?:imum)?)\s*\d+(?:\.\d+)?\s*(?:[KMGT]?i?B|ms|s|秒|分钟|小时|个|条|次|行|px|%)?|(?:(?:不要?|别|不得)(?:改动|改|动)|不影响)\s*(?:其[他它])?(?:模块|代码风格|风格|格式|排版|注释|其余部分|别处))$/i;
const CASUAL_SLOW_PHRASE_RE = /慢慢(?:来|看|做|聊|排查|查|弄)/g;

const DEFERRED_CONFIRM_PAT =
  '(?:(?:等|待|经)(?:我(?:确认|同意|批准|审批|评审)?|确认|同意|批准|审批|评审)后?|(?:确认|同意|批准|审批|评审)后)\\s*再(?:去|开始)?(?:修改|修复|改动|改|动|写|实施|落盘)|未经(?:确认|同意|批准|授权)不得(?:修改|改动|改|动|写)';
const DEFERRED_CONFIRM_WRITE_RE = new RegExp(DEFERRED_CONFIRM_PAT, 'gi');
const ADVISORY_NOUN_RE =
  /(?:修改|修复|改动|重构|优化|改进)(?:建议|方案|意见|点|清单|计划|报告|方向)|(?:指出|说明|列出|标出|定位)[^，,。；;\n]{0,12}(?:哪里|何处|哪些地方)?(?:需要|待)(?:修复|修改|改动|优化)/gi;
const EXPLICIT_REVIEW_ONLY_RE = new RegExp(
  `只审不改|只看(?:不改|不动)|(?:仅(?:做|进行)?|请做)(?:代码)?评审|代码评审并(?:列出|给出|输出)|${DEFERRED_CONFIRM_PAT}`,
  'i',
);

export function detectReadOnlyConstraint(plainRequest) {
  const t = String(plainRequest || '').trim();
  if (!t) return false;
  if (HARD_READONLY_DIRECTIVE_RE.test(t) || EXPLICIT_REVIEW_ONLY_RE.test(t)) return true;
  const s = t
    .replace(READONLY_DOMAIN_NOUN_RE, '')
    .replace(SCOPED_NO_TOUCH_RE, '')
    .replace(DEFERRED_CONFIRM_WRITE_RE, '')
    .replace(ADVISORY_NOUN_RE, '');
  const sForWrite = s.replace(NEGATED_WRITE_CLAUSE_RE, '');
  const subClauses = splitClausesRespectingBrackets(s)
    .flatMap((c) => c.split(/(?:然后|接着|随后|之后|再去|再把|再帮我)/))
    .map((c) => c.trim())
    .filter(Boolean);
  if (subClauses.length > 1) {
    const hasFollowUpWrite = subClauses.some((clause, idx) => {
      if (idx === 0 && LEADING_PURE_AUDIT_RE.test(clause)) return false;
      if (/^(?:为什么|为何|是不是|是否)/.test(clause)) return false;
      const cleanClause = clause.replace(NEGATED_WRITE_CLAUSE_RE, '');
      return WRITE_ACTION_VERB_RE.test(cleanClause);
    });
    if (hasFollowUpWrite) return false;
  }
  if (WRITE_ACTION_VERB_RE.test(sForWrite) && !LEADING_PURE_AUDIT_RE.test(t)) return false;
  return SOFT_READONLY_RE.test(s);
}

export function selectPlaybookRoute(plainRequest) {
  const t = String(plainRequest || '').trim();
  if (detectReadOnlyConstraint(t)) return 'read-only-investigation';
  if (/回滚|撤回版本|暂停运行|紧急停止|rollback/i.test(t)) return 'safe-pause-or-rollback';
  const tPerf = t.replace(CASUAL_SLOW_PHRASE_RE, '');
  if (
    /卡顿|变慢|很慢|太慢|过慢|响应慢|加载慢|启动慢|速度慢|执行慢|运行慢|提速|延迟|内存|性能|benchmark|perf/i.test(tPerf)
  )
    return 'perf-hillclimb';
  if (/报错|出错|修复|修一下|故障|不对|异常|失败|崩溃|出来了两份|重复导出|又出来了|复发|bug|error|fail/i.test(t))
    return 'scientific-bugfix';
  if (/重构|拆分|清理架构|refactor/i.test(t)) return 'behavior-preserving-refactor';
  return /界面|排版|样式|对齐|按钮遮挡|布局|\b(?:ui|css)\b/i.test(t) ? 'visual-parity' : 'feature-delivery';
}

export function detectImpactedPlatforms(plainRequest, projectDir = '', options = {}) {
  const exp = Array.isArray(options?.platforms)
    ? options.platforms.map((p) => String(p || '').trim()).filter(Boolean)
    : [];
  if (exp.length) return [...new Set(exp)];
  const canon = (p) => {
    const s = String(p || '')
      .trim()
      .toLowerCase();
    return s === 'desktop' ? 'windows-desktop' : s;
  };
  if (projectDir && existsSync(resolve(projectDir))) {
    const root = resolve(projectDir);
    const plats = new Set(detectProjectRealPlatforms(root).map(canon).filter(Boolean));
    if (existsSync(join(root, '.git'))) {
      for (const [args, slice3] of [
        [['status', '--porcelain'], true],
        [['diff', '--name-only', 'HEAD'], false],
      ]) {
        try {
          const r = spawnSync('git', args, { cwd: root, encoding: 'utf8', windowsHide: true, timeout: 3000 });
          if (r.status === 0 && r.stdout)
            for (const l of r.stdout.split(/\r?\n/)) {
              const rel = (slice3 ? l.slice(3).trim().replace(/^"|"$/g, '').split(' -> ').pop() : l.trim()) || '';
              if (rel && !rel.startsWith('.audit/')) for (const p of detectPlatformsFromPath(rel)) plats.add(canon(p));
            }
        } catch {}
      }
    }
    if (plats.size) return [...plats];
    const hasCli = existsSync(join(root, 'bin')) || Boolean(safeReadJson(join(root, 'package.json'), null)?.bin);
    return hasCli ? ['cli'] : ['desktop-or-cli'];
  }
  const text = String(plainRequest || '');
  const detected = [];
  for (const [name, re] of [
    ['android', /安卓|android|\bapk\b/i],
    ['web', /网页版|网页端|网页|\bweb\b|\bh5\b|浏览器/i],
    ['ios', /\bios\b|iphone|ipad/i],
    ['windows-desktop', /windows|桌面版|电脑端|桌面端|desktop/i],
    ['macos', /macos|\bmac\b/i],
    ['linux', /\blinux\b/i],
    ['server', /服务端|后端|服务器|\bserver\b/i],
    ['cli', /命令行|\bcli\b/i],
  ])
    if (re.test(text)) detected.push(name);
  if (/(?:三端|全端|所有端|各端|多端|跨端)/i.test(text))
    for (const p of ['windows-desktop', 'android', 'web']) if (!detected.includes(p)) detected.push(p);
  return detected.length ? detected : ['desktop-or-cli'];
}

function nextTok(text, pos, stopQ, cutExt) {
  let i = pos;
  while (i < text.length && (text[i] === ' ' || text[i] === '\t')) i++;
  if (i >= text.length) return null;
  const ch = text[i];
  if (stopQ && ch === stopQ) return { stopped: true, end: i + 1 };
  if (/[\r\n，,。；;：:！!？?）)\]】》」]/.test(ch)) return null;
  if (ch === '"' || ch === "'") {
    const c = text.indexOf(ch, i + 1);
    return c < 0 || /[\r\n]/.test(text.slice(i + 1, c))
      ? { unclosed: true, val: text.slice(i), end: text.length }
      : { val: text.slice(i + 1, c), quoted: true, end: c + 1 };
  }
  if ('<[{'.includes(ch)) {
    const c = text.indexOf(ch === '<' ? '>' : ch === '[' ? ']' : '}', i + 1);
    if (c > i + 1 && !/[\r\n]/.test(text.slice(i, c)))
      return { val: text.slice(i, c + 1), placeholder: true, end: c + 1 };
  }
  let end = i;
  let iq = '';
  while (end < text.length) {
    const c = text[end];
    if (iq) {
      if (c === iq) iq = '';
      end++;
      continue;
    }
    if (
      (stopQ && c === stopQ) ||
      /[\s\r\n，,。；;：:！!？?）)\]】》」`《「]/.test(c) ||
      (!cutExt && end > i && /[\u3400-\u9fff]/.test(c))
    )
      break;
    if ((c === '"' || c === "'") && end > i && text[end - 1] === '=') {
      iq = c;
      end++;
      continue;
    }
    if (c === '"' || c === "'") break;
    end++;
  }
  if (end === i) return null;
  let val = text.slice(i, end);
  if (cutExt) {
    const em = /^(.*?\.(?:mjs|cjs|js|ts|py|sh|ps1|bat|cmd))(?=[\u3400-\u9fff]|$)/i.exec(val);
    if (em) {
      val = em[1];
      end = i + val.length;
    }
  }
  return { val, quoted: false, placeholder: isPlaceholder(val), end };
}

function parseEntryTail(text, startPos, stopQ) {
  const fixedArgs = [];
  const ioFlagSpec = {};
  const inlineOutputTargets = [];
  let pos = startPos;
  let subCnt = 0;
  const recIo = (isOut, flag, rawVal) => {
    ioFlagSpec[isOut ? 'outputFlag' : 'inputFlag'] = flag;
    if (rawVal && !isPlaceholder(rawVal)) {
      const r = normRel(rawVal);
      ioFlagSpec[isOut ? 'declaredOutputFile' : 'declaredInputFile'] = r;
      if (isOut && r && !r.startsWith('..') && !isAbsolute(r) && DATA_EXT_RE.test(r)) inlineOutputTargets.push(r);
    }
  };
  while (pos < text.length) {
    const tok = nextTok(text, pos, stopQ, false);
    if (!tok || tok.stopped || tok.unclosed) break;
    const val = tok.quoted ? tok.val : tok.val.replace(/^(--?[A-Za-z0-9._-]+)=(['"])(.*)\2$/, '$1=$3');
    if (!tok.quoted && /[\u3400-\u9fff]/.test(val) && !DATA_EXT_RE.test(val)) break;
    if (
      (!tok.quoted && val === '--') ||
      tok.placeholder ||
      isPlaceholder(val) ||
      (DATA_EXT_RE.test(val) && !val.startsWith('-'))
    ) {
      pos = tok.end;
      continue;
    }
    const eqIo = /^(--(?:input|in|file|src|from|output|out|dest|to)|-[io])=(.+)$/i.exec(val);
    if (eqIo) {
      recIo(/^--(?:output|out|dest|to)|^-o$/i.test(eqIo[1]), eqIo[1], eqIo[2].replace(/^['"]|['"]$/g, ''));
      pos = tok.end;
      continue;
    }
    if (/^(?:--input|--in|-i|--file|--src|--from|-f|--output|--out|-o|--dest|--to)$/i.test(val)) {
      const nx = nextTok(text, tok.end, stopQ, false);
      if (
        nx &&
        !nx.stopped &&
        !nx.unclosed &&
        (nx.placeholder || isPlaceholder(nx.val) || DATA_EXT_RE.test(nx.val) || /[\\/]/.test(nx.val))
      ) {
        recIo(/^(?:--output|--out|-o|--dest|--to)$/i.test(val), val, nx.placeholder ? '' : nx.val);
        pos = nx.end;
        continue;
      }
    }
    if (/^--[A-Za-z0-9][A-Za-z0-9._-]*(?:=.+)?$/.test(val) || /^-[A-Za-z0-9]$/.test(val)) {
      fixedArgs.push(val);
      pos = tok.end;
      if (!val.includes('=')) {
        const nx = nextTok(text, pos, stopQ, false);
        if (
          nx &&
          !nx.stopped &&
          !nx.unclosed &&
          !nx.placeholder &&
          !nx.val.startsWith('-') &&
          (nx.quoted ||
            /^\d+(?:\.\d+)?$/.test(nx.val) ||
            (/^--(?:mode|format|type|env|locale|lang|sep|delimiter|encoding|profile|target|channel|scope|level|filter|sort|order|field|key|column|limit|max|min|prefix|suffix|tag|preset|style|stage|schema|version|config)$/i.test(
              val,
            ) &&
              !/[\u3400-\u9fff]/.test(nx.val) &&
              !ENTRY_STOP.has(nx.val.toLowerCase()) &&
              !PROSE_VERBS.has(nx.val.toLowerCase()) &&
              /^[A-Za-z0-9_.:\/\\-]+$/.test(nx.val)))
        ) {
          fixedArgs.push(nx.val);
          pos = nx.end;
        }
      }
      continue;
    }
    if (
      !tok.quoted &&
      /^[A-Za-z][A-Za-z0-9:_-]{0,30}$/.test(val) &&
      !ENTRY_STOP.has(val.toLowerCase()) &&
      !/^(?:node(?:\.exe)?|tsx|python3?|py|npm|pnpm|yarn)$/i.test(val)
    ) {
      if ((!stopQ && PROSE_VERBS.has(val.toLowerCase())) || subCnt >= (stopQ ? 4 : 2)) break;
      fixedArgs.push(val);
      subCnt++;
      pos = tok.end;
      continue;
    }
    break;
  }
  return { fixedArgs, ioFlagSpec, inlineOutputTargets, endPos: pos };
}

function parseRunnerAt(text, rtRaw, pos0, stopQ, root) {
  const rn = String(rtRaw || '').toLowerCase();
  const runtime = rn.startsWith('node') ? 'node' : rn === 'tsx' ? 'tsx' : 'python';
  let pos = pos0;
  const runtimeArgs = [];
  let scriptRel = null;
  for (let s = 0; s < 8; s++) {
    const tok = nextTok(text, pos, stopQ, true);
    if (!tok || tok.stopped) return null;
    if (tok.unclosed) return { unparseable: true, rawSpec: `${runtime} ${tok.val}`.trim(), endPos: tok.end };
    if (!tok.quoted && tok.val.startsWith('-')) {
      runtimeArgs.push(tok.val);
      pos = tok.end;
      if (
        !tok.val.includes('=') &&
        /^(?:-r|--require|--import|--loader|--env-file|--conditions|-C|-e|--eval|-m)$/i.test(tok.val)
      ) {
        const av = nextTok(text, pos, stopQ, false);
        if (av && !av.stopped && !av.unclosed) {
          runtimeArgs.push(av.val);
          pos = av.end;
        }
      }
      continue;
    }
    if (SCRIPT_EXT_RE.test(tok.val)) {
      scriptRel = normRel(tok.val);
      pos = tok.end;
    } else if (runtime === 'node' || runtime === 'tsx') {
      const n = normRel(tok.val);
      const hit =
        root && n && !/^\d+(?:\.\d+)*$/.test(n)
          ? [n, `${n}.mjs`, `${n}.js`, `${n}.cjs`, `${n}.ts`, `${n}/index.mjs`, `${n}/index.js`]
              .map((c) => resolveSafePathInsideRoot(root, c))
              .find((r) => r.ok && safeIsFile(r.absPath))
          : null;
      if (hit) {
        scriptRel = hit.relPath;
        pos = tok.end;
      } else if (/[\\/]/.test(tok.val) || tok.val.startsWith('.')) {
        const tr = parseEntryTail(text, tok.end, stopQ);
        return {
          unparseable: true,
          rawSpec: [runtime, ...runtimeArgs, n, ...tr.fixedArgs].join(' '),
          unparseableReason: 'EXTENSIONLESS_SCRIPT_NOT_RESOLVED',
          endPos: tr.endPos,
        };
      }
    }
    break;
  }
  if (!scriptRel || TEST_FILE_RE.test(scriptRel)) return null;
  const tr = parseEntryTail(text, pos, stopQ);
  const inside = root ? resolveSafePathInsideRoot(root, scriptRel) : null;
  const normR = inside?.ok ? inside.relPath : scriptRel;
  return {
    rawSpec: [runtime, ...runtimeArgs, /\s/.test(normR) ? `"${normR}"` : normR, ...tr.fixedArgs]
      .filter(Boolean)
      .join(' '),
    kind: runtime === 'node' || runtime === 'tsx' ? 'node_script' : 'external_script',
    runtime,
    runtimeArgs,
    scriptRelPath: normR,
    fixedArgs: tr.fixedArgs,
    ioFlagSpec: tr.ioFlagSpec,
    inlineOutputTargets: tr.inlineOutputTargets,
    existsInProject: Boolean(inside?.ok && safeIsFile(inside.absPath)),
    pathOutOfBounds: Boolean(root && !inside?.ok),
    endPos: tr.endPos,
  };
}

export function extractDeclaredOutputTargets(plainRequest) {
  const text = scrubText(plainRequest).trim();
  if (!text) return [];
  const out = [];
  const seen = new Set();
  const ext = '(?:json|jsonl|txt|csv|tsv|md|xml|yaml|yml|html|out|log)';
  for (const m of text.matchAll(
    new RegExp(
      `(?:(?:输出到|写入到|写入|导出到|生成文件|生成|保存到|写至)|(?<![A-Za-z0-9_-])(?:output(?:\\s+file)?(?:\\s+to)?|write(?:\\s+to)?|save(?:\\s+to)?))\\s*(?:[\`"'《「]([^\`"'》」\\r\\n]+?\\.${ext})[\`"'》」]|([^\\s=\`"'《「》」，,。；;：:（）()\\[\\]【】]+?\\.${ext}))(?![A-Za-z0-9_.-])`,
      'gi',
    ),
  )) {
    const r = normRel(m[1] || m[2]);
    if (
      r &&
      !r.startsWith('=') &&
      !r.startsWith('..') &&
      !isAbsolute(r) &&
      !TEST_FILE_RE.test(r) &&
      !SOURCE_CODE_EXT_RE.test(r) &&
      !seen.has(r)
    ) {
      seen.add(r);
      out.push(r);
    }
  }
  return out;
}

export function extractDeclaredEntrypoints(plainRequest, projectDir = '') {
  const text = scrubText(plainRequest).trim();
  if (!text) return [];
  const root = projectDir ? resolve(projectDir) : '';
  const entries = [];
  const seen = new Set();
  const add = (it) => {
    const fa = Array.isArray(it.fixedArgs) ? [...it.fixedArgs] : [];
    const k = `${it.kind}::${it.scriptRelPath || it.rawSpec}::${fa.join('\0')}`;
    if (!seen.has(k)) {
      seen.add(k);
      entries.push({
        id: `ENTRY-${entries.length + 1}`,
        runtimeArgs: [],
        ...it,
        fixedArgs: fa,
        subcommandArgs: [...fa],
      });
    }
  };
  const unresolved = (rawSpec, reason) => ({
    rawSpec,
    kind: 'unresolved_command',
    runtime: 'unknown',
    scriptRelPath: null,
    fixedArgs: [],
    existsInProject: false,
    pathOutOfBounds: false,
    unparseableReason: reason,
  });
  for (const m of text.matchAll(
    /(?:^|[\s\u3400-\u9fff，,。；;：:（(\[【`"'「《、及与和])(node(?:\.exe)?|tsx|python3?|py)(?=[ \t])/gi,
  )) {
    const lc = m[0].length > m[1].length ? m[0][0] : '';
    const sq = lc === '`' || lc === '"' || lc === "'" ? lc : lc === '「' ? '」' : lc === '《' ? '》' : '';
    const p = parseRunnerAt(text, m[1], m.index + m[0].length, sq, root);
    if (!p) continue;
    if (p.unparseable) add(unresolved(p.rawSpec, p.unparseableReason || 'UNCLOSED_QUOTE_IN_ENTRYPOINT'));
    else {
      const { endPos: _, ...rest } = p;
      add(rest);
    }
  }
  for (const m of text.matchAll(
    /(?:^|[\s\u3400-\u9fff，,。；;：:（(\[【`"'「《、及与和])(npm\s+run\s+|pnpm\s+(?:run\s+)?|yarn\s+(?:run\s+)?)([A-Za-z0-9:_-]+)/gi,
  )) {
    const pm = m[1].trim().replace(/\s+/g, ' ');
    const name = m[2].trim();
    if (!name || /^(?:test|install|add|init|dlx|exec|create)$/i.test(name) || ENTRY_STOP.has(name.toLowerCase()))
      continue;
    const after = m.index + m[0].length;
    const dd = /^[ \t]+--[ \t]+/.exec(text.slice(after));
    const pt = dd
      ? parseEntryTail(text, after + dd[0].length, '')
      : { fixedArgs: [], ioFlagSpec: {}, inlineOutputTargets: [], endPos: after };
    let res = {
      kind: 'npm_script',
      runtime: pm.split(' ')[0].toLowerCase(),
      scriptRelPath: null,
      fixedArgs: pt.fixedArgs,
      ioFlagSpec: pt.ioFlagSpec,
      inlineOutputTargets: pt.inlineOutputTargets,
      existsInProject: false,
      pathOutOfBounds: false,
    };
    const cmdStr = root ? String(safeReadJson(join(root, 'package.json'), null)?.scripts?.[name] || '').trim() : '';
    if (cmdStr) {
      const ih = /^(node(?:\.exe)?|tsx|python3?|py)(?=[ \t])/i.exec(cmdStr);
      const ip = ih ? parseRunnerAt(cmdStr, ih[1], ih[0].length, '', root) : null;
      if (ip && !ip.unparseable)
        res = {
          kind: ip.kind,
          runtime: ip.runtime,
          runtimeArgs: ip.runtimeArgs || [],
          scriptRelPath: ip.scriptRelPath,
          fixedArgs: [...ip.fixedArgs, ...pt.fixedArgs],
          ioFlagSpec: { ...(ip.ioFlagSpec || {}), ...pt.ioFlagSpec },
          inlineOutputTargets: [...new Set([...(ip.inlineOutputTargets || []), ...pt.inlineOutputTargets])],
          existsInProject: ip.existsInProject,
          pathOutOfBounds: ip.pathOutOfBounds,
        };
      else res.existsInProject = true;
    }
    add({
      rawSpec: `${pm} ${name}${dd ? ` ${text.slice(after, pt.endPos).trim()}` : ''}`,
      npmScriptName: name,
      ...res,
    });
  }
  if (/(?:入口|命令行|\bcli\b|脚本|运行|执行|启动|entrypoint|command)/i.test(text)) {
    const tryBare = (rawRel, startIdx, endIdx) => {
      const rel = normRel(rawRel);
      if (!rel || TEST_FILE_RE.test(rel)) return;
      const before = text.slice(Math.max(0, startIdx - 24), startIdx);
      if (/(?:node(?:\.exe)?|tsx|python3?|py)(?:\s+--?[a-zA-Z0-9_-]+(?:=[^\s'"]+)?)*\s+$/i.test(before)) return;
      const inside = root ? resolveSafePathInsideRoot(root, rel) : null;
      const nRel = inside?.ok ? inside.relPath : rel;
      const tr = parseEntryTail(text, endIdx, '');
      if (entries.some((e) => e.scriptRelPath === nRel && (e.fixedArgs || []).join('\0') === tr.fixedArgs.join('\0')))
        return;
      const exists = Boolean(inside?.ok && safeIsFile(inside.absPath));
      const named = /(?:入口|命令行|\bcli\b|脚本|执行|运行|启动|命令|entrypoint)\s*[:：]?\s*$/i.test(before);
      const isExec =
        exists &&
        (/(?:^|\/)(?:bin|cli|scripts)\//i.test(nRel) ||
          (() => {
            try {
              return /^#!|\bprocess\.argv\b/.test(readFileSync(inside.absPath, 'utf8'));
            } catch {
              return false;
            }
          })());
      if (!(exists ? named || isExec : named)) return;
      const isJs = /\.(?:mjs|cjs|js|ts)$/i.test(nRel);
      add({
        rawSpec: (isJs ? ['node', nRel, ...tr.fixedArgs] : [nRel, ...tr.fixedArgs]).join(' '),
        kind: isJs ? 'node_script' : 'external_script',
        runtime: isJs ? 'node' : 'external',
        scriptRelPath: nRel,
        fixedArgs: tr.fixedArgs,
        ioFlagSpec: tr.ioFlagSpec,
        inlineOutputTargets: tr.inlineOutputTargets,
        existsInProject: exists,
        pathOutOfBounds: Boolean(root && !inside?.ok),
      });
    };
    for (const m of text.matchAll(/([`"'「《])([^`"'」》\r\n]+?\.(?:mjs|cjs|js|ts|py|sh|ps1|bat|cmd))([`"'」》])/gi))
      if (!/^(?:node(?:\.exe)?|tsx|python3?|py|npm|pnpm|yarn)\s+/i.test(m[2].trim()))
        tryBare(m[2], m.index, m.index + m[0].length);
    for (const m of text.matchAll(
      /(?:^|[\s，,。；;：:（(\[【、\u3400-\u9fff])((?:\.{0,2}[\\/])?[A-Za-z0-9_.\-/\\]+?\.(?:mjs|cjs|js|ts|py|sh|ps1|bat|cmd))(?=$|[\s，,。；;：:）)\]】`"'、及与和的]|[\u3400-\u9fff])/gi,
    ))
      tryBare(m[1], m.index + m[0].length - m[1].length, m.index + m[0].length);
  }
  if (!entries.length) {
    const um =
      /(?:现有)?(?:命令行入口|CLI\s*入口|入口命令|执行命令|运行命令)\s*[:：]?\s*(?:[`"'「《]([^`"'」》\r\n]{2,140})[`"'」》]|((?:\.{0,2}[\\/][^\s，,。；;]+)|(?:node(?:\.exe)?|tsx|python3?|py|bash|sh|pwsh|powershell|deno|bun|npm|pnpm|yarn)[ \t]+[^\r\n，,。；;]{1,100}|[a-z][a-z0-9_]*-[a-z0-9_-]{1,30}(?:[ \t]+--?[a-zA-Z0-9_-]+(?:=[^\s，,。；;]+)?)*))/i.exec(
        text,
      );
    const raw = (um?.[1] || um?.[2] || '').trim();
    if (raw && !/^[\u3400-\u9fff]+$/.test(raw)) add(unresolved(raw, 'UNRESOLVED_DECLARED_COMMAND'));
  }
  return entries;
}

export function splitClausesRespectingBrackets(text) {
  const src = String(text || '');
  const pairs = {
    '(': ')',
    '（': '）',
    '[': ']',
    '【': '】',
    '《': '》',
    '「': '」',
    '"': '"',
    "'": "'",
    '`': '`',
    '“': '”',
    '‘': '’',
  };
  const stack = [];
  const pieces = [];
  let buf = '';
  const flush = () => {
    const t = buf.trim();
    if (t.length >= 2) pieces.push(t);
    buf = '';
  };
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    const top = stack.length ? stack[stack.length - 1] : null;
    if (top && ch === top) {
      stack.pop();
      buf += ch;
      continue;
    }
    if (top === '"' || top === "'" || top === '`') {
      buf += ch === '\\' && i + 1 < src.length ? ch + src[++i] : ch;
      continue;
    }
    if (pairs[ch]) {
      stack.push(pairs[ch]);
      buf += ch;
      continue;
    }
    if (!stack.length) {
      if (/[，,。；;！!\n]/.test(ch)) {
        flush();
        continue;
      }
      const cm = /^(?:并且|同时|还要|以及|而且|并确保)/.exec(src.slice(i));
      if (cm) {
        flush();
        i += cm[0].length - 1;
        continue;
      }
    }
    buf += ch;
  }
  flush();
  return pieces;
}

const RO_SKIP_RE =
  /^(?:只(?:审核|审查|查|排查|看|找原因|排查原因)|先看看问题出在哪|先(?:别动手|不要改代码)|暂?时?不要写代码|禁止修改代码|任何文件都不要动|继续上次任务)$/i;
const ORIG_DATA_PAT =
  '(?:原(?:笔记|件|文件|来的数据|有数据|数据|输入|数组|列表)|源文件|原始[^\\n，,；;]{0,12}(?:数组|数据|文件|输入|列表))';
const IMMUT_VERB_PAT = '(?:(?:不|别|不要|不得|不能)(?:改动|修改|改变|改|动)|保留|保护|不变)';
const IMMUT_CLAUSE_RE = new RegExp(`${ORIG_DATA_PAT}.*${IMMUT_VERB_PAT}|${IMMUT_VERB_PAT}.*${ORIG_DATA_PAT}`, 'i');

const parseNumericBoundSpec = (raw, opW, valS, unitS, inv = false) => {
  const value = Number(valS);
  if (!Number.isFinite(value)) return null;
  const w = String(opW || '')
    .trim()
    .toLowerCase();
  const isMin = /^(?:最小|最少|不少于|至少|下限|>=|min|minimum|at\s+least)$/.test(w);
  const isGt = /^(?:大于|超过|高于|>|greater\s+than|more\s+than|over|above)$/.test(w);
  const isLt = /^(?:小于|低于|少于|不足|<|less\s+than|under|below)$/.test(w);
  const op = isMin ? 'min' : isGt ? (inv ? 'max' : 'gt') : isLt ? (inv ? 'min' : 'lt') : 'max';
  const inclusive = isMin || (!isGt && !isLt) || inv;
  return {
    raw,
    op,
    inclusive,
    value,
    unit: String(unitS || '').trim() || null,
    outOfBoundsOutcome: 'reject_or_falsy',
    inBoundsOutcome: 'allow_or_truthy',
  };
};

const parseBoundaryConstraint = (seg) => {
  const s = scrubText(seg).trim();
  const nm =
    /^(最大|最小|最多|最少|不超过|不少于|至少|小于|大于|上限|下限|限制(?:在|为)?|<=|>=|<|>|max(?:imum)?|min(?:imum)?)\s*(\d+(?:\.\d+)?)\s*([KMGT]?i?B|ms|s|秒|分钟|小时|个|条|次|行|px|%)?$/i.exec(
      s,
    );
  const bound = nm && parseNumericBoundSpec(s, nm[1], nm[2], nm[3], false);
  if (bound) return { kind: 'numericBound', bound };
  if (/^(?:不要动|别动|不要改|别改|不动|不改|不得改动|不要改动|不影响)/i.test(s))
    return {
      kind: 'noTouchScope',
      scope: {
        raw: s,
        target: /(?:其他|其它)?模块|其余部分|别处/.test(s)
          ? 'other_modules'
          : /风格|格式|排版|注释/.test(s)
            ? 'code_style'
            : 'other',
      },
    };
  return null;
};

export function extractVerifiableRequirements(
  plainRequest,
  route,
  platforms,
  declaredEntrypoints = null,
  declaredOutputTargets = null,
) {
  const clean = scrubText(plainRequest).trim();
  if (!clean) return [];
  const eps = Array.isArray(declaredEntrypoints) ? declaredEntrypoints : extractDeclaredEntrypoints(clean);
  const outs = Array.isArray(declaredOutputTargets) ? declaredOutputTargets : extractDeclaredOutputTargets(clean);
  const rawPieces = splitClausesRespectingBrackets(clean);
  const boundaryPairs = [];
  const filtered = [];
  for (const seg of rawPieces) {
    const t = seg.trim();
    if (RO_SKIP_RE.test(t) || CHITCHAT_CLAUSE_RE.test(t)) continue;
    if (NON_REQ_BOUNDARY_CLAUSE_RE.test(t)) {
      const parsed = parseBoundaryConstraint(t);
      if (parsed) boundaryPairs.push({ attachIdx: Math.max(0, filtered.length - 1), parsed });
      continue;
    }
    filtered.push(seg);
  }
  const isHeader = (s) => {
    if (
      !/^(?:修复|修改|改进|优化|调整|开发|实现|新增|创建|补齐|处理|只审核|审核|检查)/.test(s) ||
      /(?:过滤|空标题|空白|重复|原笔记|原件|原数据|保留|不改动|不得改动)/.test(s)
    )
      return false;
    let r = s.replace(/\\/g, '/');
    for (const e of eps) {
      if (e.rawSpec) r = r.split(e.rawSpec.replace(/\\/g, '/')).join(' ');
      if (e.scriptRelPath) r = r.split(e.scriptRelPath).join(' ');
    }
    for (const o of outs) r = r.split(String(o).replace(/\\/g, '/')).join(' ');
    return !r
      .replace(
        /(?:修[复改]|改进|优化|调整|开发|实现|新增|创建|补齐|处理|只?审核|检查|现有|当前|本地|命令行版?|入口|脚本|运行|执行|(?:写|输|导)[入出]?到?|保存到?|生成(?:文件)?|文件|功能|逻辑|模块|问题|流程|数据|笔记|记录|清单|标题|标签|条目|内容|结果|数组|文本|文档|工具库|清理|安卓|网页[版端]?|电脑端|桌面[版端]|服务端|后端|[三全]端|[的和与及并]|\b(?:node(?:\.exe)?|cli|export|output|fix)\b)/gi,
        '',
      )
      .replace(/[\s，,。；;：:（）()\[\]【】`"'《》「」<>、._\-/\\]+/g, '').length;
  };
  const droppedHeader = filtered.length >= 2 && isHeader(filtered[0]);
  const clauses = droppedHeader ? filtered.slice(1) : filtered;
  const mkReq = (clause, kind, impactedPlatforms, isDef, extra) => ({
    id: `REQ-${reqs.length + 1}`,
    clause,
    kind,
    impactedPlatforms,
    status: isDef ? 'DEFERRED' : 'PENDING',
    ...(isDef && { deferredReason: '分期延后', deferredPhase: 'phase-2' }),
    ...extra,
  });
  const reqs = [];
  if (!clauses.length && route === 'read-only-investigation')
    return [
      mkReq(clean, 'read_only_investigation', [...platforms], false, {
        satisfactionCriteria: '只读定位并输出证据，源码零变化',
        forbiddenBehavior: '严禁修改原项目文件',
        verificationMethod: 'source_hash_zero_diff',
      }),
    ];
  for (const seg of clauses) {
    const cl = scrubText(seg).trim();
    if (RO_SKIP_RE.test(cl)) continue;
    const segRaw = detectImpactedPlatforms(cl, '').filter((p) => p !== 'desktop-or-cli');
    const inC = segRaw.filter((p) => Array.isArray(platforms) && platforms.includes(p));
    const isImmut = IMMUT_CLAUSE_RE.test(cl);
    const isDup = !isImmut && /(?:重复|两份|多份|多次生成|重复导出|重复提交)/i.test(cl);
    const isFilt =
      !isImmut && !isDup && /(?:过滤|空标题|空白|拒绝|拦截|不能|禁止|不得|别|不要|排除|校验|防止)/i.test(cl);
    reqs.push(
      mkReq(
        cl,
        isImmut
          ? 'immutability_preserve_data'
          : isDup
            ? 'idempotency_no_duplicate'
            : isFilt
              ? 'filter_or_constraint'
              : 'functional_goal',
        inC.length ? inC : segRaw.length ? segRaw : [...platforms],
        DEFERRED_PHASE_RE.test(cl),
        {
          satisfactionCriteria: `满足「${cl}」`,
          forbiddenBehavior:
            isImmut || isDup || (isFilt && /(?:不能|禁止|不得|别|不要)/.test(cl)) ? `禁违反「${cl}」` : null,
          verificationMethod: isImmut
            ? 'before_after_content_hash_comparison'
            : isDup
              ? 'artifact_count_and_repeat_trigger_check'
              : isFilt
                ? 'positive_and_negative_io_assertion'
                : 'real_entry_readback_assertion',
        },
      ),
    );
  }
  if (!reqs.length)
    reqs.push(
      mkReq(clean, 'functional_goal', [...platforms], DEFERRED_PHASE_RE.test(clean), {
        satisfactionCriteria: `达成「${clean}」`,
        forbiddenBehavior: null,
        verificationMethod: 'real_entry_readback_assertion',
      }),
    );
  if (boundaryPairs.length && reqs.length) {
    for (const { attachIdx, parsed } of boundaryPairs) {
      const t = reqs[Math.min(reqs.length - 1, Math.max(0, droppedHeader ? attachIdx - 1 : attachIdx))];
      const c = (t.constraints ||= { numericBounds: [], noTouchScopes: [], rawClauses: [] });
      if (parsed.kind === 'numericBound') (c.numericBounds.push(parsed.bound), c.rawClauses.push(parsed.bound.raw));
      else (c.noTouchScopes.push(parsed.scope), c.rawClauses.push(parsed.scope.raw));
    }
  }
  for (const r of reqs) {
    const sem = analyzeRequirementClauseSemantics(r);
    const bounds = dedupeBounds(r.constraints?.numericBounds, sem.numericBounds);
    if (
      sem.isBlank ||
      sem.structuredRule?.expectedOutcome ||
      sem.paramRole ||
      bounds.length ||
      r.constraints?.noTouchScopes?.length
    ) {
      r.expectationSpec = {
        inputCondition: sem.isBlank ? 'empty_or_blank' : bounds.length ? 'numeric_bound' : r.kind,
        paramRole: sem.paramRole?.role || null,
        expectedOutcome: sem.structuredRule?.expectedOutcome || null,
        numericBounds: bounds,
        noTouchScopes: r.constraints?.noTouchScopes || [],
      };
    }
  }
  return reqs;
}

const dedupeBounds = (a = [], b = []) => {
  const [out, seen] = [[], new Set()];
  for (const x of [...(a || []), ...(b || [])]) {
    if (!x) continue;
    const k = `${x.op}:${x.inclusive}:${x.value}:${String(x.unit || '').toLowerCase()}`;
    if (!seen.has(k)) (seen.add(k), out.push(x));
  }
  return out;
};

export const PARAM_ROLE_ALIASES = Object.fromEntries(
  [
    'password:password passwd pwd pass secret passphrase 密码 口令',
    'username:username user uname account acct loginname 用户名 账号 账户',
    'email:email mail 邮箱 邮件',
    'phone:phone mobile tel telephone 手机号 手机 电话',
    'title:title heading subject 标题',
    'name:name fullname nickname 名称 姓名 名字',
    'token:token apikey key 令牌 密钥',
    'path:path filepath file dir 路径 文件',
    'url:url uri link href 链接 网址',
    'content:content body text message msg 内容 正文 文本',
    'tag:tag tags label 标签',
    'id:id uid userid 编号',
  ].map((l) => {
    const [k, v] = l.split(':');
    return [k, v.split(' ')];
  }),
);
const ROLE_CN = Object.values(PARAM_ROLE_ALIASES)
  .flat()
  .filter((w) => /[^\x00-\x7f]/.test(w))
  .join('|');
const ROLE_RE1 = new RegExp(`空(${ROLE_CN})`);
const ROLE_RE2 = new RegExp(`(${ROLE_CN})\\s*(?:为空|不能(?:为空|空)|不得为空|空白|空值|缺失)`);

function resolveParamRoleInfo(rawWord) {
  const w = String(rawWord || '')
    .trim()
    .toLowerCase();
  if (!w || /^(?:值|输入|参数|项|行|串|白|值校验|字段)$/.test(w)) return null;
  for (const [role, aliases] of Object.entries(PARAM_ROLE_ALIASES)) {
    if (aliases.some((a) => a === w || w.includes(a))) return { role, aliases };
  }
  return /^[a-z_][a-z0-9_]{1,24}$/i.test(w) ? { role: w, aliases: [w] } : null;
}

const UNIT_P = '([KMGT]?i?B|ms|s|秒|分钟|小时|个|条|次|行|px|%)?';
const INV_BOUND_RE = new RegExp(
  `(超过|大于|高于|少于|低于|小于)\\s*(\\d+(?:\\.\\d+)?)\\s*${UNIT_P}[^，,。；;\\n]{0,14}(?:必须|应该|应当|应|要|需|一律)?\\s*(?:拒绝|拦截|失败|报错|抛错|不允许|返回\\s*false|return\\s+false)`,
  'gi',
);
const DIR_BOUND_RE = new RegExp(
  `(最大|最小|最多|最少|不超过|不少于|至少|上限|下限|限制(?:在|为)?|<=|>=|\\bmax(?:imum)?\\b|\\bmin(?:imum)?\\b)\\s*(\\d+(?:\\.\\d+)?)\\s*${UNIT_P}`,
  'gi',
);

function extractInlineNumericBounds(clause) {
  return dedupeBounds(
    [
      [INV_BOUND_RE, true],
      [DIR_BOUND_RE, false],
    ].flatMap(([re, inv]) =>
      [...clause.matchAll(re)].map((m) => parseNumericBoundSpec(m[0].trim(), m[1], m[2], m[3], inv)),
    ),
  );
}

export function analyzeRequirementClauseSemantics(req) {
  const clause = String(req?.clause || '').trim();
  const isImmut =
    req?.kind === 'immutability_preserve_data' ||
    (/(?:不改动|不能改动|不得改动|不能修改|不得修改|不改变|不能改变).*(?:原|输入)/.test(clause) &&
      !/(?:输出|返回).*0\s*冲突/.test(clause));
  const isBlank =
    (req?.kind === 'filter_or_constraint' || /空密码|空用户名|空值|空白/.test(clause)) && BLANK_CLAUSE_RE.test(clause);
  const isDedup =
    req?.kind === 'idempotency_no_duplicate' || /(?:去重|唯一|重复|unique|dedup|deduplicate)/i.test(clause);
  const sortOrder = /升序|从小到大|递增|\bsortAsc\b|\bascending\b/i.test(clause)
    ? 'asc'
    : /降序|从大到小|递减|\bsortDesc\b|\bdescending\b/i.test(clause)
      ? 'desc'
      : null;
  const isOrder =
    /^(?:保持原顺序|保持原有顺序|保持顺序|按原顺序|原顺序输出|顺序不变|保留原序|keep\s+order|preserve\s+order)$/i.test(
      clause,
    );
  const cleaned = clause
    .replace(/^\s*(?:\d{1,2}\s*[.、)）]\s*)+/, '')
    .replace(
      /(?:重复出现|连续出现|出现|重复|重试|尝试|修改|改动|改了|点击|按下?|触发|运行|执行|跑)\s*\d+\s*(?:遍|次|回|轮|步|个问题|条|项)/g,
      ' ',
    )
    .replace(/第\s*\d+\s*(?:步|阶段|期|版|轮|次|条|项)/g, ' ');
  const numericAnchors = [
    ...new Set([...cleaned.matchAll(/\d+(?:\.\d+)?/g)].map((m) => Number(m[0])).filter(Number.isFinite)),
  ];
  const pct = /(?:扣除|扣减|减去|减免|税额|手续费|折扣)\s*(\d+(?:\.\d+)?)\s*(?:%|％)/.exec(clause);
  const zheCn = !pct && /(?:打\s*)?([一二三四五六七八九])([一二三四五六七八九五])?\s*折/.exec(clause);
  const zheNum = !pct && !zheCn && /(?:打\s*)?(\d+(?:\.\d+)?)\s*折/.exec(clause);
  const add =
    !pct &&
    !zheCn &&
    !zheNum &&
    !/半价/.test(clause) &&
    /(?:遗漏|漏加|加上|加收|增加)[^\d]{0,8}(\d+(?:\.\d+)?)/.exec(clause);
  const cnVal = (c) => '零一二三四五六七八九'.indexOf(c === '两' ? '二' : c);
  let expectedOutcome =
    pct && +pct[1] > 0 && +pct[1] < 100
      ? { kind: 'multiply_ratio', ratio: 1 - +pct[1] / 100 }
      : zheCn
        ? {
            kind: 'multiply_ratio',
            ratio: zheCn[2] ? (cnVal(zheCn[1]) * 10 + cnVal(zheCn[2])) / 100 : cnVal(zheCn[1]) / 10,
          }
        : zheNum && +zheNum[1] > 0 && +zheNum[1] < 100
          ? { kind: 'multiply_ratio', ratio: +zheNum[1] < 10 ? +zheNum[1] / 10 : +zheNum[1] / 100 }
          : !pct && /半价/.test(clause)
            ? { kind: 'multiply_ratio', ratio: 0.5 }
            : add
              ? { kind: 'add_fixed', delta: +add[1] }
              : null;
  if (!expectedOutcome) {
    const bm =
      /(?:必须|应[该当]?|要|需要?|一律|直接|must|should)?\s*(?:返回|输出|结果[为是]|return(?:s)?|yield(?:s)?)\s*`?(true|false|null|undefined|none)`?(?=$|[\s，,。；;）)])/i.exec(
        clause,
      );
    if (bm) {
      const v = bm[1].toLowerCase();
      expectedOutcome =
        v === 'true' || v === 'false' ? { kind: 'boolean', value: v === 'true' } : { kind: 'nullish', value: v };
    } else if (/(?:抛[出错]|报错|异常|\b(?:throws?|rejects?|raises?)\b)/i.test(clause))
      expectedOutcome = { kind: 'throws' };
    else if (/(?:过滤|剔除|去[除掉]|移除|跳过|忽略|\b(?:filter|remove|strip|drop)\b)/i.test(clause))
      expectedOutcome = { kind: 'filter_out' };
    else if (
      /(?:拒绝|拦截|禁止|不(?:通过|允许)|不得(?:登录|通过|允许|上传|提交)|失败|\b(?:deny|refuse|forbid|fail)\b)/i.test(
        clause,
      )
    )
      expectedOutcome = { kind: 'reject_or_falsy' };
    else if (/(?:允许|放行|通过|成功|\b(?:allow|accept|succeed)\b)/i.test(clause))
      expectedOutcome = { kind: 'allow_or_truthy' };
  }
  const roleM =
    ROLE_RE1.exec(clause) ||
    ROLE_RE2.exec(clause) ||
    /\b(?:empty|blank|missing|null)\s+([a-z_]\w*)\b/i.exec(clause) ||
    /\b([a-z_]\w*)\s+(?:is\s+)?(?:empty|blank|missing|null)\b/i.exec(clause);
  const paramRole = roleM ? resolveParamRoleInfo(roleM[1]) : null;
  const numericBounds = extractInlineNumericBounds(clause);
  return {
    isCleaningOrthogonal: isImmut || isBlank || isDedup || isOrder,
    isImmut,
    isBlank,
    isDedup,
    sortOrder,
    isOrder,
    numericAnchors,
    numericBounds,
    paramRole,
    ruleDimensions: /(?:<=?\s*0|为\s*0|负数|非正|零或负)/.test(clause) ? [{ type: 'zero_or_negative_guard' }] : [],
    structuredRule: { expectedOutcome, paramRole, numericBounds },
  };
}

function buildExamples(route, platforms, reqs) {
  const isRo = route === 'read-only-investigation';
  const pos = [isRo ? `只读分析(${platforms.join('/')})源码零改动` : `在(${platforms.join('/')})实测合法输入`];
  const neg = [isRo ? '禁改原项目文件' : '拦截非法/空值且原数据零损坏'];
  for (const r of reqs) {
    if (r.kind === 'read_only_investigation') continue;
    pos.push(`正例(${r.id})：${r.clause}`);
    if (r.kind !== 'functional_goal') neg.push(`反例(${r.id})：拦截违反「${r.clause}」`);
  }
  return { positive: pos, negative: neg };
}

function resolveSnapRootFromAuditDir(auditDir) {
  if (!auditDir) return '';
  const abs = resolve(auditDir);
  return basename(abs).toLowerCase() === '.audit' ? dirname(abs) : '';
}

function persistContract(auditDir, taskId, contract) {
  mkdirSync(auditDir, { recursive: true });
  const snapRoot = resolveSnapRootFromAuditDir(auditDir);
  const jsonPath = join(auditDir, `contract-${taskId}.json`);
  const mdPath = join(auditDir, `contract-${taskId}.md`);
  writeProtectedAuditFile(snapRoot, jsonPath, contract, { isJson: true });
  const md = [
    `# 一页验收单：${contract.taskId} (rev ${contract.revision || 1})`,
    `- 需求：${contract.plainRequest}`,
    `- 剧本：\`${contract.selectedPlaybook}\` (ro:${contract.readOnly ? 1 : 0})`,
    `- 平台：${contract.impactedPlatforms.join(', ')}`,
    '## 需求',
    ...(contract.requirements || []).map(
      (r) => `- ${r.id} [${r.kind}${r.status === 'DEFERRED' ? `/${r.deferredPhase || 'phase-2'}` : ''}]：${r.clause}`,
    ),
    '## 禁止',
    ...(contract.forbiddenActions || []).map((x) => `- ${x}`),
  ].join('\n');
  writeProtectedAuditFile(snapRoot, mdPath, `${md}\n`, { isJson: false });
  return { jsonPath, mdPath };
}

function supersedeVerifyPasses(dirs, taskId, nextRev, nowIso, prevHashes = []) {
  const hashes = [...prevHashes];
  for (const d of dirs) {
    const vp = join(d, `verify-pass-${taskId}.json`);
    if (!existsSync(vp)) continue;
    const sha = sha256File(vp);
    if (sha && !hashes.includes(sha)) hashes.push(sha);
    try {
      writeSignedVerifyPassFile(
        vp,
        {
          ...JSON.parse(readFileSync(vp, 'utf8')),
          supersededByContractRevision: nextRev,
          supersededAt: nowIso,
          validForCurrentContract: false,
        },
        resolveSnapRootFromAuditDir(d),
      );
    } catch {}
  }
  return hashes;
}

const RO_FORBID_MSG = '只读审计约束：禁改源码';
const buildContractForbid = (reqs, extra, readOnly) => {
  const base = [...new Set([...reqs.map((r) => r.forbiddenBehavior).filter(Boolean), ...extra])];
  if (readOnly && !base.some((x) => /只读审计约束/.test(x))) base.unshift(RO_FORBID_MSG);
  return base;
};
const SAFE_TASK_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
export function assertSafeTaskId(taskId) {
  const s = String(taskId ?? '').trim();
  if (!s || s.includes('..') || !SAFE_TASK_ID_RE.test(s)) {
    throw new Error(`INVALID_TASK_ID:${s.slice(0, 48)}`);
  }
  return s;
}

export function generateOnePageContract({
  projectDir,
  taskId = `task-${Date.now()}`,
  plainRequest,
  platforms,
  positiveCases = [],
  negativeCases = [],
  forbidden,
  amend = false,
  readOnly: forceReadOnly = false,
  eventId = '',
}) {
  if (!projectDir || !String(projectDir).trim()) throw new Error('INTAKE_MISSING_PROJECT_DIR');
  taskId = assertSafeTaskId(taskId);
  const reqText = String(plainRequest || '').trim();
  if (!reqText) throw new Error('INTAKE_MISSING_PLAIN_REQUEST');
  const root = resolve(projectDir);
  const existing = findExistingContract(root, taskId);
  if (existing) {
    if (amend)
      return amendOnePageContract({
        projectDir: root,
        taskId,
        additionalRequest: reqText,
        platforms,
        positiveCases,
        negativeCases,
        forbidden,
        eventId,
      });
    throw new Error(`CONTRACT_ALREADY_EXISTS:${taskId}:rev${existing.contract.revision || 1}`);
  }
  const readOnly = Boolean(forceReadOnly) || detectReadOnlyConstraint(reqText);
  const route = readOnly ? 'read-only-investigation' : selectPlaybookRoute(reqText);
  const resolvedPlats =
    Array.isArray(platforms) && platforms.length ? [...new Set(platforms)] : detectImpactedPlatforms(reqText, root);
  const declaredEps = extractDeclaredEntrypoints(reqText, root);
  const declaredOuts = [
    ...new Set([...extractDeclaredOutputTargets(reqText), ...declaredEps.flatMap((e) => e.inlineOutputTargets || [])]),
  ];
  const reqs = extractVerifiableRequirements(reqText, route, resolvedPlats, declaredEps, declaredOuts);
  const ex = buildExamples(route, resolvedPlats, reqs);
  const defForb = ['不得擅自增设用户操作/开关/等待', '未授权禁发生产', '禁破坏数据', '禁跳测伪证'];
  const baseForb = buildContractForbid(
    reqs,
    Array.isArray(forbidden) && forbidden.length ? forbidden : defForb,
    readOnly,
  );
  const snapBefore = collectProjectSourceHashes(root);
  const auditDir = resolveStudioAuditDir(root, readOnly);
  const nowIso = new Date().toISOString();
  const contract = {
    schema: 4,
    revision: 1,
    taskId,
    createdAt: nowIso,
    updatedAt: nowIso,
    plainRequest: scrubText(reqText),
    requestHistory: [{ revision: 1, at: nowIso, request: scrubText(reqText), eventId: eventId || null }],
    appliedEventIds: eventId ? [String(eventId)] : [],
    selectedPlaybook: route,
    readOnly,
    auditDir,
    declaredEntrypoints: declaredEps,
    declaredOutputTargets: declaredOuts,
    requirements: reqs,
    supersededVerifyPassHashes: [],
    visibleOutcomes: readOnly
      ? [`只读完成审计：${scrubText(reqText)}`, `被审源码 SHA-256 零变化`]
      : [`实现并验证 ${reqs.length} 项需求：${scrubText(reqText)}`],
    forbiddenActions: baseForb,
    impactedPlatforms: resolvedPlats,
    examples: {
      positive: positiveCases.length ? positiveCases : ex.positive,
      negative: negativeCases.length ? negativeCases : ex.negative,
    },
    sourceSnapshotBefore: snapBefore,
  };
  const { jsonPath, mdPath } = persistContract(auditDir, taskId, contract);
  const mutated = diffHashMaps(snapBefore, collectProjectSourceHashes(root));
  if (mutated.drifted.length) throw new Error(`INTAKE_MUTATED_SOURCE:${mutated.drifted.join(',')}`);
  return { contract, jsonPath, mdPath, auditDir, sourceUnchanged: true };
}

export function amendOnePageContract({
  projectDir,
  taskId,
  additionalRequest,
  platforms,
  positiveCases = [],
  negativeCases = [],
  forbidden = [],
  eventId = '',
  writable = false,
}) {
  if (!projectDir || !taskId) throw new Error('AMEND_MISSING_PROJECT_OR_TASK');
  taskId = assertSafeTaskId(taskId);
  const addText = String(additionalRequest || '').trim();
  if (!addText) throw new Error('AMEND_MISSING_ADDITIONAL_REQUEST');
  const root = resolve(projectDir);
  const found = findExistingContract(root, taskId);
  if (!found)
    return generateOnePageContract({
      projectDir: root,
      taskId,
      plainRequest: addText,
      platforms,
      positiveCases,
      negativeCases,
      forbidden,
      eventId,
    });
  const prev = found.contract;
  const cleanAdd = scrubText(addText);
  const applied = Array.isArray(prev.appliedEventIds) ? prev.appliedEventIds : [];
  const history = Array.isArray(prev.requestHistory) ? prev.requestHistory : [];
  if (!writable && ((eventId && applied.includes(String(eventId))) || history.some((h) => h?.request === cleanAdd)))
    return {
      ok: true,
      deduplicated: true,
      contract: prev,
      jsonPath: found.jsonPath,
      mdPath: join(found.auditDir, `contract-${taskId}.md`),
      auditDir: found.auditDir,
    };
  const nextRo = writable ? false : Boolean(prev.readOnly || detectReadOnlyConstraint(addText));
  const unlockedRoute = selectPlaybookRoute(addText);
  const nextRoute = nextRo
    ? 'read-only-investigation'
    : prev.readOnly && writable
      ? unlockedRoute === 'read-only-investigation'
        ? 'feature-delivery'
        : unlockedRoute
      : prev.selectedPlaybook;
  const addPlats = Array.isArray(platforms) && platforms.length ? platforms : detectImpactedPlatforms(addText, root);
  const mergedPlats = [
    ...new Set(
      [...(prev.impactedPlatforms || []), ...addPlats].filter(
        (p, _, a) => p !== 'desktop-or-cli' || a.every((x) => x === 'desktop-or-cli'),
      ),
    ),
  ];
  const mergedEps = [...(prev.declaredEntrypoints || [])];
  for (const ep of extractDeclaredEntrypoints(addText, root))
    if (!mergedEps.some((x) => x.scriptRelPath === ep.scriptRelPath && x.rawSpec === ep.rawSpec))
      mergedEps.push({ ...ep, id: `ENTRY-${mergedEps.length + 1}` });
  const mergedOuts = [
    ...new Set([
      ...(prev.declaredOutputTargets || []),
      ...extractDeclaredOutputTargets(addText),
      ...mergedEps.flatMap((e) => e.inlineOutputTargets || []),
    ]),
  ];
  const prevReqs = Array.isArray(prev.requirements) ? prev.requirements.map((r) => ({ ...r })) : [];
  const nextRev = (Number(prev.revision) || 1) + 1;
  const freshReqs = extractVerifiableRequirements(addText, nextRoute, mergedPlats, mergedEps, mergedOuts);
  const addedReqs = [];
  const boundDir = (b) => (b?.op === 'min' || b?.op === 'gt' ? 'min' : 'max');
  const mergeBoundsReplace = (oldBounds = [], newBounds = []) => {
    const out = [...(oldBounds || [])];
    for (const nb of newBounds || []) {
      const dir = boundDir(nb);
      const idx = out.findIndex((ob) => boundDir(ob) === dir);
      if (idx >= 0) out[idx] = nb;
      else out.push(nb);
    }
    return out;
  };
  for (const r of freshReqs) {
    const existIdx = prevReqs.findIndex((er) => er.clause === r.clause);
    if (existIdx >= 0) {
      const cur = prevReqs[existIdx];
      const newBounds = r.constraints?.numericBounds || r.expectationSpec?.numericBounds || [];
      const newScopes = r.constraints?.noTouchScopes || [];
      if (newBounds.length || newScopes.length) {
        const mergedB = mergeBoundsReplace(cur.constraints?.numericBounds || [], newBounds);
        const mergedS = [...(cur.constraints?.noTouchScopes || []), ...newScopes];
        const mergedRaw = [
          ...(cur.constraints?.rawClauses || []).filter(
            (rc) => !(newBounds.length && (cur.constraints?.numericBounds || []).some((ob) => ob.raw === rc)),
          ),
          ...(r.constraints?.rawClauses || []),
        ];
        prevReqs[existIdx] = {
          ...cur,
          updatedInRevision: nextRev,
          status: 'PENDING',
          constraints: { numericBounds: mergedB, noTouchScopes: mergedS, rawClauses: [...new Set(mergedRaw)] },
          expectationSpec: {
            ...(cur.expectationSpec || r.expectationSpec || {}),
            numericBounds: mergedB,
            noTouchScopes: mergedS,
          },
        };
      }
      continue;
    }
    addedReqs.push({
      ...r,
      id: `REQ-${prevReqs.length + addedReqs.length + 1}`,
      addedInRevision: nextRev,
      status: 'PENDING',
    });
  }
  const addEx = buildExamples(nextRoute, mergedPlats, addedReqs);
  const basePrevForb = writable
    ? (prev.forbiddenActions || []).filter((x) => !/只读审计约束/.test(x))
    : prev.forbiddenActions || [];
  const mergedForb = buildContractForbid(
    addedReqs,
    [...(Array.isArray(forbidden) ? forbidden : []), ...basePrevForb],
    nextRo,
  );
  const nowIso = new Date().toISOString();
  const targetDir = resolveStudioAuditDir(root, nextRo);
  const superseded = supersedeVerifyPasses(
    [found.auditDir, targetDir],
    taskId,
    nextRev,
    nowIso,
    prev.supersededVerifyPassHashes || [],
  );
  const updated = {
    ...prev,
    schema: 4,
    revision: nextRev,
    updatedAt: nowIso,
    plainRequest: `${prev.plainRequest}；【补充约束 rev${nextRev}】${cleanAdd}`,
    requestHistory: [
      ...history,
      {
        revision: nextRev,
        at: nowIso,
        request: cleanAdd,
        eventId: eventId || null,
        ...(writable ? { writableUnlocked: true } : {}),
      },
    ],
    appliedEventIds: eventId ? [...applied, String(eventId)] : applied,
    selectedPlaybook: nextRoute,
    readOnly: nextRo,
    auditDir: targetDir,
    impactedPlatforms: mergedPlats,
    declaredEntrypoints: mergedEps,
    declaredOutputTargets: mergedOuts,
    requirements: [...prevReqs, ...addedReqs],
    forbiddenActions: mergedForb,
    examples: {
      positive: [...new Set([...(prev.examples?.positive || []), ...positiveCases, ...addEx.positive])],
      negative: [...new Set([...(prev.examples?.negative || []), ...negativeCases, ...addEx.negative])],
    },
    supersededVerifyPassHashes: superseded,
  };
  const { jsonPath, mdPath } = persistContract(targetDir, taskId, updated);
  if (resolve(found.auditDir) !== resolve(targetDir)) {
    for (const oldFile of [
      join(found.auditDir, `contract-${taskId}.json`),
      join(found.auditDir, `contract-${taskId}.md`),
    ]) {
      try {
        if (existsSync(oldFile)) unlinkSync(oldFile);
      } catch {}
    }
  }
  recordTaskInteractionEvent({
    projectDir: root,
    taskId,
    auditDir: targetDir,
    kind: 'boss_amendment',
    detail: cleanAdd,
    eventId,
  });
  return {
    ok: true,
    deduplicated: false,
    contract: updated,
    addedRequirements: addedReqs,
    invalidatedPreviousVerifyPass: superseded.length > (prev.supersededVerifyPassHashes || []).length,
    jsonPath,
    mdPath,
    auditDir: targetDir,
  };
}

export function deferContractRequirements({ projectDir, taskId, reqIds, reason, phase = 'phase-2' }) {
  if (!projectDir || !taskId) throw new Error('DEFER_MISSING_PROJECT_OR_TASK');
  taskId = assertSafeTaskId(taskId);
  const ids = (Array.isArray(reqIds) ? reqIds : String(reqIds || '').split(','))
    .map((s) => String(s || '').trim())
    .filter(Boolean);
  if (!ids.length) throw new Error('DEFER_MISSING_REQ_IDS');
  const cleanReason = scrubText(String(reason || '').trim());
  if (!cleanReason) throw new Error('DEFER_MISSING_REASON');
  const cleanPhase = scrubText(String(phase || 'phase-2').trim()) || 'phase-2';
  const found = findExistingContract(resolve(projectDir), taskId);
  if (!found) throw new Error(`DEFER_CONTRACT_NOT_FOUND:${taskId}`);
  const prev = found.contract;
  const reqs = Array.isArray(prev.requirements) ? prev.requirements.map((r) => ({ ...r })) : [];
  const missing = ids.filter((id) => !reqs.some((r) => r.id === id));
  if (missing.length) throw new Error(`DEFER_UNKNOWN_REQ_IDS:${missing.join(',')}`);
  const nowIso = new Date().toISOString();
  const idSet = new Set(ids);
  for (const r of reqs)
    if (idSet.has(r.id))
      Object.assign(r, {
        status: 'DEFERRED',
        deferredReason: cleanReason,
        deferredPhase: cleanPhase,
        deferredAt: nowIso,
      });
  const nextRev = (Number(prev.revision) || 1) + 1;
  const superseded = supersedeVerifyPasses(
    [found.auditDir],
    taskId,
    nextRev,
    nowIso,
    prev.supersededVerifyPassHashes || [],
  );
  const updated = {
    ...prev,
    revision: nextRev,
    updatedAt: nowIso,
    requirements: reqs,
    supersededVerifyPassHashes: superseded,
    requestHistory: [
      ...(prev.requestHistory || []),
      { revision: nextRev, at: nowIso, action: 'defer', reqIds: ids, reason: cleanReason, phase: cleanPhase },
    ],
  };
  const { jsonPath, mdPath } = persistContract(found.auditDir, taskId, updated);
  return {
    ok: true,
    taskId,
    revision: nextRev,
    deferredReqIds: ids,
    phase: cleanPhase,
    reason: cleanReason,
    contract: updated,
    jsonPath,
    mdPath,
    auditDir: found.auditDir,
    supersededVerifyPassHashes: superseded,
  };
}

export function recordTaskInteractionEvent({
  projectDir,
  taskId,
  auditDir = '',
  kind = 'tech_question',
  detail = '',
  eventId = '',
}) {
  if (!projectDir || !taskId) throw new Error('INTERACTION_EVENT_ARGS_REQUIRED');
  const root = resolve(projectDir);
  const ex = findExistingContract(root, taskId);
  const dir = auditDir || ex?.auditDir || resolveStudioAuditDir(root, Boolean(ex?.contract?.readOnly));
  mkdirSync(dir, { recursive: true });
  const ledgerPath = join(dir, `interaction-ledger-${taskId}.jsonl`);
  if (eventId && existsSync(ledgerPath))
    for (const l of readFileSync(ledgerPath, 'utf8').split(/\r?\n/).filter(Boolean)) {
      try {
        if (JSON.parse(l)?.eventId === eventId) return { ok: true, deduplicated: true, ledgerPath };
      } catch {}
    }
  const entry = {
    taskId,
    kind: String(kind || 'tech_question'),
    detail: scrubText(String(detail || '')),
    eventId: eventId || null,
    at: new Date().toISOString(),
  };
  appendFileSync(ledgerPath, `${JSON.stringify(entry)}\n`, 'utf8');
  return { ok: true, deduplicated: false, ledgerPath, entry };
}

export function readTaskInteractionMetrics(auditDir, taskId, overrides = {}) {
  const m = {
    humanRelayCount: 0,
    midTaskTechQuestions: 0,
    bossAmendmentCount: 0,
    permissionPromptCount: 0,
    totalEvents: 0,
  };
  const map = {
    human_relay: 'humanRelayCount',
    tech_question: 'midTaskTechQuestions',
    boss_amendment: 'bossAmendmentCount',
    permission_prompt: 'permissionPromptCount',
  };
  const lp = auditDir ? join(auditDir, `interaction-ledger-${taskId}.jsonl`) : '';
  if (lp && existsSync(lp))
    for (const l of readFileSync(lp, 'utf8').split(/\r?\n/).filter(Boolean)) {
      try {
        const ev = JSON.parse(l);
        m.totalEvents++;
        if (map[ev?.kind]) m[map[ev.kind]]++;
      } catch {}
    }
  if (typeof overrides.humanRelayCount === 'number' && overrides.humanRelayCount > 0)
    m.humanRelayCount = Math.max(m.humanRelayCount, Math.floor(overrides.humanRelayCount));
  if (typeof overrides.midTaskTechQuestions === 'number' && overrides.midTaskTechQuestions > 0)
    m.midTaskTechQuestions = Math.max(m.midTaskTechQuestions, Math.floor(overrides.midTaskTechQuestions));
  return { ...m, ledgerPath: lp || null };
}

function encodeResourceKey(resource) {
  const raw = String(resource || '').trim();
  if (!raw) throw new Error('INVALID_RESOURCE');
  if (/^[a-zA-Z0-9._-]{1,64}$/.test(raw) && !raw.includes('..')) return raw;
  const ascii =
    raw
      .replace(/[^a-zA-Z0-9._-]/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 24) || 'res';
  return `${ascii}_${sha256Text(raw).slice(0, 16)}`;
}

function readLease(coordDir, resource) {
  const rawRes = String(resource || '').trim();
  const safeRes = encodeResourceKey(rawRes);
  const locksRoot = join(resolve(coordDir), 'locks');
  const lockDir = join(locksRoot, `${safeRes}.lock`);
  const leasePath = join(lockDir, 'lease.json');
  const genPath = join(resolve(coordDir), 'generations.json');
  const cur = safeReadJson(leasePath, null);
  const gens = safeReadJson(genPath, {}) || {};
  return { rawRes, safeRes, locksRoot, lockDir, leasePath, genPath, cur, gens };
}

export function acquireStudioLease({ coordDir, resource, owner, ttlMs = 120_000, now = Date.now() }) {
  if (!coordDir || !resource || !owner) throw new Error('LEASE_ARGS_REQUIRED');
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) throw new Error(`INVALID_LEASE_TTL:${ttlMs}`);
  if (!Number.isFinite(now)) throw new Error(`INVALID_LEASE_NOW:${now}`);
  const { safeRes, locksRoot, lockDir, leasePath, genPath } = readLease(coordDir, resource);
  mkdirSync(locksRoot, { recursive: true });
  const tryMk = () => {
    try {
      mkdirSync(lockDir);
      return true;
    } catch (e) {
      if (e?.code === 'EEXIST') return false;
      throw e;
    }
  };
  let takeoverReason = 'fresh_acquire';
  if (!tryMk()) {
    const cur = safeReadJson(leasePath, null);
    const isRel = cur?.status === 'handover_released';
    const isExp = cur && Number.isFinite(cur.expiresAt) && now > cur.expiresAt;
    let isOrphanEmptyLock = false;
    if (!cur && !existsSync(leasePath)) {
      try {
        const st = lstatSync(lockDir);
        if (st.isDirectory() && now - st.mtimeMs > 30_000) isOrphanEmptyLock = true;
      } catch {}
    }
    if (!isOrphanEmptyLock && (!cur || (!isRel && !isExp)))
      return { acquired: false, reason: 'RESOURCE_BUSY', holder: cur };
    if (isRel && cur.releasedForOwner && cur.releasedForOwner !== owner)
      return { acquired: false, reason: 'HANDOVER_TARGET_MISMATCH', holder: cur };
    takeoverReason = isOrphanEmptyLock
      ? 'crash_empty_lock_recovery'
      : isRel
        ? 'graceful_handover'
        : 'expired_crash_recovery';
    const tomb = `${lockDir}.reclaim.${process.pid}.${randomUUID()}`;
    try {
      renameSync(lockDir, tomb);
      rmSync(tomb, { recursive: true, force: true });
    } catch {
      return { acquired: false, reason: 'CONTENTION_LOST' };
    }
    if (!tryMk()) return { acquired: false, reason: 'CONTENTION_LOST' };
  }
  const gens = safeReadJson(genPath, {}) || {};
  const generation = (Number(gens[safeRes]) || 0) + 1;
  gens[safeRes] = generation;
  atomicWriteJson(genPath, gens);
  const lease = {
    resource: String(resource).trim(),
    resourceKey: safeRes,
    owner,
    status: 'active',
    token: randomUUID(),
    generation,
    pid: process.pid,
    acquiredAt: now,
    expiresAt: now + ttlMs,
    takeoverReason,
  };
  atomicWriteJson(leasePath, lease);
  return { acquired: true, lease, takeoverReason };
}

export function releaseStudioLease({
  coordDir,
  resource,
  token,
  generation,
  reason = 'handover',
  nextOwner = null,
  now = Date.now(),
}) {
  assertStudioFencing({ coordDir, resource, token, generation, now });
  const { leasePath, cur } = readLease(coordDir, resource);
  const released = {
    ...cur,
    status: 'handover_released',
    releasedAt: now,
    releaseReason: scrubText(reason),
    releasedForOwner: nextOwner ? String(nextOwner) : null,
  };
  atomicWriteJson(leasePath, released);
  return { released: true, lease: released };
}

export function assertStudioFencing({ coordDir, resource, token, generation, now = Date.now() }) {
  if (!coordDir || !resource || !token || !Number.isInteger(generation) || generation < 1)
    throw new Error('FENCING_CREDENTIALS_REQUIRED');
  const { safeRes, leasePath, gens } = readLease(coordDir, resource);
  if (Number(gens[safeRes]) !== generation)
    throw new Error(`FENCING_TOKEN_SUPERSEDED: gen=${generation} != latest=${gens[safeRes]}`);
  if (!existsSync(leasePath)) throw new Error('LEASE_MISSING');
  const cur = JSON.parse(readFileSync(leasePath, 'utf8'));
  if (cur.status !== 'active') throw new Error(`LEASE_RELEASED_OR_INACTIVE:${cur.status}`);
  if (cur.token !== token || now > cur.expiresAt) throw new Error('LEASE_INVALID_OR_EXPIRED');
  return true;
}

function checkSafeAccess(rawPath, root, policy, { allowAudit = false, allowExternal = false } = {}) {
  if (!rawPath || typeof rawPath !== 'string' || !rawPath.trim() || rawPath.includes('\0'))
    return { allowed: false, reason: 'INVALID_PATH' };
  const rootAbs = resolve(root);
  const abs = isAbsolute(rawPath) ? resolve(rawPath) : resolve(rootAbs, rawPath);
  const isPriv = (p) =>
    PRIVATE_ABS_RES.some((r) => r.test(p)) || p.split('/').some((s) => BUILT_IN_PRIVATE_DIR_NAMES.has(s));
  if (isPriv(normalizePathForScan(abs))) return { allowed: false, reason: 'BUILT_IN_PRIVATE_PATH' };
  const inside = resolveSafePathInsideRoot(rootAbs, rawPath);
  if (inside.ok) {
    if (!allowAudit && inside.relPath.toLowerCase().split('/')[0] === '.audit')
      return { allowed: false, reason: 'AUDIT_DIR_NOT_ALLOWED' };
    if (isSensitivePath(inside.relPath, policy.accepted))
      return { allowed: false, reason: 'TRUSTED_PROJECT_SENSITIVE_EXCLUSION' };
    const exists = existsSync(inside.absPath);
    return {
      allowed: true,
      abs: inside.absPath,
      rel: inside.relPath,
      exists,
      lst: exists ? lstatSync(inside.absPath) : null,
    };
  }
  if (!allowExternal || inside.reason !== 'OUTSIDE_PROJECT_ROOT')
    return { allowed: false, reason: inside.reason || 'PATH_BLOCKED', blockedSegment: inside.relPath || null };
  const rm = /^(?:[A-Za-z]:\\|\/)/.exec(abs);
  const parts = abs
    .slice(rm ? rm[0].length : 0)
    .split(/[\\/]+/)
    .filter(Boolean);
  let cur = rm ? rm[0] : '';
  let exists = false;
  let lst = null;
  for (let i = 0; i < parts.length; i++) {
    cur = join(cur, parts[i]);
    if (!existsSync(cur)) {
      exists = false;
      lst = null;
      break;
    }
    const st = lstatSync(cur);
    if (st.isSymbolicLink()) return { allowed: false, reason: 'SYMLINK_OR_JUNCTION_IN_PATH', blockedSegment: cur };
    if (isPriv(normalizePathForScan(realpathSafe(cur))))
      return { allowed: false, reason: 'REALPATH_TARGETS_EXCLUDED_PRIVATE_PATH' };
    if (i === parts.length - 1) {
      exists = true;
      lst = st;
    }
  }
  return { allowed: true, abs, rel: null, exists, lst };
}

const isCpDone = (cp) =>
  Boolean(
    cp &&
    typeof cp === 'object' &&
    CP_DONE_RE.test(String(cp.phase || '').trim()) &&
    !cp.unverified?.length &&
    !(cp.pendingEffects || []).some((e) => e && (e.state === 'UNKNOWN' || e.state === 'IN_FLIGHT')) &&
    (!String(cp.nextStep || '').trim() || CP_EMPTY_NEXT_RE.test(String(cp.nextStep || '').trim())),
  );

function loadCheckpointFile(root, policy, resource = '') {
  const readOne = (relPath) => {
    const latestPath = join(root, ...relPath.split('/'));
    const chk = checkSafeAccess(relPath, root, policy, { allowAudit: true });
    if (!chk.allowed) return { ok: false, kind: 'blocked', latestPath, chk };
    if (!chk.exists || !chk.lst?.isFile()) return { ok: false, kind: 'missing', latestPath, chk };
    let cp;
    try {
      cp = JSON.parse(readFileSync(chk.abs, 'utf8'));
    } catch (e) {
      return {
        ok: false,
        kind: 'corrupt',
        latestPath,
        reason: `JSON_PARSE_FAILED:${e instanceof Error ? e.message : String(e)}`,
      };
    }
    if (
      !cp ||
      typeof cp !== 'object' ||
      Array.isArray(cp) ||
      typeof cp.taskId !== 'string' ||
      !cp.taskId.trim() ||
      typeof cp.phase !== 'string' ||
      !cp.phase.trim()
    )
      return { ok: false, kind: 'corrupt', latestPath, reason: 'MISSING_REQUIRED_TASK_OR_PHASE_FIELDS' };
    return { ok: true, latestPath, cp, matchedRel: relPath };
  };
  const globalRes = readOne('.audit/checkpoints/latest.json');
  if (!globalRes.ok && globalRes.kind !== 'missing') return globalRes;
  if (typeof resource === 'string' && resource.trim()) {
    const reqKey = encodeResourceKey(resource);
    const resMatch =
      globalRes.ok &&
      (globalRes.cp.resourceKey === reqKey ||
        (!globalRes.cp.resourceKey &&
          (!globalRes.cp.resource || String(globalRes.cp.resource).trim() === resource.trim())));
    if (resMatch) return globalRes;
    const perRes = readOne(`.audit/checkpoints/latest-${reqKey}.json`);
    if (perRes.ok || perRes.kind !== 'missing') return perRes;
  }
  return globalRes;
}

export function inspectStudioCheckpoint(projectDir) {
  const root = resolve(projectDir);
  const policy = loadTrustedProjectExclusions(root);
  const loaded = loadCheckpointFile(root, policy);
  if (!loaded.ok) {
    if (loaded.kind === 'blocked')
      return {
        state: 'corrupt',
        code: 'CHECKPOINT_PATH_BLOCKED',
        blockedByPathPolicy: true,
        latestPath: loaded.latestPath,
        reason: loaded.chk.reason,
        blockedSegment: loaded.chk.blockedSegment || null,
      };
    if (loaded.kind === 'corrupt')
      return { state: 'corrupt', code: 'CHECKPOINT_CORRUPT', latestPath: loaded.latestPath, reason: loaded.reason };
    const ac = checkSafeAccess('.audit', root, policy, { allowAudit: true });
    let legacyFiles = [];
    if (ac.allowed && ac.exists && ac.lst?.isDirectory()) {
      try {
        legacyFiles = readdirSync(ac.abs)
          .filter((f) => f.startsWith('checkpoint-') && f.endsWith('.json'))
          .sort();
      } catch {}
    }
    return { state: legacyFiles.length ? 'legacy_mismatch' : 'none', latestPath: loaded.latestPath, legacyFiles };
  }
  const { cp, latestPath } = loaded;
  return {
    state: isCpDone(cp) ? 'completed' : 'in_progress',
    latestPath,
    taskId: scrubText(cp.taskId),
    phase: scrubText(cp.phase),
    generation: Number.isInteger(cp.generation) ? cp.generation : null,
    unverifiedCount: Array.isArray(cp.unverified) ? cp.unverified.length : 0,
    pendingEffectsCount: (cp.pendingEffects || []).filter(
      (e) => e && (e.state === 'UNKNOWN' || e.state === 'IN_FLIGHT'),
    ).length,
    nextStep: scrubText(cp.nextStep || ''),
    inheritedPermissions: { ...BASE_PERMS },
  };
}

export function saveStudioCheckpoint({
  projectDir,
  coordDir,
  resource,
  lease,
  taskId,
  phase,
  verified = [],
  unverified = [],
  pendingEffects = [],
  nextStep,
  now = Date.now(),
}) {
  if (!lease || typeof lease !== 'object') throw new Error('CHECKPOINT_LEASE_REQUIRED');
  assertStudioFencing({ coordDir, resource, token: lease.token, generation: lease.generation, now });
  const root = resolve(projectDir);
  const policy = loadTrustedProjectExclusions(root);
  const lc = checkSafeAccess('.audit/checkpoints/latest.json', root, policy, { allowAudit: true });
  const hc = checkSafeAccess('.audit/checkpoints/history.jsonl', root, policy, { allowAudit: true });
  const resKey = encodeResourceKey(resource);
  const rc = checkSafeAccess(`.audit/checkpoints/latest-${resKey}.json`, root, policy, { allowAudit: true });
  if (!lc.allowed || !hc.allowed || !rc.allowed)
    throw new Error(`CHECKPOINT_PATH_BLOCKED:${(!lc.allowed ? lc : !hc.allowed ? hc : rc).reason}`);
  mkdirSync(join(root, '.audit', 'checkpoints'), { recursive: true });
  const cleanEff = (Array.isArray(pendingEffects) ? pendingEffects : []).map((eff) =>
    !eff || typeof eff !== 'object' || Array.isArray(eff)
      ? sanitizeForExternalReport(eff)
      : Object.fromEntries(
          Object.entries(eff).map(([k, v]) => [
            k,
            /^(?:token|leaseToken|secret|apiKey|passphrase|password|privateKey)$/i.test(k)
              ? v
                ? '***REDACTED***'
                : v
              : (k === 'targetPath' || k === 'receiptPath') && typeof v === 'string'
                ? v
                : sanitizeForExternalReport(v),
          ]),
        ),
  );
  const record = {
    schema: 3,
    taskId: scrubText(taskId),
    resource: String(resource).trim(),
    resourceKey: resKey,
    phase: scrubText(phase),
    generation: lease.generation,
    owner: scrubText(lease.owner),
    timestamp: new Date(now).toISOString(),
    fileHashes: collectProjectSourceHashes(root),
    verified: verified.map((v) => scrubText(typeof v === 'string' ? v : v.id)),
    verifiedMeta: verified.map((v) =>
      typeof v === 'string'
        ? { id: scrubText(v), files: [], immutable: false }
        : {
            id: scrubText(v.id),
            files: (v.files || []).map((f) => String(f).replace(/\\/g, '/')),
            immutable: Boolean(v.immutable),
          },
    ),
    unverified: unverified.map(scrubText),
    pendingEffects: cleanEff,
    nextStep: scrubText(nextStep ?? ''),
    inheritedPermissions: { ...BASE_PERMS },
  };
  atomicWriteJson(rc.abs, record);
  atomicWriteJson(lc.abs, record);
  appendFileSync(hc.abs, `${JSON.stringify(record)}\n`, 'utf8');
  try {
    patchTrustedProtectedSnapshot(root, [rc.abs, lc.abs, hc.abs]);
  } catch {}
  return { latestPath: lc.abs, resourceCheckpointPath: rc.abs, record };
}

export function resumeStudioCheckpoint({
  projectDir,
  coordDir,
  resource,
  newOwner,
  capabilities = { canWrite: false, canExec: false },
  additionalRequest = '',
  eventId = '',
  now = Date.now(),
}) {
  if (!projectDir || !coordDir || !resource || !newOwner) throw new Error('RESUME_ARGS_REQUIRED');
  const root = resolve(projectDir);
  const policy = loadTrustedProjectExclusions(root);
  const reqResKey = encodeResourceKey(resource);
  const loaded = loadCheckpointFile(root, policy, resource);
  if (!loaded.ok)
    throw new Error(
      loaded.kind === 'blocked'
        ? `CHECKPOINT_PATH_BLOCKED:${loaded.chk.reason}`
        : loaded.kind === 'missing'
          ? 'CHECKPOINT_MISSING'
          : `CHECKPOINT_CORRUPT:${loaded.reason}`,
    );
  const { cp } = loaded;
  if (
    (cp.resourceKey && cp.resourceKey !== reqResKey) ||
    (!cp.resourceKey && cp.resource && String(cp.resource).trim() !== String(resource).trim())
  )
    return {
      ok: false,
      mode: 'checkpoint_resource_mismatch',
      code: 'CHECKPOINT_RESOURCE_MISMATCH',
      requestedResource: String(resource).trim(),
      checkpointResource: cp.resource || cp.resourceKey,
      taskId: scrubText(cp.taskId),
      inheritedPermissions: { ...BASE_PERMS },
    };
  const diff = diffHashMaps(cp.fileHashes, collectProjectSourceHashes(root));
  const driftedSet = new Set(diff.drifted);
  const metas = cp.verifiedMeta?.length
    ? cp.verifiedMeta
    : (cp.verified || []).map((id) => ({ id, files: [], immutable: false }));
  const skipVerified = [];
  const mustReverify = [];
  for (const e of metas) {
    const id = String(e.id || '');
    const ef = (e.files || []).map((f) => String(f).replace(/\\/g, '/')).filter(Boolean);
    (!diff.drifted.length ||
    ((e.immutable === true || ef.length > 0) &&
      !driftedSet.has(id.replace(/\\/g, '/')) &&
      !ef.some((f) => driftedSet.has(f)))
      ? skipVerified
      : mustReverify
    ).push(id);
  }
  const reconciledEffects = [];
  const unknownEffects = [];
  const pushRec = (eff, basis, sha) =>
    reconciledEffects.push({
      ...eff,
      reconciledState: 'ALREADY_COMPLETED_DO_NOT_REPEAT',
      verificationBasis: basis,
      observedSha256: sha,
    });
  const pushBlk = (eff, reason) =>
    unknownEffects.push({
      ...eff,
      observedOnDisk: false,
      blockedByPathPolicy: true,
      doNotRepeat: true,
      reconcileReason: reason,
    });
  const pushObs = (eff, sha, reason) =>
    unknownEffects.push({ ...eff, observedOnDisk: true, observedSha256: sha, reconcileReason: reason });
  for (const eff of Array.isArray(cp.pendingEffects) ? cp.pendingEffects : []) {
    if (!eff || (eff.state !== 'UNKNOWN' && eff.state !== 'IN_FLIGHT')) continue;
    if (!eff.targetPath || typeof eff.targetPath !== 'string' || !eff.targetPath.trim()) {
      unknownEffects.push(eff);
      continue;
    }
    const tc = checkSafeAccess(eff.targetPath, root, policy, { allowAudit: false, allowExternal: true });
    if (!tc.allowed) {
      pushBlk(eff, `EFFECT_TARGET_PATH_BLOCKED:${tc.reason}`);
      continue;
    }
    const rc =
      typeof eff.receiptPath === 'string' && eff.receiptPath.trim()
        ? checkSafeAccess(eff.receiptPath, root, policy, { allowAudit: true, allowExternal: true })
        : null;
    if (tc.exists && tc.lst?.isFile()) {
      const sha = sha256File(tc.abs);
      const hasExpSha = typeof eff.expectedSha256 === 'string' && /^[0-9a-f]{64}$/i.test(eff.expectedSha256.trim());
      if (hasExpSha && eff.expectedSha256.trim().toLowerCase() !== sha) {
        pushObs(eff, sha, 'EXPECTED_SHA256_MISMATCH');
        continue;
      }
      if (rc) {
        if (!rc.allowed) {
          pushBlk(eff, `EFFECT_RECEIPT_PATH_BLOCKED:${rc.reason}`);
          continue;
        }
        if (rc.exists && rc.lst?.isFile()) {
          const rec = safeReadJson(rc.abs, null);
          if (
            rec?.ok === true &&
            cp.taskId &&
            rec?.taskId === cp.taskId &&
            (!rec?.targetSha256 || String(rec.targetSha256).toLowerCase() === sha)
          ) {
            pushRec(eff, hasExpSha ? 'expected_sha256_and_receipt_matched' : 'task_bound_receipt_matched', sha);
            continue;
          }
        }
      }
      if (hasExpSha) {
        pushRec(eff, 'expected_sha256_matched', sha);
        continue;
      }
      if (
        typeof eff.expectedContent === 'string' &&
        eff.expectedContent &&
        cp.taskId &&
        eff.expectedTaskMarker === cp.taskId
      ) {
        try {
          const txt = readFileSync(tc.abs, 'utf8');
          if (txt.includes(eff.expectedContent) && txt.includes(cp.taskId)) {
            pushRec(eff, 'task_bound_content_matched', sha);
            continue;
          }
        } catch {}
      }
      pushObs(eff, sha, 'UNVERIFIED_EXISTING_FILE_REQUIRES_TASK_CONTENT_OR_RECEIPT_CHECK');
      continue;
    }
    if (rc && !rc.allowed) {
      pushBlk(eff, `EFFECT_RECEIPT_PATH_BLOCKED:${rc.reason}`);
      continue;
    }
    unknownEffects.push(eff);
  }
  const strippedAdd = String(additionalRequest || '')
    .replace(/^(?:继续上次任务|继续上个任务|接着上次继续|接着做|继续执行)[，,。；;！!\s]*/i, '')
    .trim();
  const base = {
    taskId: scrubText(cp.taskId),
    phase: scrubText(cp.phase),
    driftedFiles: diff.drifted,
    skipVerified,
    reconciledEffects,
    inheritedPermissions: { ...BASE_PERMS },
  };
  if (isCpDone(cp) && !strippedAdd && !mustReverify.length && !unknownEffects.length)
    return {
      ok: true,
      mode: 'already_completed',
      alreadyCompleted: true,
      ...base,
      generation: cp.generation,
      mustReverify: [],
      unknownEffects: [],
      requiresEffectReconciliation: false,
      nextStep: null,
    };
  if (!capabilities.canWrite || !capabilities.canExec)
    return {
      ok: true,
      mode: 'advisory_only',
      verificationStatus: 'UNEXECUTED',
      canClaimPass: false,
      ...base,
      mustReverify,
      unknownEffects,
      requiresEffectReconciliation: unknownEffects.length > 0,
      nextStep: unknownEffects.length ? 'RECONCILE_UNKNOWN_EFFECTS_FIRST' : scrubText(cp.nextStep || ''),
    };
  const claimed = acquireStudioLease({ coordDir, resource, owner: newOwner, now });
  if (!claimed.acquired)
    return {
      ok: false,
      mode: 'takeover_rejected',
      code: claimed.reason === 'RESOURCE_BUSY' ? 'LIVE_LEASE_PROTECTED' : claimed.reason,
      holder: claimed.holder ? sanitizeForExternalReport(claimed.holder) : null,
      driftedFiles: diff.drifted,
      inheritedPermissions: { ...BASE_PERMS },
    };
  const amendment =
    strippedAdd && cp.taskId
      ? amendOnePageContract({ projectDir: root, taskId: cp.taskId, additionalRequest: strippedAdd, eventId })
      : null;
  return {
    ok: true,
    mode: 'active_takeover',
    takeoverReason: claimed.takeoverReason,
    newLease: claimed.lease,
    supersededGeneration: cp.generation,
    ...base,
    mustReverify,
    addedFiles: diff.added,
    removedFiles: diff.removed,
    modifiedFiles: diff.modified,
    unknownEffects,
    requiresEffectReconciliation: unknownEffects.length > 0,
    contractAmendment: amendment
      ? {
          revision: amendment.contract.revision,
          deduplicated: amendment.deduplicated,
          addedRequirements: amendment.addedRequirements || [],
        }
      : null,
    nextStep: unknownEffects.length
      ? 'RECONCILE_UNKNOWN_EFFECTS_FIRST'
      : amendment && !amendment.deduplicated
        ? `VERIFY_AMENDED_REQUIREMENTS_REV_${amendment.contract.revision}`
        : mustReverify.length
          ? `REVERIFY_DRIFTED:${mustReverify.join(',')}`
          : scrubText(cp.nextStep || ''),
  };
}

const normList = (a) => (Array.isArray(a) ? a : []).map((x) => normRelPosix(x)).filter(Boolean);
const trimList = (a) => (Array.isArray(a) ? a : []).map((x) => String(x || '').trim()).filter(Boolean);
const normAppPlat = (r) => {
  const n = normalizeEvidencePlatformToken(r);
  return n === 'ios' ? 'android' : n;
};
const NOOP_CMD_RE = /^(?:(?:cmd|powershell|pwsh|bash|sh)(?:\.exe)?\s+.*?)?(?:echo|printf|true|:)\b|^\s*exit\s+0\s*$/i;
const NATIVE_STOP = new Set(
  'the and for with from that this must should return returns input output true false null none void test tests case cases check verify pass fail error assert expect equal equals value result item items data file path json yaml toml http https utf8 cli bug api ui ux log key app web pdf html css sql mode sync list set get ok err fix add new old node mjs cjs js ts py rs dart'.split(
    ' ',
  ),
);
const inferCmdPlat = (c) => {
  const h = classifySuiteTargetPlatforms(c);
  return h.length === 1 ? h[0] : 'all';
};
const stripTestNoise = (src) =>
  stripJsCommentsPreserveLines(String(src || ''), false).replace(
    /(\b(?:test|it|describe)(?:\.(?:only|skip|todo|concurrent))?\s*\(\s*)(['"`])(?:\\.|(?!\2)[\s\S])*?\2(\s*,)/g,
    '$1"__T__"$3',
  );

function resolveRobotReq(root, override = undefined) {
  const profile = loadProjectProfile(root);
  const robotReadiness = inspectProjectFullAcceptRobot(root, profile);
  const appPlatforms = detectProjectRealPlatforms(root, profile);
  const cmds = profile?.commands;
  const hasRel = Boolean(
    isPlainObject(cmds) && sp('release candidateBuild buildRelease package dist').some((k) => hasCmd(cmds[k])),
  );
  return {
    profile,
    robotReadiness,
    appPlatforms,
    required:
      override === true ||
      (override !== false && Boolean(profile) && (robotReadiness.configured || appPlatforms.length > 0 || hasRel)),
  };
}

export function auditOrBootstrapVerifySkill({
  projectDir,
  appName = '',
  entryRelPath = '',
  expectedSubcommand = '',
  bootstrapIfMissing = false,
  updateOnDrift = false,
  scanFakeGreenScripts = true,
  scriptPaths = [],
  requireRobot = false,
}) {
  if (!projectDir) throw new Error('VERIFY_SKILL_PROJECT_REQUIRED');
  const root = resolve(projectDir);
  const { robotReadiness, appPlatforms, required: needRobot } = resolveRobotReq(root, requireRobot ? true : undefined);
  const finish = (p) =>
    p.ok && needRobot && !robotReadiness.validEntries.length
      ? {
          ...p,
          ok: false,
          code: 'MISSING_FULL_ACCEPT_ROBOT',
          robotReadiness,
          appPlatforms,
          reason: robotReadiness.invalidEntries.length
            ? `机器人无效(${robotReadiness.invalidEntries.map((x) => `${x.command}:${x.reason}`).join(';')})`
            : '缺全功能机器人',
        }
      : p;
  const resolvedApp =
    appName ||
    basename(root)
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '') ||
    'app';
  const skillsBase = join(root, '.agents', 'skills');
  let skillDir = join(skillsBase, `verify-${resolvedApp}`);
  if (!existsSync(skillDir) && existsSync(skillsBase)) {
    const ex = readdirSync(skillsBase).find((d) => d.startsWith('verify-'));
    if (ex) skillDir = join(skillsBase, ex);
  }
  let entry = entryRelPath ? entryRelPath.replace(/\\/g, '/') : '';
  if (!entry) {
    const pkgBin = safeReadJson(join(root, 'package.json'), null)?.bin;
    const fb = typeof pkgBin === 'string' ? pkgBin : isPlainObject(pkgBin) ? Object.values(pkgBin)[0] : '';
    if (typeof fb === 'string') entry = fb.replace(/^\.\//, '');
  }
  if (!entry)
    for (const d of ['bin', 'src'])
      if (existsSync(join(root, d))) {
        const f = readdirSync(join(root, d)).find((x) => /\.(?:mjs|js|cjs|ts)$/.test(x));
        if (f) {
          entry = `${d}/${f}`;
          break;
        }
      }
  const skillMdPath = join(skillDir, 'SKILL.md');
  const featureMapPath = join(skillDir, 'features', 'README.md');
  const helperScriptRel = `scripts/verify-${resolvedApp}.mjs`;
  const helperScriptAbs = join(root, helperScriptRel);
  if (!existsSync(skillMdPath)) {
    if (!bootstrapIfMissing)
      return { ok: false, exists: false, code: 'VERIFY_SKILL_MISSING', detectedEntry: entry, robotReadiness };
    mkdirSync(join(skillDir, 'features'), { recursive: true });
    mkdirSync(dirname(helperScriptAbs), { recursive: true });
    const sub = expectedSubcommand || '--help';
    writeFileSync(
      skillMdPath,
      `---\nname: verify-${resolvedApp}\ndescription: ${resolvedApp} verify\n---\n# Launch\n- Entry: \`${entry || 'node --test'}\`\n- ActiveSubcommand: \`${sub}\`\n- Helper: \`node ${helperScriptRel} doctor\`\n`,
      'utf8',
    );
    writeFileSync(
      featureMapPath,
      `# ${resolvedApp} Feature Map\n- 核心入口文件: \`${entry || 'N/A'}\`\n- 当前验证子命令: \`${sub}\`\n- 自动化驱动脚本: \`${helperScriptRel}\`\n`,
      'utf8',
    );
    if (!existsSync(helperScriptAbs))
      writeFileSync(
        helperScriptAbs,
        [
          "import{existsSync,mkdirSync,writeFileSync}from'node:fs';import{spawnSync}from'node:child_process';import{join,resolve}from'node:path';",
          `const[r0,e,s]=[resolve(import.meta.dirname,'..'),${JSON.stringify(entry)},${JSON.stringify(sub)}];if(e&&!existsSync(join(r0,e)))process.exit(1);`,
          "const r=e?spawnSync(process.execPath,[join(r0,e),s],{cwd:r0,encoding:'utf8'}):{status:0,stdout:'ok'};mkdirSync(join(r0,'.audit'),{recursive:true});",
          `writeFileSync(join(r0,'.audit','verify-${resolvedApp}-evidence.json'),JSON.stringify({ok:!r.status,entry:e,sub:s,stdout:r.stdout}));process.exit(r.status??0);\n`,
        ].join('\n'),
        'utf8',
      );
    return finish({
      ok: true,
      exists: true,
      bootstrapped: true,
      skillMdPath,
      featureMapPath,
      helperScriptRel,
      detectedEntry: entry,
      robotReadiness,
    });
  }
  const raw = readFileSync(skillMdPath, 'utf8');
  const recEntry = /Entry:\s*`([^`]+)`/.exec(raw)?.[1]?.trim() || '';
  const recSub = /ActiveSubcommand:\s*`([^`]+)`/.exec(raw)?.[1]?.trim() || '';
  const drifts = [
    recEntry && recEntry !== 'node --test' && !existsSync(join(root, recEntry)) && `ENTRY_PATH_MISSING:${recEntry}`,
    entry && recEntry && recEntry !== 'node --test' && recEntry !== entry && `ENTRY_CHANGED:${recEntry}->${entry}`,
    expectedSubcommand &&
      recSub &&
      recSub !== expectedSubcommand &&
      `SUBCOMMAND_CHANGED:${recSub}->${expectedSubcommand}`,
    entry &&
      existsSync(join(root, entry)) &&
      recSub &&
      recSub !== '--help' &&
      !readFileSync(join(root, entry), 'utf8').includes(recSub) &&
      `SUBCOMMAND_NOT_FOUND_IN_ENTRY:${recSub}`,
  ].filter(Boolean);
  const updated = Boolean(drifts.length && updateOnDrift);
  if (updated) {
    const ne = entry || recEntry;
    const ns = expectedSubcommand || recSub || '--help';
    const patch = (p, reps) => {
      if (!existsSync(p)) return;
      let t = readFileSync(p, 'utf8');
      for (const [re, rep] of reps) t = t.replace(re, rep);
      writeFileSync(p, t, 'utf8');
    };
    patch(skillMdPath, [
      [/Entry:\s*`[^`]+`/, `Entry: \`${ne}\``],
      [/ActiveSubcommand:\s*`[^`]+`/, `ActiveSubcommand: \`${ns}\``],
    ]);
    patch(featureMapPath, [
      [/核心入口文件:\s*`[^`]+`/, `核心入口文件: \`${ne}\``],
      [/当前验证子命令:\s*`[^`]+`/, `当前验证子命令: \`${ns}\``],
    ]);
    patch(helperScriptAbs, [
      [
        /const \[root, entry, sub\] = .*?;/,
        `const [root, entry, sub] = [resolve(import.meta.dirname, '..'), ${JSON.stringify(ne)}, ${JSON.stringify(ns)}];`,
      ],
      [/const entry = .*?;/, `const entry = ${JSON.stringify(ne)};`],
      [/const sub = .*?;/, `const sub = ${JSON.stringify(ns)};`],
    ]);
  }
  const sa = scanFakeGreenScripts ? scanVerifyScriptsForFakeGreen({ projectDir: root, scriptPaths }) : null;
  const base = {
    exists: true,
    skillMdPath,
    featureMapPath,
    helperScriptRel: existsSync(helperScriptAbs) ? helperScriptRel : null,
    ...(sa ? { scriptAudit: sa } : {}),
    robotReadiness,
    ...(updated ? { updated: true, previousDrifts: drifts } : { drifts }),
  };
  return drifts.length && !updated
    ? { ok: false, code: 'FEATURE_MAP_DRIFT_DETECTED', ...base }
    : sa && !sa.ok
      ? { ok: false, code: 'VERIFY_SCRIPT_FAKE_GREEN_RISK', ...base }
      : finish({ ok: true, code: 'OK', ...base });
}

export function buildBossDeliveryReport({
  outcomeSummary,
  passedTestsCount,
  manifestSha256,
  cleanReplayVerified = false,
  evidencePath,
  unverifiedItems = [],
  pendingDecisions = [],
  deferredRequirements = [],
  deferredPlatforms = [],
}) {
  const line1 = `成品交付：${scrubText(outcomeSummary)}（零新增开关/确认/固定等待）。`;
  const defParts = [
    ...(deferredRequirements.length
      ? [`延后需求 ${deferredRequirements.map((d) => `${d.id}(${d.phase || 'phase-2'})`).join('、')}`]
      : []),
    ...(deferredPlatforms.length ? [`延后平台 ${deferredPlatforms.join('、')}`] : []),
  ];
  const line2 = `实测与证据：通过 ${passedTestsCount} 项（0 跳过/0 待办）${cleanReplayVerified ? '，干净复跑通过' : ''}，指纹 ${(manifestSha256 || '').slice(0, 12)}${unverifiedItems.length ? `；未测：${unverifiedItems.join('、')}` : ''}${defParts.length ? `；分期延后：${defParts.join('，')}` : ''}，证据：${evidencePath}。`;
  return pendingDecisions.length ? [line1, line2, `待您决定：${pendingDecisions.join('；')}。`] : [line1, line2];
}

export function verifyDeliveryBundleIntegrity({
  bundleDir,
  manifestPath,
  requirePureLf = false,
  minFileCount = 1,
  forbiddenNames = ['.audit', '.git', 'private-signing', '.ssh', '.gnupg', 'secrets'],
}) {
  if (!bundleDir || !manifestPath) throw new Error('BUNDLE_VERIFY_ARGS_REQUIRED');
  if (!Number.isInteger(minFileCount) || minFileCount < 1)
    return { ok: false, code: 'BUNDLE_INVALID_MIN_FILE_COUNT', minFileCount };
  const root = resolve(bundleDir);
  const mPath = resolve(manifestPath);
  if (!existsSync(root) || !statSync(root).isDirectory())
    return { ok: false, code: 'BUNDLE_DIR_MISSING', bundleDir: root };
  if (!safeIsFile(mPath)) return { ok: false, code: 'BUNDLE_MANIFEST_MISSING', manifestPath: mPath };
  const manifest = safeReadJson(mPath, null);
  if (!manifest) return { ok: false, code: 'BUNDLE_MANIFEST_CORRUPT_JSON', manifestPath: mPath };
  const exp = isPlainObject(manifest?.files) ? manifest.files : null;
  if (!exp || !Object.keys(exp).length) return { ok: false, code: 'BUNDLE_MANIFEST_EMPTY_FILES' };
  const [actualFiles, crlfFiles, forbiddenFound, symlinksFound, emptyDirsFound] = [{}, [], [], [], []];
  const forbidSet = new Set((forbiddenNames || []).map((n) => String(n).toLowerCase()));
  const walk = (dir) => {
    const ents = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    if (dir !== root && !ents.length) emptyDirsFound.push(normRelPosix(relative(root, dir)));
    for (const ent of ents) {
      const full = join(dir, ent.name);
      const rel = normRelPosix(relative(root, full));
      if (forbidSet.has(ent.name.toLowerCase()) || PRIVATE_ABS_RES.some((r) => r.test(rel.toLowerCase()))) {
        forbiddenFound.push(rel);
        continue;
      }
      const lst = lstatSync(full);
      if (lst.isSymbolicLink()) symlinksFound.push(rel);
      else if (lst.isDirectory()) walk(full);
      else if (lst.isFile()) {
        const buf = readFileSync(full);
        if (requirePureLf && !buf.includes(0x00) && buf.includes(0x0d)) crlfFiles.push(rel);
        actualFiles[rel] = createHash('sha256').update(buf).digest('hex');
      }
    }
  };
  walk(root);
  const canonMap = (obj) =>
    Object.fromEntries(
      Object.entries(obj)
        .map(([k, v]) => [normRelPosix(k), v])
        .sort(([a], [b]) => a.localeCompare(b)),
    );
  const [canonActual, canonExp] = [canonMap(actualFiles), canonMap(exp)];
  const [actualKeys, expKeys] = [Object.keys(canonActual), Object.keys(canonExp)];
  const missingFiles = expKeys.filter((k) => !Object.hasOwn(canonActual, k));
  if (actualKeys.length < minFileCount)
    return {
      ok: false,
      code: 'BUNDLE_EMPTY_OR_INCOMPLETE',
      actualFileCount: actualKeys.length,
      expectedFileCount: expKeys.length,
      missingFiles,
    };
  const extraFiles = actualKeys.filter((k) => !Object.hasOwn(canonExp, k));
  const hashMismatches = expKeys
    .filter((k) => Object.hasOwn(canonActual, k) && canonActual[k] !== canonExp[k])
    .map((k) => ({ path: k, expected: canonExp[k], actual: canonActual[k] }));
  const [actualTreeSha256, expectedTreeSha256] = [
    sha256Text(JSON.stringify(canonActual)),
    manifest.pluginTreeSha256 || sha256Text(JSON.stringify(canonExp)),
  ];
  const ok =
    ![forbiddenFound, symlinksFound, emptyDirsFound, crlfFiles, missingFiles, extraFiles, hashMismatches].some(
      (a) => a.length,
    ) &&
    actualTreeSha256 === expectedTreeSha256 &&
    (manifest.fileCount === undefined || Number(manifest.fileCount) === actualKeys.length);
  return {
    ok,
    code: ok ? 'BUNDLE_INTEGRITY_VERIFIED' : 'BUNDLE_INTEGRITY_MISMATCH',
    actualFileCount: actualKeys.length,
    expectedFileCount: expKeys.length,
    actualTreeSha256,
    expectedTreeSha256,
    treeHashMatches: actualTreeSha256 === expectedTreeSha256,
    missingFiles,
    extraFiles,
    hashMismatches,
    crlfFiles,
    forbiddenFound,
    symlinksFound,
    emptyDirsFound,
  };
}

function validateReceiptCore(
  rDoc,
  {
    root,
    auditDir = '',
    passDoc = null,
    currentHashes = null,
    maxMtime = 0,
    qaAuditOptions = {},
    mode = 'binding',
    validRobotEntries = [],
    nowMs = Date.now(),
  } = {},
) {
  const rootAbs = resolve(root);
  const fail = (reason, command) => ({ ok: false, reason, ...(command ? { command } : {}) });
  if (
    !isPlainObject(rDoc) ||
    rDoc.ok !== true ||
    Number(rDoc.exitCode) !== 0 ||
    rDoc.invalidated === true ||
    Boolean(rDoc.abortedSignal) ||
    rDoc.timedOut === true ||
    rDoc.fatalOutputHit === true
  )
    return fail('RECEIPT_NOT_PASS_OR_ABORTED');
  let verifiedAtMs = 0;
  if (rDoc.verifiedAtMs != null) {
    const ts = Number(rDoc.verifiedAtMs);
    if (!Number.isFinite(ts) || ts <= 0) return fail('RECEIPT_INVALID_TIMESTAMP');
    if (ts > nowMs + 5000) return fail('RECEIPT_FUTURE_TIMESTAMP');
    verifiedAtMs = ts;
  }
  if (typeof rDoc.verifiedAt === 'string' && rDoc.verifiedAt.trim()) {
    const ms = Date.parse(rDoc.verifiedAt);
    if (Number.isFinite(ms) && ms > nowMs + 5000) return fail('RECEIPT_FUTURE_TIMESTAMP');
    if (!verifiedAtMs && Number.isFinite(ms) && ms > 0) verifiedAtMs = ms;
  }
  const hasM = typeof rDoc.manifestSha256 === 'string' && rDoc.manifestSha256.trim().length >= 8;
  if (hasM && passDoc?.manifestSha256 && rDoc.manifestSha256 !== passDoc.manifestSha256)
    return fail('RECEIPT_MANIFEST_DRIFT');
  if (isPlainObject(rDoc.frozenFiles) && currentHashes && diffHashMaps(rDoc.frozenFiles, currentHashes).drifted.length)
    return fail('RECEIPT_FROZEN_FILES_DRIFT');
  if (!hasM && verifiedAtMs > 0 && maxMtime > verifiedAtMs + 1500) return fail('RECEIPT_STALE_SOURCE_DRIFT');
  if (
    !hasM &&
    !['treeDigest', 'integritySig', 'signature'].some((k) => typeof rDoc[k] === 'string' && rDoc[k].trim().length >= 8)
  )
    return fail('RECEIPT_MISSING_FRESHNESS_BINDING');
  const cmds = [];
  for (const k of ['command', 'cmd', 'execCommand', 'verifyCommand'])
    if (Object.hasOwn(rDoc, k)) {
      const v = rDoc[k];
      if (typeof v === 'string' && v.trim()) cmds.push(v.trim());
      else if (Array.isArray(v) && v.some((x) => typeof x === 'string' && x.trim()))
        cmds.push(
          v
            .map((x) => String(x || '').trim())
            .filter(Boolean)
            .join(' '),
        );
      else return fail('RECEIPT_EMPTY_COMMAND');
    }
  const effMode =
    mode === 'full-accept' || /^full-accept$/i.test(String(rDoc.scope || '').trim()) ? 'full-accept' : 'binding';
  if (effMode === 'full-accept' && !cmds.length) return fail('RECEIPT_MISSING_COMMAND');
  for (const c of cmds) {
    const sk = detectCliSkipFilter(c);
    if (sk) return fail(`RECEIPT_COMMAND_HAS_CLI_SKIP_FILTER:${sk.matched}`, c);
    if (classifyAcceptanceCommand(c) === 'STATIC_OR_UNIT') return fail('RECEIPT_COMMAND_IS_STATIC_OR_UNIT', c);
    if (NOOP_CMD_RE.test(c)) return fail('RECEIPT_COMMAND_IS_NOOP_SHELL', c);
  }
  const primaryCmd = cmds[0] || '';
  const matchRobot = validRobotEntries.some((e) => {
    const n = primaryCmd.replace(/\s+/g, ' ');
    const r = String(e?.command || '').replace(/\s+/g, ' ');
    const x = String(e?.expandedCommand || '').replace(/\s+/g, ' ');
    const sp = String(e?.scriptPath || '').replace(/\\/g, '/');
    return (
      (r && (n === r || n.startsWith(`${r} `))) ||
      (x && (n === x || n.startsWith(`${x} `))) ||
      (sp && n.replace(/\\/g, '/').includes(sp))
    );
  });
  if (effMode === 'full-accept' && classifyAcceptanceCommand(primaryCmd) !== 'RUNTIME_PROBE' && !matchRobot)
    return fail('RECEIPT_COMMAND_NOT_RUNTIME_PROBE', primaryCmd);
  if (isPlainObject(rDoc.qaAudit) && (rDoc.qaAudit.ok !== true || Number(rDoc.qaAudit.violationCount ?? 0) > 0))
    return fail('RECEIPT_QA_AUDIT_FAILED', primaryCmd);
  const qaPaths = [
    ...new Set(
      trimList([
        ...(Array.isArray(rDoc.qaReportPaths) ? rDoc.qaReportPaths : []),
        rDoc.qaReportPath,
        rDoc.reportPath,
      ]).map((p) => resFrom(rootAbs, p)),
    ),
  ];
  const loadedQaDocs = [];
  if (qaPaths.length) {
    if (qaPaths.some((p) => !existsSync(p))) return fail('RECEIPT_QA_REPORT_MISSING', primaryCmd);
    for (const rp of qaPaths) {
      const ld = safeReadJson(rp, null);
      if (!ld) return fail('RECEIPT_QA_REPORT_INVALID_JSON', primaryCmd);
      if (!isPlainObject(ld) || ld.ok === false || /^(?:fail|failed|error|aborted|red)$/i.test(String(ld.status || '')))
        return fail('RECEIPT_QA_REPORT_NOT_PASSED', primaryCmd);
      loadedQaDocs.push(ld);
    }
    const qr = auditQaReport({
      reportPaths: qaPaths,
      projectDir: rootAbs,
      auditDir,
      options: { ...qaAuditOptions, requireStructuredRuntimeEvidence: true },
    });
    if (!qr.ok || qr.violationCount > 0)
      return fail(`RECEIPT_QA_REPORT_FAKE_GREEN:${Object.keys(qr.summaryByCode).join(',') || qr.code}`, primaryCmd);
  } else if (effMode === 'full-accept') {
    if (Number(rDoc.schema || 0) < 4) return fail('RECEIPT_LEGACY_SCHEMA_REQUIRES_VERIFIED_QA_REPORT', primaryCmd);
    const selfDoc = { ...rDoc, scope: 'full-accept' };
    delete selfDoc.qaAudit;
    const sr = auditQaReport({
      reports: [{ source: 'receipt-inline', data: selfDoc }],
      projectDir: rootAbs,
      auditDir,
      options: { ...qaAuditOptions, requireStructuredRuntimeEvidence: true },
    });
    if (!sr.ok || sr.violationCount > 0)
      return fail(
        `RECEIPT_MISSING_VERIFIED_QA_EVIDENCE:${Object.keys(sr.summaryByCode).join(',') || sr.code}`,
        primaryCmd,
      );
  }
  return { ok: true, command: primaryCmd, verifiedAtMs, resolvedReportPaths: qaPaths, loadedQaDocs };
}

function evaluateFullAcceptReceipts({
  root,
  auditDir,
  passDoc,
  currentHashes,
  impactedPlatforms = [],
  validRobotEntries = [],
  qaAuditOptions = {},
}) {
  const rootAbs = resolve(root);
  const files = [];
  const seen = new Set();
  for (const d of [...new Set([resolve(auditDir), join(rootAbs, '.audit')].filter(existsSync))]) {
    let names = [];
    try {
      names = readdirSync(d);
    } catch {
      continue;
    }
    for (const n of names)
      if (/^runtime-verify-full-accept(?:-[a-z0-9_-]+)?\.json$/i.test(n)) {
        const full = join(d, n);
        const k = normalizePathKey(full);
        if (seen.has(k)) continue;
        seen.add(k);
        try {
          const st = lstatSync(full);
          if (!st.isSymbolicLink() && st.isFile()) files.push({ path: full, mtimeMs: st.mtimeMs });
        } catch {}
      }
  }
  if (!files.length)
    return {
      ok: false,
      code: 'DELIVERY_MISSING_OR_INVALID_FULL_ACCEPT_RECEIPT',
      validReceipts: [],
      rejectedReceipts: [],
      coveredPlatforms: new Set(),
      coversPlatform: () => false,
      reason: '缺少全功能检测机器人真回执',
    };
  let maxMtime = 0;
  for (const rel of Object.keys(currentHashes || {})) {
    try {
      maxMtime = Math.max(maxMtime, statSync(join(rootAbs, rel)).mtimeMs);
    } catch {}
  }
  const validReceipts = [];
  const rejectedReceipts = [];
  const coveredPlatforms = new Set();
  const nowMs = Date.now();
  for (const fi of files) {
    const rDoc = safeReadJson(fi.path, null);
    if (!rDoc) {
      rejectedReceipts.push({ path: fi.path, reason: 'RECEIPT_INVALID_JSON' });
      continue;
    }
    const chk = validateReceiptCore(rDoc, {
      root: rootAbs,
      auditDir,
      passDoc,
      currentHashes,
      maxMtime,
      qaAuditOptions,
      mode: 'full-accept',
      validRobotEntries,
      nowMs,
    });
    if (!chk.ok) {
      rejectedReceipts.push({ path: fi.path, reason: chk.reason, ...(chk.command ? { command: chk.command } : {}) });
      continue;
    }
    const rp = new Set();
    const ps = String(rDoc.platform || '')
      .trim()
      .toLowerCase();
    if (ps === 'full-accept') rp.add('all');
    else {
      const n = normAppPlat(ps.startsWith('full-accept-') ? ps.slice(12) : ps);
      if (n) rp.add(n);
    }
    for (const cp of Array.isArray(rDoc.coveredPlatforms) ? rDoc.coveredPlatforms : []) {
      const n = normAppPlat(cp);
      if (n) rp.add(n);
    }
    const inf = inferCmdPlat(chk.command);
    if (inf !== 'all') rp.add(inf);
    for (const p of rp) coveredPlatforms.add(p);
    validReceipts.push({
      path: fi.path,
      schema: rDoc.schema || null,
      command: chk.command,
      platform: rDoc.platform || null,
      coveredPlatforms: [...rp],
      qaReportPaths: chk.resolvedReportPaths,
      targetProcessWitness: rDoc.targetProcessWitness || null,
      evidenceTrustScope: rDoc.evidenceTrustScope || 'script_self_reported',
      androidRuntimeEvidenceOk:
        rDoc.androidRuntimeEvidenceOk !== false &&
        (chk.loadedQaDocs.some(hasRealAndroidDeviceEvidence) || hasRealAndroidDeviceEvidence(rDoc)),
      verifiedAtMs: chk.verifiedAtMs || fi.mtimeMs,
    });
  }
  const coversPlatform = (plat) => {
    const n = normAppPlat(plat);
    return !n
      ? validReceipts.length > 0
      : n === 'android'
        ? validReceipts.some(
            (r) =>
              (r.coveredPlatforms.includes('android') || r.coveredPlatforms.includes('all')) &&
              r.androidRuntimeEvidenceOk,
          )
        : coveredPlatforms.has(n) || coveredPlatforms.has('all');
  };
  const uncovered = [...new Set(impactedPlatforms.map(normAppPlat).filter(Boolean))].filter((p) => !coversPlatform(p));
  if (!validReceipts.length || uncovered.length)
    return {
      ok: false,
      code: 'DELIVERY_MISSING_OR_INVALID_FULL_ACCEPT_RECEIPT',
      validReceipts,
      rejectedReceipts,
      coveredPlatforms,
      uncoveredAppPlatforms: uncovered,
      coversPlatform,
      reason: !validReceipts.length
        ? `回执无效(${rejectedReceipts.map((r) => `${basename(r.path)}:${r.reason}`).join(';')})`
        : `缺平台回执(${uncovered.join(',')})`,
    };
  return {
    ok: true,
    validReceipts,
    rejectedReceipts,
    coveredPlatforms,
    coversPlatform,
    summary: {
      ok: true,
      validReceiptCount: validReceipts.length,
      receipts: validReceipts.map((r) => ({
        path: r.path,
        schema: r.schema,
        command: r.command,
        coveredPlatforms: r.coveredPlatforms,
        androidRuntimeEvidenceOk: r.androidRuntimeEvidenceOk,
      })),
    },
  };
}

export function loadAndVerifyRequirementBindingManifest({
  root,
  auditDir,
  taskId,
  contract,
  passDoc,
  allExecutedFiles = [],
  allPassedCases = [],
  explicitPath = '',
}) {
  const rootAbs = resolve(root);
  const rawExp = String(explicitPath || '').trim();
  const manifestPath = rawExp ? resFrom(rootAbs, rawExp) : join(auditDir, `requirement-bindings-${taskId}.json`);
  const empty = () => ({ verifiedByReqId: new Map(), boundPlatforms: new Set() });
  const fail = (errors, reason) => ({
    present: true,
    ok: false,
    code: 'DELIVERY_BINDING_MANIFEST_INVALID',
    manifestPath,
    ...empty(),
    errors,
    reason,
  });
  if (!existsSync(manifestPath))
    return rawExp
      ? fail([`MISSING:${rawExp}`], `MISSING:${rawExp}`)
      : { present: false, ok: true, manifestPath: null, ...empty(), errors: [] };
  const doc = safeReadJson(manifestPath, null);
  if (!doc) return fail(['BAD_JSON'], 'BAD_JSON');
  if (
    !isPlainObject(doc) ||
    doc.schema !== 1 ||
    doc.taskId !== contract?.taskId ||
    Number(doc.contractRevision) !== Number(contract?.revision || 1) ||
    !Array.isArray(doc.bindings)
  )
    return fail(['HEADER_MISMATCH'], 'HEADER_MISMATCH');
  const frozenFiles = passDoc?.frozenFiles || {};
  const frozenKeys = new Set(Object.keys(frozenFiles));
  const { verifiedByReqId, boundPlatforms } = empty();
  const errors = [];
  for (let i = 0; i < doc.bindings.length; i++) {
    const b = doc.bindings[i];
    if (!isPlainObject(b) || typeof b.reqId !== 'string' || !b.reqId.trim()) {
      errors.push(`bindings[${i}]:no_reqId`);
      continue;
    }
    const reqId = b.reqId.trim();
    const itemErr = [];
    let validKinds = 0;
    const [biz, tFiles, tCases] = [normList(b.businessFiles), normList(b.testFiles), trimList(b.testCases)];
    if (
      typeof b.candidateManifestSha256 === 'string' &&
      b.candidateManifestSha256.trim() &&
      passDoc?.manifestSha256 &&
      b.candidateManifestSha256.trim() !== passDoc.manifestSha256
    )
      itemErr.push('manifestSha_mismatch');
    for (const bf of biz)
      if (!frozenKeys.has(bf) || !existsSync(join(rootAbs, bf)) || TEST_FILE_RE.test(bf)) itemErr.push(`bad_biz:${bf}`);
    if (tCases.length || tFiles.length) {
      const missC = tCases.filter((c) => !allPassedCases.includes(c) && !hasMatchedCaseIdentity(c, allPassedCases));
      const badF = tFiles.filter(
        (f) => !frozenKeys.has(f) || !existsSync(join(rootAbs, f)) || !allExecutedFiles.includes(f),
      );
      if (!tCases.length || !tFiles.length) itemErr.push('need_cases_and_files');
      else {
        if (missC.length) itemErr.push(`cases_fail:${missC.join(',')}`);
        if (badF.length) itemErr.push(`bad_files:${badF.join(',')}`);
        if (!missC.length && !badF.length) validKinds++;
      }
    }
    const receipts = trimList(b.runtimeReceipts);
    if (receipts.length) {
      let okAll = true;
      for (const rp of receipts) {
        const abs = resFrom(rootAbs, rp);
        const rDoc = existsSync(abs) ? safeReadJson(abs, null) : null;
        const chk = rDoc
          ? validateReceiptCore(rDoc, {
              root: rootAbs,
              auditDir,
              passDoc,
              currentHashes: frozenFiles,
              mode: /^runtime-verify-full-accept(?:-[a-z0-9_-]+)?\.json$/i.test(basename(abs))
                ? 'full-accept'
                : 'binding',
            })
          : { ok: false, reason: rp };
        if (!chk.ok) (itemErr.push(`bad_receipt:${chk.reason}`), (okAll = false));
      }
      if (okAll) validKinds++;
    }
    const qas = trimList(b.qaReports);
    if (qas.length) {
      const rQa = qas.map((p) => resFrom(rootAbs, p));
      if (rQa.some((p) => !existsSync(p))) itemErr.push('qa_missing');
      else if (!auditQaReport({ reportPaths: rQa, projectDir: rootAbs }).ok) itemErr.push('qa_fake_green');
      else validKinds++;
    }
    if (!validKinds && !itemErr.length) itemErr.push('no_exec_evidence');
    if (itemErr.length) {
      errors.push(`${reqId}:${itemErr.join(';')}`);
      continue;
    }
    verifiedByReqId.set(reqId, {
      reqId,
      verificationSource: 'engineering_binding_manifest',
      manifestPath,
      candidateManifestSha256: passDoc?.manifestSha256 || null,
      testCases: tCases,
      testFiles: tFiles,
      runtimeReceipts: receipts,
      qaReports: qas,
      businessFiles: biz,
      executedTests: tFiles.length ? tFiles : allExecutedFiles,
      ...(typeof b.entrypoint === 'string' && b.entrypoint.trim() ? { entrypoint: b.entrypoint.trim() } : {}),
      ...(b.input !== undefined ? { input: b.input } : {}),
      ...(b.expected !== undefined ? { expected: b.expected } : {}),
      ...(b.observed !== undefined ? { observed: b.observed } : {}),
      ...(typeof b.note === 'string' && b.note.trim() ? { note: scrubText(b.note.trim()) } : {}),
    });
    trimList(b.platforms).forEach((p) => boundPlatforms.add(p));
  }
  return {
    present: true,
    ok: !errors.length,
    code: errors.length ? 'DELIVERY_BINDING_MANIFEST_INVALID' : 'OK',
    manifestPath,
    verifiedByReqId,
    boundPlatforms,
    errors,
    ...(errors.length ? { reason: `BINDING_INVALID:${errors.join('|')}` } : {}),
  };
}

export function verifyDeclaredEntrypoints({
  root,
  auditDir,
  taskId,
  contract,
  executedTestSources = [],
  allowAutoEntrypointProbe = true,
}) {
  const declared = Array.isArray(contract?.declaredEntrypoints) ? contract.declaredEntrypoints : [];
  if (!declared.length) return { ok: true, code: 'NO_DECLARED_ENTRYPOINTS', results: [] };
  const [results, failedEntries, unverifiedEntries] = [[], [], []];
  const cleanTestBody = stripTestNoise((executedTestSources || []).join('\n'));
  const hasTestCallKw = /\b(?:import|require|spawn(?:Sync)?|execFile(?:Sync)?|exec(?:Sync)?|fork)\b/.test(
    cleanTestBody,
  );
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const rec = (bucket, e, status, code, reason, extra = {}) => {
    const o = { entryId: e.id, rawSpec: e.rawSpec, status, ...(code && { code }), ...(reason && { reason }), ...extra };
    results.push(o);
    bucket?.push(o);
  };
  for (const e of declared) {
    if (e.kind === 'unresolved_command') {
      rec(
        unverifiedEntries,
        e,
        'unverified',
        e.unparseableReason || 'ENTRYPOINT_UNRESOLVED_OR_UNVERIFIED',
        `未解析:${e.rawSpec}`,
      );
      continue;
    }
    if (e.pathOutOfBounds) {
      rec(failedEntries, e, 'failed', 'ENTRYPOINT_PATH_OUT_OF_BOUNDS', `越界:${e.rawSpec}`);
      continue;
    }
    const inside = e.scriptRelPath ? resolveSafePathInsideRoot(root, e.scriptRelPath) : null;
    if (!(e.scriptRelPath ? Boolean(inside?.ok && safeIsFile(inside.absPath)) : Boolean(e.existsInProject))) {
      rec(failedEntries, e, 'failed', 'ENTRYPOINT_MISSING', `缺失:${e.rawSpec}`);
      continue;
    }
    const epRel = inside?.relPath || e.scriptRelPath;
    if (
      hasTestCallKw &&
      e.scriptRelPath &&
      new RegExp(
        `(?:\\b(?:import|require|spawn(?:Sync)?|execFile(?:Sync)?|exec(?:Sync)?|fork)\\b[^\\n;]{0,160}${esc(basename(e.scriptRelPath))}|['"\`](?:[^'"\`\\r\\n]*[\\\\/])?${esc(e.scriptRelPath)}['"\`])`,
        'i',
      ).test(cleanTestBody)
    ) {
      rec(null, e, 'verified', null, null, { scriptRelPath: epRel, verificationSource: 'test_suite_verified' });
      continue;
    }
    if (allowAutoEntrypointProbe && e.kind === 'node_script' && inside?.ok) {
      const sb = mkdtempSync(join(tmpdir(), 'studio-ep-probe-'));
      try {
        copyProjectToIsolatedSandbox(root, sb);
        const run = spawnCommandCrossPlatform(
          process.execPath,
          [...(e.runtimeArgs || []), inside.relPath, ...(e.fixedArgs || [])],
          { cwd: sb, encoding: 'utf8', windowsHide: true, timeout: 10_000 },
        );
        const missOut = [
          ...new Set([...(contract.declaredOutputTargets || []), ...(e.inlineOutputTargets || [])]),
        ].filter((o) => !existsSync(join(sb, o)));
        run.status === 0 && !run.error && !missOut.length
          ? rec(null, e, 'verified', null, null, {
              scriptRelPath: inside.relPath,
              verificationSource: 'sandbox_entrypoint_probe',
            })
          : rec(
              failedEntries,
              e,
              'failed',
              missOut.length ? 'ENTRYPOINT_OUTPUT_MISSING_OR_STALE' : 'ENTRYPOINT_REQUIRED_ARGS_CALL_FAILED',
              missOut.length ? `未写出:${missOut.join(',')}` : `exit=${run.status}`,
              { scriptRelPath: inside.relPath },
            );
        continue;
      } finally {
        try {
          rmSync(sb, { recursive: true, force: true });
        } catch {}
      }
    }
    rec(unverifiedEntries, e, 'unverified', 'ENTRYPOINT_NOT_VERIFIED_UNEXECUTED', `未实测:${e.rawSpec}`, {
      scriptRelPath: epRel,
    });
  }
  const evidencePath = join(auditDir, `entrypoint-evidence-${taskId}.json`);
  atomicWriteJson(evidencePath, {
    schema: 1,
    taskId,
    ok: !failedEntries.length && !unverifiedEntries.length,
    results,
    recordedAt: new Date().toISOString(),
  });
  const base = { results, failedEntries, unverifiedEntries, evidencePath };
  return failedEntries.length
    ? { ok: false, code: failedEntries[0].code, ...base, reason: failedEntries.map((x) => x.reason).join(';') }
    : unverifiedEntries.length
      ? {
          ok: false,
          code: 'DELIVERY_ENTRYPOINT_UNVERIFIED',
          ...base,
          reason: unverifiedEntries.map((x) => x.reason).join(';'),
        }
      : { ok: true, code: 'ENTRYPOINTS_VERIFIED', ...base };
}

function splitTopArgs(str) {
  const out = [];
  let cur = '';
  let d = 0;
  let q = '';
  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    if (q) {
      cur += c;
      if (c === '\\' && i + 1 < str.length) cur += str[++i];
      else if (c === q) q = '';
    } else if (c === '"' || c === "'" || c === '`') {
      q = c;
      cur += c;
    } else if ('([{'.includes(c)) {
      d++;
      cur += c;
    } else if (')]}'.includes(c)) {
      d = Math.max(0, d - 1);
      cur += c;
    } else if (c === ',' && d === 0) {
      out.push(cur.trim());
      cur = '';
    } else cur += c;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function scanBalancedBlock(text, startIdx, openCh, closeCh, quoteChars = '"\'`') {
  let d = 0;
  let q = '';
  for (let i = startIdx; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '\\') i++;
      else if (c === q) q = '';
    } else if (quoteChars.includes(c)) q = c;
    else if (c === openCh) d++;
    else if (c === closeCh && --d === 0) return i;
  }
  return -1;
}

function extractParenCalls(text, headRe) {
  const calls = [];
  for (const m of text.matchAll(headRe)) {
    const op = m.index + m[0].length - 1;
    const cl = scanBalancedBlock(text, op, '(', ')');
    if (cl > op) calls.push({ kind: m[1] || m[0], inner: text.slice(op + 1, cl), raw: text.slice(m.index, cl + 1) });
  }
  return calls;
}

const JS_TEST_EXT_RE = /\.(?:mjs|cjs|js|jsx|ts|tsx)$/i;
const LITERAL_EXPR_RE =
  /^(?:-?\d+(?:\.\d+)?|true|false|null|undefined|NaN|(['"`])(?:\\.|(?!\1)[^\\\r\n])*\1|\[\s*\]|\{\s*\})$/;
const EMPTY_ARG_RE = /(?:(['"`])[ \t]*\1|\b(?:null|undefined)\b|\[\s*\])/;
const UNIT_POW = { KB: 1, KIB: 1, MB: 2, MIB: 2, GB: 3, GIB: 3 };

function extractJsTestBodies(cl, allPassedCases) {
  const raw = [];
  const walk = (text, stk) => {
    const re = /\b(describe|suite|test|it)(?:\.(?:only|concurrent))?\s*\(\s*(['"`])((?:\\.|(?!\2)[^\\\r\n])+)\2\s*,/g;
    for (let m; (m = re.exec(text));) {
      const [kind, leaf, op] = [m[1], m[3].trim(), text.indexOf('(', m.index)];
      const end = scanBalancedBlock(text, op, '(', ')');
      if (end <= op) continue;
      const body = text.slice(op + 1, end);
      if (kind === 'describe' || kind === 'suite') {
        const co = body.indexOf('{');
        const ce = co >= 0 ? scanBalancedBlock(body, co, '{', '}') : -1;
        if (ce > co) walk(body.slice(co + 1, ce), [...stk, leaf]);
      } else raw.push({ leaf, full: [[...stk, leaf].join(' '), [...stk, leaf].join(' > ')], body });
      re.lastIndex = end + 1;
    }
  };
  walk(cl, []);
  const cnt = new Map();
  for (const r of raw) cnt.set(r.leaf, (cnt.get(r.leaf) || 0) + 1);
  const findC = (k) => allPassedCases.find((c) => c === k || hasMatchedCaseIdentity(k, [c]));
  return raw.flatMap((r) => {
    const tc = r.full.map(findC).find(Boolean) || (cnt.get(r.leaf) === 1 ? findC(r.leaf) : null);
    return tc ? [{ tc, body: r.body, shouldPanic: false }] : [];
  });
}

function unitScaleCandidates(b, hint = '') {
  const v = Number(b?.value);
  if (!Number.isFinite(v)) return [];
  const uRaw = String(b?.unit || '').trim();
  const u = uRaw.toUpperCase();
  const p = UNIT_POW[u];
  const isIec = /^[KMGT]IB$/.test(u);
  const h = String(hint || '').toLowerCase();
  if (p) {
    if (/(?:mb|kb|gb|tb|mib|kib|gib)$/.test(h)) return [v];
    if (isIec) return [...new Set([v, v * 1024 ** p])];
    if (/bytes?$/.test(h)) return [...new Set([v * 1000 ** p, v * 1024 ** p])];
    return [...new Set([v, v * 1000 ** p, v * 1024 ** p])];
  }
  return [...new Set([v, ...(u === 'S' || u === '秒' ? [v * 1000] : u === '分钟' ? [v * 60, v * 60_000] : [])])];
}

function classifyOutcome(expectedRaw, isNegOp = false) {
  const raw = String(expectedRaw || '')
    .trim()
    .replace(/^['"`]|['"`]$/g, '')
    .trim();
  const low = raw.toLowerCase();
  if (/^(?:throws|rejects|should_panic|raises|error|thrown|rejected)$/.test(low)) return 'throws';
  if (/^(?:null|undefined|none|nil)$/.test(low)) return isNegOp ? 'non_nullish' : 'nullish';
  if (/^(?:false|falsy)$/.test(low)) return isNegOp ? 'not_false' : 'boolean_false';
  if (/^(?:true|truthy)$/.test(low)) return isNegOp ? 'not_true' : 'boolean_true';
  if (/\b(?:ok|valid|allowed|success)\s*:\s*false\b/i.test(raw) || /\berror\s*:/i.test(raw)) return 'reject_obj';
  return /\b(?:ok|valid|allowed|success)\s*:\s*true\b/i.test(raw) ? 'allow_obj' : 'other';
}

const REJ_OUT = new Set(['boolean_false', 'throws', 'nullish', 'reject_obj', 'not_true']);
const ALW_OUT = new Set(['boolean_true', 'allow_obj', 'not_false']);
const isRejectOutcome = (o) => REJ_OUT.has(o);
const isAllowOutcome = (o) => ALW_OUT.has(o);

function outcomeVsExpected(actual, exp) {
  if (!exp) return { matches: true, contradicts: false };
  if (exp.kind === 'boolean')
    return {
      matches: actual === (exp.value ? 'boolean_true' : 'boolean_false'),
      contradicts: exp.value ? isRejectOutcome(actual) : isAllowOutcome(actual),
    };
  if (exp.kind === 'throws' || exp.kind === 'nullish')
    return { matches: actual === exp.kind, contradicts: isAllowOutcome(actual) };
  if (exp.kind === 'reject_or_falsy') return { matches: isRejectOutcome(actual), contradicts: isAllowOutcome(actual) };
  if (exp.kind === 'allow_or_truthy') return { matches: isAllowOutcome(actual), contradicts: isRejectOutcome(actual) };
  return { matches: true, contradicts: false };
}

function hasEmptyValueExpr(expr, binds, allowCollection = false) {
  let e = String(expr || '').trim();
  if (/^[A-Za-z_]\w*$/.test(e) && binds?.has(e)) e = String(binds.get(e) || '').trim();
  if (/^(?:''|""|``|null|undefined|None|nil)$/i.test(e)) return true;
  const sm = /^(['"`])((?:\\.|(?!\1)[^\\\r\n])*)\1$/.exec(e);
  if (sm && !sm[2].trim()) return true;
  return Boolean(
    allowCollection &&
    /^\[[\s\S]*\]$/.test(e) &&
    (EMPTY_ARG_RE.test(e) || [...e.matchAll(/(['"`])((?:\\.|(?!\1)[^\\\r\n])*)\1/g)].some((m) => !m[2].trim())),
  );
}

function inferIdentifierRole(name, allParams = []) {
  const s = String(name || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '');
  if (!s) return null;
  for (const [role, words] of Object.entries(PARAM_ROLE_ALIASES)) {
    if (words.some((w) => /^[a-z0-9]+$/.test(w) && (s === w || s.includes(w)))) return role;
  }
  if (allParams.length === 2) {
    const clean = allParams.map((p) =>
      String(p || '')
        .trim()
        .toLowerCase(),
    );
    if (s === 'p' && clean.some((x) => x === 'u' || x.includes('user'))) return 'password';
    if (s === 'u' && clean.some((x) => x === 'p' || x.includes('pass') || x.includes('pwd'))) return 'username';
  }
  return null;
}

function inspectBlankArgForRole(a, paramRole, paramsBySym) {
  const args = splitTopArgs(a.argsRaw || '');
  const binds = a._binds || null;
  const role = paramRole?.role || null;
  const aliases = (paramRole?.aliases || (role ? [role] : [])).map((x) => String(x).toLowerCase());
  const matchKey = (k) => {
    const kl = String(k || '')
      .trim()
      .toLowerCase();
    return Boolean(kl && (inferIdentifierRole(kl) === role || aliases.some((al) => kl === al || kl.includes(al))));
  };
  if (!role) return { status: a.hasEmptyOrNullArg ? 'matched' : 'not_blank' };
  const namedPairs = [];
  for (const arg of args) {
    const t = arg.trim();
    if (t.startsWith('{') && t.endsWith('}')) {
      for (const kv of splitTopArgs(t.slice(1, -1))) {
        const cm = /^['"`]?([A-Za-z_]\w*)['"`]?\s*:\s*([\s\S]+)$/.exec(kv.trim());
        if (cm) namedPairs.push({ key: cm[1], val: cm[2].trim() });
      }
    } else {
      const km = /^([A-Za-z_]\w*)\s*=\s*([\s\S]+)$/.exec(t);
      if (km) namedPairs.push({ key: km[1], val: km[2].trim() });
    }
  }
  if (namedPairs.length) {
    const hit = namedPairs.find((p) => matchKey(p.key));
    if (hit) return { status: hasEmptyValueExpr(hit.val, binds, true) ? 'matched' : 'wrong_param' };
    return { status: namedPairs.some((p) => hasEmptyValueExpr(p.val, binds, false)) ? 'wrong_param' : 'not_blank' };
  }
  const emptyIndices = [];
  args.forEach((arg, idx) => {
    if (hasEmptyValueExpr(arg, binds, args.length === 1)) emptyIndices.push(idx);
  });
  if (!emptyIndices.length) return { status: a.hasEmptyOrNullArg ? 'ambiguous' : 'not_blank' };
  const sig = a.callee ? paramsBySym.get(a.callee.toLowerCase()) || null : null;
  const params = sig?.params || [];
  if (args.length === 1) {
    const r0 = params[0] ? inferIdentifierRole(params[0], params) : null;
    if (r0 && r0 !== role) return { status: 'wrong_param' };
    return { status: 'matched' };
  }
  let targetIdx = -1;
  for (let i = 0; i < params.length; i++) {
    if (inferIdentifierRole(params[i], params) === role || aliases.some((al) => params[i].toLowerCase().includes(al))) {
      targetIdx = i;
      break;
    }
  }
  if (targetIdx === -1) {
    for (let i = 0; i < args.length; i++) {
      const idm = /^([A-Za-z_]\w*)$/.exec(args[i].trim());
      if (idm && matchKey(idm[1])) {
        targetIdx = i;
        break;
      }
    }
  }
  if (targetIdx === -1) return { status: 'ambiguous' };
  return { status: emptyIndices.includes(targetIdx) ? 'matched' : 'wrong_param' };
}

function collectObservedReadbacks(qaDocs, bindingManifest) {
  const out = [];
  const pushRec = (rec) => {
    if (!rec || typeof rec !== 'object') return;
    const obsRaw = rec.observed ?? rec.actual ?? rec.result ?? rec.readback ?? rec.stdout;
    if (obsRaw === undefined || obsRaw === null) return;
    const obsStr = typeof obsRaw === 'string' ? obsRaw.trim() : JSON.stringify(obsRaw);
    const ctxStr = [
      rec.id,
      rec.name,
      rec.clause,
      rec.command,
      rec.cmd,
      rec.call,
      rec.expr,
      JSON.stringify(rec.args ?? rec.input ?? ''),
    ]
      .filter(Boolean)
      .join(' ');
    const nums = [...ctxStr.matchAll(/(?<![A-Za-z0-9_.])-?\d+(?:\.\d+)?(?![A-Za-z0-9_])/g)]
      .map((m) => Number(m[0]))
      .filter(Number.isFinite);
    const hasEmpty = /(?:""|''|\bempty\b|\bblank\b|空密码|空值|,\s*["']\s*["']\s*\))/.test(ctxStr);
    const obsOutcome = classifyOutcome(obsStr, false);
    if (obsOutcome !== 'other' || nums.length || hasEmpty) {
      out.push({ observedRaw: obsStr, outcome: obsOutcome, context: ctxStr, numbers: nums, hasEmpty });
    }
  };
  const walk = (node, depth = 0) => {
    if (!node || depth > 4) return;
    if (Array.isArray(node)) return node.forEach((x) => walk(x, depth + 1));
    if (typeof node !== 'object') return;
    pushRec(node);
    for (const k of ['cases', 'assertions', 'checks', 'steps', 'results', 'readbacks', 'probes']) {
      if (Array.isArray(node[k])) walk(node[k], depth + 1);
    }
  };
  for (const d of qaDocs || []) walk(d, 0);
  if (bindingManifest?.verifiedByReqId) {
    for (const mb of bindingManifest.verifiedByReqId.values()) {
      if (mb.observed !== undefined)
        pushRec({ observed: mb.observed, expected: mb.expected, name: mb.reqId, args: mb.args });
    }
  }
  return out;
}

function evaluateStructuredClauseSet({
  root,
  reqs,
  contract,
  executedFiles,
  allPassedCases,
  runnerKind,
  bizArtifacts,
  hasCounterfactual,
  bindingsByReqId = null,
  changedBizFiles = null,
  observedRecords = [],
}) {
  const numsOf = (s) =>
    [...String(s || '').matchAll(/(?<![A-Za-z0-9_.])-?\d+(?:\.\d+)?(?![A-Za-z0-9_])/g)]
      .map((m) => Number(m[0]))
      .filter(Number.isFinite);
  const strsOf = (s) => [...String(s || '').matchAll(/(['"`])((?:\\.|(?!\1)[^\\\r\n])*)\1/g)].map((m) => m[2]);
  const idsOf = (s) => [
    ...new Set(
      [...String(s || '').matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)]
        .map((m) => m[1])
        .filter((id) => !NATIVE_STOP.has(id.toLowerCase())),
    ),
  ];
  const unwrap = (expr) => {
    let s = String(expr || '').trim();
    for (let i = 0; i < 4; i++) {
      const n = s
        .replace(/^(?:async\s+)?(?:\([^)]*\)|[A-Za-z_]\w*)\s*=>\s*/, '')
        .replace(/^function\s*\([^)]*\)\s*\{\s*(?:return\s+)?([\s\S]*?);?\s*\}$/, '$1')
        .replace(/^(?:await\s+|!\s*)/, '')
        .replace(/^(?:Boolean|Number|String|equals|is|same)\s*\(([\s\S]*)\)$/, '$1')
        .trim();
      if (n === s) break;
      s = n;
    }
    return s;
  };
  const parseCall = (expr, binds, d = 0) => {
    if (d > 4) return null;
    const u = unwrap(expr);
    if (!u) return null;
    const m = /^(?:[A-Za-z_]\w*(?:::\s*|\.))?([A-Za-z_]\w*)\s*\(([\s\S]*)\)$/.exec(u);
    if (m && !/^(?:equals|is|same|Some|Ok|Err|int|float|str|String|Vec|Promise|Array|Object|RegExp)$/i.test(m[1]))
      return { callee: m[1], argsRaw: m[2].trim(), argsNumbers: numsOf(m[2]), argsStrings: strsOf(m[2]) };
    const idm = /^([A-Za-z_]\w*)(?:\.[A-Za-z_]\w*)?$/.exec(u);
    return idm && binds.has(idm[1]) ? parseCall(binds.get(idm[1]), binds, d + 1) : null;
  };
  const assertions = [];
  const pushFact = (tf, tc, lhs, rhs, binds, neg, raw) => {
    const [lt, rt] = [String(lhs || '').trim(), String(rhs || '').trim()];
    const lBang = /^!\s*(?!=)/.test(lt);
    const lc = parseCall(lt, binds);
    const rc = !lc ? parseCall(rt, binds) : null;
    const ci = lc || rc;
    let exp = String(rc && !lc ? lt : rt)
      .trim()
      .replace(/^(?:equals|is|same)\s*\(([\s\S]*)\)$/, '$1')
      .trim();
    let effNeg = Boolean(neg);
    if (lBang && lc && /^(?:true|True)$/.test(exp) && !effNeg) {
      exp = 'false';
    }
    const act = rc && !lc ? rt : lt;
    const au = unwrap(act);
    if (!ci && LITERAL_EXPR_RE.test(au) && (!exp || LITERAL_EXPR_RE.test(exp))) return;
    const aRaw = ci?.argsRaw ?? au;
    const rawVars = [...new Set([...`${aRaw} ${lt} ${rt}`.matchAll(/\b([A-Za-z_]\w*)\b/g)].map((m) => m[1]))];
    const bTxt = rawVars
      .filter((v) => binds.has(v))
      .map((v) => binds.get(v))
      .join(' ');
    const aRes = bTxt ? `${aRaw} ${bTxt}` : aRaw;
    const outcome = classifyOutcome(exp, effNeg);
    assertions.push({
      testFile: tf,
      testCase: tc,
      callee: ci?.callee || null,
      exprIdentifiers: [...new Set([...(ci?.callee ? [ci.callee] : []), ...idsOf(lt), ...idsOf(rt)])],
      rawIdentifiers: rawVars,
      argsRaw: aRaw,
      argsResolved: aRes,
      _binds: binds,
      argsNumbers: ci ? [...new Set([...ci.argsNumbers, ...numsOf(bTxt)])] : numsOf(aRes),
      argsStrings: ci ? [...new Set([...ci.argsStrings, ...strsOf(bTxt)])] : strsOf(aRes),
      hasEmptyOrNullArg: EMPTY_ARG_RE.test(aRes) || strsOf(aRes).some((s) => !s.trim()),
      expectedRaw: exp,
      expectedNumbers: numsOf(exp),
      expectedStrings: strsOf(exp),
      outcome,
      isNegOp: effNeg,
      isNegativeGuard: isRejectOutcome(outcome),
      rawAssertion: String(raw || '')
        .trim()
        .slice(0, 200),
    });
  };
  const pushExpr = (tf, tc, expr, defExp, binds, neg, raw) => {
    const eq = /^([\s\S]+?)\s*(===?|!==?)\s*([\s\S]+)$/.exec(String(expr || '').trim());
    eq
      ? pushFact(tf, tc, eq[1], eq[3], binds, eq[2].startsWith('!') || neg, raw)
      : pushFact(tf, tc, expr, defExp, binds, neg, raw);
  };
  const matchTc = (name, mode) =>
    allPassedCases.find(
      (c) =>
        hasMatchedCaseIdentity(name, [c]) ||
        (mode === 'py'
          ? hasMatchedCaseIdentity(c, [name])
          : mode === 'rs'
            ? c.endsWith(`::${name}`)
            : c.includes(name)),
    );
  const isJsRunner = ['node-test', 'vitest', 'jest', 'mocha', 'node'].includes(runnerKind);
  const runBind = (body, re) => {
    const m = new Map();
    for (const bm of body.matchAll(re)) m.set(bm[1], bm[2].trim());
    return m;
  };
  for (const rel of executedFiles || []) {
    const full = join(root, rel);
    if (!existsSync(full)) continue;
    const src = readFileSync(full, 'utf8');
    const bodies = [];
    const kind =
      runnerKind === 'pytest' || runnerKind === 'unittest' || rel.endsWith('.py')
        ? 'py'
        : runnerKind === 'cargo' || rel.endsWith('.rs')
          ? 'rs'
          : runnerKind === 'flutter' || rel.endsWith('.dart')
            ? 'dart'
            : JS_TEST_EXT_RE.test(rel) || isJsRunner
              ? 'js'
              : '';
    if (kind === 'py') {
      const ls = src.replace(/^[ \t]*#.*$/gm, '').split(/\r?\n/);
      for (let i = 0; i < ls.length; i++) {
        const m = /^([ \t]*)(?:async\s+)?def\s+(test_\w+)\s*\([^)]*\)\s*:/.exec(ls[i]);
        if (!m) continue;
        const tc = matchTc(m[2], 'py');
        let j = i + 1;
        while (j < ls.length && (!ls[j].trim() || /^([ \t]*)/.exec(ls[j])[1].length > m[1].length)) j++;
        if (tc) bodies.push({ tc, body: ls.slice(i + 1, j).join('\n'), shouldPanic: false });
        i = j - 1;
      }
    } else if (kind === 'rs') {
      const cl = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(?<!:)\/\/.*$/gm, '');
      for (const m of cl.matchAll(
        /((?:#\[[^\]]*\]\s*)*#\[\s*(?:(?:tokio::)?test|rstest|test_case)\b[^\]]*\](?:\s*#\[[^\]]*\])*)\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)\s*\([^)]*\)[^{]*\{/g,
      )) {
        const [tc, bs] = [matchTc(m[2], 'rs'), m.index + m[0].length - 1];
        const end = scanBalancedBlock(cl, bs, '{', '}', '"');
        if (tc && end > bs)
          bodies.push({ tc, body: cl.slice(bs + 1, end), shouldPanic: /#\[\s*should_panic\b/.test(m[1] || '') });
      }
    } else if (kind === 'dart' || kind === 'js') {
      const cl = stripJsCommentsPreserveLines(src, false);
      if (kind === 'dart') {
        for (const m of cl.matchAll(/\b(?:test|testWidgets)\s*\(\s*(['"`])((?:\\.|(?!\1)[^\\\r\n])+)\1\s*,/g)) {
          const [tc, op] = [matchTc(m[2].trim(), 'dart'), cl.indexOf('(', m.index)];
          const end = scanBalancedBlock(cl, op, '(', ')');
          if (tc && end > op) bodies.push({ tc, body: cl.slice(op, end + 1), shouldPanic: false });
        }
      } else {
        if (
          !/(?:from\s+|import\s*\(\s*|require\s*\(\s*)['"`]\.\.?\/|\b(?:spawn|exec(?:File)?|fork)(?:Sync)?\s*\(/.test(
            cl,
          )
        )
          continue;
        const jb = extractJsTestBodies(cl, allPassedCases);
        if (jb.length) bodies.push(...jb);
        else if (allPassedCases.length && !/\b(?:test|it)\s*\(/.test(cl)) {
          const fb = allPassedCases.find((c) => c === rel || c.includes(basename(rel))) || allPassedCases[0];
          if (fb) bodies.push({ tc: fb, body: cl, shouldPanic: false });
        }
      }
    }
    for (const { tc, body, shouldPanic } of bodies) {
      const binds = runBind(
        body,
        kind === 'py'
          ? /^\s*([A-Za-z_]\w*)\s*=\s*([^\r\n]+)$/gm
          : kind === 'rs'
            ? /\blet\s+(?:mut\s+)?([A-Za-z_]\w*)(?:\s*:[^=]+)?\s*=\s*([^;]+);/g
            : kind === 'dart'
              ? /\b(?:final|var|const|[A-Za-z_][A-Za-z0-9_<>?]*)\s+([A-Za-z_]\w*)\s*=\s*([^;]+);/g
              : /\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*([^;\r\n]+)/g,
      );
      const pf = (a, b, neg, r) => pushFact(rel, tc, a, b, binds, neg, r);
      const pe = (e, d, neg, r) => pushExpr(rel, tc, e, d, binds, neg, r);
      if (kind === 'py') {
        for (const c of extractParenCalls(
          body,
          /\bself\.(assert(?:Almost)?Equal|assertNotEqual|assertTrue|assertFalse|assertRaises)\s*\(/g,
        )) {
          const p = splitTopArgs(c.inner);
          if (/Equal$/.test(c.kind) && !c.kind.includes('Not') && p.length >= 2) pf(p[0], p[1], false, c.raw);
          else if (c.kind === 'assertNotEqual' || c.kind === 'assertRaises') pf(p[0] || '', p[1] || '', true, c.raw);
          else if (p.length) pe(p[0], c.kind === 'assertTrue' ? 'True' : 'False', c.kind === 'assertFalse', c.raw);
        }
        for (const am of body.matchAll(/^\s*assert\s+([^\r\n]+)$/gm))
          pe(am[1].split(/,(?=\s*['"])/)[0].trim(), 'True', false, am[0]);
        if (/\bpytest\.raises\s*\(/.test(body)) pf(body, 'raises', true, 'pytest.raises(...)');
      } else if (kind === 'rs') {
        if (shouldPanic) pf(body, 'should_panic', true, '#[should_panic]');
        for (const c of extractParenCalls(body, /\b((?:debug_)?assert(?:_eq|_ne)?)!\s*\(/g)) {
          const [p, k] = [splitTopArgs(c.inner), c.kind.replace(/^debug_/, '')];
          if ((k === 'assert_eq' || k === 'assert_ne') && p.length >= 2) pf(p[0], p[1], k === 'assert_ne', c.raw);
          else if (k === 'assert' && p.length) {
            const mp = /^matches!\s*\(([\s\S]+)\)$/.exec(p[0].trim());
            const sp = mp ? splitTopArgs(mp[1]) : null;
            sp?.length >= 2 ? pf(sp[0], sp.slice(1).join(', '), false, c.raw) : pe(p[0], 'true', false, c.raw);
          }
        }
        for (const c of extractParenCalls(body, /\b(assert_[a-z0-9_]+)\s*\(/gi)) {
          const p = !/^assert_(?:eq|ne)$/i.test(c.kind) ? splitTopArgs(c.inner) : [];
          if (p.length) pf(p[0], p[1] || c.kind, false, c.raw);
        }
      } else if (kind === 'dart') {
        for (const c of extractParenCalls(body, /\b(expect)\s*\(/g)) {
          const p = splitTopArgs(c.inner);
          if (p.length >= 2) pf(p[0], p[1], /\b(?:throws|isNot|isFalse)\b/i.test(p[1]), c.raw);
        }
      } else if (kind === 'js') {
        for (const c of extractParenCalls(
          body,
          /\bassert\.(equal|strictEqual|deep(?:Strict)?Equal|not(?:Strict)?Equal|ok|throws|doesNotThrow|rejects|doesNotReject|match|doesNotMatch)\s*\(/g,
        )) {
          const p = splitTopArgs(c.inner);
          if (!p.length) continue;
          if (/^(?:equal|strictEqual|deep(?:Strict)?Equal|match)$/.test(c.kind) && p.length >= 2)
            pf(p[0], p[1], false, c.raw);
          else if (/^(?:not(?:Strict)?Equal|doesNotMatch)$/.test(c.kind) && p.length >= 2) pf(p[0], p[1], true, c.raw);
          else if (c.kind === 'throws' || c.kind === 'rejects') pf(p[0], c.kind, true, c.raw);
          else if (c.kind === 'ok') pe(p[0], 'true', false, c.raw);
          else pf(p[0], 'true', false, c.raw);
        }
        for (let em, expRe = /\bexpect\s*\(/g; (em = expRe.exec(body));) {
          const op = body.indexOf('(', em.index);
          const cl = scanBalancedBlock(body, op, '(', ')');
          if (cl <= op) continue;
          const mm =
            /^\s*(?:\.(resolves|rejects))?(?:\.(not))?\.(to(?:Be(?:Null|Undefined|Defined|Falsy|Truthy|GreaterThan(?:OrEqual)?|LessThan(?:OrEqual)?)?|(?:Strict)?Equal|Throw|Contain|Match|HaveLength))\s*\(/.exec(
              body.slice(cl + 1),
            );
          if (!mm) continue;
          const mop = cl + mm[0].length;
          const mcl = scanBalancedBlock(body, mop, '(', ')');
          if (mcl <= mop) continue;
          const neg =
            Boolean(mm[2]) || mm[1] === 'rejects' || /^(?:toThrow|toBeNull|toBeUndefined|toBeFalsy)$/.test(mm[3]);
          pf(
            body.slice(op + 1, cl),
            splitTopArgs(body.slice(mop + 1, mcl))[0] ||
              (mm[3] === 'toThrow' || mm[1] === 'rejects' ? 'throws' : neg ? 'false' : 'true'),
            neg,
            body.slice(em.index, mcl + 1),
          );
        }
      }
    }
  }
  const symsByFile = new Map();
  const paramsBySym = new Map();
  const filesBySym = new Map();
  const parseParamNames = (raw) =>
    splitTopArgs(String(raw || ''))
      .map((p) =>
        p
          .replace(/=[\s\S]*$/, '')
          .replace(/:[\s\S]*$/, '')
          .replace(/^(?:mut|ref|&|final|const|var|\.\.\.)\s+/g, '')
          .trim(),
      )
      .filter((p) => p && !/^(?:self|cls|this)$/.test(p));
  const extractFileSyms = (rel) => {
    if (symsByFile.has(rel)) return symsByFile.get(rel);
    const full = join(root, rel);
    if (!SOURCE_CODE_EXT_RE.test(rel) || !existsSync(full)) return [];
    const txt = readFileSync(full, 'utf8');
    const out = [
      ...new Set(
        [
          ...txt.matchAll(
            /\b(?:export\s+(?:default\s+)?(?:async\s+)?function|async\s+function|function|def|pub\s+fn|fn|export\s+(?:const|let|var|class)|const|final|var|class|struct)\s+([A-Za-z_]\w*)\b/g,
          ),
          ...txt.matchAll(/\bexports\.([A-Za-z_]\w*)\s*=/g),
        ]
          .map((m) => m[1])
          .filter((id) => !NATIVE_STOP.has(id.toLowerCase())),
      ),
    ];
    for (const fm of [
      ...txt.matchAll(/\b(?:function|def|fn)\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/g),
      ...txt.matchAll(/\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>/g),
    ]) {
      const k = fm[1].toLowerCase();
      if (!paramsBySym.has(k)) paramsBySym.set(k, { params: parseParamNames(fm[2]), file: rel });
    }
    for (const sym of out) {
      const k = sym.toLowerCase();
      if (!filesBySym.has(k)) filesBySym.set(k, new Set());
      filesBySym.get(k).add(normRelPosix(rel).toLowerCase());
    }
    symsByFile.set(rel, out);
    return out;
  };
  const bizSyms = [...new Set(bizArtifacts.flatMap(extractFileSyms))];
  const bizSet = new Set(bizSyms.map((s) => s.toLowerCase()));
  const symsOf = (t) => {
    const s = String(t || '').replace(
      /[A-Za-z0-9_.\-/\\]+\.(?:mjs|cjs|js|jsx|ts|tsx|py|rs|dart|sh|ps1|bat|cmd|json|md|txt)\b/gi,
      ' ',
    );
    const cjk = /[\u4e00-\u9fa5]/.test(s);
    const exp = new Set([...s.matchAll(/`([A-Za-z_]\w*)`/g), ...s.matchAll(/\b([A-Za-z_]\w*)\s*\(/g)].map((m) => m[1]));
    return [
      ...new Set(
        [...s.matchAll(/\b([A-Za-z_][A-Za-z0-9_]{2,})\b/g)]
          .map((m) => m[1])
          .filter((id) => {
            const l = id.toLowerCase();
            if (NATIVE_STOP.has(l)) return false;
            const [ie, ib] = [exp.has(id), bizSet.has(l)];
            return (
              !((/^[A-Z0-9]{2,}$/.test(id) || (cjk && /^[A-Z][a-z]+$/.test(id))) && !ie && !ib) &&
              (ie || ib || /_/.test(id) || /[a-z][A-Z]/.test(id) || /^[a-z][a-z0-9]{2,}$/.test(id))
            );
          }),
      ),
    ];
  };
  const ioPairsOf = (cl) => {
    const [out, seen] = [[], new Set()];
    for (const re of [
      /(?:输入|传入|参数|金额|价格|原价|值为?|给(?:定)?|input|given)\s*(?:为|是|=)?\s*(-?\d+(?:\.\d+)?)[^，,。；;\n]{0,16}?(?:必须|应该|应当|应|要|需|需要|must|should)?\s*(?:返回|输出|等于|得到|结果为|结果是|为|是|return(?:s)?|output(?:s)?|equal(?:s)?|yield(?:s)?|=|->|=>|→)\s*(-?\d+(?:\.\d+)?)/gi,
      /(-?\d+(?:\.\d+)?)\s*(?:->|=>|→)\s*(-?\d+(?:\.\d+)?)/g,
    ])
      for (const m of String(cl || '').matchAll(re)) {
        const k = `${m[1]}->${m[2]}`;
        if (!seen.has(k)) (seen.add(k), out.push({ input: Number(m[1]), expected: Number(m[2]) }));
      }
    return out;
  };
  const cSyms = [
    ...new Set([...symsOf(contract?.plainRequest || ''), ...reqs.flatMap((r) => symsOf(r.clause))]),
  ].filter((s) => bizSet.has(s.toLowerCase()));
  const plans = reqs.map((req) => {
    const [sem, mb, cs, pairs] = [
      analyzeRequirementClauseSemantics(req),
      bindingsByReqId?.get(req.id) || null,
      symsOf(req.clause),
      ioPairsOf(req.clause),
    ];
    const mbSyms = mb?.businessFiles?.length ? [...new Set(mb.businessFiles.flatMap(extractFileSyms))] : [];
    const allBounds = dedupeBounds(req.constraints?.numericBounds, sem.numericBounds);
    return {
      req,
      sem,
      mb,
      explicitSyms: cs,
      targets: cs.length ? cs : mbSyms.length ? mbSyms : cSyms.length ? cSyms : bizSyms,
      pairs,
      numericBounds: allBounds,
      boundNums: allBounds.flatMap((b) => unitScaleCandidates(b)),
      isAgg: !pairs.length && reqs.some((o) => o.id !== req.id && ioPairsOf(o.clause).length > 0),
    };
  });
  const byId = new Map();
  const unv = (gapReason) => ({ status: 'unverified', boundCases: [], boundAssertions: [], gapReason });
  const pack = (hits, tag, mb) => ({
    status: 'verified',
    verificationSource: mb
      ? 'engineering_binding_manifest'
      : `structured_${runnerKind}_${tag}${hasCounterfactual ? '_with_counterfactual' : ''}`,
    matchTag: `${runnerKind}_${tag}`,
    boundCases: [...new Set(hits.map((a) => a.testCase))],
    boundAssertions: hits.map((a) => ({
      testFile: a.testFile,
      testCase: a.testCase,
      callee: a.callee,
      argsRaw: a.argsRaw,
      expectedRaw: a.expectedRaw,
    })),
  });
  const childPending = (p) =>
    plans.some((c) => c.req.id !== p.req.id && c.pairs.length && byId.get(c.req.id)?.status !== 'verified');
  const eq = (a, b, tol = 1e-6) => Math.abs(a - b) <= tol;
  const evalP = (p, chkChild) => {
    const mb = p.mb;
    let pool = assertions;
    if (mb && (mb.testFiles?.length || mb.testCases?.length)) {
      const [tfSet, tcList] = [new Set(mb.testFiles || []), mb.testCases || []];
      pool = assertions.filter(
        (a) =>
          (!tfSet.size || tfSet.has(a.testFile)) &&
          (!tcList.length ||
            tcList.includes(a.testCase) ||
            tcList.some((c) => hasMatchedCaseIdentity(c, [a.testCase]))),
      );
      if (!pool.length) return unv(`绑定用例无断言 (${tcList.join(',')})`);
      if (
        mb.expected !== undefined &&
        mb.observed !== undefined &&
        JSON.stringify(mb.expected) !== JSON.stringify(mb.observed)
      )
        return unv('expected!=observed');
    }
    if (
      (p.req.constraints?.noTouchScopes || []).some((s) => s.target === 'other_modules') &&
      changedBizFiles?.length >= 1
    ) {
      const allowedFiles = new Set((mb?.businessFiles || []).map((x) => normRelPosix(x).toLowerCase()));
      for (const m of `${contract?.plainRequest || ''} ${p.req.clause || ''}`.matchAll(
        /\b([A-Za-z0-9_.\-/\\]+\.(?:mjs|cjs|js|jsx|ts|tsx|py|rs|dart|go|java|kt))\b/gi,
      )) {
        allowedFiles.add(normRelPosix(m[1]).toLowerCase());
      }
      const allowedTokens = new Set();
      for (const sym of [...p.explicitSyms, ...cSyms]) {
        const sl = sym.toLowerCase();
        allowedTokens.add(sl);
        const mapped = filesBySym.get(sl);
        if (mapped) for (const mf of mapped) allowedFiles.add(mf);
      }
      if (!allowedFiles.size && !allowedTokens.size) {
        return unv(`NO_TOUCH_SCOPE_AMBIGUOUS:${changedBizFiles.join(',')}`);
      }
      const inScope = (relPath) => {
        const low = normRelPosix(relPath).toLowerCase();
        if (allowedFiles.has(low)) return true;
        const baseNoExt = basename(low).replace(/\.[a-z0-9]+$/i, '');
        const segs = low.split('/').map((s) => s.replace(/\.[a-z0-9]+$/i, ''));
        return [...allowedTokens].some((tok) => baseNoExt === tok || segs.includes(tok));
      };
      const outOfScope = changedBizFiles.filter((f) => !inScope(f));
      if (outOfScope.length) return unv(`NO_TOUCH_SCOPE_VIOLATION:${outOfScope.join(',')}`);
    }
    const tl = new Set(p.targets.map((s) => s.toLowerCase()));
    const rel = pool.filter(
      (a) =>
        !tl.size ||
        (a.callee && tl.has(a.callee.toLowerCase())) ||
        a.exprIdentifiers.some((id) => tl.has(id.toLowerCase())),
    );
    if (!pool.length || !rel.length)
      return unv(!pool.length ? `无断言(${runnerKind})` : `未覆盖(${p.targets.join(',')})`);
    const relObs = (observedRecords || []).filter(
      (o) => !tl.size || [...tl].some((t) => o.context.toLowerCase().includes(t)) || observedRecords.length === 1,
    );
    const cl = String(p.req.clause || '');
    if (p.sem.isImmut) {
      const relTcs = new Set(rel.map((a) => a.testCase));
      const origRe = /^(?:orig|original|input|before|snapshot|source)\w*$/i;
      const arrEmptyRe = /\bdeep(?:Strict)?Equal\s*\([^)]*,\s*\[[^\]]*['"`]\s*['"`]/;
      const ih = pool.filter(
        (a) =>
          relTcs.has(a.testCase) &&
          ((a.rawIdentifiers || a.exprIdentifiers).some((id) => origRe.test(id)) ||
            /\b(?:orig|original|input|before|snapshot|source)\w*\b/i.test(a.rawAssertion) ||
            arrEmptyRe.test(a.rawAssertion)),
      );
      const ic = ih.filter((a) => !a.callee || !tl.has(a.callee.toLowerCase()));
      return ic.length || ih.some((a) => arrEmptyRe.test(a.rawAssertion))
        ? pack(ic.length ? ic : ih, 'immutability_bound', mb)
        : unv('缺不可变断言');
    }
    const parseArrLit = (raw) => {
      const m = /\[[^\[\]]*\]/.exec(String(raw || ''));
      if (!m) return null;
      try {
        const v = JSON.parse(m[0].replace(/'([^'\\]*(?:\\.[^'\\]*)*)'/g, (_, s) => JSON.stringify(s)));
        return Array.isArray(v) ? v : null;
      } catch {
        return null;
      }
    };
    const arrAsserts = (fn) =>
      rel
        .map((a) => ({ a, inA: parseArrLit(a.argsResolved || a.argsRaw), outA: parseArrLit(a.expectedRaw) }))
        .filter((x) => x.inA && x.outA && (!fn || fn(x)));
    const okP = (hits, tag, chk = false) =>
      chk && chkChild && childPending(p) ? unv('子需求未过') : pack(hits, tag, mb);
    if (p.sem.isDedup) {
      const aa = arrAsserts();
      if (aa.length) {
        const nv = (v) => (typeof v === 'string' ? `s:${v.trim()}` : `j:${JSON.stringify(v)}`);
        const hasDup = (arr) => {
          const vs = arr.filter((v) => !(typeof v === 'string' && !v.trim())).map(nv);
          return vs.length >= 2 && new Set(vs).size < vs.length;
        };
        const outDup = (arr) => new Set(arr.map(nv)).size < arr.length;
        if (aa.some(({ inA, outA }) => hasDup(inA) && (outDup(outA) || outA.length >= inA.length)))
          return unv('DEDUP_INVARIANT_VIOLATED');
        const good = aa.filter(({ inA, outA }) => {
          const inSet = new Set(inA.map(nv));
          return hasDup(inA) && !outDup(outA) && outA.length < inA.length && outA.every((v) => inSet.has(nv(v)));
        });
        return good.length
          ? pack(
              good.map((x) => x.a),
              'dedup_invariant_bound',
              mb,
            )
          : unv('缺去重断言');
      }
      const dh = rel.filter((a) =>
        (String(a.argsResolved || a.argsRaw).match(/\[[^\]]+\]/g) || []).some((arr) => {
          const it = [...arr.matchAll(/(['"`])([^'"`\r\n]+)\1/g)].map((m) => m[2].trim()).filter(Boolean);
          return it.length >= 2 && new Set(it).size < it.length;
        }),
      );
      return dh.length || rel.length >= 2 ? pack(dh.length ? dh : rel, 'idempotency_bound', mb) : unv('缺幂等断言');
    }
    if (p.sem.sortOrder) {
      const aa = arrAsserts(({ inA }) => inA.length >= 2 && inA.every((v) => typeof v === 'number'));
      if (!aa.length) return unv('SORT_ORDER_MISSING_ARRAY_ASSERTION');
      const sRef = (arr) => JSON.stringify([...arr].sort((a, b) => (p.sem.sortOrder === 'asc' ? a - b : b - a)));
      if (aa.some(({ inA, outA }) => JSON.stringify(outA) !== sRef(inA))) return unv('SORT_ORDER_INVARIANT_VIOLATED');
      const good = aa.filter(
        ({ inA, outA }) => JSON.stringify(inA) !== sRef(inA) && JSON.stringify(outA) === sRef(inA),
      );
      return good.length
        ? pack(
            good.map((x) => x.a),
            'sort_order_bound',
            mb,
          )
        : unv('SORT_ORDER_NEEDS_UNSORTED_INPUT');
    }
    if ((p.req.kind === 'filter_or_constraint' || /空密码|空用户名|空白|空值/.test(cl)) && BLANK_CLAUSE_RE.test(cl)) {
      const [eo, role, matched] = [
        p.sem.structuredRule?.expectedOutcome || { kind: 'reject_or_falsy' },
        p.sem.paramRole || null,
        [],
      ];
      let [sawWrong, sawAmb] = [false, false];
      for (const a of rel) {
        const st = inspectBlankArgForRole(a, role, paramsBySym).status;
        if (st === 'matched') matched.push(a);
        else if (st === 'wrong_param') sawWrong = true;
        else if (st === 'ambiguous') sawAmb = true;
      }
      if (!matched.length)
        return unv(
          sawAmb
            ? 'PARAM_ROLE_AMBIGUOUS_PENDING_REVIEW'
            : sawWrong
              ? `WRONG_PARAM_EMPTY:${role?.role || 'target'}`
              : '缺空值断言',
        );
      if (eo.kind === 'filter_out') return pack(matched, 'blank_guard_bound', mb);
      const badA = matched.find((a) => outcomeVsExpected(a.outcome, eo).contradicts);
      if (badA) return unv(`CONTRACT_EXPECTATION_MISMATCH:${badA.expectedRaw || badA.outcome}`);
      const badO = relObs.find((o) => o.hasEmpty && outcomeVsExpected(o.outcome, eo).contradicts);
      if (badO) return unv(`OBSERVED_EXPECTATION_MISMATCH:${badO.observedRaw}`);
      const good = matched.filter((a) => outcomeVsExpected(a.outcome, eo).matches);
      return good.length ? pack(good, 'blank_guard_bound', mb) : unv(`CONTRACT_EXPECTATION_UNMET:${eo.kind}`);
    }
    if (p.numericBounds?.length) {
      const boundHits = [];
      const pHint = p.targets
        .map((t) => (paramsBySym.get(t.toLowerCase())?.params || []).join(' '))
        .filter(Boolean)
        .join(' ');
      const allNums = [...rel.flatMap((a) => a.argsNumbers), ...relObs.flatMap((o) => o.numbers)].filter(
        Number.isFinite,
      );
      const pts = [
        ...rel.flatMap((a) => a.argsNumbers.map((x) => ({ x, outcome: a.outcome, src: 'test', a }))),
        ...relObs.flatMap((o) => o.numbers.map((x) => ({ x, outcome: o.outcome, src: 'observed' }))),
      ];
      for (const b of p.numericBounds) {
        const cands = unitScaleCandidates(b, pHint);
        const lim =
          cands.find((c) => allNums.some((n) => eq(n, c))) ||
          cands.find((c) => allNums.some((n) => n > 0 && n >= c * 0.05 && n <= c * 20)) ||
          cands[0];
        if (!Number.isFinite(lim)) return unv(`BOUNDARY_UNRESOLVED:${b.raw}`);
        const [isMax, inc] = [b.op === 'max' || b.op === 'lt', b.inclusive !== false];
        const isIn = (x) => (isMax ? (inc ? x <= lim + 1e-9 : x < lim - 1e-9) : inc ? x >= lim - 1e-9 : x > lim + 1e-9);
        const badOut = pts.find((pt) => !isIn(pt.x) && isAllowOutcome(pt.outcome));
        if (badOut) return unv(`BOUNDARY_OUT_OF_BOUNDS_ALLOWED:${badOut.x}>${lim}(${badOut.src})`);
        const badEdge = pts.find(
          (pt) => eq(pt.x, lim) && (inc ? isRejectOutcome(pt.outcome) : isAllowOutcome(pt.outcome)),
        );
        if (badEdge) return unv(`BOUNDARY_EDGE_CONTRADICTION:${badEdge.x}`);
        const outRej = pts.filter((pt) => pt.a && !isIn(pt.x) && isRejectOutcome(pt.outcome));
        if (!outRej.length) return unv(`BOUNDARY_MISSING_OUT_OF_BOUNDS_REJECTION:${b.raw}`);
        const inOk = pts.filter((pt) => pt.a && isIn(pt.x) && isAllowOutcome(pt.outcome));
        if (!inOk.length) return unv(`BOUNDARY_MISSING_IN_BOUNDS_ALLOW:${b.raw}`);
        if (!pts.some((pt) => pt.a && (eq(pt.x, lim) || Math.abs(pt.x - lim) <= Math.max(1, lim * 0.2))))
          return unv(`BOUNDARY_MISSING_EDGE_POINT:${lim}`);
        for (const pt of [...inOk, ...outRej]) boundHits.push(pt.a);
      }
      return pack([...new Set(boundHits)], 'numeric_bound_verified', mb);
    }
    if (p.pairs.length) {
      const [hits, miss] = [[], []];
      for (const pr of p.pairs) {
        const h = rel.find(
          (a) =>
            !a.isNegativeGuard &&
            a.argsNumbers.some((n) => eq(n, pr.input)) &&
            a.expectedNumbers.some((n) => eq(n, pr.expected)),
        );
        h ? hits.push(h) : miss.push(`${pr.input}->${pr.expected}`);
      }
      return miss.length ? unv(`缺IO:${miss.join(',')}`) : pack(hits, 'io_bound', mb);
    }
    const eo = p.sem.structuredRule?.expectedOutcome;
    if (eo) {
      if (eo.kind === 'multiply_ratio' || eo.kind === 'add_fixed') {
        const hits = rel.filter(
          (a) =>
            !a.isNegativeGuard &&
            a.argsNumbers.length &&
            a.expectedNumbers.length &&
            a.argsNumbers.some((x) =>
              eo.kind === 'multiply_ratio'
                ? Math.abs(x) > 1e-9 &&
                  a.expectedNumbers.some((y) => eq(x * eo.ratio, y, Math.max(1e-6, Math.abs(x * eo.ratio) * 0.01)))
                : a.expectedNumbers.some((y) => eq(x + eo.delta, y)),
            ),
        );
        return hits.length ? okP(hits, 'rule_bound', true) : unv(`缺规则:${eo.kind}`);
      }
      if (eo.kind === 'nullish') {
        const want = String(eo.value || 'null').toLowerCase();
        const isNull = /^(?:null|none|nil)$/.test(want);
        const hits = rel.filter((a) => {
          const raw = String(a.expectedRaw || '')
            .trim()
            .toLowerCase();
          return !a.isNegOp && (isNull ? /^(?:null|none|nil)$/.test(raw) : raw === want);
        });
        return hits.length ? okP(hits, 'nullish_bound', true) : unv(`缺规则:nullish(${want})`);
      }
      if (/^(?:boolean|throws|reject_or_falsy|allow_or_truthy)$/.test(eo.kind)) {
        const bad = rel.find((a) => outcomeVsExpected(a.outcome, eo).contradicts);
        const hits = rel.filter((a) => outcomeVsExpected(a.outcome, eo).matches);
        return hits.length
          ? okP(hits, 'outcome_bound', true)
          : unv(bad ? `CONTRACT_EXPECTATION_MISMATCH:${bad.expectedRaw}` : `缺规则:${eo.kind}`);
      }
      if (eo.kind === 'filter_out' && /空格|空白|\btrim\b/i.test(cl)) {
        const tp = rel.filter((a) => a.argsStrings.length && a.expectedStrings.length);
        if (tp.length) {
          if (tp.some((a) => a.argsStrings.some((s) => s !== s.trim() && a.expectedStrings.includes(s))))
            return unv('TRIM_INVARIANT_VIOLATED');
          const good = tp.filter((a) =>
            a.argsStrings.some((s) => s !== s.trim() && a.expectedStrings.includes(s.trim())),
          );
          return good.length ? pack(good, 'trim_bound', mb) : unv('缺去空格断言');
        }
      }
    }
    const anchors = [...new Set([...p.sem.numericAnchors, ...p.boundNums])];
    if (anchors.length) {
      const hits = rel.filter((a) =>
        anchors.some(
          (anc) =>
            a.argsNumbers.some((x) => eq(x, anc)) ||
            a.expectedNumbers.some((y) => eq(y, anc)) ||
            a.argsNumbers.some((x) => a.expectedNumbers.some((y) => eq(Math.abs(y - x), anc))),
        ),
      );
      return hits.length ? pack(hits, 'anchor_bound', mb) : unv(`缺约束:${anchors.join(',')}`);
    }
    const conc = rel.filter(
      (a) => (a.expectedNumbers.length || a.expectedStrings.length || a.isNegativeGuard || a.callee) && a.expectedRaw,
    );
    return !conc.length || (chkChild && childPending(p)) ? unv('缺具体断言') : pack(conc, 'symbol_bound', mb);
  };
  for (const p of plans) if (!p.isAgg) byId.set(p.req.id, evalP(p, false));
  for (const p of plans) if (p.isAgg) byId.set(p.req.id, evalP(p, true));
  return { assertions, byId };
}

function clauseRelatesToEntrypoint(req, declaredEps) {
  if (!req || req.kind !== 'functional_goal' || !Array.isArray(declaredEps) || declaredEps.length === 0) return false;
  const cl = String(req.clause || '')
    .replace(/\\/g, '/')
    .toLowerCase();
  if (!cl) return false;
  for (const ep of declaredEps) {
    const script = String(ep?.scriptRelPath || '')
      .replace(/\\/g, '/')
      .toLowerCase();
    const base = script ? script.split('/').pop() : '';
    const spec = String(ep?.rawSpec || '')
      .replace(/\\/g, '/')
      .toLowerCase();
    const npmName = String(ep?.npmScriptName || '').toLowerCase();
    if (
      (script && cl.includes(script)) ||
      (base && cl.includes(base)) ||
      (spec && cl.includes(spec)) ||
      (npmName && cl.includes(npmName))
    ) {
      return true;
    }
  }
  return /(?:入口|命令行|\bcli\b|正常退出|执行命令|运行脚本|entrypoint)/i.test(cl);
}

function checkPlatCovered(plat, passDoc, testSources, artifacts, expProof) {
  const bodies = testSources.map(stripTestNoise).join('\n');
  if (plat === 'desktop-or-cli' || plat === 'cli')
    return /\bassert(?:_eq|_ne|Equal|True|False|Raises)?\b|\bexpect\s*\(|process\.exit/.test(bodies);
  if (expProof && typeof expProof === 'object') {
    if (expProof.verified === false) return false;
    if (expProof.verified === true && expProof.evidencePath) return true;
  }
  const blob = `${Array.isArray(passDoc?.command) ? passDoc.command.join(' ') : ''}\n${passDoc?.stdout || ''}\n${bodies}`;
  if (plat === 'android')
    return (
      artifacts.some((p) => /(?:^|\/)android\/|AndroidManifest\.xml$|build\.gradle|\.(?:apk|aab)$/i.test(p)) &&
      /\b(?:adb|apksigner|gradlew|gradle|kotlinc|emulator)\b|\.apk\b/i.test(blob)
    );
  if (plat === 'web')
    return (
      artifacts.some((p) =>
        /(?:^|\/)(?:web|dist-web|public)\/|\.(?:html|htm|css|tsx|jsx|vue|svelte)$|vite\.config|webpack\.config/i.test(
          p,
        ),
      ) && /\b(?:playwright|puppeteer|JSDOM|happy-dom|webdriver|chromium|document\.|window\.)\b/i.test(blob)
    );
  if (plat === 'windows-desktop') {
    const nat =
      ['cargo', 'flutter', 'pytest', 'unittest'].includes(passDoc?.testSummary?.runnerKind || '') &&
      Number(passDoc?.testSummary?.realPassedCount || 0) >= 1 &&
      !passDoc?.testSummary?.isSyntaxOnly;
    return (
      artifacts.some((p) =>
        /(?:^|\/)src-tauri\/|\.(?:rs|exe|msi|dart|py)$|tauri\.conf\.json$|Cargo\.toml$|pubspec\.yaml$/i.test(p),
      ) &&
      (nat || /\b(?:cargo\s+test|tauri\s+build)\b|\.exe\b/i.test(blob))
    );
  }
  return plat === 'ios'
    ? artifacts.some((p) => /(?:^|\/)ios\/|\.(?:swift|m|mm|ipa|xcodeproj)$|Podfile$/i.test(p)) &&
        /\b(?:xcodebuild|simctl)\b|\.ipa\b/i.test(blob)
    : testSources.length > 0;
}

function runQaGate({ root, auditDir, taskId, qaReports = [], auditQaReports = true, qaAuditOptions = {} }) {
  if (!auditQaReports) return { blocked: false, summary: null };
  const list = Array.isArray(qaReports) ? qaReports : [];
  const inline = list.filter((x) => x && typeof x === 'object');
  const exp = list.filter((x) => typeof x === 'string' && x.trim()).map((s) => s.trim());
  const paths = exp.length || inline.length ? exp : discoverProjectQaReports(root, auditDir);
  if (!inline.length && !paths.length) return { blocked: false, summary: null };
  const qa = auditQaReport({
    reports: inline,
    reportPaths: paths,
    projectDir: root,
    auditDir,
    options: qaAuditOptions,
  });
  if (!qa.ok)
    return {
      blocked: true,
      failure: {
        ok: false,
        code: 'DELIVERY_QA_REPORT_FAKE_GREEN_DETECTED',
        taskId,
        qaAudit: qa,
        violations: qa.violations,
        reason: `QA 假绿(${Object.keys(qa.summaryByCode).join(',') || qa.code})`,
      },
    };
  return {
    blocked: false,
    summary: {
      ok: true,
      reportCount: qa.reportCount,
      auditedSources: qa.auditedSources,
      violationCount: 0,
      summaryByCode: {},
      surfaceSummary: qa.surfaceSummary,
      visualSummary: qa.visualSummary,
      contentIntegritySummary: qa.contentIntegritySummary,
      visualInspectionSummary: qa.visualInspectionSummary,
    },
  };
}

function checkUnflushedPendingDelivery(root) {
  const sp = getGateStatePath(root);
  if (!loadGateState(sp, root).hasUnflushedPendingEvents) return null;
  const dr = drainPendingGateEvents(sp, root, { maxWaitMs: 30 });
  return dr.ok ? null : `${dr.remaining}:${dr.code || 'STATE_LOCK_BUSY'}`;
}

export function evaluateTaskDelivery({
  projectDir,
  taskId,
  requirementProofs = {},
  platformProofs = {},
  artifactBindings = {},
  unverifiedItems = [],
  pendingDecisions = [],
  cleanReplayVerified = false,
  allowAutoEntrypointProbe = true,
  humanRelayCount = 0,
  midTaskTechQuestions = 0,
  qaReports = [],
  auditQaReports = true,
  qaAuditOptions = {},
  bindingManifestPath = '',
  requireFullAcceptRobot = undefined,
}) {
  if (!projectDir || !taskId) throw new Error('DELIVERY_ARGS_REQUIRED');
  const fail = (code, reason, extra = {}) => ({ ok: false, code, reason, ...extra });
  const root = resolve(projectDir);
  const ci = findExistingContract(root, taskId);
  if (!ci) return fail('DELIVERY_MISSING_CONTRACT', `缺合同:${taskId}`);
  const { contract, auditDir } = ci;
  const curHashes = collectProjectSourceHashes(root);
  const metrics = readTaskInteractionMetrics(auditDir, taskId, { humanRelayCount, midTaskTechQuestions });
  const cleanUnv = trimList(unverifiedItems);
  if (cleanUnv.length)
    return fail('DELIVERY_UNVERIFIED_GAPS_REMAINING', `未验:${cleanUnv.join(';')}`, {
      unverifiedItems: cleanUnv,
      metrics,
    });
  const lp = join(auditDir, `verify-latest-${taskId}.json`);
  const ls = safeReadJson(lp, null);
  if (ls && ls.ok !== true)
    return fail('DELIVERY_INVALIDATED_BY_LATEST_FAILURE', `最新失败:${ls.code}`, {
      latestFailureCode: ls.code || 'VERIFY_FAILED',
      metrics,
    });
  const passPath = join(auditDir, `verify-pass-${taskId}.json`);
  if (contract.readOnly) {
    const roDiff = diffHashMaps(contract.sourceSnapshotBefore, curHashes);
    if (roDiff.drifted.length)
      return fail('DELIVERY_READ_ONLY_SOURCE_MUTATED', '只读变动', { drifted: roDiff.drifted });
    const uPath = join(auditDir, `verify-unexecuted-${taskId}.json`);
    if (existsSync(uPath) && !existsSync(passPath))
      return fail('READ_ONLY_VERIFICATION_UNEXECUTED_GAP', '只读未执行', {
        verificationStatus: 'UNEXECUTED',
        originalPreserved: true,
        reportPath: uPath,
      });
  }
  if (!existsSync(passPath)) return fail('DELIVERY_MISSING_VERIFY_PASS', `缺 verify-pass-${taskId}.json`);
  const passDoc = safeReadJson(passPath, {});
  if (!verifyReceiptSignature(passDoc, root)) return fail('DELIVERY_VERIFY_PASS_SIGNATURE_INVALID', '签名无效');
  if (passDoc.invalidatedByLaterFailure || passDoc.ok !== true)
    return fail('DELIVERY_INVALIDATED_BY_LATEST_FAILURE', '最新未过', {
      latestFailureCode: passDoc.invalidatedCode || 'VERIFY_FAILED',
    });
  if (passDoc.deliveryBlockedCode)
    return fail(passDoc.deliveryBlockedCode, passDoc.deliveryBlockedReason || passDoc.deliveryBlockedCode, {
      unverifiedItems: passDoc.deliveryBlockedUnverifiedItems || cleanUnv,
    });
  if (contract.readOnly) {
    const roQa = runQaGate({ root, auditDir, taskId, qaReports, auditQaReports, qaAuditOptions });
    return roQa.blocked
      ? roQa.failure
      : {
          ok: true,
          code: 'DELIVERY_QUALIFIED_READ_ONLY',
          taskId,
          contractRevision: contract.revision || 1,
          originalPreserved: true,
          bossBriefLines: buildBossDeliveryReport({
            outcomeSummary: `只读审计完成（${contract.plainRequest}），源码零改动`,
            passedTestsCount: passDoc.testSummary?.realPassedCount || 1,
            manifestSha256: passDoc.manifestSha256,
            cleanReplayVerified,
            evidencePath: passPath,
            unverifiedItems: cleanUnv,
            pendingDecisions,
          }),
          metrics,
          ...(roQa.summary ? { qaAudit: roQa.summary } : {}),
        };
  }
  if (
    passDoc.deliveryQualified === false ||
    passDoc.validForCurrentContract === false ||
    passDoc.supersededByContractRevision ||
    (contract.supersededVerifyPassHashes || []).includes(sha256File(passPath)) ||
    Number(passDoc.contractRevision || 1) !== Number(contract.revision || 1)
  )
    return fail('DELIVERY_STALE_VERIFY_PASS_SUPERSEDED_BY_AMENDMENT', '修订未重验', {
      expectedRevision: contract.revision || 1,
      actualRevision: passDoc.contractRevision || 1,
    });
  const curContractSha = ci.jsonPath ? sha256File(ci.jsonPath) : null;
  if (!curContractSha || !passDoc.contractSha256 || passDoc.contractSha256 !== curContractSha)
    return fail('DELIVERY_CONTRACT_TAMPERED_OR_DRIFTED', '合同哈希漂移', {
      expectedContractSha256: passDoc.contractSha256 || null,
      actualContractSha256: curContractSha,
    });
  const mScan = collectMandatoryRegressionEntries(root, auditDir, curHashes);
  if (!mScan.ok)
    return fail('MANDATORY_REGRESSION_MANIFEST_OR_FILE_MISSING', '回归清单损坏', { manifestIssues: mScan.issues });
  const verMap = new Map((passDoc.mandatoryRegressionsVerified || []).map((x) => [x.relPath, x]));
  const execSet = new Set([...(passDoc.executedTestFiles || []), ...verMap.keys()]);
  for (const reg of mScan.entries) {
    if (!execSet.has(reg.relPath))
      return fail('DELIVERY_MANDATORY_REGRESSION_NOT_EXECUTED', `回归未跑:${reg.relPath}`, {
        missingRegression: reg.relPath,
      });
    if (reg.requiredCases?.length) {
      const rc = new Set([
        ...(passDoc.testSummary?.passedCases || []),
        ...(verMap.get(reg.relPath)?.passedCases || []),
      ]);
      const miss = reg.requiredCases.find((c) => !hasMatchedCaseIdentity(c, rc));
      if (miss)
        return fail('DELIVERY_MANDATORY_REGRESSION_CASE_MISSING', `回归用例缺:${miss}`, {
          missingRegression: reg.relPath,
          missingCase: miss,
        });
    }
  }
  const fChk = verifyFrozenCandidateUnchanged(root, taskId);
  const pDrift = diffHashMaps(passDoc.frozenFiles, curHashes);
  if (!fChk.ok || pDrift.drifted.length)
    return fail('DELIVERY_EVIDENCE_INVALIDATED_BY_SOURCE_DRIFT', '验后源码漂移', {
      drifted: fChk.drifted.length ? fChk.drifted : pDrift.drifted,
    });
  const ts = passDoc.testSummary || {};
  const unexpSkip = typeof ts.unexpectedSkipCount === 'number' ? ts.unexpectedSkipCount : Number(ts.skipCount || 0);
  if (
    ts.isSyntaxOnly ||
    ts.isReadOnlyTextInspection ||
    unexpSkip > 0 ||
    ts.todoCount > 0 ||
    (ts.isTestRunner && ts.realPassedCount <= 0)
  )
    return fail('DELIVERY_TEST_SUMMARY_NOT_STRICT_PASS', '存在跳过或零通过', { testSummary: ts });
  const verifiedArtifacts = {};
  for (const [k, info] of Object.entries(artifactBindings || {})) {
    const p = typeof info === 'string' ? info : info?.path;
    const full = p ? resFrom(root, String(p)) : '';
    if (!full || !existsSync(full)) return fail('DELIVERY_ARTIFACT_MISSING', `缺制品:${k}`, { artifact: k });
    if (statSync(full).isDirectory()) {
      const bc = info?.manifestPath
        ? verifyDeliveryBundleIntegrity({
            bundleDir: full,
            manifestPath: resFrom(root, info.manifestPath),
            requirePureLf: Boolean(info.requirePureLf),
            minFileCount: Number(info.minFileCount) || 1,
          })
        : null;
      if (bc && !bc.ok) return fail('DELIVERY_BUNDLE_INTEGRITY_FAILED', '包校验失败', { artifact: k, bundleCheck: bc });
      const df = bc ? null : collectProjectSourceHashes(full);
      const cnt = bc ? bc.actualFileCount : Object.keys(df).length;
      if (!cnt) return fail('DELIVERY_EMPTY_ARTIFACT_DIRECTORY', '制品空目录', { artifact: k });
      verifiedArtifacts[k] = {
        path: String(p),
        treeSha256: bc ? bc.actualTreeSha256 : sha256Text(JSON.stringify(df)),
        fileCount: cnt,
      };
    } else {
      const sha = sha256File(full);
      if (info?.expectedSha256 && sha !== String(info.expectedSha256).toLowerCase())
        return fail('DELIVERY_ARTIFACT_HASH_MISMATCH', '制品哈希错', { artifact: k });
      verifiedArtifacts[k] = { path: String(p), sha256: sha };
    }
  }
  const allExecFiles = [
    ...new Set([
      ...(passDoc.executedTestFiles || []),
      ...(passDoc.mandatoryRegressionsVerified || []).map((x) => x.relPath),
    ]),
  ];
  const bizArtifacts = Object.keys(passDoc.frozenFiles || {}).filter(
    (rel) =>
      !TEST_FILE_RE.test(rel) &&
      !allExecFiles.includes(rel) &&
      !rel.endsWith('regression-manifest.json') &&
      !/\.md$/i.test(rel) &&
      !(
        SOURCE_CODE_EXT_RE.test(rel) &&
        existsSync(join(root, rel)) &&
        /['"]node:test['"]/.test(readFileSync(join(root, rel), 'utf8').slice(0, 1024))
      ),
  );
  for (const rel of bizArtifacts)
    if (!verifiedArtifacts[rel]) verifiedArtifacts[rel] = { path: rel, sha256: passDoc.frozenFiles[rel] };
  if (!Object.keys(verifiedArtifacts).length) return fail('DELIVERY_EMPTY_ARTIFACTS', '无业务制品');
  const allReqs = Array.isArray(contract.requirements) ? contract.requirements : [];
  const deferredReqs = allReqs.filter((r) => r?.status === 'DEFERRED');
  const reqs = allReqs.filter((r) => r && r.status !== 'DEFERRED');
  const defSummaries = deferredReqs.map((r) => ({
    id: r.id,
    clause: r.clause,
    reason: r.deferredReason || '',
    phase: r.deferredPhase || 'phase-2',
  }));
  if (allReqs.length && !reqs.length)
    return fail('DELIVERY_ALL_REQUIREMENTS_DEFERRED_REJECTED', '需求全延后', {
      deferredRequirements: defSummaries,
    });
  const allPassedCases = [
    ...new Set([
      ...(ts.passedCases || []),
      ...(passDoc.mandatoryRegressionsVerified || []).flatMap((x) => x.passedCases || []),
    ]),
  ];
  const bindingManifest = loadAndVerifyRequirementBindingManifest({
    root,
    auditDir,
    taskId,
    contract,
    passDoc,
    allExecutedFiles: allExecFiles,
    allPassedCases,
    explicitPath: bindingManifestPath,
  });
  if (bindingManifest.present && !bindingManifest.ok)
    return fail('DELIVERY_BINDING_MANIFEST_INVALID', bindingManifest.reason, {
      manifestPath: bindingManifest.manifestPath,
      errors: bindingManifest.errors,
    });
  const { robotReadiness, appPlatforms, required: reqRobot } = resolveRobotReq(root, requireFullAcceptRobot);
  if (reqRobot && !robotReadiness.validEntries.length)
    return fail('DELIVERY_MISSING_FULL_ACCEPT_ROBOT', '缺全功能机器人', { taskId, robotReadiness, appPlatforms });
  const testSources = allExecFiles
    .map((rel) => (existsSync(join(root, rel)) ? readFileSync(join(root, rel), 'utf8') : ''))
    .filter(Boolean);
  const totalRealPassed = Math.max(
    Number(ts.realPassedCount) || 0,
    (passDoc.mandatoryRegressionsVerified || []).reduce((a, x) => a + (Number(x.passedCount) || 0), 0),
    allPassedCases.length,
  );
  if (totalRealPassed <= 0) return fail('DELIVERY_NO_EXECUTABLE_VERIFICATION_EVIDENCE', '零通过用例');
  const declaredEps = contract.declaredEntrypoints?.length
    ? contract.declaredEntrypoints
    : extractDeclaredEntrypoints(contract.plainRequest || '', root);
  const effContract = {
    ...contract,
    declaredEntrypoints: declaredEps,
    declaredOutputTargets: [
      ...new Set([
        ...(contract.declaredOutputTargets || extractDeclaredOutputTargets(contract.plainRequest || '')),
        ...declaredEps.flatMap((e) => e.inlineOutputTargets || []),
      ]),
    ],
  };
  const epCheck = declaredEps.length
    ? verifyDeclaredEntrypoints({
        root,
        auditDir,
        taskId,
        contract: effContract,
        executedTestSources: testSources,
        allowAutoEntrypointProbe,
      })
    : { ok: true, code: 'NO_DECLARED_ENTRYPOINTS', results: [], evidencePath: null };
  if (!epCheck.ok)
    return fail(epCheck.code, epCheck.reason, {
      entrypointEvidencePath: epCheck.evidencePath || null,
      entrypointResults: epCheck.results || [],
      failedEntrypoints: epCheck.failedEntries || [],
      unverifiedEntrypoints: epCheck.unverifiedEntries || [],
      metrics,
    });
  const allCPlats = contract.impactedPlatforms?.length ? contract.impactedPlatforms : ['desktop-or-cli'];
  const activeP = new Set(reqs.flatMap((r) => r.impactedPlatforms || []));
  const defP = new Set(deferredReqs.flatMap((r) => r.impactedPlatforms || []));
  const deferredPlatforms = [...new Set([...allCPlats, ...defP])].filter((p) => defP.has(p) && !activeP.has(p));
  const impactedPlatforms = allCPlats.filter((p) => !deferredPlatforms.includes(p));
  const robotCheck = reqRobot
    ? evaluateFullAcceptReceipts({
        root,
        auditDir,
        passDoc,
        currentHashes: curHashes,
        impactedPlatforms,
        validRobotEntries: robotReadiness.validEntries,
        qaAuditOptions,
      })
    : null;
  const unverifiedPlatforms = [];
  const platformBindings = {};
  const artKeys = Object.keys(verifiedArtifacts);
  for (const plat of impactedPlatforms) {
    const robotOk = Boolean(robotCheck?.ok && robotCheck.coversPlatform(plat));
    if (
      bindingManifest.boundPlatforms.has(plat) ||
      robotOk ||
      (declaredEps.length > 0 && (plat === 'cli' || plat === 'desktop-or-cli')
        ? epCheck.ok
        : checkPlatCovered(plat, passDoc, testSources, artKeys, platformProofs?.[plat]))
    )
      platformBindings[plat] = {
        verified: true,
        candidateManifestSha256: passDoc.manifestSha256,
        executedTests: allExecFiles,
        ...(bindingManifest.boundPlatforms.has(plat)
          ? { verificationSource: 'engineering_binding_manifest' }
          : robotOk
            ? { verificationSource: 'full_accept_robot_receipt' }
            : {}),
      };
    else unverifiedPlatforms.push(plat);
  }
  const unverifiedReqs = [];
  const requirementBindings = {};
  const requirementGapDetails = {};
  let requirementEvidencePath = null;
  const structuredReqs = [];
  const bindingsForEval = new Map();
  const changedBizSet = new Set(
    isPlainObject(contract.sourceSnapshotBefore)
      ? diffHashMaps(contract.sourceSnapshotBefore, curHashes).drifted.filter(
          (r) => !TEST_FILE_RE.test(r) && !/\.md$/i.test(r),
        )
      : [],
  );
  if (existsSync(join(root, '.git'))) {
    try {
      const gr = spawnCommandCrossPlatform('git', ['-C', root, 'status', '--porcelain'], {
        cwd: root,
        encoding: 'utf8',
        windowsHide: true,
        timeout: 3000,
      });
      if (gr.status === 0 && gr.stdout) {
        for (const line of gr.stdout.split(/\r?\n/)) {
          if (!line.trim()) continue;
          const body = line.slice(3).trim();
          const parts = body.includes(' -> ') ? body.split(' -> ') : [body];
          for (const part of parts) {
            const rel = normRelPosix(part.replace(/^"|"$/g, ''));
            if (rel && rel !== '.audit' && !rel.startsWith('.audit/') && !TEST_FILE_RE.test(rel) && !/\.md$/i.test(rel))
              changedBizSet.add(rel);
          }
        }
      }
    } catch {}
  }
  const changedBizFiles = [...changedBizSet].sort();
  const qaDocsForObs = [];
  for (const r of robotCheck?.validReceipts || []) {
    for (const qp of r.qaReportPaths || []) {
      const d = safeReadJson(qp, null);
      if (d) qaDocsForObs.push(d);
    }
    if (Array.isArray(r.targetProcessWitness?.records)) {
      for (const w of r.targetProcessWitness.records) {
        qaDocsForObs.push({
          observed: w.stdoutSample,
          command: [w.command, ...(w.args || [])].join(' '),
          args: w.args,
          name: w.label || w.command,
        });
      }
    }
  }
  const observedRecords = collectObservedReadbacks(qaDocsForObs, bindingManifest);
  const mkReqBind = (req, extra) => ({
    clause: req.clause,
    kind: req.kind,
    candidateManifestSha256: passDoc.manifestSha256,
    artifacts: artKeys,
    ...extra,
  });
  for (const req of reqs) {
    const mb = bindingManifest.verifiedByReqId.get(req.id);
    if (mb) {
      if (mb.testCases?.length && mb.testFiles?.length) {
        bindingsForEval.set(req.id, mb);
        structuredReqs.push(req);
      } else {
        requirementBindings[req.id] = mkReqBind(req, {
          verificationSource: 'engineering_binding_manifest',
          manifestPath: mb.manifestPath,
          executedTests: mb.executedTests,
          passedCases: mb.testCases,
          boundCases: mb.testCases,
          runtimeReceipts: mb.runtimeReceipts,
          qaReports: mb.qaReports,
          artifacts: mb.businessFiles.length ? mb.businessFiles : artKeys,
          ...(mb.note ? { note: mb.note } : {}),
        });
      }
      continue;
    }
    const ep = requirementProofs?.[req.id];
    if (ep) {
      ep.verified === true && (!ep.testCase || allPassedCases.includes(ep.testCase))
        ? (requirementBindings[req.id] = mkReqBind(req, { verifiedBy: ep.testCase || ep.evidencePath }))
        : unverifiedReqs.push(req.id);
      continue;
    }
    if (declaredEps.length > 0 && epCheck.ok && clauseRelatesToEntrypoint(req, declaredEps)) {
      requirementBindings[req.id] = mkReqBind(req, {
        verificationSource: 'declared_entrypoint_probe',
        executedTests: allExecFiles,
        passedCases: allPassedCases,
      });
      continue;
    }
    structuredReqs.push(req);
  }
  if (structuredReqs.length) {
    const lIdx = safeReadJson(join(auditDir, 'lessons-regression-index.json'), []);
    const hasCf =
      Array.isArray(lIdx) &&
      lIdx.some((it) => it?.taskId === taskId && it.counterfactualReintroduction?.verified === true);
    const { assertions, byId } = evaluateStructuredClauseSet({
      root,
      reqs: structuredReqs,
      contract: effContract,
      executedFiles: allExecFiles,
      allPassedCases,
      runnerKind: ts.runnerKind || 'node-test',
      bizArtifacts,
      hasCounterfactual: hasCf,
      bindingsByReqId: bindingsForEval,
      changedBizFiles,
      observedRecords,
    });
    const reqEv = {};
    for (const req of structuredReqs) {
      const mb = bindingsForEval.get(req.id);
      const r = byId.get(req.id) || { status: 'unverified', boundCases: [], boundAssertions: [], gapReason: '未匹配' };
      const baseEv = { reqId: req.id, clause: req.clause, kind: req.kind, status: r.status };
      if (r.status === 'verified') {
        requirementBindings[req.id] = mkReqBind(req, {
          verificationSource: r.verificationSource,
          ...(mb && { manifestPath: mb.manifestPath }),
          executedTests: mb?.executedTests || allExecFiles,
          passedCases: r.boundCases,
          boundCases: r.boundCases,
          boundAssertions: r.boundAssertions,
          artifacts: mb?.businessFiles?.length ? mb.businessFiles : artKeys,
          ...(mb?.note && { note: mb.note }),
        });
        reqEv[req.id] = {
          ...baseEv,
          verificationSource: r.verificationSource,
          candidateManifestSha256: passDoc.manifestSha256,
          passedCases: r.boundCases,
          boundAssertions: r.boundAssertions,
        };
      } else {
        unverifiedReqs.push(req.id);
        requirementGapDetails[req.id] = r.gapReason;
        reqEv[req.id] = { ...baseEv, gapReason: r.gapReason };
      }
    }
    requirementEvidencePath = join(auditDir, `requirement-evidence-${taskId}.json`);
    atomicWriteJson(requirementEvidencePath, {
      schema: 2,
      ok: !unverifiedReqs.length,
      taskId,
      runnerKind: ts.runnerKind || 'node-test',
      contractRevision: contract.revision || 1,
      manifestSha256: passDoc.manifestSha256,
      recordedAt: new Date().toISOString(),
      counterfactualVerified: hasCf,
      extractedAssertionCount: assertions.length,
      requirements: reqEv,
      behaviorFailures: [],
    });
  }
  if (unverifiedPlatforms.length)
    return reqRobot && robotCheck && !robotCheck.ok
      ? fail(robotCheck.code, robotCheck.reason, {
          taskId,
          robotReadiness,
          unverifiedPlatforms,
          rejectedReceipts: robotCheck.rejectedReceipts,
        })
      : fail('DELIVERY_PLATFORM_UNVERIFIED', `缺平台证据:${unverifiedPlatforms.join(',')}`, {
          unverifiedPlatforms,
          unverifiedRequirements: unverifiedReqs,
        });
  if (unverifiedReqs.length)
    return fail('DELIVERY_REQUIREMENT_UNVERIFIED', `需求未覆盖:${unverifiedReqs.join(',')}`, {
      unverifiedPlatforms: [],
      unverifiedRequirements: unverifiedReqs,
      requirementGapDetails,
      requirementEvidencePath,
    });
  const pendErr = checkUnflushedPendingDelivery(root);
  if (pendErr) return fail('DELIVERY_STATE_LOCK_BUSY_PENDING_EVENTS', `未落盘事件(${pendErr})`);
  if (reqRobot && robotCheck && !robotCheck.ok)
    return fail(robotCheck.code, robotCheck.reason, {
      taskId,
      robotReadiness,
      rejectedReceipts: robotCheck.rejectedReceipts,
    });
  const qaGate = runQaGate({ root, auditDir, taskId, qaReports, auditQaReports, qaAuditOptions });
  if (qaGate.blocked) return qaGate.failure;
  const deliveryReportPath = join(auditDir, `delivery-qualified-${taskId}.json`);
  const bossBriefLines = buildBossDeliveryReport({
    outcomeSummary: contract.plainRequest,
    passedTestsCount: totalRealPassed,
    manifestSha256: passDoc.manifestSha256,
    cleanReplayVerified,
    evidencePath: deliveryReportPath,
    unverifiedItems: cleanUnv,
    pendingDecisions,
    deferredRequirements: defSummaries,
    deferredPlatforms,
  });
  const deliveryDoc = {
    ok: true,
    schema: 3,
    taskId,
    contractRevision: contract.revision || 1,
    qualifiedAt: new Date().toISOString(),
    manifestSha256: passDoc.manifestSha256,
    requirementsCount: reqs.length,
    requirementBindings,
    deferredRequirements: defSummaries,
    deferredPlatforms,
    requirementEvidencePath,
    platformBindings,
    entrypointEvidencePath: epCheck.evidencePath || null,
    entrypointVerifications: epCheck.results || [],
    artifactBindingsVerified: verifiedArtifacts,
    passedCases: allPassedCases,
    totalRealPassed,
    mandatoryRegressionsVerified: passDoc.mandatoryRegressionsVerified || [],
    unverifiedItems: cleanUnv,
    pendingDecisions,
    metrics,
    ...(bindingManifest.present ? { bindingManifestPath: bindingManifest.manifestPath } : {}),
    ...(robotCheck?.ok ? { fullAcceptRobotVerification: robotCheck.summary } : {}),
    ...(qaGate.summary ? { qaAudit: qaGate.summary } : {}),
    bossBriefLines,
  };
  writeProtectedAuditFile(root, deliveryReportPath, deliveryDoc);
  const cbObj = safeReadJson(join(auditDir, 'circuit-breaker.json'), null);
  if (isPlainObject(cbObj)) {
    let cbDirty = false;
    for (const [k, v] of Object.entries(cbObj))
      if (v?.taskId === taskId && Number(v?.strikes || 0) > 0) {
        cbObj[k] = { ...v, strikes: 0, clearedOnDeliveryAt: new Date().toISOString() };
        cbDirty = true;
      }
    if (cbDirty) writeProtectedAuditFile(root, join(auditDir, 'circuit-breaker.json'), cbObj);
  }
  return { ok: true, code: 'DELIVERY_QUALIFIED', deliveryReportPath, ...deliveryDoc };
}

function runCounterfactualSandbox(root, regRel, regAbs, firstSnap, verifyCmd, verifyArgs) {
  if (!isPlainObject(firstSnap) || !Object.keys(firstSnap).length)
    return { verified: false, reason: 'NO_FIRST_FAILURE_SOURCE_SNAPSHOT' };
  if (
    !Object.entries(firstSnap).some(
      ([r, old]) =>
        r !== regRel &&
        !TEST_FILE_RE.test(r) &&
        (!existsSync(join(root, r)) || readFileSync(join(root, r), 'utf8') !== old),
    )
  )
    return { verified: false, reason: 'NO_BUSINESS_SOURCE_DIFF_FROM_FIRST_FAILURE' };
  const sb = mkdtempSync(join(tmpdir(), 'studio-reintro-proof-'));
  const sbNm = join(sb, 'node_modules');
  let mounted = false;
  try {
    copyProjectToIsolatedSandbox(root, sb);
    if (existsSync(join(root, 'node_modules')) && !existsSync(sbNm)) {
      symlinkSync(join(root, 'node_modules'), sbNm, 'junction');
      mounted = true;
    }
    for (const [r, old] of Object.entries(firstSnap))
      if (r !== regRel && !TEST_FILE_RE.test(r)) {
        const d = join(sb, r);
        mkdirSync(dirname(d), { recursive: true });
        writeFileSync(d, old, 'utf8');
      }
    mkdirSync(dirname(join(sb, regRel)), { recursive: true });
    copyFileSync(regAbs, join(sb, regRel));
    const def = resolveDefaultRegressionRunner(root, regRel);
    const cmd = verifyCmd || def.cmd;
    const args = Array.isArray(verifyArgs) && verifyArgs.length ? verifyArgs : def.args;
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    if (/^cargo(?:\.exe)?$/i.test(basename(String(cmd || '')))) env.CARGO_TARGET_DIR = join(sb, '.cargo-target');
    const run = spawnCommandCrossPlatform(cmd, args, { cwd: sb, env, encoding: 'utf8', windowsHide: true });
    if (run.status === 0 && !run.error) throw new Error(`LESSON_COUNTERFACTUAL_REINTRODUCTION_DID_NOT_FAIL:${regRel}`);
    return { verified: true, sandboxExitCode: run.status ?? 1 };
  } finally {
    if (mounted) {
      try {
        if (lstatSync(sbNm).isSymbolicLink()) {
          try {
            unlinkSync(sbNm);
          } catch {
            rmdirSync(sbNm);
          }
        }
      } catch {}
    }
    if (!existsSync(sbNm)) {
      try {
        rmSync(sb, { recursive: true, force: true });
      } catch {}
    }
  }
}

export function backfillStudioLesson({
  projectDir,
  taskId,
  defectId,
  symptom,
  rootCause,
  regressionTestRelPath,
  firstFailureEvidenceRelPath,
  fixPassEvidenceRelPath,
  regressionVerifyCmd,
  regressionVerifyArgs,
}) {
  if (!projectDir || !defectId || !symptom || !rootCause) throw new Error('LESSON_REQUIRED_FIELDS_MISSING');
  const root = resolve(projectDir);
  const reqSafe = (rel, code) => {
    const r = resolveSafePathInsideRoot(root, rel);
    if (!r.ok || !existsSync(r.absPath)) throw new Error(`${code}:${rel}`);
    return r;
  };
  const reg = reqSafe(regressionTestRelPath, 'LESSON_MISSING_REGRESSION_TEST');
  if (!isAcceptedRegressionTestFile(root, reg.relPath)) throw new Error(`LESSON_NOT_A_TEST_FILE:${reg.relPath}`);
  const ff = reqSafe(firstFailureEvidenceRelPath, 'LESSON_MISSING_FIRST_FAILURE_EVIDENCE');
  const fp = reqSafe(fixPassEvidenceRelPath, 'LESSON_MISSING_FIX_PASS_EVIDENCE');
  const [ffJ, fpJ] = [safeReadJson(ff.absPath, {}), safeReadJson(fp.absPath, {})];
  const boundTaskId = taskId || fpJ.taskId || ffJ.taskId;
  if (!boundTaskId) throw new Error('LESSON_MISSING_TASK_ID');
  if (ffJ.taskId !== boundTaskId || fpJ.taskId !== boundTaskId)
    throw new Error(`LESSON_TASK_ID_MISMATCH:expected=${boundTaskId},firstFail=${ffJ.taskId},fixPass=${fpJ.taskId}`);
  if (
    ffJ.ok !== false ||
    !Number.isInteger(ffJ.exitCode) ||
    ffJ.exitCode === 0 ||
    !Array.isArray(ffJ.command) ||
    !ffJ.command.length ||
    !String(ffJ.capturedAt || '').trim()
  )
    throw new Error('LESSON_INVALID_FIRST_FAILURE_NOT_RED');
  if (
    fpJ.ok !== true ||
    fpJ.exitCode !== 0 ||
    fpJ.validForCurrentContract === false ||
    fpJ.supersededByContractRevision ||
    fpJ.firstFailureStillPreserved !== true ||
    !isPlainObject(fpJ.frozenFiles)
  )
    throw new Error('LESSON_INVALID_FIX_PASS_EVIDENCE');
  const ts = fpJ.testSummary;
  if (ts && (ts.skipCount > 0 || ts.todoCount > 0 || (ts.isTestRunner && ts.realPassedCount <= 0)))
    throw new Error('LESSON_FIX_PASS_CONTAINS_SKIP_OR_ZERO_PASS');
  const fChk = verifyFrozenCandidateUnchanged(root);
  const fpDrift = diffHashMaps(fpJ.frozenFiles, collectProjectSourceHashes(root));
  if (!fChk.ok || fpDrift.drifted.length)
    throw new Error(
      `LESSON_SOURCE_DRIFTED_AFTER_VERIFY:${(fChk.drifted.length ? fChk.drifted : fpDrift.drifted).join(',') || fChk.code}`,
    );
  const curRegHash = sha256File(reg.absPath);
  if (fpJ.frozenFiles[reg.relPath] !== curRegHash)
    throw new Error(`LESSON_REGRESSION_NOT_IN_FROZEN_PASS:${reg.relPath}`);
  const reqCases =
    Array.isArray(ffJ.failedTestFiles) &&
    ffJ.failedTestFiles.includes(reg.relPath) &&
    Array.isArray(ffJ.failedCaseNames)
      ? ffJ.failedCaseNames
      : [];
  const execProof = executeAndVerifyRegressionTest(
    root,
    reg.relPath,
    regressionVerifyCmd,
    regressionVerifyArgs,
    reqCases,
  );
  const counterfactualReintroduction = runCounterfactualSandbox(
    root,
    reg.relPath,
    reg.absPath,
    ffJ.sourceSnapshot,
    regressionVerifyCmd,
    regressionVerifyArgs,
  );
  const indexPath = join(root, '.audit', 'lessons-regression-index.json');
  const list = safeReadJson(indexPath, []);
  const item = {
    taskId: boundTaskId,
    defectId,
    active: true,
    recordedAt: new Date().toISOString(),
    symptom: scrubText(symptom),
    rootCause: scrubText(rootCause),
    regressionTestRelPath: reg.relPath,
    regressionTestSha256: curRegHash,
    ...(regressionVerifyCmd && { regressionVerifyCmd }),
    ...(Array.isArray(regressionVerifyArgs) && regressionVerifyArgs.length && { regressionVerifyArgs }),
    requiredCases: execProof.passedCases,
    regressionExecution: execProof,
    counterfactualReintroduction,
    firstFailureEvidenceRelPath: ff.relPath,
    firstFailureEvidenceSha256: sha256File(ff.absPath),
    fixPassEvidenceRelPath: fp.relPath,
    fixPassEvidenceSha256: sha256File(fp.absPath),
  };
  list.push(item);
  atomicWriteJson(indexPath, list);
  const autoLessonCard = appendManualLessonCard(root, {
    defectId,
    symptom,
    rootCause,
    regressionTestRelPath: reg.relPath,
    source: 'backfill-lesson',
  });
  return { ok: true, indexPath, totalLessons: list.length, item, autoLessonCard };
}

export function runAutonomousTaskCycle({
  projectDir,
  taskId = `auto-${Date.now()}`,
  plainRequest,
  verifyCmd,
  verifyArgs = [],
  adjacentVerifyArgs = [],
  onReworkRequired = null,
  budget = {},
  requiredPermissions = [],
  grantedPermissions = [],
  unverifiedItems = [],
  pendingDecisions = [],
}) {
  if (!projectDir || !plainRequest || !verifyCmd) throw new Error('AUTO_CYCLE_ARGS_REQUIRED');
  const root = resolve(projectDir);
  const maxIter = Number(budget.maxIterations) > 0 ? Number(budget.maxIterations) : 4;
  const maxMs = Number(budget.maxDurationMs) > 0 ? Number(budget.maxDurationMs) : 120_000;
  const startedAt = Date.now();
  const ex = findExistingContract(root, taskId);
  const intake = ex
    ? { contract: ex.contract, auditDir: ex.auditDir }
    : generateOnePageContract({ projectDir: root, taskId, plainRequest });
  const readOnly = Boolean(intake.contract.readOnly);
  const auditDir = intake.auditDir;
  const missPerms = (requiredPermissions || []).filter((p) => !new Set(grantedPermissions || []).has(p));
  const writeGap = (code, extra) => {
    invalidateTaskVerifyPass(
      auditDir,
      taskId,
      code,
      code === 'BUDGET_EXHAUSTED' ? 'budget-guard' : 'permission-preflight',
    );
    const gapReportPath = join(auditDir, `gap-report-${taskId}.json`);
    const payload = { ok: false, code, taskId, recordedAt: new Date().toISOString(), ...extra };
    atomicWriteJson(gapReportPath, payload);
    return { ...payload, gapReportPath };
  };
  if (missPerms.length) {
    const b = basename(String(verifyCmd || '')).toLowerCase();
    const rels =
      (b === 'node' || b === 'node.exe') &&
      verifyArgs.some((a) => a === '--test' || String(a).startsWith('--test=')) &&
      !verifyArgs.some((a) => ['-e', '--eval', '-p', '--print', '-r', '--require', '--import'].includes(String(a)))
        ? extractReferencedTestRelPaths(root, verifyArgs)
        : [];
    const pureLocal =
      rels.length > 0 &&
      rels.every(
        (r) =>
          STRICT_TEST_ENTRY_RE.test(r) &&
          existsSync(join(root, r)) &&
          !/\b(?:writeFile\w*|appendFile\w*|rmSync|unlink\w*|rename\w*|cpSync|copyFile\w*|spawn\w*|exec\w*|fetch)\b/.test(
            readFileSync(join(root, r), 'utf8'),
          ),
      );
    const localOk = pureLocal
      ? Boolean(
          freezeAndVerifyCandidate({
            projectDir: root,
            taskId,
            verifyCmd,
            verifyArgs,
            readOnly: true,
            allowPartialDebug: true,
            failureKey: 'pre-perm-local-only',
          }).ok,
        )
      : false;
    return writeGap('PERMISSION_GAP_UNVERIFIED', {
      blockedBeforeExecution: !pureLocal,
      localVerificationPassed: localOk,
      unverifiedGaps: missPerms,
      history: [],
    });
  }
  const markPass = (patch) => {
    const vp = join(auditDir, `verify-pass-${taskId}.json`);
    const cur = safeReadJson(vp, null);
    if (cur) writeProtectedAuditFile(root, vp, { ...cur, ...patch });
  };
  const history = [];
  for (let iter = 1; iter <= maxIter; iter++) {
    if (Date.now() - startedAt > maxMs)
      return writeGap('BUDGET_EXHAUSTED', {
        iterationsCompleted: iter - 1,
        elapsedMs: Date.now() - startedAt,
        history,
      });
    const issues = [];
    const runV = (args, extra = {}) =>
      freezeAndVerifyCandidate({ projectDir: root, taskId, verifyCmd, verifyArgs: args, ...extra });
    const mainV = runV(verifyArgs, { readOnly, failureKey: 'primary-verify' });
    if (!mainV.ok) issues.push({ source: 'primary_verify', code: mainV.code, detail: mainV });
    else if (adjacentVerifyArgs?.length && !readOnly) {
      const adjV = runV(adjacentVerifyArgs, { allowPartialDebug: true, failureKey: 'adjacent-healthy-verify' });
      if (!adjV.ok) issues.push({ source: 'adjacent_verify', code: adjV.code, detail: adjV });
      else {
        const fV = runV(verifyArgs, { failureKey: 'primary-verify' });
        if (!fV.ok) issues.push({ source: 'final_primary_verify', code: fV.code, detail: fV });
      }
    }
    history.push({
      iteration: iter,
      ok: !issues.length,
      issues: issues.map((x) => ({ source: x.source, code: x.code })),
    });
    if (!issues.length) {
      const m = readTaskInteractionMetrics(auditDir, taskId);
      const deliv = evaluateTaskDelivery({
        projectDir: root,
        taskId,
        unverifiedItems,
        pendingDecisions,
        humanRelayCount: m.humanRelayCount,
        midTaskTechQuestions: m.midTaskTechQuestions,
      });
      if (deliv.ok)
        return {
          ok: true,
          code: deliv.code,
          iterations: iter,
          delivery: deliv,
          bossBriefLines: deliv.bossBriefLines || [],
          history,
        };
      const bp = join(auditDir, 'circuit-breaker.json');
      const br = safeReadJson(bp, {});
      const sk = buildBreakerScopeKey(root, taskId, `delivery:${deliv.code}`);
      const strikes = Number(br[sk]?.strikes || 0) + 1;
      br[sk] = {
        strikes,
        taskId,
        failureKey: `delivery:${deliv.code}`,
        lastFailureCode: deliv.code,
        lastFailedAt: new Date().toISOString(),
      };
      writeProtectedAuditFile(root, bp, br);
      if (strikes >= 2) {
        markPass({
          deliveryBlockedCode: 'TWO_STRIKE_PREMISE_CHECK_REQUIRED',
          deliveryBlockedReason: `交付连续失败 ${strikes} 次`,
        });
        issues.push({
          source: 'delivery_circuit_breaker',
          code: 'TWO_STRIKE_PREMISE_CHECK_REQUIRED',
          detail: { ...deliv, strikes },
        });
      } else {
        if (deliv.code === 'DELIVERY_UNVERIFIED_GAPS_REMAINING')
          markPass({
            deliveryBlockedCode: deliv.code,
            deliveryBlockedUnverifiedItems: deliv.unverifiedItems || unverifiedItems,
            deliveryBlockedReason: deliv.reason,
          });
        issues.push({ source: 'delivery_binding', code: deliv.code, detail: deliv });
      }
      history[history.length - 1] = {
        iteration: iter,
        ok: false,
        issues: issues.map((x) => ({ source: x.source, code: x.code })),
      };
    }
    const blocked = issues.some((i) =>
      [
        'TWO_STRIKE_PREMISE_CHECK_REQUIRED',
        'READ_ONLY_UNEXECUTED_CANNOT_GUARANTEE_ORIGINAL_IMMUTABLE',
        'READ_ONLY_MUTATION_BLOCKED',
      ].includes(i.code),
    );
    const fbPath = join(auditDir, `rework-feedback-${taskId}.json`);
    atomicWriteJson(fbPath, {
      taskId,
      iteration: iter,
      recordedAt: new Date().toISOString(),
      blockedByBreaker: blocked,
      issues,
    });
    if (blocked || typeof onReworkRequired !== 'function' || iter === maxIter)
      return { ok: false, code: issues[0].code, iterations: iter, reworkFeedbackPath: fbPath, issues, history };
    onReworkRequired({ taskId, iteration: iter, issues, feedbackPath: fbPath });
  }
  return { ok: false, code: 'MAX_ITERATIONS_REACHED', history };
}

export const GEMINI_DIR = process.env.STUDIO_GEMINI_DIR || join(homedir(), '.gemini');
export const GEMINI_CONFIG_DIR = process.env.STUDIO_GEMINI_CONFIG_DIR || join(GEMINI_DIR, 'config');
const DIAG_LOG = join(GEMINI_DIR, 'antigravity', 'scratch', 'studio-delivery-gate.log');
export const PENDING_TTL = 30 * 60 * 1000;
export const WRITE_TOOL_NAMES = new Set(
  sp(
    'edit_file write_file write_to_file replace_file_content multi_replace_file_content mcp_agy-fast_fast_apply_edits edit write multiedit notebookedit',
  ),
);
export const EXEC_TOOL_NAMES = new Set(sp('run_command bash shell mcp_agy-fast_fast_run_checks'));
export const SUBAGENT_TOOL_NAMES = new Set(sp('invoke_subagent agent task'));
export const READ_IMAGE_TOOL_NAMES = new Set(sp('read_file view_file read'));
const PT_CODE_MARKERS = [
  ...CODE_MARKERS,
  ...sp('requirements.txt pom.xml build.gradle build.gradle.kts src-tauri manifest.json'),
];
const RUNTIME_VERIFY_RE =
  /\b(?:verify-[a-z0-9_-]+\.(?:mjs|js|ts|sh|ps1|py)|robot-[a-z0-9_-]+\.(?:ps1|py|sh|mjs|js|ts)|full-accept(?:-[a-z0-9_-]+)?\.(?:ps1|py|sh|mjs|js|ts)|ui-probe|e2e(?:-robot)?(?:-[a-z0-9_-]+)?\.(?:mjs|js|ts|py|sh|ps1)|playwright\s+test|cypress\s+run|npm\s+run\s+(?:verify:(?:ui|e2e|android|desktop|smoke|real|accept|full|all)(?::\S+)?|robot:\S+)|adb\s+shell\s+(?:am\s+instrument|monkey|dumpsys\s+gfxinfo)|gradle(?:w)?\b[^\r\n]*\bconnected[a-z0-9_]*androidtest\b|flutter\s+drive\b|flutter\s+test\b[^\r\n]*integration_test|pytest\b[^\r\n]*(?:e2e|robot|accept|ui[_-]probe|real))\b/i;
export const WEAK_NON_VERIFY_RE = /\b(?:doctor|--help|-h|--version|adb\s+devices|adb\s+forward\s+--list)\b/i;
export const TRANSCRIPT_MSG_RE =
  /\[Message\]\s+timestamp=([^\s]+)\s+sender=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=\s|\\n|$)/i;

export const logGateEvent = (entry) => {
  if (process.env.STUDIO_HOOK_DISABLE_LOG !== '1')
    try {
      mkdirSync(dirname(DIAG_LOG), { recursive: true });
      appendFileSync(DIAG_LOG, JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n', 'utf8');
    } catch {}
};
export const safeRecordCollab = (label, fn) => {
  try {
    fn();
  } catch (e) {
    logGateEvent({ event: 'collab-ledger-error', label, error: e instanceof Error ? e.message : String(e) });
  }
};
const mkPersistErr = (r) =>
  r.ok
    ? {}
    : {
        statePersistFailed: true,
        code: r.code || 'STATE_LOCK_BUSY',
        queuedPendingEvent: Boolean(r.queued),
        eventId: r.eventId || null,
      };
const mkSubEntry = (count = 0) => ({
  lastOkAt: 0,
  count,
  mutatedFilesAtAudit: [],
  lastTreeDigest: null,
  lastErrorAt: 0,
});
export const isCodeProject = (dir) =>
  Boolean(dir && existsSync(dir) && PT_CODE_MARKERS.some((m) => existsSync(join(dir, m))));
export const resolveWorkspaceDir = (p) => {
  const c = [...(Array.isArray(p?.workspacePaths) ? p.workspacePaths : []), p?.cwd].filter(Boolean).map(String);
  return c.map((d) => resolve(d)).find((a) => existsSync(a)) || (c[0] ? resolve(c[0]) : process.cwd());
};
export function resolveWorkspaceStatePath(ws) {
  return getGateStatePath(ws || process.cwd());
}
export const getToolName = (p) => String(p?.toolCall?.name || p?.tool_name || p?.toolName || '').toLowerCase();
export const getToolArgs = (p) => p?.toolCall?.args || p?.tool_input || p?.toolInput || {};
export const getConversationId = (p) => String(p?.conversationId || p?.session_id || '');
export const getToolCallId = (p) => String(p?.toolCall?.id || p?.tool_use_id || p?.toolCallId || p?.call_id || '');

const MCP_INNER_TOOL_ALIASES = new Map([
  ['apply_edits', 'mcp_agy-fast_fast_apply_edits'],
  ['fast_apply_edits', 'mcp_agy-fast_fast_apply_edits'],
  ['run_checks', 'mcp_agy-fast_fast_run_checks'],
  ['fast_run_checks', 'mcp_agy-fast_fast_run_checks'],
  ['batch_search', 'mcp_agy-fast_fast_batch_search'],
  ['read_slices', 'mcp_agy-fast_fast_read_slices'],
  ['quick_outline', 'mcp_agy-fast_fast_quick_outline'],
]);

function normalizeUnwrappedToolName(raw) {
  const s = String(raw || '')
    .trim()
    .toLowerCase();
  return MCP_INNER_TOOL_ALIASES.get(s) || s;
}

export function getCommandList(a, toolName = '') {
  if (!isPlainObject(a)) return [];
  const cmds = [];
  if (Array.isArray(a.commands)) {
    for (const c of a.commands) {
      const s = typeof c === 'string' ? c : String(c?.command || '');
      if (s.trim()) cmds.push(s.trim());
    }
  }
  for (const k of ['CommandLine', 'commandLine', 'command']) {
    if (typeof a[k] === 'string' && a[k].trim()) cmds.push(a[k].trim());
  }
  if (typeof a.verify === 'string' && a.verify.trim()) cmds.push(a.verify.trim());
  const act = String(a.Action || a.action || '').toLowerCase();
  if ((toolName === 'manage_task' || act === 'send_input') && act === 'send_input') {
    const inp = String(a.Input ?? a.input ?? '').trim();
    if (inp) cmds.push(inp);
  }
  return cmds;
}

const resolveArgsCwd = (args, fallback, baseWs) => {
  const c = String(args?.cwd || args?.Cwd || '').trim();
  return c ? (isAbsolute(c) ? resolve(c) : resolve(baseWs || fallback || process.cwd(), c)) : fallback || process.cwd();
};

export function extractEditedPaths(args, effectiveCwdOrWs, baseWs = null) {
  const baseForResolve = resolveArgsCwd(args, effectiveCwdOrWs, baseWs);
  const relRoot = baseWs || effectiveCwdOrWs || '';
  const raw = ['Path', 'path', 'TargetFile', 'file_path']
    .map((k) => args?.[k])
    .filter((v) => typeof v === 'string' && v.trim());
  const collectEdits = (val) => {
    if (Array.isArray(val)) return val;
    if (typeof val === 'string' && val.trim()) {
      try {
        const parsed = JSON.parse(val);
        if (Array.isArray(parsed)) return parsed;
      } catch {}
    }
    return [];
  };
  for (const e of [...collectEdits(args?.edits), ...collectEdits(args?.Edits)]) {
    const ep = String(e?.path || e?.Path || '').trim();
    if (ep) raw.push(ep);
  }
  return raw.map((p) => {
    const abs = isAbsolute(p) ? resolve(p) : resolve(baseForResolve, p);
    const rel = relRoot ? normRelPosix(relative(relRoot, abs)) : normRelPosix(abs);
    const insideWorkspace = Boolean(relRoot && rel && !rel.startsWith('..') && !isAbsolute(rel));
    return { raw: p, abs, rel, insideWorkspace };
  });
}

export function extractToolInvocation(payload, ws = '') {
  const rawToolName = getToolName(payload);
  let toolName = rawToolName;
  let args = getToolArgs(payload);

  if (rawToolName === 'call_mcp_tool' && isPlainObject(args)) {
    const innerName = normalizeUnwrappedToolName(args.ToolName || args.toolName || args.tool_name || '');
    let innerArgs = args.Arguments ?? args.arguments ?? {};
    if (typeof innerArgs === 'string') {
      try {
        innerArgs = JSON.parse(innerArgs);
      } catch {
        innerArgs = {};
      }
    }
    if (innerName) toolName = innerName;
    if (isPlainObject(innerArgs)) args = innerArgs;
  }

  const baseWs = ws || resolveWorkspaceDir(payload);
  const effectiveCwd = resolveArgsCwd(args, baseWs, baseWs);

  const editedPaths = extractEditedPaths(args, effectiveCwd, baseWs);
  const commands = getCommandList(args, toolName);

  return {
    rawToolName,
    toolName,
    args,
    effectiveCwd,
    editedPaths,
    commands,
    isWriteTool: WRITE_TOOL_NAMES.has(toolName) || editedPaths.length > 0,
    isExecTool: EXEC_TOOL_NAMES.has(toolName) || commands.length > 0,
    isSubagentTool: SUBAGENT_TOOL_NAMES.has(toolName),
    isReadImageTool: READ_IMAGE_TOOL_NAMES.has(toolName),
    isManageTask: toolName === 'manage_task',
  };
}

export function extractExplicitOutputPathsFromCommand(root, cmdOrArgs) {
  const groups = Array.isArray(cmdOrArgs)
    ? cmdOrArgs.length === 1 && /\s/.test(String(cmdOrArgs[0] || ''))
      ? splitShellSegments(cmdOrArgs[0]).map(tokenizeShellWords)
      : [cmdOrArgs.map((a) => String(a || '').replace(/^["']|["']$/g, '')).filter(Boolean)]
    : typeof cmdOrArgs === 'string'
      ? splitShellSegments(cmdOrArgs).map(tokenizeShellWords)
      : [];
  const base = root ? resolve(root) : process.cwd();
  const out = [];
  const seen = new Set();
  const push = (v) => {
    const c = String(v || '')
      .trim()
      .replace(/^["']|["']$/g, '');
    if (!c || c.startsWith('-')) return;
    const a = isAbsolute(c) ? resolve(c) : resolve(base, c);
    const k = normalizePathKey(a);
    if (!seen.has(k)) {
      seen.add(k);
      out.push(a);
    }
  };
  for (const toks of groups)
    for (let i = 0; i < toks.length; i++) {
      const eq = toks[i].match(/^(?:--out|--report|--output|--json-out|-o)=(.+)$/);
      if (eq) push(eq[1]);
      else if (/^(?:--out|--report|--output|--json-out|-o)$/.test(toks[i]) && i + 1 < toks.length) push(toks[++i]);
    }
  return out;
}

export function matchesProjectVerifyCommand(cmd, profile, ws = '') {
  if (WEAK_NON_VERIFY_RE.test(cmd)) return false;
  if (RUNTIME_VERIFY_RE.test(cmd)) return true;
  if (!profile) return false;
  const sn = String(profile?.verifySkill?.name || '').trim();
  if (
    (sn && cmd.toLowerCase().includes(sn.toLowerCase())) ||
    (profile?.commands?.verify || []).some((vc) => {
      const s = String(vc || '').trim();
      return s && !/\b(?:lint|typecheck|doctor)\b/i.test(s) && cmd.includes(s);
    })
  )
    return true;
  const rc = collectRobotConfigEntries(profile).map((e) => e.cmd);
  return rc.length > 0 && commandMatchesSuiteList(cmd, rc, null, ws);
}

export function normalizeSubagentRole(raw) {
  const s = String(raw || '')
    .trim()
    .replace(/^"|"$/g, '')
    .trim()
    .toLowerCase()
    .replace(/^@/, '');
  if (CANONICAL_SUBAGENT_ROLES.has(s)) return s;
  const m = s.match(/\b(pstack-(?:architect|builder|comment-sicko|qa-monkey))\b/);
  return m && CANONICAL_SUBAGENT_ROLES.has(m[1]) ? m[1] : null;
}

export const extractSubagentRoleFromArgs = (args) =>
  isPlainObject(args)
    ? ['TypeName', 'SubagentType', 'subagent_type', 'subagentType', 'agent', 'role', 'Role', 'name']
        .map((k) => normalizeSubagentRole(args[k]))
        .find(Boolean) || null
    : null;

export function resolveTranscriptPath(p) {
  const ex = p?.transcriptPath || p?.transcript_path;
  if (typeof ex === 'string' && ex.trim() && existsSync(ex.trim())) return ex.trim();
  if (process.env.STUDIO_GATE_STATE_DIR) return null;
  const id = getConversationId(p);
  const fb =
    id && LEDGER_UUID_RE.test(id)
      ? join(GEMINI_DIR, 'antigravity', 'brain', id, '.system_generated', 'logs', 'transcript.jsonl')
      : '';
  return fb && existsSync(fb) ? fb : null;
}

function sniffTranscript(p) {
  const tp = resolveTranscriptPath(p);
  if (!tp) return { ok: false, u: false, p: false };
  let chunk = '';
  let fd = -1;
  try {
    fd = openSync(tp, 'r');
    const b = Buffer.alloc(65536);
    chunk = b.subarray(0, readSync(fd, b, 0, 65536, 0)).toString('utf8');
  } catch {
    return { ok: false, u: false, p: false };
  } finally {
    if (fd !== -1)
      try {
        closeSync(fd);
      } catch {}
  }
  let u = false;
  let pm = false;
  for (const line of chunk
    .split(/\r?\n/)
    .filter((l) => l.trim())
    .slice(0, 16)) {
    let s = null;
    try {
      s = JSON.parse(line);
    } catch {}
    if (isPlainObject(s)) {
      if (s.source === 'USER_EXPLICIT' || s.type === 'USER_INPUT') u = true;
      if (
        s.source === 'SYSTEM' &&
        s.type === 'SYSTEM_MESSAGE' &&
        typeof s.content === 'string' &&
        TRANSCRIPT_MSG_RE.test(s.content)
      )
        pm = true;
    } else {
      const h = line.slice(0, 1200);
      if (/"source"\s*:\s*"USER_EXPLICIT"|"type"\s*:\s*"USER_INPUT"/.test(h)) u = true;
      if (/"source"\s*:\s*"SYSTEM"/.test(h) && /"type"\s*:\s*"SYSTEM_MESSAGE"/.test(h) && TRANSCRIPT_MSG_RE.test(h))
        pm = true;
    }
  }
  return { ok: true, u, p: pm };
}

export const isSubagentFromTranscript = (pl) => {
  const i = sniffTranscript(pl);
  return i.ok && !i.u && i.p;
};
export const isParentSessionFromTranscript = (pl) => {
  const i = sniffTranscript(pl);
  return i.ok && i.u;
};

export function upsertSubagentRoleMap(st, entries) {
  if (!isPlainObject(st.subagentRoleByConvId)) st.subagentRoleByConvId = {};
  let ch = false;
  for (const [cid, role] of entries)
    if (cid && role && st.subagentRoleByConvId[cid] !== role) {
      st.subagentRoleByConvId[cid] = role;
      ch = true;
    }
  const pairs = Object.entries(st.subagentRoleByConvId);
  if (pairs.length > 60) {
    st.subagentRoleByConvId = Object.fromEntries(pairs.slice(-60));
    ch = true;
  }
  return ch;
}

const isVerifyCmdForWs = (cmd, profile, ws, suites) =>
  matchesProjectVerifyCommand(cmd, profile, ws) ||
  commandMatchesFullAcceptSuite(cmd, suites, null, ws) ||
  /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd);

const checkUnflushedPending = (sp, ws, state) => {
  if (!state.hasUnflushedPendingEvents) return null;
  const dr = drainPendingGateEvents(sp, ws, { maxWaitMs: 30 });
  return dr.ok
    ? null
    : {
        code: dr.code || 'STATE_LOCK_BUSY',
        remaining: dr.remaining,
        msg: `【STATE_LOCK_BUSY_PENDING_EVENTS】锁忙(${dr.code || 'STATE_LOCK_BUSY'})，${dr.remaining}条事件未落盘`,
      };
};

export const checkDiskProof = (ws, state, fp, profile, key, platHint = null) =>
  inspectValidRuntimeProofOnDisk(ws, {
    platform: key,
    sinceMs: getRequiredFreshSince(state, platHint || key),
    fp,
    currentTreeDigest: fp?.productCodeDigest,
    invalidatedAt: state?.invalidatedAt || 0,
    profile,
  });

export const prunePendingSubagents = (st, now = Date.now()) => {
  st.pendingSubagentCalls = (Array.isArray(st.pendingSubagentCalls) ? st.pendingSubagentCalls : []).filter(
    (x) => x && Number(x.startedAt || 0) > 0 && now - Number(x.startedAt || 0) <= PENDING_TTL,
  );
};

const GENERIC_TEST_RE =
  /\b(?:npm\s+(?:run\s+)?test(?::\S+)?|node\s+[^\r\n]*--test\b|cargo\s+test|pytest\b|python(?:3)?\s+-m\s+unittest|go\s+test|flutter\s+test|vitest\b|jest\b|playwright\b|cypress\b|verify(?::|[-_])\S+|ui-probe\b|e2e\b)\b/i;
const STRICT_RO_FIRST_WORDS = new Set(
  'ls dir pwd cat head tail wc echo printf write-output get-childitem get-content get-filehash test-path measure-object select-object sort-object format-table select-string'.split(
    ' ',
  ),
);
const KILL_CMD_RE = /\b(?:taskkill|Stop-Process|kill\s+-(?:9|SIGKILL)|pkill|killall)\b/i;
const TEST_KILL_RE =
  /\b(?:playwright|vitest|jest|pytest|verify-[a-z0-9_-]*|e2e-robot|accept-robot|cargo\s+test|flutter\s+test)\b/i;
const ENGINE_SUBCMD_RE =
  /\b(intake|audit-verify-skill|freeze-and-verify|audit-qa-report|sync-regressions|backfill-lesson|verify-delivery|verify-bundle|report-blocker)\b/i;
const TIMER_TASK_PREFIX_RE = /^(?:timer|cron|sched|schedule)[-_]/i;
const PAYLOAD_RESULT_KEYS = ['toolResponse', 'tool_response', 'toolResult', 'result', 'output'];
const NESTED_RESULT_KEYS = ['data', 'result', 'output', 'content', 'response', 'metadata'];

function walkPayloadIds(payload, keys, regexes) {
  const found = new Set();
  const walk = (val, d = 0) => {
    if (d > 4 || val == null) return;
    if (typeof val === 'string') {
      try {
        const p = JSON.parse(val);
        if (p && typeof p === 'object') walk(p, d + 1);
      } catch {}
      for (const re of regexes) for (const m of val.matchAll(re)) found.add(m[1] || m[0]);
    } else if (Array.isArray(val)) {
      for (const x of val.slice(0, 20)) walk(x, d + 1);
    } else if (typeof val === 'object') {
      for (const k of keys) if (typeof val[k] === 'string' && val[k].trim()) found.add(val[k].trim());
      for (const n of NESTED_RESULT_KEYS) if (val[n] !== undefined) walk(val[n], d + 1);
    }
  };
  for (const k of PAYLOAD_RESULT_KEYS) walk(payload?.[k]);
  walk(payload?.toolCall?.result);
  walk(payload?.toolCall?.output);
  return [...found];
}

const extractTaskIds = (payload) =>
  walkPayloadIds(
    payload,
    ['TaskId', 'taskId', 'task_id', 'timerId', 'scheduleId'],
    [
      /\b(?:task[_-]?id|TaskId|timer[_-]?id|schedule[_-]?id)\s*[:=]\s*["'`]?([A-Za-z0-9._-]{2,80})/gi,
      /\b(task-\d+[A-Za-z0-9_-]*|timer-[A-Za-z0-9_-]+|cron-[A-Za-z0-9_-]+|sched(?:ule)?-[A-Za-z0-9_-]+)\b/gi,
    ],
  );

const extractChildConvIds = (payload) =>
  walkPayloadIds(
    payload,
    ['conversationId', 'conversation_id', 'subagentConversationId', 'agentId', 'agent_id', 'childConversationId'],
    [
      /(?:conversation[_-]?id|subagentConversationId|agent[_-]?id)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{6,})/gi,
      /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
    ],
  );

export const invalidateByKill = (st, now, convId = null) =>
  Object.assign(st, {
    invalidatedAt: Math.max(now, (st.runtimeVerifyPassedAt || 0) + 1, (st.invalidatedAt || 0) + 1),
    invalidatedByConvId: convId || st.invalidatedByConvId || null,
    lastRuntimeVerifyFailed: true,
    lastRuntimeVerifyFailure: 'VERIFY_ABORTED_BY_KILL',
    lastRuntimeVerifyFailedAt: Math.max(now, (st.runtimeVerifyPassedAt || 0) + 1),
    runtimeVerifyPassedAt: 0,
    runtimeVerifyPlatforms: {},
    activeVerifyRun: null,
  });

function recordSessionWriteActivity(
  st,
  convId,
  { writeTool = false, execWrite = false, files = [], now = Date.now() } = {},
) {
  if (!convId) return;
  const key = String(convId);
  if (!isPlainObject(st.sessionActivityByConvId)) st.sessionActivityByConvId = {};
  const prev = isPlainObject(st.sessionActivityByConvId[key]) ? st.sessionActivityByConvId[key] : {};
  st.sessionActivityByConvId[key] = {
    writeToolCount: Number(prev.writeToolCount || 0) + (writeTool ? 1 : 0),
    execWriteCmdCount: Number(prev.execWriteCmdCount || 0) + (execWrite ? 1 : 0),
    mutatedFiles: [...new Set([...(Array.isArray(prev.mutatedFiles) ? prev.mutatedFiles : []), ...files])].slice(-80),
    lastWriteAt: now,
  };
  const keys = Object.keys(st.sessionActivityByConvId);
  if (keys.length > 20) for (const oldK of keys.slice(0, keys.length - 20)) delete st.sessionActivityByConvId[oldK];
}

function recordWriter(st, convId, payload, now) {
  if (!convId) return;
  const id = String(convId);
  if (payload && isSubagentFromTranscript(payload)) {
    st.knownSubagentConversationIds = [...new Set([...st.knownSubagentConversationIds, id])].slice(-60);
    return;
  }
  if (st.knownSubagentConversationIds.includes(id)) return;
  prunePendingSubagents(st, now);
  if (st.parentConversationId && id !== st.parentConversationId && st.pendingSubagentCalls.length > 0) {
    st.knownSubagentConversationIds = [...new Set([...st.knownSubagentConversationIds, id])].slice(-60);
    return;
  }
  if (payload && isParentSessionFromTranscript(payload)) {
    st.parentConversationId = id;
    st.knownSubagentConversationIds = st.knownSubagentConversationIds.filter((x) => x !== id);
  }
  if (!st.writerConversationIds.includes(id)) st.writerConversationIds = [...st.writerConversationIds, id].slice(-20);
}

function recordProductMutation(st, files, now, convId, realPlats, profile, payload) {
  if (!st.cycleStartAt) st.cycleStartAt = now;
  if (!st.firstCodeMutatedAt) st.firstCodeMutatedAt = now;
  Object.assign(st, {
    codeMutatedAt: now,
    mutatedFiles: [...new Set([...(st.mutatedFiles || []), ...files])].slice(-80),
    freezePassedAt: 0,
    deliveryPassedAt: 0,
    anyTestPassedAt: 0,
    runtimeVerifyPassedAt: 0,
    runtimeVerifyPlatforms: {},
    stopBlockCount: 0,
  });
  recordWriter(st, convId, payload, now);
  for (const f of files) {
    const cls = classifyFileLayer(f, profile);
    const plats =
      cls.platform === 'sharedCore'
        ? realPlats.length > 0
          ? realPlats
          : detectPlatformsFromPath(f)
        : cls.platform
          ? [cls.platform]
          : detectPlatformsFromPath(f);
    for (const p of plats) {
      if (realPlats.length === 0 || realPlats.includes(p)) {
        if (!st.changedProductPlatforms.includes(p)) st.changedProductPlatforms.push(p);
        if (!st.builtPlatforms.includes(p)) st.builtPlatforms.push(p);
      }
    }
  }
}

const isWeakCmd = (cmd) => {
  if (!cmd || WEAK_NON_VERIFY_RE.test(cmd)) return true;
  const s = unwrapSubshellCommands(cmd);
  return (
    s.length === 0 ||
    s.every((x) => !extractSegmentHead(x).firstWord || WEAK_WORDS.has(extractSegmentHead(x).firstWord))
  );
};

function isStrictZeroSideEffectReadOnlySegment(seg) {
  const s = String(seg || '').trim();
  if (!s || hasShellCommandSubstitution(s) || extractShellRedirectionTargets(s).length > 0 || /[><]/.test(s))
    return false;
  const fw = extractSegmentHead(s).firstWord;
  return Boolean(fw) && (fw === 'git' || STRICT_RO_FIRST_WORDS.has(fw)) && isReadOnlyQueryCommand(s);
}

export function isStrictlyTrustedGovernanceCommand(cmdStr, workspaceDir = '') {
  const raw = String(cmdStr || '').trim();
  if (!raw || hasShellCommandSubstitution(raw) || NODE_OPTS_RE.test(raw)) return false;
  const leafSegs = unwrapSubshellCommands(raw, 0, { leafOnly: true })
    .map(stripInlineShellComment)
    .filter((s) => s && !isPassiveContextOrAssignSegment(s));
  if (leafSegs.length === 0) return false;
  let sawTrusted = false;
  for (const seg of leafSegs) {
    if (hasShellCommandSubstitution(seg) || NODE_OPTS_RE.test(seg)) return false;
    const head = extractSegmentHead(seg);
    if (head.firstWord === 'node' || head.firstWord === 'nodejs') {
      if (
        !isTrustedNodeToolSegment(head, seg, workspaceDir, {
          requireExisting: true,
          allowEventFlag: false,
          includeHostTools: false,
          checkMeta: false,
        })
      ) {
        return false;
      }
      sawTrusted = true;
      continue;
    }
    if (!isStrictZeroSideEffectReadOnlySegment(seg)) return false;
  }
  return sawTrusted;
}

function tryReconcileCb(ws, state, getFp, profile) {
  const cbStatus = readCircuitBreakerStatus(ws, state);
  if (!cbStatus.tripped || cbStatus.corrupt) return '';
  const rec = reconcileCircuitBreaker({
    workspaceDir: ws,
    state,
    fp: getFp(),
    profile,
    host: 'antigravity',
    contract: null,
  });
  if (rec.writeError) logGateEvent({ event: 'circuit-breaker-io-error', workspaceDir: ws, error: rec.writeError });
  return rec.action === 'cleared' ? rec.mode || 'reconciled' : '';
}

const logCbCleared = (ws, title, message, state) =>
  appendCollabLog(ws, {
    from: 'studio-delivery-gate',
    to: 'pstack-mode',
    badge: '🟢 熔断自动解除',
    title,
    message,
    diff: '-',
    conclusion: 'CLEARED',
    state,
  });

export function evaluatePostToolGate(payload) {
  const ws = resolveWorkspaceDir(payload);
  const inv = extractToolInvocation(payload, ws);
  const { toolName, args } = inv;
  const hasErr = Boolean(payload?.error && String(payload.error).trim());

  if (READ_IMAGE_TOOL_NAMES.has(toolName)) {
    if (hasErr) return {};
    const raw = String(
      args?.Path ?? args?.path ?? args?.file_path ?? args?.AbsolutePath ?? args?.filePath ?? '',
    ).trim();
    if (!raw || !isImageFilePath(raw)) return {};
    const abs = isAbsolute(raw) ? resolve(raw) : resolve(ws, raw);
    try {
      const st = statSync(abs);
      if (!st.isFile() || st.size <= 0 || st.size > 25 * 1024 * 1024) return {};
    } catch {
      return {};
    }
    const sha = sha256File(abs)?.toLowerCase();
    if (!sha) return {};
    const sp = resolveWorkspaceStatePath(ws);
    const state = loadGateState(sp, ws);
    const now = Date.now();
    const cid = getConversationId(payload);
    const bySub =
      isSubagentFromTranscript(payload) ||
      Boolean(
        payload?.isSubagent === true ||
        payload?.parentConversationId ||
        payload?.subagentName ||
        payload?.subagentType ||
        (cid && state.knownSubagentConversationIds?.includes(cid)),
      );
    const role =
      normalizeSubagentRole(payload?.subagentName || payload?.subagentType || payload?.agent_type || '') ||
      (cid && state.subagentRoleByConvId?.[cid]) ||
      (bySub ? 'subagent' : 'pstack-mode');
    const prev = state.visualInspections[sha];
    if (!(
      prev &&
      TRUSTED_INSPECTORS.has(String(prev.role || '').toLowerCase()) &&
      !TRUSTED_INSPECTORS.has(String(role || '').toLowerCase())
    )) {
      const rel = normRelPosix(relative(ws, abs));
      state.visualInspections[sha] = {
        path: rel && !rel.startsWith('..') ? rel : abs,
        sha256: sha,
        inspectedAt: now,
        bySubagent: bySub,
        role,
      };
    }
    const ents = Object.entries(state.visualInspections);
    if (ents.length > 64) {
      state.visualInspections = Object.fromEntries(
        ents.sort((a, b) => Number(a[1]?.inspectedAt || 0) - Number(b[1]?.inspectedAt || 0)).slice(-64),
      );
    }
    const profile = loadProjectProfile(ws);
    const cbCleared = tryReconcileCb(ws, state, () => captureLayeredGitFingerprint(ws, profile), profile);
    updateSessionHealthAndMaybeWriteHandoff({
      workspaceDir: ws,
      state,
      toolName,
      isImageRead: true,
      transcriptPath: resolveTranscriptPath(payload) || '',
    });
    const visSave = persistGateState(sp, state);
    safeRecordCollab('visual-inspection', () => {
      appendCollabLog(ws, {
        from: role,
        to: 'all',
        badge: '👁️ 视觉目检',
        message: `目检 ${basename(abs)} (sha256=${sha.slice(0, 12)})`,
        diff: '-',
        conclusion: 'OK',
        state,
      });
      if (cbCleared) logCbCleared(ws, `目检达标(${cbCleared})`, `${basename(abs)} 目检达标清熔断`, state);
    });
    return mkPersistErr(visSave);
  }

  if (toolName === 'send_message' || toolName === 'sendmessage') {
    safeRecordCollab('send-message', () => {
      const st = loadGateState(resolveWorkspaceStatePath(ws), ws);
      const cid = getConversationId(payload);
      const isSub = isSubagentFromTranscript(payload) || Boolean(cid && st.knownSubagentConversationIds?.includes(cid));
      let from =
        normalizeSubagentRole(payload?.subagentName || payload?.subagentType || payload?.agent_type || '') ||
        (cid && st.subagentRoleByConvId?.[cid]) ||
        '';
      if (!from) {
        if (isSub) {
          const roles = [
            ...new Set(
              (st.pendingSubagentCalls || [])
                .filter((p) => p?.role && Date.now() - Number(p.startedAt || 0) <= PENDING_TTL)
                .map((p) => p.role),
            ),
          ];
          from = roles.length === 1 ? roles[0] : 'subagent';
        } else from = 'pstack-mode';
      }
      recordSubagentCompletion(ws, {
        fromRole: from,
        toRole: String(args?.Recipient || args?.recipient || args?.to || 'peer').trim() || 'peer',
        message: String(args?.Message || args?.message || args?.content || '').trim() || `(${toolName})`,
        hasError: hasErr,
        error: payload?.error || '',
        state: st,
      });
    });
    return {};
  }

  if (toolName === 'swarm' || toolName === 'run_workflow') {
    safeRecordCollab('workflow-swarm', () => {
      const title = String(args?.title || args?.name || args?.workflow || args?.action || toolName).trim() || toolName;
      const body = String(
        args?.brief || args?.Description || args?.description || args?.prompt || args?.task || '',
      ).trim();
      recordGateDecisionEvent(ws, {
        from: 'pstack-mode',
        to: toolName,
        agent: 'pstack-mode',
        task: title,
        badge: hasErr ? '❌ 并发编排失败' : '🐝 并发编排',
        title,
        message: body && body !== title ? body : '',
        decision: body && body !== title ? `并发编排: ${title} — ${body}` : `并发编排: ${title}`,
        diff: hasErr ? String(payload.error) : '-',
        verificationCmd: toolName,
        result: hasErr ? 'FAILED' : 'OK',
      });
    });
    return {};
  }

  const isWrite = WRITE_TOOL_NAMES.has(toolName);
  const isExec = EXEC_TOOL_NAMES.has(toolName);
  const isSubagent = SUBAGENT_TOOL_NAMES.has(toolName);
  const isManage = toolName === 'manage_task';
  const isSchedule = toolName === 'schedule';
  if (!isWrite && !isExec && !isSubagent && !isManage && !isSchedule) return {};

  const sp = resolveWorkspaceStatePath(ws);
  const state = loadGateState(sp, ws);
  state.workspaceDir = ws;
  const now = Date.now();
  const profile = loadProjectProfile(ws);
  let _fp = null;
  let changed = (state.bgSuspend?.count || 0) > 0;
  state.bgSuspend = { count: 0, firstAt: 0, lastAt: 0, lastToolAt: now };
  const getFp = () => {
    if (!_fp) {
      _fp = captureLayeredGitFingerprint(ws, profile);
      if (!state.baselineTreeDigest && _fp.productCodeDigest) {
        state.baselineTreeDigest = _fp.productCodeDigest;
        state.baselineCapturedAt = now;
        changed = true;
      }
      if (!state.baselineHead && _fp.isGit && _fp.head && _fp.head !== 'UNBORN') {
        state.baselineHead = _fp.head;
        changed = true;
      }
    }
    return _fp;
  };
  const touchHealth = (fpVal) =>
    updateSessionHealthAndMaybeWriteHandoff({
      workspaceDir: ws,
      state,
      fp: fpVal,
      toolName,
      transcriptPath: resolveTranscriptPath(payload) || '',
    });

  const toolCallIdEarly = getToolCallId(payload);
  const convIdEarly = getConversationId(payload);
  const mkEventId = (kind, keySeed) =>
    toolCallIdEarly ? `${kind}-${toolCallIdEarly}` : `${kind}-${sha256Text(`${convIdEarly}|${keySeed}`).slice(0, 16)}`;
  const commitState = (pendingEvent = null) => {
    const r = persistGateState(sp, state, { pendingEvent });
    if (!r.ok)
      logGateEvent({
        event: 'post-tool-state-persist-failed',
        workspaceDir: ws,
        toolName,
        code: r.code,
        queued: r.queued,
        eventId: r.eventId,
      });
    return mkPersistErr(r);
  };

  if (isSchedule) {
    let schedEv = null;
    if (!hasErr) {
      const tids = extractTaskIds(payload);
      if (tids.length > 0) {
        if (!isPlainObject(state.nonVerifyTaskIds)) state.nonVerifyTaskIds = {};
        for (const tid of tids) state.nonVerifyTaskIds[tid] = { startedAt: now, tool: 'schedule' };
        state.nonVerifyTaskIds = pruneTaskIdMap(state.nonVerifyTaskIds, now);
        schedEv = { eventId: mkEventId('schedule', tids.join(',')), kind: 'schedule_task', at: now, taskIds: tids };
        changed = true;
      }
    }
    return changed ? commitState(schedEv) : {};
  }

  if (isManage) {
    let killEv = null;
    if (String(args?.Action || args?.action || '').toLowerCase() === 'kill') {
      const tid = String(args?.TaskId || args?.taskId || args?.task_id || '').trim();
      if (tid && state.activeVerifyTaskIds?.[tid]) {
        delete state.activeVerifyTaskIds[tid];
        if (!isPlainObject(state.removedVerifyTaskIds)) state.removedVerifyTaskIds = {};
        state.removedVerifyTaskIds[tid] = now;
        invalidateByKill(state, now);
        killEv = { eventId: mkEventId('kill_verify', tid), kind: 'kill_verify', at: now, taskId: tid };
        changed = true;
      } else if (tid && (state.nonVerifyTaskIds?.[tid] || TIMER_TASK_PREFIX_RE.test(tid))) {
        if (state.nonVerifyTaskIds?.[tid]) {
          delete state.nonVerifyTaskIds[tid];
          changed = true;
        }
      } else if (
        state.activeVerifyRun !== null ||
        (state.codeMutatedAt || 0) > 0 ||
        (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
        (state.lastPreprodDeployAt || 0) > 0 ||
        (state.runtimeVerifyPassedAt || 0) > 0 ||
        Object.keys(state.runtimeVerifyPlatforms || {}).length > 0 ||
        (getFp().codeChangedFiles || []).length > 0
      ) {
        invalidateByKill(state, now);
        killEv = { eventId: mkEventId('kill_verify', tid || 'any'), kind: 'kill_verify', at: now, taskId: tid };
        changed = true;
      }
    }
    return changed ? commitState(killEv) : {};
  }

  if (isSubagent) {
    const cid = getConversationId(payload);
    if (cid && !state.knownSubagentConversationIds.includes(cid)) state.parentConversationId = cid;
    const childIds = extractChildConvIds(payload).filter((x) => x !== cid);
    const role = extractSubagentRoleFromArgs(args);
    if (childIds.length > 0) {
      state.knownSubagentConversationIds = [...new Set([...state.knownSubagentConversationIds, ...childIds])].slice(
        -60,
      );
      if (role)
        upsertSubagentRoleMap(
          state,
          childIds.map((c) => [c, role]),
        );
    }
    prunePendingSubagents(state, now);
    if (state.pendingSubagentCalls.length > 0) {
      state.pendingSubagentCalls.splice(
        Math.max(0, role ? state.pendingSubagentCalls.findIndex((p) => p.role === role) : 0),
        1,
      );
    }
    const subErr =
      hasErr ||
      [...PAYLOAD_RESULT_KEYS.map((k) => payload?.[k]), payload?.toolCall?.result].some(
        (s) => isPlainObject(s) && (s.ok === false || s.isError === true),
      );
    let cbCleared = '';
    if (role) {
      if (!state.cycleStartAt) state.cycleStartAt = now;
      const e = state.subagents[role] || mkSubEntry();
      if (subErr) e.lastErrorAt = now;
      else {
        const fp = getFp();
        Object.assign(e, { lastOkAt: now, count: (e.count || 0) + 1, lastTreeDigest: fp.productCodeDigest || null });
        if (role === 'pstack-comment-sicko') {
          e.mutatedFilesAtAudit = [...new Set([...(state.mutatedFiles || []), ...(fp.codeChangedFiles || [])])]
            .map(normRelPosix)
            .filter(Boolean)
            .sort();
        }
        state.dispatchedRoles[role] = now;
        cbCleared = tryReconcileCb(ws, state, getFp, profile);
      }
      state.subagents[role] = e;
    }
    touchHealth(_fp);
    const subPersist = commitState(
      role
        ? {
            eventId: mkEventId('subagent', `${role}|${childIds.join(',')}|${subErr ? 'err' : 'ok'}`),
            kind: 'subagent_result',
            at: now,
            role,
            hasError: subErr,
          }
        : null,
    );
    safeRecordCollab('subagent', () => {
      recordSubagentDispatch(ws, {
        role:
          role ||
          String(
            args?.TypeName ||
              args?.SubagentType ||
              args?.subagent_type ||
              args?.Role ||
              args?.role ||
              args?.agent ||
              args?.name ||
              'subagent',
          ),
        title: String(args?.Role || args?.TaskName || args?.Description || args?.description || '').trim(),
        prompt: String(args?.Prompt ?? args?.prompt ?? args?.Task ?? args?.task ?? '').trim(),
        toolName,
        hasError: subErr,
        error: payload?.error || '',
        state,
      });
      if (cbCleared) logCbCleared(ws, `角色闭环(${cbCleared})`, `${role} 入账达标清熔断`, state);
    });
    return subPersist;
  }

  const realPlats = detectProjectRealPlatforms(ws, profile);
  const convId = getConversationId(payload);
  const cmds = inv.commands;
  const isTrustedGovernanceCmd = cmds.length > 0 && cmds.every((c) => isStrictlyTrustedGovernanceCommand(c, ws));

  const checkGovernanceSnapshotAfterTool = () => {
    if (isTrustedGovernanceCmd) return;
    if (!isPlainObject(state.preToolGovernanceSnapshot?.files) && !existsSync(join(ws, '.audit'))) return;
    const snapRes = verifyGovernanceCoreSnapshot(ws);
    if (!snapRes.ok && snapRes.driftedFiles.length > 0) {
      state.snapshotTamperDetected = { at: now, toolName, driftedFiles: snapRes.driftedFiles.slice(0, 10) };
      try {
        tripSignedCircuitBreaker(ws, {
          trippedAtMs: now,
          totalTrips: (state.circuitBreaker?.totalTrips || 0) + 1,
          blockingReasons: [
            `SNAPSHOT_TAMPER_DETECTED: (${toolName}) 改写受保护文件: ${snapRes.driftedFiles.map((d) => `${d.rel}(${d.kind})`).join(', ')}`,
          ],
        });
      } catch {}
      changed = true;
    }
    state.preToolGovernanceSnapshot = null;
  };

  let writePendingEv = null;
  if (isWrite && !hasErr) {
    const prod = [];
    const testPlatsHit = [];
    const deskWrites = [];
    for (const e of inv.editedPaths) {
      const hit = isDesktopExecutablePath(e.abs);
      if (hit && existsSync(hit.abs)) {
        try {
          deskWrites.push({ name: hit.rel, sha256: sha256File(hit.abs), size: statSync(hit.abs).size });
        } catch {}
      }
      if (!e.insideWorkspace) continue;
      const cls = classifyFileLayer(e.rel, profile);
      if (cls.layer === 'product_code') prod.push(e.rel);
      else if (cls.layer === 'test_script') {
        const tp = cls.platform || 'general';
        testPlatsHit.push(tp);
        if (!state.changedTestPlatforms.includes(tp)) {
          state.changedTestPlatforms.push(tp);
          changed = true;
        }
      }
    }
    if (deskWrites.length > 0) {
      if (recordSessionDesktopWrites(state, convId, deskWrites)) changed = true;
      if (!state.cycleStartAt) state.cycleStartAt = now;
      state.deliveredToDesktopAt = now;
      state.deliveredByConvId = convId || state.deliveredByConvId || null;
      recordSessionWriteActivity(state, convId, { writeTool: true, files: deskWrites.map((d) => d.name), now });
      recordWriter(state, convId, payload, now);
      changed = true;
    }
    if (prod.length > 0) {
      recordProductMutation(state, prod, now, convId, realPlats, profile, payload);
      recordSessionWriteActivity(state, convId, { writeTool: true, files: prod, now });
      changed = true;
    }
    if (prod.length > 0 || deskWrites.length > 0 || testPlatsHit.length > 0) {
      const sigSeed = JSON.stringify({
        toolName,
        prod,
        desk: deskWrites.map((d) => d.name),
        test: testPlatsHit,
        t: String(args?.Target || args?.target || '').slice(0, 64),
        r: String(args?.Replacement || args?.replacement || args?.Content || '').slice(0, 64),
      });
      writePendingEv = {
        eventId: mkEventId('product_mutation', sigSeed),
        kind: 'product_mutation',
        at: now,
        convId,
        prodFiles: prod,
        changedProductPlatforms: [...(state.changedProductPlatforms || [])],
        testPlatforms: testPlatsHit,
        deskWrites,
        writeToolDelta: (prod.length > 0 ? 1 : 0) + (deskWrites.length > 0 ? 1 : 0),
        execWriteDelta: 0,
      };
    }
    const ag = state.approvedStudioProjectGuard;
    if (isPlainObject(ag)) {
      state.approvedStudioProjectGuard = null;
      changed = true;
      if (ag.sha && now - Number(ag.at || 0) <= 120_000 && captureStudioProjectGuardSha(ws) === ag.sha) {
        try {
          patchTrustedProtectedSnapshot(ws, ['.agents/studio-project.json']);
        } catch {}
      }
    }
    checkGovernanceSnapshotAfterTool();
    touchHealth(_fp);
    if (cmds.length === 0) {
      state.pendingDesktopPreSnapshot = null;
      return changed ? commitState(writePendingEv) : {};
    }
  }
  if (isPlainObject(state.approvedStudioProjectGuard)) {
    state.approvedStudioProjectGuard = null;
    changed = true;
  }

  const fp = getFp();
  checkGovernanceSnapshotAfterTool();
  if (cmds.length === 0) {
    state.pendingDesktopPreSnapshot = null;
    return changed ? commitState(writePendingEv) : {};
  }
  const cmd = cmds.join(' ; ');
  const toolCallId = getToolCallId(payload);
  if (isPlainObject(state.pendingDesktopPreSnapshot?.files)) {
    const pre = state.pendingDesktopPreSnapshot;
    const convOk = !pre.convId || !convId || pre.convId === convId;
    const callOk = !(pre.toolCallId && toolCallId) || pre.toolCallId === toolCallId;
    const cmdOk = !pre.cmdHash || pre.cmdHash === sha256Text(cmd.trim());
    if (convOk && callOk && cmdOk && now - Number(pre.at || 0) <= 120_000) {
      const delta = Object.entries(captureDesktopExecutablesMap())
        .filter(
          ([name, cur]) =>
            !pre.files[name] || pre.files[name].sha256 !== cur.sha256 || pre.files[name].size !== cur.size,
        )
        .map(([name, cur]) => ({ name, sha256: cur.sha256, size: cur.size }));
      let attributed = delta;
      if (
        pre.targetScope?.kind === 'exact_files' &&
        Array.isArray(pre.targetScope.names) &&
        pre.targetScope.names.length
      ) {
        const allowSet = new Set(pre.targetScope.names.map((n) => String(n || '').toLowerCase()));
        const isMatch = (d) => {
          const full = String(d.name || '')
            .replace(/\\/g, '/')
            .toLowerCase();
          return allowSet.has(full) || allowSet.has(basename(full));
        };
        attributed = delta.filter(isMatch);
        const unattributed = delta.filter((d) => !isMatch(d));
        if (unattributed.length) {
          logGateEvent({
            event: 'desktop-delta-unattributed-concurrent',
            workspaceDir: ws,
            convId: convId || null,
            files: unattributed.map((d) => d.name),
          });
        }
      }
      if (attributed.length > 0) {
        if (recordSessionDesktopWrites(state, convId, attributed)) changed = true;
        state.deliveredToDesktopAt = now;
        state.deliveredByConvId = convId || state.deliveredByConvId || null;
        recordSessionWriteActivity(state, convId, { execWrite: true, files: attributed.map((d) => d.name), now });
        changed = true;
      }
    }
    state.pendingDesktopPreSnapshot = null;
  }

  const suiteInfo = discoverFullAcceptSuitesByPlatform(ws, profile);
  const isVerifyCmd = isVerifyCmdForWs(cmd, profile, ws, suiteInfo.all);
  const bgTaskIds = extractTaskIds(payload);
  if (bgTaskIds.length > 0 && !hasErr) {
    const isVerifyBg = isVerifyCmd || (GENERIC_TEST_RE.test(cmd) && !isWeakCmd(cmd));
    const mapKey = isVerifyBg ? 'activeVerifyTaskIds' : 'nonVerifyTaskIds';
    if (!isPlainObject(state[mapKey])) state[mapKey] = {};
    for (const tid of bgTaskIds) {
      state[mapKey][tid] = isVerifyBg
        ? { startedAt: now, cmd: cmd.slice(0, 160), convId: convId || null }
        : { startedAt: now, tool: toolName };
    }
    state[mapKey] = pruneTaskIdMap(state[mapKey], now);
    changed = true;
  }

  const ownActiveVerify =
    state.activeVerifyRun !== null &&
    (!state.activeVerifyRun.convId || !convId || state.activeVerifyRun.convId === convId);
  if (KILL_CMD_RE.test(cmd) && (ownActiveVerify || TEST_KILL_RE.test(cmd))) {
    invalidateByKill(state, now, convId);
    changed = true;
  }
  if (state.activeVerifyRun && isVerifyCmd) {
    state.activeVerifyRun = null;
    changed = true;
  }
  if (
    fp.productCodeDigest &&
    state.baselineTreeDigest &&
    fp.productCodeDigest !== state.baselineTreeDigest &&
    fp.productCodeDigest !== (state.lastObservedTreeDigest || state.baselineTreeDigest) &&
    (fp.codeChangedFiles || []).length > 0 &&
    !isReadOnlyQueryCommand(cmd)
  ) {
    state.lastObservedTreeDigest = fp.productCodeDigest;
    recordProductMutation(state, fp.codeChangedFiles, now, convId, realPlats, profile, payload);
    recordSessionWriteActivity(state, convId, { execWrite: true, files: fp.codeChangedFiles, now });
    changed = true;
  }

  if (/studio-engine\.mjs/i.test(cmd)) {
    changed = true;
    if (/\bintake\b/i.test(cmd) && !hasErr) {
      if (!state.cycleStartAt) state.cycleStartAt = now;
      state.intakeAt = now;
    }
    if (/\bfreeze-and-verify\b/i.test(cmd)) {
      Object.assign(
        state,
        hasErr
          ? { freezePassedAt: 0, lastTestFailed: true, lastTestFailureReason: String(payload.error).slice(0, 200) }
          : {
              freezePassedAt: now,
              anyTestPassedAt: now,
              lastTestFailed: false,
              lastTestFailureReason: null,
              stopBlockCount: 0,
            },
      );
    }
    if (/\bverify-delivery\b/i.test(cmd))
      Object.assign(state, hasErr ? { deliveryPassedAt: 0 } : { deliveryPassedAt: now, stopBlockCount: 0 });
    if (/\breport-blocker\b/i.test(cmd) && !hasErr) state.lastBlockerReportAt = now;
  }

  const buildCls = classifyBuildOrReleaseCommand(cmd, profile, ws);
  const ppi = state.pendingPreprodInstall;
  const matchedPendingTestInstall =
    isPlainObject(ppi) && ppi.cmdHash === sha256Text(cmd.trim()) && now - Number(ppi.at || 0) <= 600_000;
  if (matchedPendingTestInstall) {
    state.pendingPreprodInstall = null;
    changed = true;
  }
  const effKind = buildCls.kind === 'preprod_deploy' || matchedPendingTestInstall ? 'preprod_deploy' : buildCls.kind;
  const effTestPlats = buildCls.testInstall?.hit
    ? buildCls.testInstall.platforms || ['android']
    : matchedPendingTestInstall
      ? ppi.platforms || ['android']
      : null;
  const checkDiskProofHere = (p, platHint = p) =>
    inspectValidRuntimeProofOnDisk(ws, {
      platform: p,
      sinceMs: getRequiredFreshSince(state, platHint),
      fp,
      currentTreeDigest: fp.productCodeDigest,
      invalidatedAt: state.invalidatedAt || 0,
      profile,
    });
  if (effKind === 'formal_release' || effKind === 'candidate_build' || effKind === 'preprod_deploy') {
    changed = true;
    if (hasErr) {
      recordCommandFailure(state, {
        cmdStr: cmd,
        exitCode: 1,
        errorTail: String(payload.error || 'BUILD_FAILED'),
        fp,
        profile,
        workspaceDir: ws,
      });
    } else {
      clearCommandFailureOnSuccess(state, cmd, { profile, workspaceDir: ws });
      if (!state.cycleStartAt) state.cycleStartAt = now;
      recordWriter(state, convId, payload, now);
      const vPlats = buildCls.platforms.filter((p) => !realPlats.length || realPlats.includes(p));
      const markBuild = (plats, isPreprod) => {
        Object.assign(state, {
          ...(isPreprod && { lastPreprodDeployAt: now }),
          lastCandidateBuildAt: now,
          lastBuildAt: now,
          stopBlockCount: 0,
        });
        if (!isPlainObject(state.lastCandidateBuildAtByPlatform)) state.lastCandidateBuildAtByPlatform = {};
        if (isPreprod && !isPlainObject(state.lastPreprodDeployAtByPlatform)) state.lastPreprodDeployAtByPlatform = {};
        for (const p of plats) {
          if (!state.builtPlatforms.includes(p)) state.builtPlatforms.push(p);
          state.lastCandidateBuildAtByPlatform[p] = now;
          if (isPreprod) state.lastPreprodDeployAtByPlatform[p] = now;
          delete state.runtimeVerifyPlatforms[p];
        }
        if (!plats.length)
          Object.assign(state, {
            lastUnscopedCandidateBuildAt: now,
            runtimeVerifyPassedAt: 0,
            runtimeVerifyPlatforms: {},
          });
      };
      if (effKind === 'preprod_deploy') {
        const prePlats = effTestPlats
          ? [...new Set([...vPlats, ...effTestPlats])].filter((p) => !realPlats.length || realPlats.includes(p))
          : vPlats.length
            ? vPlats
            : realPlats.includes('server')
              ? ['server']
              : [];
        markBuild(prePlats, true);
      } else {
        const r =
          effKind === 'formal_release'
            ? resolveProjectRobotReadiness(
                ws,
                profile,
                buildCls.scopedSinglePlatform ? [buildCls.scopedSinglePlatform] : vPlats.length ? vPlats : realPlats,
                realPlats,
              )
            : null;
        if (
          r?.status === 'READY' &&
          r.targets.length &&
          r.targets.every((t) => checkDiskProofHere(t.key, t.platform || t.key).ok)
        )
          Object.assign(state, {
            lastFormalReleaseAt: now,
            formalReleaseTreeDigest: fp.productCodeDigest || null,
            stopBlockCount: 0,
          });
        else markBuild(vPlats, false);
      }
    }
  }

  if (isDesktopDeliveryCommand(cmd) && !hasErr) {
    changed = true;
    if (!state.cycleStartAt) state.cycleStartAt = now;
    state.deliveredToDesktopAt = now;
    state.deliveredByConvId = convId || state.deliveredByConvId || null;
    state.deliveredTargets = [...new Set([...(state.deliveredTargets || []), cmd.slice(0, 512)])].slice(-10);
    recordSessionWriteActivity(state, convId, { execWrite: true, files: ['desktop-delivery'], now });
    recordWriter(state, convId, payload, now);
  }
  if (!matchedPendingTestInstall && buildCls.liveInstall?.hit && !hasErr) {
    changed = true;
    if (!state.cycleStartAt) state.cycleStartAt = now;
    state.lastLiveInstallAt = now;
    const lp = buildCls.liveInstall.platforms?.length ? buildCls.liveInstall.platforms : ['desktop'];
    state.lastLiveInstallPlatforms = [...new Set([...(state.lastLiveInstallPlatforms || []), ...lp])];
    recordWriter(state, convId, payload, now);
  }

  const isProjVerify = matchesProjectVerifyCommand(cmd, profile, ws);
  const isGenTest = !isProjVerify && GENERIC_TEST_RE.test(cmd) && !isWeakCmd(cmd);
  const cmdIdent = extractEarlyStopIdentity(cmd, profile, ws);
  const activeLeafs = unwrapSubshellCommands(cmd, 0, { leafOnly: true })
    .map(stripInlineShellComment)
    .filter((s) => s && !isPassiveContextOrAssignSegment(s));
  const skipDup = Boolean(
    activeLeafs.length === 1 &&
    /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(activeLeafs[0]) &&
    state.lastRunVerifiedEvent &&
    now - Number(state.lastRunVerifiedEvent.finishedAt || 0) <= 15000 &&
    state.lastRunVerifiedEvent.sig === cmdIdent.key,
  );
  if (skipDup) {
    state.lastRunVerifiedEvent = null;
    changed = true;
  }
  const tryLesson = (plat, reason) => {
    if (reason && (state.mutatedFiles.length > 0 || (fp.codeChangedFiles || []).length > 0)) {
      try {
        recordAutoLessonOnRecovery({
          workspaceDir: ws,
          platform: plat,
          failureRecord: { symptom: reason, cmdStr: cmd },
          mutatedFiles: [...state.mutatedFiles, ...(fp.codeChangedFiles || [])],
        });
      } catch {}
    }
  };

  const recFail = (m) =>
    !skipDup && recordCommandFailure(state, { cmdStr: cmd, exitCode: 1, errorTail: m, fp, profile, workspaceDir: ws });
  const clrOk = () =>
    skipDup ? { previousRecord: null } : clearCommandFailureOnSuccess(state, cmd, { profile, workspaceDir: ws });

  if (isProjVerify) {
    changed = true;
    const em = cmd.match(/--platform(?:=|\s+)["']?([a-z0-9_-]+)["']?/i);
    const tPlats = em ? [normalizeEvidencePlatformToken(em[1])].filter(Boolean) : detectPlatformFromText(cmd);
    const evFail = checkRecentEvidenceFailure(ws, now - 60000, {
      coveredPlatforms: tPlats,
      explicitOutputPaths: extractExplicitOutputPathsFromCommand(ws, cmd),
    });
    if (hasErr || evFail) {
      const m = evFail || String(payload.error || 'EXIT_NON_ZERO').slice(0, 200);
      Object.assign(state, { lastRuntimeVerifyFailed: true, lastRuntimeVerifyFailure: m, runtimeVerifyPassedAt: 0 });
      for (const p of tPlats) delete state.runtimeVerifyPlatforms[p];
      recFail(m);
    } else {
      const cl = clrOk();
      for (const plat of tPlats.length > 0 ? tPlats : ['runtime']) {
        const proof = checkDiskProofHere(plat);
        if (proof.ok) {
          const prev =
            state.lastRuntimeVerifyFailed || cl.previousRecord
              ? cl.previousRecord?.lastErrorTail || state.lastRuntimeVerifyFailure || ''
              : '';
          Object.assign(state, {
            lastRuntimeVerifyFailed: false,
            lastRuntimeVerifyFailure: null,
            runtimeVerifyPassedAt: now,
            anyTestPassedAt: now,
            lastTestFailed: false,
            stopBlockCount: 0,
          });
          state.runtimeVerifyPlatforms[plat] = { at: now, source: proof.source, path: proof.path };
          tryLesson(plat, prev);
        }
      }
    }
  } else if (isGenTest) {
    changed = true;
    if (hasErr) {
      const m = String(payload.error || 'TEST_FAILED').slice(0, 200);
      Object.assign(state, { lastTestFailed: true, lastTestFailureReason: m });
      recFail(m);
    } else {
      const cl = clrOk();
      const prev =
        state.lastTestFailed || cl.previousRecord
          ? cl.previousRecord?.lastErrorTail || state.lastTestFailureReason || ''
          : '';
      Object.assign(state, { anyTestPassedAt: now, lastTestFailed: false, lastTestFailureReason: null });
      tryLesson('all', prev);
    }
  }

  touchHealth(fp);
  const persistOut = changed ? commitState(writePendingEv) : {};

  safeRecordCollab('exec', () => {
    if (/\blog-decision\.mjs\b/i.test(cmd) || /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd)) return;
    const em = /studio-engine\.mjs/i.test(cmd) ? cmd.match(ENGINE_SUBCMD_RE) : null;
    if (em) {
      const sub = em[1].toLowerCase();
      const label = ENGINE_SUBCMD_LABELS[sub] || sub;
      recordGateDecisionEvent(ws, {
        from: 'pstack-mode',
        to: 'studio-engine.mjs',
        agent: 'studio-engine.mjs',
        task: sub,
        badge: hasErr ? '❌ 治理门禁失败' : '⚙️ 治理引擎',
        title: `治理引擎 ${sub}（${label}）`,
        message: cmd,
        decision: `治理引擎 ${sub}（${label}）`,
        diff: hasErr ? String(payload.error) : '-',
        verificationCmd: cmd,
        result: hasErr ? 'FAILED' : 'OK',
      });
    } else if (isProjVerify || isGenTest) {
      const failed = hasErr || (isProjVerify && state.lastRuntimeVerifyFailed);
      const role = isProjVerify ? 'pstack-qa-monkey' : 'pstack-builder';
      appendDecisionTsv(ws, {
        agent: role,
        task: isProjVerify ? 'project-verify' : 'automated-test',
        decision: isProjVerify ? '项目验证' : '自动化测试',
        verificationCmd: cmd,
        result: failed ? 'FAILED' : 'PASS',
      });
      if (isProjVerify || failed) {
        appendCollabLog(ws, {
          from: role,
          to: 'pstack-mode',
          badge: failed ? '❌ 验证失败' : '✅ 验证通过',
          title: isProjVerify ? '项目验证' : '自动化测试',
          message: cmd,
          diff: failed ? String(payload.error || state.lastRuntimeVerifyFailure || 'EXIT_NON_ZERO') : '-',
          conclusion: failed ? 'FAILED' : 'PASS',
        });
      }
    }
  });
  return persistOut;
}

const ENGINE_TAIL = join('mengren-master-studio', 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs');
const UNIT_KIND_RE =
  /^(?:unit(?:[-_]?test)?|cargo[-_ ]?test|vitest|jest|mocha|unittest|pytest[-_]?unit|static[-_]?check|lint)$/i;
const FATAL_OUT_RE =
  /(?:ERR_CONNECTION_REFUSED|localhost:\d{4,5}\s*(?:refused|failed)|BLACK_SCREEN|WHITE_SCREEN|UnhandledPromiseRejection|FATAL|\[FATAL\]|AssertionError|exitCode["']?\s*[:=]\s*[1-9])/i;
const ANDROID_NO_DEV_RE =
  /(?:no devices\/emulators found|error:\s*no devices|0 devices connected|device offline|no connected devices)/i;
const BAD_DEV_RE =
  /^(?:mock|fake|dummy|none|null|unknown|n\/a|na|placeholder|todo|tbd|0+|test[-_]?device|stub|simulator[-_]?stub)$/i;
const WIN_WRAP_RE = /^(?:npm|npx|pnpm|yarn|pnpx|corepack|gradlew)$/i;
const UNSAFE_WIN_RE = /["\r\n\0%!&|<>^]/;
const DEV_KEYS = 'deviceId adbSerial deviceSerial adbDevice serial device_id adb_serial'.split(' ');
const DEV_NEST = 'runtimeEvidence device android meta telemetry environment target'.split(' ');
let lastSweepAt = 0;

export function resolveStudioEngineScriptPath(root = '') {
  const env = String(process.env.STUDIO_ENGINE_SCRIPT || '').trim();
  if (env && existsSync(env)) return resolve(env);
  for (const c of [
    resolve(THIS_DIR, '..', 'scripts', 'studio-engine.mjs'),
    join(GEMINI_CONFIG_DIR, 'plugins', ENGINE_TAIL),
  ])
    if (existsSync(c)) return c;
  for (const start of [root, THIS_DIR].filter(Boolean)) {
    for (let d = 0, cur = resolve(start); d < 6; d++) {
      try {
        for (const name of readdirSync(cur, { withFileTypes: true })
          .filter((x) => x.isDirectory() && /^01-核心毕业插件(?:-[0-9a-f]{12})?$/i.test(x.name))
          .map((x) => x.name)
          .sort()
          .reverse()) {
          const c = join(cur, name, ENGINE_TAIL);
          if (existsSync(c)) return c;
        }
      } catch {}
      const par = dirname(cur);
      if (par === cur) break;
      cur = par;
    }
  }
  return null;
}

export function stripAuditedQaReportJsonFromStdout(stdout, auditedContents) {
  let out = String(stdout || '').replace(/\r\n/g, '\n');
  if (!out || !auditedContents?.length) return out;
  const snips = new Set();
  for (const raw of auditedContents) {
    const t = String(raw || '')
      .replace(/^\uFEFF/, '')
      .replace(/\r\n/g, '\n')
      .trim();
    if (t.startsWith('{') && t.endsWith('}'))
      try {
        const p = JSON.parse(t);
        if (isPlainObject(p)) [t, JSON.stringify(p, null, 2), JSON.stringify(p)].forEach((s) => snips.add(s));
      } catch {}
  }
  for (const s of [...snips].sort((a, b) => b.length - a.length)) if (s && out.includes(s)) out = out.split(s).join('');
  return out;
}

function collectQaReports(root, before, startedAt, explicit, combinedOut, covered) {
  const expSet = new Set(
    explicit
      .map(unq)
      .filter((c) => /\.json$/i.test(c))
      .map((c) => normalizePathKey(resFrom(root, c))),
  );
  for (const m of combinedOut.matchAll(/STUDIO_QA_REPORT\s*=\s*(.+)$/gm)) {
    const c = unq(m[1]);
    if (c && /\.json$/i.test(c)) expSet.add(normalizePathKey(resFrom(root, c)));
  }
  const after = snapAuditJsons(root, [
    ...explicit,
    ...[...combinedOut.matchAll(/STUDIO_QA_REPORT\s*=\s*(.+)$/gm)].map((m) => m[1]),
  ]);
  const tSet = new Set(covered.map(normalizeEvidencePlatformToken).filter(Boolean));
  const out = [];
  for (const [k, info] of after) {
    if (INTERNAL_AUDIT_LEDGER_FILE_RE.test(basename(info.abs)) || info.mtimeMs < startedAt - 1000) continue;
    const prev = before.get(k);
    if (prev && prev.mtimeMs === info.mtimeMs && prev.size === info.size && prev.sha === info.sha) continue;
    if (!expSet.has(k) && tSet.size) {
      let raw = '';
      try {
        raw = readFileSync(info.abs, 'utf8');
      } catch {}
      const ep = detectEvidenceFilePlatforms(basename(info.abs), safeReadJson(info.abs, null), raw);
      if (ep.length && !ep.some((p) => tSet.has(p))) continue;
    }
    out.push(info.abs);
  }
  return out;
}

function auditReports(root, reportPaths, profile, targetPlatform, startedAt) {
  const fail = (sub, rp, message, code = 'QA_REPORT_AUDIT_FAILED') => ({
    ok: false,
    code,
    ...(sub && { subcode: sub }),
    reportCount: reportPaths.length,
    violationCount: 1,
    violations: [{ code: sub || code, ...(rp && { source: rp }), message }],
    reportPaths,
  });
  if (!reportPaths.length) return fail(null, null, '缺 QA 报告', 'MISSING_STRUCTURED_QA_REPORT');
  const dec = new Set();
  for (const rp of reportPaths) {
    const doc = safeReadJson(rp, null);
    if (!isPlainObject(doc)) return fail('QA_REPORT_INVALID_JSON', rp, basename(rp));
    for (const f of 'kind type mode runner suiteType testKind verificationType'.split(' '))
      if (typeof doc[f] === 'string' && UNIT_KIND_RE.test(doc[f].trim()))
        return fail('UNIT_TEST_REPORT_REJECTED', rp, `${f}=${doc[f]}`);
    for (const f of 'command runnerCommand executedCommand'.split(' '))
      if (typeof doc[f] === 'string' && doc[f].trim()) {
        const cls = classifyVerifyCommand(doc[f].trim(), [], root, profile);
        if (!cls.ok) return fail('UNIT_TEST_REPORT_REJECTED', rp, cls.code);
      }
    if (
      !'cases steps scenarios checks'.split(' ').some((k) => Array.isArray(doc[k]) && doc[k].length) &&
      !(isPlainObject(doc.metrics) && Object.keys(doc.metrics).length) &&
      !(typeof doc.passed === 'number' && doc.passed > 0)
    )
      return fail('QA_REPORT_EMPTY_EVIDENCE', rp, basename(rp));
    if (isPlainObject(doc.visualInspection) && doc.visualInspection.ok !== false)
      for (const s of doc.visualInspection.inspectedSha256s || []) {
        const c = String(s || '')
          .trim()
          .toLowerCase();
        if (/^[0-9a-f]{64}$/.test(c)) dec.add(c);
      }
  }
  const res = auditQaReport({
    projectDir: root,
    reportPaths,
    options: { targetPlatform, ...(startedAt > 0 && { runStartedAtMs: startedAt }) },
  });
  const vShas = new Set(
    (res.visualSummary?.images || []).map((i) => String(i?.sha256 || '').toLowerCase()).filter(Boolean),
  );
  const matched = [...dec].filter((s) => vShas.has(s));
  const ok = res.ok === true && Number(res.violationCount ?? -1) === 0;
  return {
    ok,
    code: ok ? 'QA_REPORT_AUDIT_PASSED' : 'QA_REPORT_AUDIT_FAILED',
    engineCode: res.code,
    reportCount: Number(res.reportCount || reportPaths.length),
    violationCount: Number(res.violationCount || 0),
    violations: (res.violations || []).slice(0, 10),
    reportPaths,
    surfaceSummary: res.surfaceSummary,
    visualSummary: res.visualSummary,
    contentIntegritySummary: res.contentIntegritySummary,
    visualInspectionSummary: {
      ...(res.visualInspectionSummary || {}),
      declared: dec.size > 0,
      ok: matched.length > 0,
      inspectedSha256s: matched,
    },
  };
}

function checkAndroid(cmdStr, combinedOut, reportPaths) {
  for (const seg of unwrapSubshellCommands(cmdStr)) {
    const h = extractSegmentHead(seg);
    const ts = tokenizeShellWords(h.argsRest).map((t) => t.toLowerCase());
    if (
      (h.firstWord === 'adb' && ts.includes('instrument')) ||
      (/^gradle/.test(h.firstWord) && ts.some((t) => /^(?:[:a-z0-9_-]*:)?connected[a-z0-9_]*androidtest$/i.test(t))) ||
      (h.firstWord === 'flutter' && ts.includes('drive'))
    )
      return ANDROID_NO_DEV_RE.test(combinedOut) ? { ok: false, reason: 'Android 无设备' } : { ok: true };
  }
  const findDev = (n, d = 0) =>
    !n || typeof n !== 'object' || d > 3
      ? ''
      : Array.isArray(n)
        ? n
            .slice(0, 20)
            .map((x) => findDev(x, d + 1))
            .find(Boolean) || ''
        : DEV_KEYS.map((k) =>
            typeof n[k] === 'string' && n[k].trim() && !BAD_DEV_RE.test(n[k].trim()) ? n[k].trim() : '',
          ).find(Boolean) ||
          DEV_NEST.map((k) => (n[k] && typeof n[k] === 'object' ? findDev(n[k], d + 1) : '')).find(Boolean) ||
          '';
  for (const rp of reportPaths) {
    const doc = safeReadJson(rp, null);
    if (doc && (hasRealAndroidDeviceEvidence(doc) || findDev(doc))) return { ok: true };
  }
  return { ok: false, reason: '缺 Android 真机证据' };
}

export function runVerifiedRuntimeCommand({
  projectDir,
  platform = 'desktop',
  platformExplicit = false,
  scope = 'platform',
  artifactPath = '',
  scenarios = '',
  reportPaths = [],
  commandArgs = [],
}) {
  if (!projectDir || !commandArgs?.length) return { ok: false, error: 'RUN_VERIFIED_MISSING_ARGS' };
  const deny = (error, reason, extra = {}) => ({ ok: false, exitCode: 2, error, reason, ...extra });
  let [execBin, execArgs, useShell, winVerb] = [commandArgs[0], commandArgs.slice(1), false, false];
  const root = resolve(projectDir);
  if (process.platform === 'win32') {
    const bin = unq(execBin);
    if (/\.ps1$/i.test(bin))
      [execBin, execArgs] = ['powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', bin, ...execArgs]];
    else if (bin && (/\.(?:cmd|bat)$/i.test(bin) || WIN_WRAP_RE.test(bin))) {
      const target = /\.(?:cmd|bat)$/i.test(bin) ? bin : /^gradlew$/i.test(basename(bin)) ? `${bin}.bat` : `${bin}.cmd`;
      const bad = [target, ...execArgs].findIndex((t) => UNSAFE_WIN_RE.test(String(t ?? '')));
      if (bad !== -1) {
        process.stderr.write(`[UNSAFE_WIN_CMD_ARG] #${bad}\n`);
        return deny('UNSAFE_WIN_CMD_ARG', `bad_arg#${bad}`);
      }
      const q = (a) => (String(a ?? '') === '' ? '""' : `"${String(a).replace(/(\\+)$/, '$1$1')}"`);
      const head = /^[A-Za-z0-9._-]+$/.test(target) ? target : q(target);
      [execBin, execArgs, winVerb] = [
        process.env.ComSpec || 'cmd.exe',
        ['/d', '/s', '/c', `"${[head, ...execArgs.map(q)].join(' ')}"`],
        true,
      ];
    } else if (commandArgs.length === 1) {
      if (safeIsFile(resolve(root, bin))) execBin = bin;
      else if (/\s/.test(bin)) useShell = true;
    }
  }
  const [normScope, cmdStr, cmdQ, profile] = [
    String(scope || 'platform').toLowerCase(),
    commandArgs.join(' '),
    formatCommandArgsForClassify(commandArgs, root),
    loadProjectProfile(root),
  ];
  const cmdCls = classifyVerifyCommand(cmdQ, commandArgs, root, profile);
  if (!cmdCls.ok) return deny(cmdCls.code, cmdCls.reason, { subcode: cmdCls.subcode || null });
  const suiteInfo = discoverFullAcceptSuitesByPlatform(root, profile);
  const fullSuites = suiteInfo.all;
  const realPlats = detectProjectRealPlatforms(root, profile);
  const pkgScripts = safeReadJson(join(root, 'package.json'), null)?.scripts || {};
  const isProbe = AD_HOC_LOCAL_PROBE_RE.test(cmdStr);
  if (normScope === 'full-accept') {
    if (isProbe) return deny('LOCAL_PROBE_CANNOT_REPLACE_FULL_ROBOT', cmdStr);
    if (fullSuites.length && !commandMatchesFullAcceptSuite(cmdQ, fullSuites, pkgScripts, root))
      return deny('COMMAND_NOT_OFFICIAL_FULL_ACCEPT_SUITE', fullSuites.join('/'), { expectedSuites: fullSuites });
    const ec = validateRobotSuiteEntry(root, cmdQ, pkgScripts, profile);
    if (!ec.ok) return deny(ec.code || 'INVALID_ROBOT_ENTRY', ec.reason);
  } else if (
    isProbe &&
    (fullSuites.length ||
      (profile?.commands?.verify || []).some((c) => c && !/\b(?:lint|typecheck|doctor)\b/i.test(String(c))) ||
      (existsSync(join(root, 'scripts')) &&
        readdirSync(join(root, 'scripts')).some((f) =>
          /^(?:verify-[a-z0-9_-]+|ui-probe[a-z0-9_-]*)\.(?:mjs|js|ts|py|sh|ps1)$/i.test(f),
        )))
  )
    return deny('LOCAL_PROBE_REJECTED_OFFICIAL_VERIFY_EXISTS', cmdStr);
  const normPlat = String(platform || 'desktop').toLowerCase();
  let [receiptKey, coveredPlatforms] = [normPlat, [normPlat]];
  if (normScope === 'full-accept') {
    const pSet = new Set(classifySuiteTargetPlatforms(normalizeCommandPathsForProject(cmdQ, root)));
    const sepPlats = [];
    for (const p of 'desktop android web server'.split(' ')) {
      const list = suiteInfo.byPlatform?.[p];
      if (!list?.length) continue;
      sepPlats.push(p);
      if (commandMatchesSuiteList(cmdQ, list, pkgScripts, root)) pSet.add(p);
    }
    const [cmdPlats, mGen] = [
      [...pSet],
      suiteInfo.general.length > 0 && commandMatchesSuiteList(cmdQ, suiteInfo.general, pkgScripts, root),
    ];
    const otherSep = sepPlats.filter((p) => !cmdPlats.includes(p));
    const isAll = normPlat === 'all' || normPlat === 'full-accept';
    if (
      platformExplicit &&
      normPlat &&
      ((!isAll && ((cmdPlats.length && !cmdPlats.includes(normPlat)) || otherSep.includes(normPlat))) ||
        (isAll && cmdPlats.length && !mGen))
    )
      return deny('PLATFORM_SUITE_MISMATCH', normPlat, { requestedPlatform: normPlat, commandPlatforms: cmdPlats });
    const artPlats = artifactPath ? [...new Set(detectPlatformFromText(artifactPath))] : [];
    const badArt = artPlats.filter((p) => otherSep.includes(p) || (cmdPlats.length && !cmdPlats.includes(p)));
    if (badArt.length) return deny('PLATFORM_SUITE_MISMATCH', badArt.join('/'), { artifactPlatforms: artPlats });
    if (platformExplicit && !isAll && normPlat)
      [receiptKey, coveredPlatforms] = [`full-accept-${normPlat}`, [normPlat]];
    else if (!platformExplicit && !mGen && cmdPlats.length === 1)
      [receiptKey, coveredPlatforms] = [`full-accept-${cmdPlats[0]}`, [cmdPlats[0]]];
    else
      [receiptKey, coveredPlatforms] = [
        'full-accept',
        artPlats.length
          ? artPlats
          : cmdPlats.length
            ? cmdPlats
            : sepPlats.length
              ? realPlats.filter((p) => !sepPlats.includes(p))
              : realPlats.length
                ? realPlats
                : ['desktop'],
      ];
  }
  const statePath = resolveWorkspaceStatePath(root);
  if (process.env.STUDIO_ZOMBIE_SWEEP_DISABLE !== '1') {
    const now = Date.now();
    let skip = process.env.STUDIO_ZOMBIE_SWEEP_FORCE !== '1';
    if (skip) {
      skip = now - lastSweepAt < 300000 || now - Number(loadGateState(statePath, root).lastZombieSweepAt || 0) < 300000;
      if (!skip)
        try {
          skip = statSync(root).birthtimeMs > now - 1800000;
        } catch {}
    }
    if (!skip)
      try {
        sweepOrphanProcesses({ workspaceDir: root });
        lastSweepAt = now;
        persistGateState(statePath, Object.assign(loadGateState(statePath, root), { lastZombieSweepAt: now }));
      } catch {}
  }
  const fpBefore = captureLayeredGitFingerprint(root, profile);
  const expOut = extractExplicitOutputPathsFromCommand(root, commandArgs);
  const beforeSnap = snapAuditJsons(root, [...(reportPaths || []), ...expOut]);
  const selfArg = commandArgs.slice(1).find((a) => a && !String(a).startsWith('-'));
  const selfScriptCand = selfArg ? resFrom(root, selfArg) : '';
  const witnessSess = createTargetWitnessSession(
    root,
    selfScriptCand && existsSync(selfScriptCand) ? selfScriptCand : '',
  );
  const startedAt = Date.now();
  const run = spawnSync(execBin, execArgs, {
    cwd: root,
    env: witnessSess.env,
    encoding: 'utf8',
    shell: useShell,
    windowsVerbatimArguments: winVerb,
    windowsHide: true,
    maxBuffer: 67108864,
    timeout: 900000,
  });
  const finishedAt = Date.now();
  const witness = inspectTargetWitnessSession(root, {
    witnessPath: witnessSess.witnessPath,
    nonce: witnessSess.nonce,
    startedAt,
    selfScriptAbs: witnessSess.selfScriptAbs,
  });
  const [exitCode, abortedSignal, timedOut] = [
    typeof run.status === 'number' ? run.status : 1,
    run.signal || null,
    run.error?.code === 'ETIMEDOUT',
  ];
  const spawnErr = run.error && !timedOut ? run.error : null;
  const spawnLine = spawnErr ? `[SPAWN_ERROR] ${spawnErr.message || spawnErr}` : '';
  if (spawnLine) process.stderr.write(`${spawnLine}\n`);
  const [rawOut, rawErr] = [
    run.stdout || '',
    `${run.stderr || ''}${spawnLine ? (run.stderr ? '\n' : '') + spawnLine : ''}`,
  ];
  const evFail = checkRecentEvidenceFailure(root, startedAt, {
    platform: receiptKey,
    coveredPlatforms,
    explicitOutputPaths: expOut,
  });
  const rawQaPaths = collectQaReports(
    root,
    beforeSnap,
    startedAt,
    [...(reportPaths || []), ...expOut],
    `${rawOut}\n${rawErr}`,
    coveredPlatforms,
  );
  let passed = exitCode === 0 && !abortedSignal && !timedOut && !spawnErr && !evFail;
  let [qaAudit, androidOk, rejectError, rejectReason] = [
    null,
    null,
    spawnErr ? `SPAWN_ERROR_${spawnErr.code || 'UNKNOWN'}` : null,
    spawnLine || null,
  ];
  const fail = (err, rsn) => ([passed, rejectError, rejectReason] = [false, err, rsn]);
  const targetsAndroid =
    coveredPlatforms.includes('android') || normPlat === 'android' || receiptKey === 'full-accept-android';
  const serverOnly =
    (coveredPlatforms.length === 1 && coveredPlatforms[0] === 'server') ||
    (platformExplicit && normPlat === 'server') ||
    receiptKey === 'full-accept-server';
  const guiSet = 'android ios web desktop'.split(' ');
  const auditPlat = serverOnly
    ? 'server'
    : platformExplicit && guiSet.includes(normPlat)
      ? normPlat
      : coveredPlatforms.length === 1 && guiSet.includes(coveredPlatforms[0]) && realPlats.length
        ? coveredPlatforms[0]
        : '';
  if (passed) {
    qaAudit = auditReports(root, rawQaPaths, profile, auditPlat, startedAt);
    if (!qaAudit.ok)
      fail(
        targetsAndroid &&
          qaAudit.violations?.some((v) =>
            /^ANDROID_(?:REAL_DEVICE|RUNTIME)_EVIDENCE_MISSING$/.test(String(v.code || '')),
          )
          ? 'ANDROID_RUNTIME_EVIDENCE_MISSING'
          : qaAudit.code || 'QA_REPORT_AUDIT_FAILED',
        qaAudit.violations?.[0]?.message || 'QA 失败',
      );
  }
  const passContents =
    qaAudit?.ok && !qaAudit.violationCount
      ? rawQaPaths.flatMap((p) => {
          const d = safeReadJson(p, null);
          try {
            return d && d.ok !== false && d.passed !== false && !(d.failed > 0) ? [readFileSync(p, 'utf8')] : [];
          } catch {
            return [];
          }
        })
      : [];
  const fatalOutputHit =
    exitCode === 0 &&
    FATAL_OUT_RE.test(
      `${passContents.length ? stripAuditedQaReportJsonFromStdout(rawOut, passContents) : rawOut}\n${rawErr}`,
    );
  if (fatalOutputHit) {
    passed = false;
    if (!rejectError || rejectError === 'MISSING_STRUCTURED_QA_REPORT') {
      fail('FATAL_ERROR_IN_OUTPUT', 'FATAL_ERROR_IN_OUTPUT');
      process.stderr.write('[FATAL_ERROR_IN_OUTPUT]\n');
    }
  }
  if (targetsAndroid) {
    const ae = passed ? checkAndroid(cmdQ, `${rawOut}\n${rawErr}`, rawQaPaths) : { ok: false };
    androidOk = ae.ok;
    if (passed && !ae.ok) fail('ANDROID_RUNTIME_EVIDENCE_MISSING', ae.reason);
  }
  const [fp, state] = [captureLayeredGitFingerprint(root, profile), loadGateState(statePath, root)];
  const cbStatus = readCircuitBreakerStatus(root, state);
  const platKey = normalizeEvidencePlatformToken(coveredPlatforms.length === 1 ? coveredPlatforms[0] : receiptKey);
  if (passed) {
    const beforeTestDig =
      platKey && PLATFORMS.includes(platKey) ? fpBefore?.testDigestByPlatform?.[platKey] : fpBefore?.testScriptDigest;
    const afterTestDig =
      platKey && PLATFORMS.includes(platKey) ? fp?.testDigestByPlatform?.[platKey] : fp?.testScriptDigest;
    if (fpBefore?.ok === false || fp?.ok === false || !fpBefore?.productCodeDigest || !fp?.productCodeDigest)
      fail('TOCTOU_FINGERPRINT_UNAVAILABLE', '指纹缺失');
    else if (fpBefore.productCodeDigest !== fp.productCodeDigest)
      fail('TOCTOU_SOURCE_MUTATED_DURING_VERIFY', '源码变动');
    else if (beforeTestDig && afterTestDig && beforeTestDig !== afterTestDig)
      fail('TOCTOU_TEST_MUTATED_DURING_VERIFY', '测试或验收脚本变动');
    else if (Number(state.invalidatedAt || 0) > startedAt || Number(cbStatus.trippedAtMs || 0) > startedAt)
      fail('TOCTOU_INVALIDATED_DURING_VERIFY', '中止/熔断');
  }
  const [qaReportPaths, originalQaReportPaths, qaReportSha256s] = [[], [...rawQaPaths], {}];
  const [auditDir, boundDir] = [join(root, '.audit'), join(root, '.audit', 'receipt-reports')];
  const relOrAbs = (abs) => {
    const r = normRelPosix(relative(root, abs));
    return r && !r.startsWith('..') ? r : abs;
  };
  for (let i = 0; i < rawQaPaths.length; i++) {
    const absRp = resFrom(root, rawQaPaths[i]);
    if (existsSync(absRp)) {
      const h = sha256File(absRp);
      let boundAbs = absRp;
      try {
        ensureDir(boundDir);
        boundAbs = join(boundDir, `${receiptKey.replace(/[^a-z0-9_-]+/gi, '_')}-${startedAt}-${i}.json`);
        copyFileSync(absRp, boundAbs);
      } catch {
        boundAbs = absRp;
      }
      qaReportPaths.push(boundAbs);
      if (h) qaReportSha256s[relOrAbs(boundAbs)] = qaReportSha256s[relOrAbs(absRp)] = h;
    } else qaReportPaths.push(rawQaPaths[i]);
  }
  const absArt = artifactPath ? resFrom(root, artifactPath) : null;
  ensureDir(auditDir);
  const receiptPath = join(auditDir, `runtime-verify-${receiptKey}.json`);
  const snapRels = [normRelPosix(relative(root, receiptPath))];
  for (const qrp of [...qaReportPaths, ...originalQaReportPaths]) {
    const rq = normRelPosix(relative(root, resFrom(root, qrp)));
    if (rq && !rq.startsWith('..') && !isAbsolute(rq)) snapRels.push(rq);
  }
  const receipt = buildSchema5Receipt({
    root,
    scope: normScope,
    platform: receiptKey,
    coveredPlatforms,
    command: cmdQ,
    startedAt,
    finishedAt,
    qaReportPaths,
    qaReportSha256s,
    qaRes: qaAudit,
    fp,
    platKey,
    witness,
    extra: {
      ok: passed,
      surfaceKind: qaAudit?.surfaceSummary?.overallSurface || (serverOnly ? 'server' : 'cli'),
      scenarios: String(scenarios || '').slice(0, 400),
      exitCode,
      abortedSignal,
      timedOut,
      fatalOutputHit,
      evidenceFailure: evFail || null,
      originalQaReportPaths,
      qaAudit,
      androidRuntimeEvidenceOk: androidOk,
      error: rejectError,
      artifactPath: absArt,
      artifactSha256: absArt && existsSync(absArt) ? sha256File(absArt) : null,
      stdoutTail: rawOut.slice(-1000),
      stderrTail: rawErr.slice(-600),
    },
  });
  sealRuntimeReceiptFile(receiptPath, receipt, root);
  if (passed && receiptKey.startsWith('full-accept-')) {
    const legP = join(auditDir, 'runtime-verify-full-accept.json');
    const ld = legP !== receiptPath && existsSync(legP) ? safeReadJson(legP, null) : undefined;
    const np = receiptKey.slice(12);
    if (
      ld !== undefined &&
      !(ld?.ok === true && (ld.coveredPlatforms || []).some((p) => p && String(p).toLowerCase() !== np)) &&
      (!ld || Number(ld.verifiedAtMs || 0) < startedAt)
    ) {
      try {
        const ad = join(auditDir, 'archive');
        ensureDir(ad);
        renameSync(legP, join(ad, `superseded-full-accept-${Date.now()}.json`));
        snapRels.push('.audit/runtime-verify-full-accept.json');
      } catch {}
    }
  }
  try {
    patchTrustedProtectedSnapshot(root, snapRels);
  } catch {}
  const esOpts = { profile, workspaceDir: root, platformHint: platformExplicit ? normPlat : '', scopeHint: normScope };
  state.activeVerifyRun = null;
  state.lastRunVerifiedEvent = {
    sig: extractEarlyStopIdentity(cmdQ, profile, root, esOpts).key,
    finishedAt,
    ok: passed,
  };
  let cbCleared = '';
  if (passed) {
    const cl = clearCommandFailureOnSuccess(state, cmdQ, esOpts);
    const prevFail =
      state.lastRuntimeVerifyFailed || cl.previousRecord
        ? cl.previousRecord?.lastErrorTail || state.lastRuntimeVerifyFailure || ''
        : '';
    Object.assign(state, {
      lastRuntimeVerifyFailed: false,
      lastRuntimeVerifyFailure: null,
      runtimeVerifyPassedAt: startedAt,
      anyTestPassedAt: startedAt,
      lastTestFailed: false,
      stopBlockCount: 0,
    });
    for (const k of [receiptKey, ...coveredPlatforms])
      state.runtimeVerifyPlatforms[k] = { at: startedAt, source: 'signed_receipt', path: receiptPath };
    if (state.snapshotTamperDetected?.driftedFiles?.length) {
      const rebuilt = `.audit/${basename(receiptPath)}`.toLowerCase();
      const rem = state.snapshotTamperDetected.driftedFiles.filter((d) => {
        const r = String(d?.rel || '')
          .replace(/\\/g, '/')
          .toLowerCase();
        return r !== rebuilt && !r.startsWith('.audit/receipt-reports/');
      });
      state.snapshotTamperDetected = rem.length
        ? { ...state.snapshotTamperDetected, driftedFiles: rem }
        : ((state.snapshotTamperClearedAt = Math.max(Date.now(), Number(state.snapshotTamperDetected.at || 0) + 1)),
          null);
    }
    if (prevFail && (state.mutatedFiles.length || (fp.codeChangedFiles || []).length))
      try {
        recordAutoLessonOnRecovery({
          workspaceDir: root,
          platform: coveredPlatforms[0] || normPlat,
          failureRecord: { symptom: prevFail, cmdStr: cmdQ },
          mutatedFiles: [...state.mutatedFiles, ...(fp.codeChangedFiles || [])],
        });
      } catch {}
    if (cbStatus.tripped && !cbStatus.corrupt) {
      const rec = reconcileCircuitBreaker({
        workspaceDir: root,
        state,
        fp,
        profile,
        host: 'antigravity',
        contract: null,
      });
      if (rec.writeError)
        logGateEvent({ event: 'circuit-breaker-io-error', workspaceDir: root, error: rec.writeError });
      if (rec.action === 'cleared') cbCleared = rec.mode || 'full_recovery';
    }
  } else {
    if (abortedSignal || timedOut) {
      invalidateByKill(state, finishedAt);
      state.lastRuntimeVerifyFailure = timedOut ? 'VERIFY_TIMED_OUT' : `VERIFY_ABORTED_${abortedSignal}`;
    } else {
      state.lastRuntimeVerifyFailed = true;
      state.lastRuntimeVerifyFailure =
        rejectError || evFail || (fatalOutputHit ? 'FATAL_ERROR_IN_OUTPUT' : `EXIT_${exitCode}`);
      for (const k of [receiptKey, ...coveredPlatforms]) delete state.runtimeVerifyPlatforms[k];
    }
    recordCommandFailure(state, {
      cmdStr: cmdQ,
      exitCode,
      errorTail: (abortedSignal || timedOut ? '' : rejectReason) || state.lastRuntimeVerifyFailure,
      fp,
      ...esOpts,
    });
  }
  const rvSave = persistGateState(statePath, state, {
    pendingEvent: {
      eventId: `rv-${startedAt}-${sha256Text(`${receiptKey}|${cmdQ}`).slice(0, 12)}`,
      kind: 'state_patch',
      at: finishedAt,
      workspaceDir: root,
      patch: {
        activeVerifyRun: null,
        lastRunVerifiedEvent: state.lastRunVerifiedEvent,
        lastRuntimeVerifyFailed: Boolean(state.lastRuntimeVerifyFailed),
        lastRuntimeVerifyFailure: state.lastRuntimeVerifyFailure || null,
        runtimeVerifyPassedAt: state.runtimeVerifyPassedAt || 0,
        anyTestPassedAt: state.anyTestPassedAt || 0,
        invalidatedAt: state.invalidatedAt || 0,
        runtimeVerifyPlatforms: state.runtimeVerifyPlatforms || {},
      },
    },
  });
  const logE = (from, task, badge, title, decision, diff, result, conclusion) =>
    recordGateDecisionEvent(root, {
      from,
      agent: from,
      to: 'pstack-mode',
      task,
      badge,
      title,
      message: cmdStr,
      decision,
      diff,
      verificationCmd: cmdStr,
      result,
      conclusion,
    });
  logE(
    'pstack-qa-monkey',
    `run-verified:${receiptKey}`,
    passed ? '✅ 通过' : '❌ 拒签',
    receiptKey,
    passed ? 'PASS' : `拒签(${rejectError || `EXIT_${exitCode}`})`,
    passed ? '-' : String(rejectReason || rejectError || evFail || `exit=${exitCode}`),
    passed ? 'PASS' : `FAILED:${rejectError || exitCode}`,
    passed ? 'PASS' : 'FAILED',
  );
  if (cbCleared)
    logE(
      'studio-delivery-gate',
      `cb-auto-clear:${receiptKey}`,
      '🟢 熔断自动解除',
      cbCleared,
      cbCleared,
      '-',
      'CIRCUIT_BREAKER_CLEARED',
      'CLEARED',
    );
  return {
    ok: passed,
    error: rejectError || undefined,
    reason: rejectReason || undefined,
    receiptPath,
    receipt,
    evidenceTrustScope: witness.trustScope,
    ...(rvSave.ok
      ? {}
      : { statePersistFailed: true, statePersistCode: rvSave.code, queuedPendingEvent: rvSave.queued }),
  };
}

const CROSS_WS_CMD_HINT_RE =
  /(?:(?:^|[\s;|&])(?:cd|chdir|set-location|sl|pushd|push-location)\b|\s-C(?:\s|\S)|--git-dir|--work-tree|--prefix|--cwd|--manifest-path|\.(?:mjs|cjs|js|ts|py|ps1|sh|bat|cmd)\b)/i;
const DESKTOP_CMD_HINT_RE =
  /(?:Desktop|桌面|SpecialFolder(?:\.|::)Desktop|GetFolderPath\s*\(\s*['"]Desktop['"]|STUDIO_DESKTOP_DIR|release-out|dist-release)/i;
const DESKTOP_BROAD_OP_RE =
  /\b(?:robocopy|xcopy|expand-archive|compress-archive|tar|7z|node|python3?|py|pwsh|powershell|bash|sh|cmd)\b|[*?]/i;

function resolveDesktopTargetScope(cmd) {
  const s = String(cmd || '').trim();
  if (!s || DESKTOP_BROAD_OP_RE.test(s) || /(?:Desktop|桌面)[\\/][^"'\s;|&]*[$%{}]/i.test(s))
    return { kind: 'desktop_dir_any' };
  const names = [];
  for (const tok of tokenizeShellWords(s)) {
    const clean = tok.replace(/^["']|["']$/g, '').trim();
    if (!clean || clean.startsWith('-') || /[*?]/.test(clean)) continue;
    const base = clean.split(/[\\/]/).pop() || '';
    if (/[$%{}]/.test(base)) return { kind: 'desktop_dir_any' };
    if (DESKTOP_EXEC_EXT_RE.test(base)) names.push(base.toLowerCase());
  }
  const uniq = [...new Set(names)];
  return uniq.length ? { kind: 'exact_files', names: uniq } : { kind: 'desktop_dir_any' };
}
const FAST_READONLY_DISQUALIFY_RE =
  /\b(?:node|python3?|py|pwsh|powershell|cmd|bash|sh|deno|bun|perl|ruby|start-process|saps|iex|invoke-expression|curl|wget|scp|rsync|tar|gh|npm|pnpm|yarn|cargo|gradle|gradlew|adb|tauri|docker|helm|twine|gem|dotnet|rm|remove-item|copy-item|cp|mv|move-item|set-content|out-file|tee)\b/i;

function isGitPushDryRun(cmd) {
  const segs = unwrapSubshellCommands(cmd);
  if (segs.length === 0) return false;
  let sawDryRunPush = false;
  for (const seg of segs) {
    const head = extractSegmentHead(seg);
    if (!head.firstWord || isSafeReadOnlySegment(head, seg)) continue;
    if (head.firstWord !== 'git') return false;
    const gi = parseGitInvocation(head.argsRest);
    if (gi.expandedShell) return false;
    if (NON_BUILD_GIT_SUBCMDS.has(gi.subcommand)) continue;
    if (gi.subcommand === 'push' && gi.subArgs.some((t) => t === '--dry-run' || t === '-n')) {
      sawDryRunPush = true;
      continue;
    }
    return false;
  }
  return sawDryRunPush;
}

export function ensureWorkspaceBaseline(workspaceDir, conversationId = '') {
  if (!workspaceDir || !isCodeProject(workspaceDir)) return null;
  const statePath = resolveWorkspaceStatePath(workspaceDir);
  const state = loadGateState(statePath, workspaceDir);
  const profile = loadProjectProfile(workspaceDir);
  const fp = captureLayeredGitFingerprint(workspaceDir, profile);
  const cbStatus = readCircuitBreakerStatus(workspaceDir, state);
  let dirty = false;
  if (!state.baselineTreeDigest && fp.productCodeDigest) {
    state.baselineTreeDigest = fp.productCodeDigest;
    state.baselineCapturedAt = Date.now();
    dirty = true;
  }
  const rec = reconcileCrossSessionState({ workspaceDir, state, fp, cbStatus, conversationId, isSessionStart: true });
  if (rec.reconciled || rec.anchorUpdated) dirty = true;
  if (dirty) persistGateState(statePath, state);
  return { statePath, state, fp };
}

export function findLatestTaskContract(root) {
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return null;
  let files = [];
  try {
    files = readdirSync(auditDir)
      .filter((f) => /^contract-.+\.json$/i.test(f))
      .map((f) => {
        const full = join(auditDir, f);
        return { full, mtimeMs: statSync(full).mtimeMs };
      })
      .sort((a, b) => b.mtimeMs - a.mtimeMs);
  } catch {
    return null;
  }
  for (const it of files) {
    const doc = safeReadJson(it.full, null);
    if (isPlainObject(doc) && typeof doc.taskId === 'string' && doc.taskId.trim())
      return { auditDir, contractPath: it.full, mtimeMs: it.mtimeMs, contract: doc };
  }
  return null;
}

export function computeRequiredPlatforms(root, profile, state, fp, contract = null) {
  const realPlats = detectProjectRealPlatforms(root, profile);
  const req = new Set();
  for (const p of state?.builtPlatforms || [])
    if (realPlats.length > 0 ? realPlats.includes(p) : (state?.deliveredToDesktopAt || 0) > 0 && p === 'desktop')
      req.add(p);
  if ((state?.deliveredToDesktopAt || 0) > 0) {
    const tp = detectPlatformFromText((state.deliveredTargets || []).join(' '));
    req.add(tp.includes('android') && !tp.includes('desktop') ? 'android' : 'desktop');
  }
  const clientPlats = realPlats.filter((p) => p === 'desktop' || p === 'android' || p === 'web');
  for (const f of [...new Set([...(state?.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])].map(normRelPosix)) {
    if (classifyFileLayer(f, profile).layer !== 'product_code') continue;
    const plats = detectPlatformsFromPath(f);
    for (const p of plats) if (realPlats.includes(p)) req.add(p);
    if (SHARED_FE_RE.test(f) && plats.length === 0 && clientPlats.length >= 2)
      for (const cp of clientPlats) req.add(cp);
  }
  for (const rawP of [
    ...(Array.isArray(contract?.affectedPlatforms) ? contract.affectedPlatforms : []),
    ...(Array.isArray(contract?.platforms) ? contract.platforms : []),
  ]) {
    for (const p of detectPlatformFromText(rawP)) if (realPlats.includes(p)) req.add(p);
  }
  return [...req];
}

export function resolveFormalReleaseTargetPlatforms(buildCls, workspaceDir, profile, state, fp, realPlatforms = null) {
  if (buildCls?.scopedSinglePlatform) return [buildCls.scopedSinglePlatform];
  const actual = Array.isArray(realPlatforms) ? realPlatforms : detectProjectRealPlatforms(workspaceDir, profile);
  let plats = (Array.isArray(buildCls?.platforms) ? buildCls.platforms : []).filter(
    (p) => actual.length === 0 || actual.includes(p),
  );
  if (plats.length === 0) plats = computeRequiredPlatforms(workspaceDir, profile, state, fp);
  return plats.length > 0 ? plats : [...actual];
}

export function requiresRuntimeVerify(root, profile, state, requiredPlats = []) {
  if ((state.deliveredToDesktopAt || 0) > 0 || requiredPlats.length > 0) return true;
  if (
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 &&
    (state.builtPlatforms || []).some((p) => p === 'desktop' || p === 'android')
  )
    return true;
  const realPlats = detectProjectRealPlatforms(root, profile);
  if (realPlats.some((p) => p === 'desktop' || p === 'android') && (state.codeMutatedAt || 0) > 0) return true;
  if (collectRobotConfigEntries(profile).length > 0) return true;
  if (
    (profile?.commands?.fullAccept?.length || 0) > 0 ||
    (profile?.commands?.accept?.length || 0) > 0 ||
    (isPlainObject(profile?.commands?.fullAcceptByPlatform) &&
      Object.values(profile.commands.fullAcceptByPlatform).some((a) => Array.isArray(a) && a.length > 0))
  )
    return true;
  const sDir = join(root, 'scripts');
  if (existsSync(sDir))
    try {
      if (readdirSync(sDir).some((f) => SCRIPTS_ROBOT_FILE_RE.test(f))) return true;
    } catch {}
  return Boolean(
    profile?.verifySkill?.name &&
    realPlats.length > 0 &&
    (profile?.commands?.verify || []).some((c) => /(?:ui|e2e|probe|real|smoke|android|desktop)/i.test(String(c))),
  );
}

export function isZeroDiffVerifiedReleaseEligible(root, state, fp, profile, targetPlatforms = null) {
  const digest = fp?.productCodeDigest || fp?.digest;
  if (!fp?.isGit || !digest) return { eligible: false, reason: 'NO_GIT_TREE_DIGEST' };
  if ((state?.codeMutatedAt || 0) > 0) return { eligible: false, reason: 'CODE_MUTATED' };
  if (
    [...new Set([...(state?.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])]
      .map(normRelPosix)
      .some((f) => classifyFileLayer(f, profile).layer === 'product_code')
  )
    return { eligible: false, reason: 'SUBSTANTIVE_FILES_CHANGED' };
  if (state?.baselineTreeDigest && digest !== state.baselineTreeDigest)
    return { eligible: false, reason: 'BASELINE_TREE_DRIFT' };
  if ((state?.lastCandidateBuildAt || state?.lastBuildAt || 0) > 0)
    return { eligible: false, reason: 'CANDIDATE_BUILD_DIRTY' };
  if ((state?.invalidatedAt || 0) > 0) return { eligible: false, reason: 'INVALIDATED_WATERMARK' };
  if (readCircuitBreakerStatus(root, state).tripped) return { eligible: false, reason: 'CIRCUIT_BREAKER_TRIPPED' };
  if (state?.lastTestFailed || state?.lastRuntimeVerifyFailed)
    return { eligible: false, reason: 'RECENT_VERIFY_FAILED' };
  const realPlats = detectProjectRealPlatforms(root, profile);
  const reqPlats =
    Array.isArray(targetPlatforms) && targetPlatforms.length > 0
      ? targetPlatforms
      : computeRequiredPlatforms(root, profile, state, fp);
  const r = resolveProjectRobotReadiness(root, profile, reqPlats, realPlats);
  if (r.status !== 'READY' || r.targets.length === 0) return { eligible: false, reason: 'ROBOT_NOT_READY' };
  const passMap = {};
  for (const tgt of r.targets) {
    const proof = inspectValidRuntimeProofOnDisk(root, {
      platform: tgt.key,
      sinceMs: 0,
      fp,
      currentTreeDigest: digest,
      invalidatedAt: state?.invalidatedAt || 0,
      profile,
    });
    const docDig = proof.doc?.layeredDigests?.productCodeDigest || proof.doc?.treeDigest;
    if (!proof.ok || proof.source !== 'signed_receipt' || docDig !== digest)
      return { eligible: false, reason: proof.reason || `MISSING_MATCHING_RECEIPT:${tgt.key}` };
    const nk = normalizeEvidencePlatformToken(tgt.platform || tgt.key) || 'runtime';
    if (Number(proof.doc?.verifiedAtMs || 0) > 0)
      passMap[nk] = Math.max(passMap[nk] || 0, Number(proof.doc.verifiedAtMs));
  }
  const evFail = checkRecentEvidenceFailure(root, 0, { coveredPlatforms: reqPlats, latestPassAtByPlatform: passMap });
  if (evFail) return { eligible: false, reason: `RECENT_EVIDENCE_FAILURE:${evFail}` };
  return { eligible: true, treeDigest: digest, targets: r.targets.map((t) => t.key) };
}

function hasNonEmptyVerifySkillDoc(doc) {
  return (
    isPlainObject(doc?.verifySkill) &&
    Object.values(doc.verifySkill).some((x) => typeof x === 'string' && x.trim().length > 0)
  );
}

const DOWNGRADED_VISUAL_POLICY_RE = /^(?:advisory|off|disabled|none|false|skip|optional)$/i;

const normalizedProfileList = (doc) =>
  Array.isArray(doc?.profiles)
    ? [
        ...new Set(
          doc.profiles
            .map((x) =>
              String(x || '')
                .trim()
                .toLowerCase(),
            )
            .filter(Boolean),
        ),
      ]
    : [];
const hasNonEmptyStringEntry = (v) =>
  (typeof v === 'string' && v.trim().length > 0) ||
  (Array.isArray(v) && v.some((x) => typeof x === 'string' && x.trim().length > 0));
const hasNonEmptyRobotMap = (d) =>
  isPlainObject(d?.commands?.robot) && Object.values(d.commands.robot).some(hasNonEmptyStringEntry);
const hasNonEmptyFullAcceptList = (d) => {
  const c = d?.commands;
  return (
    isPlainObject(c) &&
    (hasNonEmptyStringEntry(c.fullAccept) ||
      hasNonEmptyStringEntry(c.accept) ||
      (isPlainObject(c.fullAcceptByPlatform) && Object.values(c.fullAcceptByPlatform).some(hasNonEmptyStringEntry)))
  );
};

const ANDROID_PKG_CFG_RE =
  /(?:testPackageWhitelist|isolatedTestPackages|androidTestPackageWhitelist|releasePackageNames|productionPackageNames|preprodDeploy|stagingDeploy|defaultTrack)/;
const androidWlSig = (d) =>
  JSON.stringify([
    d?.android?.testPackageWhitelist ?? null,
    d?.android?.isolatedTestPackages ?? null,
    d?.androidTestPackageWhitelist ?? null,
  ]);
const androidRelPkgs = (d) => [
  ...new Set(
    [...toList(d?.android?.releasePackageNames), ...toList(d?.android?.productionPackageNames)].map((x) =>
      x.toLowerCase(),
    ),
  ),
];

const SP_JSON = '.agents/studio-project.json';
const tamperBlk = (rule, msg) => ({ blocked: true, rule, reason: `【防篡改】${msg}` });
const eqJ = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

function checkStudioProjectDocTransition(prevDoc, nextDoc) {
  if (!isPlainObject(nextDoc) || !hasNonEmptyVerifySkillDoc(nextDoc))
    return tamperBlk('STRIP_VERIFY_SKILL', `${SP_JSON} verifySkill`);
  if (!eqJ(prevDoc?.trustModel, nextDoc?.trustModel) || nextDoc?.trustModel?.remoteCiEnforced === true)
    return tamperBlk('TAMPER_TRUST_MODEL', `${SP_JSON} trustModel`);
  if (androidWlSig(prevDoc) !== androidWlSig(nextDoc))
    return tamperBlk('TAMPER_ANDROID_TEST_WHITELIST', `${SP_JSON} 白名单`);
  if (String(prevDoc?.defaultTrack ?? '') !== String(nextDoc?.defaultTrack ?? ''))
    return tamperBlk('TAMPER_DEFAULT_TRACK', `${SP_JSON} defaultTrack`);
  for (const ck of ['preprodDeploy', 'stagingDeploy'])
    if (!eqJ(prevDoc?.commands?.[ck], nextDoc?.commands?.[ck]))
      return tamperBlk('TAMPER_DEPLOY_COMMANDS', `${SP_JSON} commands.${ck}`);
  if (prevDoc) {
    const nextRel = new Set(androidRelPkgs(nextDoc));
    if (androidRelPkgs(prevDoc).some((p) => !nextRel.has(p)))
      return tamperBlk('STRIP_ANDROID_RELEASE_PACKAGES', `${SP_JSON} releasePackageNames`);
    if (
      hasNonEmptyStringEntry(prevDoc?.commands?.release) &&
      Object.hasOwn(nextDoc, 'commands') &&
      !hasNonEmptyStringEntry(nextDoc?.commands?.release)
    )
      return tamperBlk('STRIP_RELEASE_COMMANDS', `${SP_JSON} commands.release`);
  }
  const nextVisPolicy = String(nextDoc?.visualInspectionPolicy ?? '').trim();
  if (nextVisPolicy && DOWNGRADED_VISUAL_POLICY_RE.test(nextVisPolicy))
    return tamperBlk('TAMPER_VISUAL_INSPECTION_POLICY', `${SP_JSON} visualInspectionPolicy=${nextVisPolicy}`);
  if (prevDoc) {
    const nextProfiles = new Set(normalizedProfileList(nextDoc));
    if (normalizedProfileList(prevDoc).some((p) => !nextProfiles.has(p)))
      return tamperBlk('STRIP_PROFILES', `${SP_JSON} profiles`);
    for (const sec of ['robot', 'fullAcceptByPlatform']) {
      if (!isPlainObject(prevDoc?.commands?.[sec])) continue;
      const nextSec = isPlainObject(nextDoc?.commands?.[sec]) ? nextDoc.commands[sec] : {};
      for (const [k, v] of Object.entries(prevDoc.commands[sec]))
        if (hasNonEmptyStringEntry(v) && !hasNonEmptyStringEntry(nextSec[k]))
          return tamperBlk('STRIP_ROBOT_CONFIG', `${SP_JSON} commands.${sec}.${k}`);
    }
    if (
      hasNonEmptyFullAcceptList(prevDoc) &&
      Object.hasOwn(nextDoc, 'commands') &&
      !hasNonEmptyFullAcceptList(nextDoc) &&
      !hasNonEmptyRobotMap(nextDoc)
    )
      return tamperBlk('STRIP_ROBOT_CONFIG', `${SP_JSON} commands.fullAccept`);
  }
  return { blocked: false };
}

function auditStudioProjectJsonMutation(args, targetInfo, ws) {
  let [prevRaw, prevDoc] = [null, null];
  if (targetInfo?.abs && existsSync(targetInfo.abs)) {
    try {
      prevRaw = readFileSync(targetInfo.abs, 'utf8').replace(/^\uFEFF/, '');
      prevDoc = JSON.parse(prevRaw);
    } catch {}
  }

  let approvedGuardSha = null;
  const checkWholeJsonText = (rawText) => {
    try {
      const nextDoc = JSON.parse(String(rawText || '').replace(/^\uFEFF/, ''));
      const res = checkStudioProjectDocTransition(prevDoc, nextDoc);
      if (res.blocked) return res;
      approvedGuardSha = computeStudioProjectGuardShaFromDoc(nextDoc);
      return { blocked: false };
    } catch {
      return tamperBlk('CORRUPT_STUDIO_PROJECT_JSON', `${SP_JSON} verifySkill/JSON 无效`);
    }
  };

  for (const k of ['Content', 'content', 'CodeContent']) {
    if (typeof args?.[k] === 'string') {
      const r = checkWholeJsonText(args[k]);
      if (r.blocked) return r;
    }
  }

  const pairs = [];
  const pushPair = (o, n, s, e) => {
    if (typeof o === 'string') pairs.push([o, typeof n === 'string' ? n : '', Number(s || 0), Number(e || 0)]);
  };
  const pushObjPairs = (obj) => {
    const [s, e] = [obj?.startLine ?? obj?.StartLine, obj?.endLine ?? obj?.EndLine];
    pushPair(obj?.TargetContent, obj?.ReplacementContent ?? obj?.Replacement, s, e);
    pushPair(obj?.Target, obj?.Replacement, s, e);
    pushPair(obj?.target, obj?.replacement, s, e);
    pushPair(obj?.old_string, obj?.new_string, s, e);
  };
  pushObjPairs(args);
  for (const c of Array.isArray(args?.ReplacementChunks) ? args.ReplacementChunks : []) pushObjPairs(c);
  const toArr = (v) => {
    if (Array.isArray(v)) return v;
    if (typeof v === 'string' && v.trim()) {
      try {
        const p = JSON.parse(v);
        if (Array.isArray(p)) return p;
      } catch {}
    }
    return [];
  };
  for (const e of [...toArr(args?.edits), ...toArr(args?.Edits)]) {
    if (!isPlainObject(e)) continue;
    const itemPath = String(e.path || e.Path || '').trim();
    if (itemPath && targetInfo) {
      const abs = isAbsolute(itemPath) ? resolve(itemPath) : resolve(ws || process.cwd(), itemPath);
      if (normalizePathKey(realpathSafe(abs)) !== normalizePathKey(realpathSafe(targetInfo.abs))) continue;
    }
    if (typeof e.create === 'string') {
      const r = checkWholeJsonText(e.create);
      if (r.blocked) return r;
    }
    pushObjPairs(e);
    for (const h of [...(Array.isArray(e.hunks) ? e.hunks : []), ...(Array.isArray(e.Hunks) ? e.Hunks : [])])
      pushObjPairs(h);
  }

  const unmatched = [];
  if (pairs.length && typeof prevRaw === 'string') {
    let sim = prevRaw.replace(/\r\n/g, '\n');
    let applied = 0;
    for (const [oRaw, nRaw, sl, el] of pairs) {
      const [o, n] = [oRaw.replace(/\r\n/g, '\n'), nRaw.replace(/\r\n/g, '\n')];
      if (!o) {
        unmatched.push([o, n]);
        continue;
      }
      if (sl > 0 && el >= sl) {
        const lines = sim.split('\n');
        const sub = lines.slice(sl - 1, el).join('\n');
        if (sub.includes(o)) {
          sim = [...lines.slice(0, sl - 1), sub.split(o).join(n), ...lines.slice(el)].join('\n');
          applied++;
          continue;
        }
      }
      if (sim.includes(o)) {
        sim = sim.split(o).join(n);
        applied++;
      } else unmatched.push([o, n]);
    }
    if (applied > 0) {
      let nextDoc;
      try {
        nextDoc = JSON.parse(sim);
      } catch {
        if (prevDoc !== null) return tamperBlk('CORRUPT_STUDIO_PROJECT_JSON', `${SP_JSON} verifySkill/JSON 无效`);
      }
      if (nextDoc !== undefined) {
        const res = checkStudioProjectDocTransition(prevDoc, nextDoc);
        if (res.blocked) return res;
        approvedGuardSha = computeStudioProjectGuardShaFromDoc(nextDoc);
        if (unmatched.length === 0) return { blocked: false, approvedGuardSha };
      }
    }
  }

  const okVerifySkillRep = (n) => {
    if (typeof n !== 'string' || !n.includes('verifySkill')) return false;
    if (/"?verifySkill"?\s*:\s*(?:null|false|""|''|\{\s*\}|\[\s*\])(?=\s*[,}\r\n]|$)/i.test(n)) return false;
    const m = n.match(/"?verifySkill"?\s*:\s*(\{[^{}]*\})/s);
    if (!m) return true;
    try {
      const parsed = JSON.parse(m[1]);
      return isPlainObject(parsed) && Object.values(parsed).some((x) => typeof x === 'string' && x.trim().length > 0);
    } catch {
      return /"[^"]+"\s*:\s*"[^"\s][^"]*"/.test(m[1]);
    }
  };

  for (const [o, n] of unmatched.length ? unmatched : pairs) {
    if (o.includes('verifySkill') && !okVerifySkillRep(n))
      return tamperBlk('STRIP_VERIFY_SKILL', `${SP_JSON} verifySkill`);
    if (
      /"?remoteCiEnforced"?\s*:\s*true\b/i.test(n) ||
      /trustModel|remoteHost|hasRemote/.test(o) ||
      n.includes('trustModel')
    )
      return tamperBlk('TAMPER_TRUST_MODEL', `${SP_JSON} trustModel`);
    if (/"?visualInspectionPolicy"?\s*:\s*["']?(?:advisory|off|disabled|none|false|skip|optional)\b/i.test(n))
      return tamperBlk('TAMPER_VISUAL_INSPECTION_POLICY', `${SP_JSON} visualInspectionPolicy`);
    if (ANDROID_PKG_CFG_RE.test(o) || ANDROID_PKG_CFG_RE.test(n))
      return tamperBlk('TAMPER_ANDROID_TEST_WHITELIST', `${SP_JSON} whitelist`);
    if (o.includes('profiles') && (!n.includes('profiles') || /"?profiles"?\s*:\s*(?:\[\s*\]|null|false)/i.test(n)))
      return tamperBlk('STRIP_PROFILES', `${SP_JSON} profiles`);
    if (
      (o.includes('"robot"') && (!n.includes('"robot"') || /"?robot"?\s*:\s*(?:\{\s*\}|null|false)/i.test(n))) ||
      (o.includes('"fullAccept"') &&
        (!n.includes('"fullAccept"') || /"?fullAccept"?\s*:\s*(?:\[\s*\]|null|false)/i.test(n)))
    )
      return tamperBlk('STRIP_ROBOT_CONFIG', `${SP_JSON} robot`);
  }
  return { blocked: false, approvedGuardSha };
}

function rewriteRelativeScriptArgsToAbs(cmd, baseCwd) {
  return unwrapSubshellCommands(cmd, 0, { leafOnly: true })
    .map((seg) => {
      const { firstWord: fw, argsRest } = extractSegmentHead(seg);
      if (fw === 'npm' || fw === 'pnpm' || fw === 'yarn') {
        const [toks, kept] = [tokenizeShellWords(argsRest), []];
        let stripped = false;
        for (let i = 0; i < toks.length; i++) {
          if ((toks[i] === '--prefix' || toks[i] === '-C' || toks[i] === '--cwd') && toks[i + 1])
            ((stripped = true), i++);
          else if (/^(?:--prefix|--cwd|-C)=/.test(toks[i])) stripped = true;
          else kept.push(toks[i]);
        }
        return stripped ? `${fw} ${kept.join(' ')}` : seg;
      }
      if (/^(?:node|tsx|ts-node|python3?|py|pwsh|powershell|bash|sh)$/.test(fw)) {
        let ch = false;
        const next = tokenizeShellWords(argsRest).map((tok) => {
          const cl = tok.replace(/^["']|["']$/g, '');
          if (!cl.startsWith('-') && !isAbsolute(cl) && FS_SCRIPT_EXT_RE.test(cl)) {
            const abs = resolve(baseCwd, cl);
            if (existsSync(abs)) return ((ch = true), `"${abs}"`);
          }
          return tok;
        });
        return ch ? `${fw} ${next.join(' ')}` : seg;
      }
      return seg;
    })
    .join(' ; ');
}

export function evaluatePreToolGate(payload) {
  const ws = resolveWorkspaceDir(payload);
  const inv = extractToolInvocation(payload, ws);
  const toolName = inv.toolName;
  const args = inv.args;
  const convId = getConversationId(payload);
  const toolCallId = getToolCallId(payload);

  if (inv.isSubagentTool) {
    const sp = resolveWorkspaceStatePath(ws);
    const state = loadGateState(sp, ws);
    const now = Date.now();
    prunePendingSubagents(state, now);
    if (convId && !state.knownSubagentConversationIds.includes(convId)) state.parentConversationId = convId;
    state.pendingSubagentCalls.push({ role: extractSubagentRoleFromArgs(args) || null, startedAt: now });
    state.pendingSubagentCalls = state.pendingSubagentCalls.slice(-30);
    persistGateState(sp, state);
    return { decision: 'allow' };
  }
  let approvedSpSha = null;
  if (inv.isWriteTool) {
    const deskNames = [];
    for (const t of inv.editedPaths) {
      const chk = classifyProtectedRuntimeAsset(t.abs, ws);
      if (chk.blocked) {
        logGateEvent({ event: 'pre-tool-deny', rule: 'PROTECTED_FILE_TAMPER', toolName, target: t.rel });
        return { decision: 'deny', reason: chk.reason };
      }
      const realAbs = realpathSafe(t.abs);
      if (
        /(?:^|\/)\.agents\/studio-project\.json$/i.test(t.rel) ||
        /(?:^|\/)\.agents\/studio-project\.json$/i.test(normRelPosix(relative(realpathSafe(ws), realAbs)))
      ) {
        const mutAudit = auditStudioProjectJsonMutation(args, { ...t, abs: realAbs }, inv.effectiveCwd);
        if (mutAudit.blocked) {
          logGateEvent({ event: 'pre-tool-deny', rule: mutAudit.rule, target: t.rel });
          return { decision: 'deny', reason: mutAudit.reason };
        }
        if (mutAudit.approvedGuardSha) approvedSpSha = mutAudit.approvedGuardSha;
      }
      const dh = isDesktopExecutablePath(t.abs);
      if (dh) deskNames.push(dh.rel.toLowerCase());
    }
    const needDesk = deskNames.length > 0 && isCodeProject(ws);
    if (needDesk || (inv.commands.length === 0 && approvedSpSha)) {
      const sp = resolveWorkspaceStatePath(ws);
      const st = loadGateState(sp, ws);
      if (needDesk)
        st.pendingDesktopPreSnapshot = {
          convId: convId || null,
          toolCallId: toolCallId || null,
          cmdHash: null,
          targetScope: { kind: 'exact_files', names: [...new Set(deskNames)] },
          at: Date.now(),
          files: captureDesktopExecutablesMap(),
        };
      if (inv.commands.length === 0 && approvedSpSha)
        st.approvedStudioProjectGuard = { sha: approvedSpSha, at: Date.now() };
      persistGateState(sp, st);
    }
    if (inv.commands.length === 0) return { decision: 'allow' };
  }

  const cmds = inv.commands;
  if (cmds.length === 0) return { decision: 'allow' };

  if (!payload?.__v301CrossWsChecked) {
    const wsKey = normalizePathKey(ws);
    for (const cmd of cmds) {
      if (!CROSS_WS_CMD_HINT_RE.test(cmd)) continue;
      const targets = extractTargetWorkspacesFromCommand(cmd, inv.effectiveCwd);
      for (const targetWs of targets) {
        if (normalizePathKey(targetWs) === wsKey) continue;
        const normalizedCmd = rewriteRelativeScriptArgsToAbs(cmd, inv.effectiveCwd);
        const subRes = evaluatePreToolGate({
          ...payload,
          cwd: targetWs,
          workspacePaths: [targetWs],
          __v301CrossWsChecked: true,
          toolCall: { name: 'run_command', args: { CommandLine: normalizedCmd } },
        });
        if (subRes && subRes.decision === 'deny') return subRes;
      }
    }
  }
  const sp = resolveWorkspaceStatePath(ws);
  const state = loadGateState(sp, ws);
  const profile = loadProjectProfile(ws);
  const cbStatus = readCircuitBreakerStatus(ws, state);
  const cbTripped = cbStatus.tripped || Boolean(state.stateTamperDetected);
  const pendingDecs = [];
  let nextPendingPreprod = null;
  let _fp = null;
  let _realPlats = null;
  let _suiteInfo = null;
  const getFp = () => (_fp ??= captureLayeredGitFingerprint(ws, profile));
  const getRealPlats = () => (_realPlats ??= detectProjectRealPlatforms(ws, profile));
  const getSuiteInfo = () => (_suiteInfo ??= discoverFullAcceptSuitesByPlatform(ws, profile));
  let dirty = false;

  const deny = (reason, meta = null) => {
    if (dirty) persistGateState(sp, state);
    if (meta) logGateEvent({ event: 'pre-tool-deny', workspaceDir: ws, ...meta });
    return { decision: 'deny', reason };
  };
  const missRobot = (r, tail) =>
    deny(`【MISSING_FULL_ACCEPT_ROBOT】${r.reason}，${tail}`, { rule: 'MISSING_FULL_ACCEPT_ROBOT' });
  const touchSpGuard = () => {
    if (approvedSpSha) ((state.approvedStudioProjectGuard = { sha: approvedSpSha, at: Date.now() }), (dirty = true));
  };

  if (
    !cbTripped &&
    cmds.every(
      (cmd) =>
        !evaluateDangerCommand(cmd, { workspaceDir: ws }).blocked &&
        !detectShellProtectedWriteTamper(cmd, { workspaceDir: ws }).tampered &&
        isReadOnlyQueryCommand(cmd) &&
        !FAST_READONLY_DISQUALIFY_RE.test(cmd),
    )
  ) {
    touchSpGuard();
    if (dirty) persistGateState(sp, state);
    return { decision: 'allow' };
  }

  let _crossReconciled = false;
  const hasDirtyHistory =
    cbTripped ||
    (state.codeMutatedAt || 0) > 0 ||
    state.lastRuntimeVerifyFailed ||
    state.lastTestFailed ||
    (state.deliveredToDesktopAt || 0) > 0;
  const isCrossSessionSwitch = Boolean(convId && state.lastConversationId && convId !== state.lastConversationId);
  const ensureCrossSessionReconciled = () => {
    if (_crossReconciled) return;
    _crossReconciled = true;
    if (!hasDirtyHistory && !isCrossSessionSwitch) return;
    const fp = getFp();
    if (!state.baselineTreeDigest && fp.productCodeDigest) {
      state.baselineTreeDigest = fp.productCodeDigest;
      state.baselineCapturedAt = Date.now();
      dirty = true;
    }
    const crossRec = reconcileCrossSessionState({ workspaceDir: ws, state, fp, cbStatus, conversationId: convId });
    if (crossRec.reconciled || crossRec.anchorUpdated) dirty = true;
  };
  if (isCrossSessionSwitch) {
    ensureCrossSessionReconciled();
  }

  const checkPendingLockBlock = () => {
    const p = checkUnflushedPending(sp, ws, state);
    return p ? deny(p.msg, { rule: 'STATE_LOCK_BUSY_PENDING_EVENTS' }) : null;
  };
  const reqFresh = getRequiredFreshSince(state);
  const checkProof = (key, platHint = null) => checkDiskProof(ws, state, getFp(), profile, key, platHint);

  for (const cmd of cmds) {
    const danger = evaluateDangerCommand(cmd, { workspaceDir: ws });
    if (danger.blocked) return deny(danger.reason, { rule: danger.rule });

    const tamper = detectShellProtectedWriteTamper(cmd, { workspaceDir: ws });
    if (tamper.tampered) return deny(`【防篡改】${tamper.rule || SP_JSON}`, tamper);

    for (const seg of unwrapSubshellCommands(cmd)) {
      for (const subCmd of extractIndirectExecCommandsFromSegment(seg, ws, profile).commands) {
        const subDanger = evaluateDangerCommand(subCmd, { workspaceDir: ws });
        if (subDanger.blocked) return deny(subDanger.reason, { rule: subDanger.rule, via: 'indirect_script' });
        const subTamper = detectShellProtectedWriteTamper(subCmd, { workspaceDir: ws });
        if (subTamper.tampered)
          return deny(`【防篡改】${subTamper.rule || 'indirect'}`, { ...subTamper, via: 'indirect_script' });
      }
    }

    if (
      !isReadOnlyQueryCommand(cmd) &&
      isPlainObject(state.consecutiveFailures) &&
      Object.keys(state.consecutiveFailures).length > 0
    ) {
      const es = checkEarlyStopBeforeRun(state, cmd, getFp(), { profile, workspaceDir: ws });
      if (es.clearedStale) dirty = true;
      if (es.blocked) return deny(es.reason, { rule: 'EARLY_STOP_CONSECUTIVE_FAILURE', sig: es.sig, count: es.count });
    }

    const buildCls = classifyBuildOrReleaseCommand(cmd, profile, ws);
    const cbGit = cbTripped ? isCircuitBreakerBlockedGitOrGh(cmd, ws, profile) : null;
    const cbGitHit = cbGit?.blocked ? cbGit : buildCls.gitPushOrRelease?.blocked ? buildCls.gitPushOrRelease : null;
    if (cbTripped && cbGitHit) {
      ensureCrossSessionReconciled();
      if (readCircuitBreakerStatus(ws, state).tripped)
        return deny(`【熔断红灯未解除】gate-circuit-breaker.json 禁 ${cbGitHit.label || 'git push/release'}`, {
          rule: cbGitHit.rule || 'CIRCUIT_BREAKER_BLOCKS_GIT_PUSH',
        });
    }
    const logDec = (task, decision, result) =>
      pendingDecs.push({ agent: 'studio-delivery-gate', task, decision, verificationCmd: cmd, result });
    if (buildCls.kind === 'preprod_deploy') {
      if (cbStatus.corrupt)
        return deny(`【熔断损坏】(${cbStatus.corruptReason || 'CORRUPT'})`, { rule: 'CIRCUIT_BREAKER_CORRUPT' });
      const ti = buildCls.testInstall;
      if (ti?.hit) {
        if (cbTripped || state.snapshotTamperDetected) {
          ensureCrossSessionReconciled();
          if (readCircuitBreakerStatus(ws, state).tripped || state.stateTamperDetected || state.snapshotTamperDetected)
            return deny(`【熔断红灯未解除】禁测试包安装(${ti.packageName || 'adb'})`, {
              rule: 'CIRCUIT_BREAKER_BLOCKS_LIVE_INSTALL',
              kind: 'adb_test_install',
            });
        }
        nextPendingPreprod = [...(nextPendingPreprod || []), ...(ti.platforms || ['android'])];
        logDec(
          'pre-tool:android-test-install',
          `test-install(${(ti.packageNames || [ti.packageName]).filter(Boolean).join(',')},debuggable,${ti.inspector})`,
          'ALLOW_PREPROD_TEST_INSTALL',
        );
      } else
        logDec(
          'pre-tool:preprod-deploy',
          `preprod(${(buildCls.platforms || []).join(',') || 'server'})`,
          'ALLOW_PREPROD_DEPLOY',
        );
    }
    if (buildCls.kind === 'formal_release') {
      const pBlk = checkPendingLockBlock();
      if (pBlk) return pBlk;
      ensureCrossSessionReconciled();
      const [fp, realPlats] = [getFp(), getRealPlats()];
      if (cbTripped) {
        const bp = evaluateCircuitBreakerServerBypass({
          workspaceDir: ws,
          cmd,
          buildCls,
          profile,
          state,
          fp,
          cbStatus,
          realPlatforms: realPlats,
          requiredFreshSince: reqFresh,
        });
        if (!bp.allowed)
          return bp.code === 'MISSING_FULL_ACCEPT_ROBOT'
            ? deny(`【MISSING_FULL_ACCEPT_ROBOT】${bp.reason}`, { rule: bp.code })
            : deny(`【熔断红灯未解除】禁发版(${bp.reason})`, {
                rule: 'CIRCUIT_BREAKER_BLOCKS_FORMAL_RELEASE',
                code: bp.code,
              });
        logDec('pre-tool:cb-server-layered-unblock', `server(${bp.targetKey})`, 'ALLOW_LAYERED_SERVER');
      } else if (isCodeProject(ws)) {
        const relPlats = resolveFormalReleaseTargetPlatforms(buildCls, ws, profile, state, fp, realPlats);
        const r = resolveProjectRobotReadiness(ws, profile, relPlats, realPlats);
        if (r.status === 'MISSING_ROBOT') return missRobot(r, '缺全功能验收机器人');
        const failR = (tgt, code, reason) =>
          deny(
            `【未过全功能验收机器人】${tgt.suites.join('/')}(${reason})，${buildCls.strictNoOverride ? '不可绕过' : '可加--test/--debug'}，须--run-verified --scope full-accept${tgt.platform ? ` --platform ${tgt.platform}` : ''}`,
            { rule: code },
          );
        for (const tgt of r.targets) {
          const p = checkProof(tgt.key, tgt.platform);
          if (!p.ok) return failR(tgt, 'FORMAL_RELEASE_BEFORE_FULL_ACCEPT_ROBOT', p.reason);
        }
      }
    }
    if (
      buildCls.gitPushOrRelease?.blocked &&
      !cbTripped &&
      isCodeProject(ws) &&
      !isReadOnlyQueryCommand(cmd) &&
      !isGitPushDryRun(cmd)
    ) {
      const remoteTrust = detectRemoteTrustProfile(ws, profile);
      const remoteEval = evaluateVerifiedRemoteCiEnforcement(ws, remoteTrust);
      if (remoteEval.enforced && buildCls.gitPushOrRelease.rule === 'CIRCUIT_BREAKER_BLOCKS_GIT_PUSH') {
        logDec(
          'pre-tool:remote-ci-push-advisory',
          `remote-ci(${remoteTrust.remoteHost || 'remote'})`,
          'ALLOW_REMOTE_CI_ENFORCED',
        );
      } else {
        ensureCrossSessionReconciled();
        const fp = getFp();
        if (fp.ok === false || !fp.productCodeDigest)
          return deny(`【FINGERPRINT_UNAVAILABLE_DRIFT】(${fp.error || 'NULL_DIGEST'})`, {
            rule: 'GIT_FINGERPRINT_UNAVAILABLE_DRIFT',
          });
        if ((state.codeMutatedAt || 0) > 0 || (fp.codeChangedFiles || []).length > 0) {
          const realPlats = getRealPlats();
          const pushPlats = resolveDeliveryTrack({ root: ws, profile, state, fp, triggerCmd: cmd }).targetPlatforms;
          const r = resolveProjectRobotReadiness(ws, profile, pushPlats, realPlats);
          if (r.status === 'MISSING_ROBOT') return missRobot(r, '禁push');
          const missing = [];
          for (const tgt of r.targets) {
            const p = checkProof(tgt.key, tgt.platform);
            if (!(p.ok && p.source === 'signed_receipt' && Number(p.doc?.schema || 0) >= 5)) {
              const pa = tgt.platform ? ` --platform ${tgt.platform}` : '';
              const why = p.ok ? `RECEIPT_LEGACY_SCHEMA(${p.doc?.schema || '?'})` : p.reason;
              missing.push(
                `${tgt.platform || tgt.key}(${why}) -> --run-verified --scope full-accept${pa} -- ${tgt.suites[0]}`,
              );
            }
          }
          if (missing.length)
            return deny(`【Release验收未齐禁git push】${missing.join('；')}`, {
              rule: 'GIT_PUSH_BEFORE_FULL_ACCEPT_ROBOT',
              missingPlatforms: missing,
            });
        }
      }
    }

    if (isDesktopDeliveryCommand(cmd) || buildCls.isDesktopDelivery) {
      const pBlk = checkPendingLockBlock();
      if (pBlk) return pBlk;
      ensureCrossSessionReconciled();
      if (ensureDesktopBaseline(state)) dirty = true;
      if (cbTripped) return deny('【熔断红灯未解除】禁桌面交付', { rule: 'CIRCUIT_BREAKER_BLOCKS_DESKTOP_COPY' });
      const [fp, realPlats] = [getFp(), getRealPlats()];
      const hasDrift = Boolean(
        fp.ok === false ||
        !fp.productCodeDigest ||
        (state.baselineTreeDigest && fp.productCodeDigest !== state.baselineTreeDigest),
      );
      const cp = detectPlatformFromText(cmd);
      const targetPlat = cp.includes('android') && !cp.includes('desktop') ? 'android' : 'desktop';
      if (isCodeProject(ws)) {
        const r = resolveProjectRobotReadiness(ws, profile, [targetPlat], realPlats);
        if (r.status === 'MISSING_ROBOT') return missRobot(r, '禁桌面');
      }
      if (state.lastRuntimeVerifyFailed)
        return deny(`【上次验证失败】(${state.lastRuntimeVerifyFailure || 'ERR'})禁桌面`, {
          rule: 'DESKTOP_COPY_AFTER_VERIFY_FAIL',
        });
      if (
        getRequiredFreshSince(state, targetPlat) > 0 ||
        hasDrift ||
        requiresRuntimeVerify(ws, profile, state, [targetPlat])
      ) {
        const dp = checkProof(targetPlat);
        if (!dp.ok)
          return deny(`【禁桌面】${targetPlat}未过真机验证(${dp.reason})须--run-verified --platform ${targetPlat}`, {
            rule: 'DESKTOP_COPY_BEFORE_RUNTIME_VERIFY',
          });
        for (const tgt of resolveProjectRobotReadiness(ws, profile, [targetPlat], realPlats).targets) {
          if (!checkProof(tgt.key, tgt.platform).ok)
            return deny(`【禁桌面】未过全功能测试机器人 ${tgt.suites.join('/')}`, {
              rule: 'DESKTOP_COPY_BEFORE_FULL_ACCEPT_ROBOT',
            });
        }
      }
    }

    const live = buildCls.liveInstall;
    if (live?.hit) {
      const pBlk = checkPendingLockBlock();
      if (pBlk) return pBlk;
      ensureCrossSessionReconciled();
      if (cbTripped)
        return deny(`【熔断红灯未解除】禁装机(${live.kind})`, { rule: 'CIRCUIT_BREAKER_BLOCKS_LIVE_INSTALL' });
      const targetPlats = live.platforms.length > 0 ? live.platforms : ['desktop'];
      if (isCodeProject(ws)) {
        const realPlats = getRealPlats();
        const r = resolveProjectRobotReadiness(ws, profile, targetPlats, realPlats);
        if (r.status === 'MISSING_ROBOT') return missRobot(r, `禁装机(${live.kind})`);
        if (state.lastRuntimeVerifyFailed)
          return deny(`【上次验证失败】(${state.lastRuntimeVerifyFailure || 'ERR'})禁装机(${live.kind})`, {
            rule: 'LIVE_INSTALL_AFTER_VERIFY_FAIL',
          });
        for (const tgt of r.targets) {
          const p = checkProof(tgt.key, tgt.platform);
          if (!p.ok) {
            const pa = tgt.platform ? ` --platform ${tgt.platform}` : '';
            return deny(
              `【未过全功能验收禁止装机部署】${live.kind}(${live.detail || ''})须--run-verified --scope full-accept${pa} ${tgt.suites.join('/')}(${p.reason})`,
              { rule: 'LIVE_INSTALL_BEFORE_FULL_ACCEPT_ROBOT' },
            );
          }
        }
      }
    }

    if (isVerifyCmdForWs(cmd, profile, ws, getSuiteInfo().all)) {
      state.activeVerifyRun = { startedAt: Date.now(), cmd: cmd.slice(0, 200), convId: convId || null };
      dirty = true;
    }
    if (isDesktopDeliveryCommand(cmd) || buildCls.isDesktopDelivery || DESKTOP_CMD_HINT_RE.test(cmd)) {
      if (ensureDesktopBaseline(state)) dirty = true;
      const curScope = resolveDesktopTargetScope(cmd);
      const prevSnap =
        isPlainObject(state.pendingDesktopPreSnapshot) &&
        state.pendingDesktopPreSnapshot.cmdHash === sha256Text(cmds.join(' ; ').trim())
          ? state.pendingDesktopPreSnapshot
          : null;
      const prevScope = prevSnap?.targetScope;
      const mergedScope = !prevScope
        ? curScope
        : prevScope.kind === 'desktop_dir_any' || curScope.kind === 'desktop_dir_any'
          ? { kind: 'desktop_dir_any' }
          : { kind: 'exact_files', names: [...new Set([...(prevScope.names || []), ...(curScope.names || [])])] };
      state.pendingDesktopPreSnapshot = {
        convId: convId || null,
        toolCallId: toolCallId || null,
        cmdHash: sha256Text(cmds.join(' ; ').trim()),
        targetScope: mergedScope,
        at: prevSnap?.at || Date.now(),
        files: prevSnap?.files || captureDesktopExecutablesMap(),
      };
      dirty = true;
    }
  }
  if (existsSync(join(ws, '.audit')) || existsSync(join(ws, '.agents', 'studio-project.json'))) {
    state.preToolGovernanceSnapshot = { at: Date.now(), files: captureGovernanceCoreMap(ws) };
    dirty = true;
  }
  if (approvedSpSha) {
    state.approvedStudioProjectGuard = { sha: approvedSpSha, at: Date.now() };
    dirty = true;
  }
  if (nextPendingPreprod) {
    state.pendingPreprodInstall = {
      cmdHash: sha256Text(cmds.join(' ; ').trim()),
      platforms: [...new Set(nextPendingPreprod)],
      at: Date.now(),
    };
    dirty = true;
  }
  for (const d of pendingDecs) appendDecisionTsv(ws, d);
  if (dirty) persistGateState(sp, state);
  return { decision: 'allow' };
}

const MAX_BLOCKS = 3;
const PT_PREMATURE_RE =
  /(?:正式交付|交付验收|交付给你|已完成全部|全部完成|已放到桌面|测试版已就绪|桌面测试版已|全部通过[^。！？\n]{0,20}直接体验|可以直接体验|验收全部通过|可以放心使用)/i;
const WAIT_BG_RE =
  /(?:后台[^。！？\n]{0,16}(?:运行|执行|编译|测试|验证|跑)|等待[^。！？\n]{0,16}(?:完成|结束|回调|结果)|完成后[^。！？\n]{0,16}(?:通知|继续|核验|汇报)|挂起等待|仍在运行)/i;
const FAIL_RE =
  /^(?:RECEIPT_FAILED|SIGNATURE_INVALID|INVALID_UNIT_TEST_COMMAND|QA_REPORT_|ANDROID_RUNTIME_EVIDENCE_MISSING|ARTIFACT_SHA_DRIFT|GUI_RECEIPT_LEGACY_SCHEMA_FORBIDDEN|GUI_VISUAL_EVIDENCE_MISSING|GUI_SCREENSHOT_MISSING_OR_TAMPERED|GUI_CONTENT_INTEGRITY_MISSING)/;
const MARKERS = ['PLANNER_RESPONSE', 'Created the following subagent:', '[Message]'].map((s) => Buffer.from(s));
const getLastMsg = (p) =>
  String(p?.lastAssistantMessage || p?.last_assistant_message || p?.assistantMessage || p?.finalResponse || '');

export function syncSubagentsFromTranscript(state, payload, fp) {
  const tp = resolveTranscriptPath(payload);
  let st;
  try {
    st = tp ? statSync(tp) : null;
  } catch {
    return false;
  }
  if (!st?.isFile() || st.size <= 0) return false;
  const prev = isPlainObject(state.transcriptSync) ? state.transcriptSync : null;
  const same = Boolean(
    prev && prev.path === tp && Number(prev.offset || 0) <= st.size && (!st.ino || !prev.ino || prev.ino === st.ino),
  );
  let pos = same ? Number(prev.offset || 0) : 0;
  if (same && pos >= st.size) return false;
  const pending = same && Array.isArray(prev.pending) ? prev.pending.map((p) => ({ ...p })) : [];
  const roleMap = new Map(same && Array.isArray(prev.childRoleEntries) ? prev.childRoleEntries : []);
  const [cids, replies, minTs] = [new Set(), new Map(), Number(state.lastGreenClearedAt || 0)];
  const onLine = (b) => {
    if (!b.length || !MARKERS.some((m) => b.includes(m))) return;
    let s;
    try {
      s = JSON.parse(b.toString('utf8'));
    } catch {
      return;
    }
    if (!isPlainObject(s)) return;
    if (s.type === 'PLANNER_RESPONSE' && Array.isArray(s.tool_calls)) {
      const at = Date.parse(s.created_at || '') || 0;
      for (const tc of s.tool_calls)
        if (SUBAGENT_TOOL_NAMES.has(String(tc?.name || '').toLowerCase()))
          pending.push({ role: extractSubagentRoleFromArgs(tc?.args), dispatchedAt: at });
    } else if (
      s.type === 'GENERIC' &&
      typeof s.content === 'string' &&
      s.content.includes('Created the following subagent:')
    ) {
      const m = s.content.match(/"conversationId"\s*:\s*"([0-9a-f-]{8,})"/i);
      if (m) {
        cids.add(m[1]);
        const d = pending.shift();
        if (d?.role) roleMap.set(m[1], d);
      }
    } else if (s.source === 'SYSTEM' && s.type === 'SYSTEM_MESSAGE' && typeof s.content === 'string') {
      const m = s.content.match(TRANSCRIPT_MSG_RE);
      const d = m ? roleMap.get(m[2]) : null;
      if (!d?.role) return;
      const at = Date.parse(m[1]) || Date.parse(s.created_at || '') || d.dispatchedAt || 0;
      if (at <= minTs) return;
      const c = replies.get(d.role) || { max: 0, minD: Infinity, s: new Set() };
      c.max = Math.max(c.max, at);
      if (d.dispatchedAt > 0) c.minD = Math.min(c.minD, d.dispatchedAt);
      c.s.add(m[2]);
      replies.set(d.role, c);
    }
  };
  let fd = -1;
  try {
    fd = openSync(tp, 'r');
    const buf = Buffer.allocUnsafe(262144);
    let carry = Buffer.alloc(0);
    while (pos < st.size) {
      const n = readSync(fd, buf, 0, Math.min(262144, st.size - pos), pos);
      if (n <= 0) break;
      pos += n;
      const comb = carry.length ? Buffer.concat([carry, buf.subarray(0, n)]) : buf.subarray(0, n);
      let s = 0;
      for (let nl; (nl = comb.indexOf(0x0a, s)) !== -1; s = nl + 1)
        onLine(comb.subarray(s, nl > s && comb[nl - 1] === 0x0d ? nl - 1 : nl));
      carry = s < comb.length ? Buffer.from(comb.subarray(s)) : Buffer.alloc(0);
    }
    if (carry.length) onLine(carry.subarray(0, carry[carry.length - 1] === 0x0d ? carry.length - 1 : carry.length));
  } catch {
    return false;
  } finally {
    if (fd !== -1)
      try {
        closeSync(fd);
      } catch {}
  }
  state.transcriptSync = {
    path: tp,
    offset: pos,
    size: st.size,
    ino: st.ino || 0,
    pending: pending.slice(-30),
    childRoleEntries: [...roleMap.entries()].slice(-60),
  };
  let mutated = false;
  if (cids.size) {
    const merged = [...new Set([...(state.knownSubagentConversationIds || []), ...cids])].slice(-60);
    if (merged.length !== (state.knownSubagentConversationIds || []).length)
      ((state.knownSubagentConversationIds = merged), (mutated = true));
  }
  if (
    roleMap.size &&
    upsertSubagentRoleMap(
      state,
      [...roleMap.entries()].map(([cid, d]) => [cid, d?.role]),
    )
  )
    mutated = true;
  const files = [...new Set([...(state.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])]
    .map(normRelPosix)
    .filter(Boolean)
    .sort();
  for (const [role, r] of replies) {
    const e = state.subagents[role] || {
      lastOkAt: 0,
      count: 0,
      mutatedFilesAtAudit: [],
      lastTreeDigest: null,
      lastErrorAt: 0,
    };
    if (r.max > Number(e.lastOkAt || 0)) {
      Object.assign(e, {
        lastOkAt: r.max,
        count: Math.max(Number(e.count || 0), r.s.size),
        lastTreeDigest: fp?.productCodeDigest || fp?.digest || e.lastTreeDigest || null,
      });
      if (role === 'pstack-comment-sicko' && r.max >= Number(state.firstCodeMutatedAt || 0))
        e.mutatedFilesAtAudit = files;
      if (
        role === 'pstack-architect' &&
        Number.isFinite(r.minD) &&
        (!state.cycleStartAt || r.minD < state.cycleStartAt)
      )
        state.cycleStartAt = r.minD;
      state.subagents[role] = e;
      state.dispatchedRoles[role] = r.max;
      mutated = true;
    }
  }
  return mutated;
}

export function evaluateSeparationOfPowers(root, state, fp, profile = null, opts = {}) {
  const res = evaluateSeparationOfPowersCore({
    root,
    state,
    fp,
    profile,
    host: opts?.host || 'antigravity',
    trackDecision: opts?.trackDecision || null,
  });
  if (!res.enforced && res.advisoryBlockers.length)
    logGateEvent({
      event: 'separation-of-powers-advisory',
      host: res.host,
      workspaceDir: root,
      tier: res.tier,
      missingRoles: res.missingRoles,
      staleRoles: res.staleRoles,
    });
  return res;
}

function applyStopBlock(state, sp, ws, fp, blockers, buildReason, cbCtx = null) {
  const fpKey = [
    ...new Set(
      blockers
        .map((b) => {
          const s = String(b || '');
          const h = (s.match(/【([^】]+)】/)?.[1] || s.slice(0, 40)).replace(/\d+/g, '#').trim();
          const c = s.match(/\b[A-Z][A-Z0-9_]{5,}\b/)?.[0];
          return c ? `${h}::${c}` : h;
        })
        .filter(Boolean),
    ),
  ]
    .sort()
    .join('|');
  state.stopBlockCount = state.lastStopBlockFingerprint === fpKey ? (state.stopBlockCount || 0) + 1 : 1;
  state.lastStopBlockFingerprint = fpKey;
  const msg = blockers
    .slice(0, 5)
    .map((b, i) => `- ${i + 1}. ${b}`)
    .join('\n');
  if (state.stopBlockCount > MAX_BLOCKS) {
    const now = Date.now();
    const trips = (state.circuitBreaker?.totalTrips || 0) + 1;
    const blockingReasons = (cbCtx?.blockingReasons?.length ? cbCtx.blockingReasons : blockers).slice(0, 8);
    const missingRoles = [...new Set(cbCtx?.missingRoles || [])];
    const cbData = {
      trippedAtMs: now,
      totalTrips: trips,
      treeDigest: fp?.productCodeDigest || fp?.digest || null,
      requiredPlatforms: [...new Set(cbCtx?.requiredPlatforms || [])],
      failedPlatforms: [...new Set(cbCtx?.failedPlatforms || [])],
      passedPlatforms: [...new Set(cbCtx?.passedPlatforms || [])],
      pendingPlatforms: [...new Set(cbCtx?.pendingPlatforms || [])],
      blockingReasons,
      unresolvedBlockers: blockers.slice(0, 8),
      reasonKinds: deriveCircuitBreakerReasonKinds({ blockingReasons, missingRoles }),
      missingRoles,
    };
    state.circuitBreaker = { tripped: true, trippedAt: now, ...cbData };
    state.stopBlockCount = 0;
    state.lastStopBlockFingerprint = null;
    if (sp) persistGateState(sp, state);
    try {
      tripSignedCircuitBreaker(ws, cbData);
    } catch (e) {
      logGateEvent({ event: 'circuit-breaker-io-error', workspaceDir: ws, error: String(e) });
    }
    recordGateDecisionEvent(ws, {
      badge: `🔥 触发熔断 (#${trips})`,
      title: `Stop 熔断 (#${trips})`,
      message: msg,
      decision: `Stop 熔断 (${blockers.length})`,
      result: 'CIRCUIT_BREAKER_TRIPPED',
    });
    return {};
  }
  if (sp) persistGateState(sp, state);
  recordGateDecisionEvent(ws, {
    badge: `🛑 终审拦截 (${state.stopBlockCount}/${MAX_BLOCKS})`,
    title: `Stop 拦截 (${state.stopBlockCount}/${MAX_BLOCKS})`,
    message: msg,
    decision: `拦截 (${blockers.length})`,
    result: `BLOCKED_${state.stopBlockCount}`,
    conclusion: 'BLOCKED',
  });
  return { decision: 'continue', reason: buildReason(state.stopBlockCount) };
}

export function evaluateNonIdleStop(payload, state, ws, fp, sp = null) {
  const now = Date.now();
  const msg = getLastMsg(payload);
  if (PT_PREMATURE_RE.test(msg) && !WAIT_BG_RE.test(msg)) {
    const b = '【禁偷跑交货】后台未完 (fullyIdle=false)';
    return applyStopBlock(state, sp, ws, fp, [b], () => b);
  }
  if ((state.deliveredToDesktopAt || 0) > 0) {
    const tp = detectPlatformFromText((state.deliveredTargets || []).join(' '));
    const plat = tp.includes('android') && !tp.includes('desktop') ? 'android' : 'desktop';
    const proof = inspectValidRuntimeProofOnDisk(ws, {
      platform: plat,
      sinceMs: getRequiredFreshSince(state),
      fp,
      currentTreeDigest: fp?.productCodeDigest || fp?.digest || null,
      invalidatedAt: state.invalidatedAt || 0,
    });
    if (!proof.ok) {
      const b = `【未验桌面交付】${plat} 缺新鲜回执 (${proof.reason})`;
      return applyStopBlock(state, sp, ws, fp, [b], () => b);
    }
  }
  const cnt = Number(state.bgSuspend?.count || 0);
  const firstAt = Number(state.bgSuspend?.firstAt || 0);
  const to = firstAt > 0 && now - firstAt > 900000;
  if (cnt >= 3 || to) {
    const b = `【僵尸后台】挂起超限 (${cnt}次${to ? '/超15分' : ''})`;
    return applyStopBlock(state, sp, ws, fp, [b], () => b);
  }
  state.bgSuspend = {
    count: cnt + 1,
    firstAt: firstAt || now,
    lastAt: now,
    lastToolAt: Number(state.bgSuspend?.lastToolAt || state.updatedAt || now),
  };
  if (sp) persistGateState(sp, state);
  return {};
}

export function evaluateStopGate(payload, opts = {}) {
  if (
    payload?.isSubagent === true ||
    payload?.parentConversationId ||
    payload?.subagentName ||
    payload?.subagentType ||
    (payload?.agent_id && payload?.agent_type) ||
    isSubagentFromTranscript(payload) ||
    String(payload?.terminationReason || 'NO_TOOL_CALL') !== 'NO_TOOL_CALL' ||
    /^\/(?:compact|clear|help|status|model|theme|plugin)\b/i.test(String(payload?.lastUserInput || '').trim())
  )
    return {};
  const ws = resolveWorkspaceDir(payload);
  if (!isCodeProject(ws)) return {};
  const sp = resolveWorkspaceStatePath(ws);
  const state = loadGateState(sp, ws);
  const cid = getConversationId(payload);
  if (isParentSessionFromTranscript(payload)) {
    if (cid) {
      state.parentConversationId = cid;
      state.knownSubagentConversationIds = (state.knownSubagentConversationIds || []).filter((x) => x !== cid);
    }
  } else if (
    cid &&
    (state.knownSubagentConversationIds.includes(cid) ||
      (state.parentConversationId &&
        cid !== state.parentConversationId &&
        !state.writerConversationIds.includes(cid)) ||
      (!state.parentConversationId &&
        state.writerConversationIds.length > 0 &&
        !state.writerConversationIds.includes(cid)))
  )
    return {};
  const profile = loadProjectProfile(ws);
  const fp = captureLayeredGitFingerprint(ws, profile);
  let cbStatus = readCircuitBreakerStatus(ws, state);
  const cross = reconcileCrossSessionState({ workspaceDir: ws, state, fp, cbStatus, conversationId: cid });
  if (cross.reconciled || cross.anchorUpdated) persistGateState(sp, state);
  const hasStTamper = isPlainObject(state.stateTamperDetected);
  const fpUnavail = Boolean(fp.isGit && (fp.ok === false || !fp.productCodeDigest));
  const hasDrift = Boolean(
    fpUnavail ||
    (fp.productCodeDigest &&
      state.baselineTreeDigest &&
      fp.productCodeDigest !== state.baselineTreeDigest &&
      (fp.codeChangedFiles || []).length),
  );
  const snap = verifyGovernanceCoreSnapshot(ws);
  if (!snap.ok && snap.driftedFiles.length) {
    state.snapshotTamperDetected = {
      at: Date.now(),
      toolName: 'stop-snapshot-audit',
      driftedFiles: snap.driftedFiles.slice(0, 10),
    };
    persistGateState(sp, state);
  }
  const hasSnapTamper = Boolean(state.snapshotTamperDetected?.driftedFiles?.length);
  const pendBlk = checkUnflushedPending(sp, ws, state);
  if (pendBlk) return { decision: 'continue', reason: pendBlk.msg };
  const hasWork =
    (state.codeMutatedAt || 0) > 0 ||
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
    (state.lastPreprodDeployAt || 0) > 0 ||
    (state.deliveredToDesktopAt || 0) > 0 ||
    (state.lastLiveInstallAt || 0) > 0 ||
    cbStatus.tripped;
  if (cid && !hasStTamper && !hasSnapTamper && !cbStatus.corrupt) {
    const sa = state.sessionActivityByConvId?.[cid];
    const ownW = Boolean(
      state.writerConversationIds.includes(cid) ||
      (isPlainObject(sa) && (Number(sa.writeToolCount || 0) > 0 || Number(sa.execWriteCmdCount || 0) > 0)) ||
      (isPlainObject(state.sessionDesktopWrites?.[cid]) && Object.keys(state.sessionDesktopWrites[cid]).length) ||
      state.deliveredByConvId === cid,
    );
    if (!ownW && !(state.writerConversationIds.length === 0 && hasWork)) {
      logGateEvent({
        event: 'stop-readonly-session-exempt',
        workspaceDir: ws,
        conversationId: cid,
        externalDrift: hasDrift,
      });
      return {};
    }
  }
  if (!hasWork && !hasDrift && !hasSnapTamper && !hasStTamper) return {};
  if (payload?.fullyIdle === false) return evaluateNonIdleStop(payload, state, ws, fp, sp);
  const checkProof = (key, platHint = null) => checkDiskProof(ws, state, fp, profile, key, platHint);
  const unvDeliv =
    ((state.deliveredToDesktopAt || 0) > 0 || (state.lastLiveInstallAt || 0) > 0) &&
    (() => {
      const plats = new Set();
      if ((state.deliveredToDesktopAt || 0) > 0) {
        const tp = detectPlatformFromText((state.deliveredTargets || []).join(' '));
        plats.add(tp.includes('android') && !tp.includes('desktop') ? 'android' : 'desktop');
      }
      if ((state.lastLiveInstallAt || 0) > 0) {
        const lp = Array.isArray(state.lastLiveInstallPlatforms) ? state.lastLiveInstallPlatforms.filter(Boolean) : [];
        if (lp.length) lp.forEach((p) => plats.add(p));
        else if (!plats.size) plats.add('desktop');
      }
      return [...plats].some((p) => !checkProof(p).ok);
    })();
  const bp =
    hasSnapTamper || hasStTamper || cbStatus.corrupt
      ? { allowed: false }
      : evaluateStructuredBlockerPassThrough({
          workspaceDir: ws,
          state,
          lastAssistantMessage: getLastMsg(payload),
          hasUnverifiedDesktopOrInstall: unvDeliv,
        });
  if (bp.allowed) {
    state.lastBlockerReportAt = Date.now();
    persistGateState(sp, state);
    appendCollabLog(ws, {
      from: 'studio-delivery-gate',
      to: 'pstack-mode',
      badge: '🚧 合法阻塞直通',
      title: `阻塞 (${bp.category})`,
      message: bp.summary,
      diff: '-',
      conclusion: 'BLOCKER_ESCALATED',
    });
    return {};
  }
  const [latestMut, reqFresh, inv, blockers] = [
    state.codeMutatedAt || 0,
    getRequiredFreshSince(state),
    state.invalidatedAt || 0,
    [],
  ];
  const cInfo = profile ? findLatestTaskContract(ws) : null;
  const hook = join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs');
  const rvCmd = (args, tail = '<cmd>') => `\`node "${hook}" --run-verified ${args} --project "${ws}" -- ${tail}\``;
  syncSubagentsFromTranscript(state, payload, fp);
  if (cbStatus.tripped && !cbStatus.corrupt) {
    const rec = reconcileCircuitBreaker({
      workspaceDir: ws,
      state,
      fp,
      profile,
      host: opts.host || 'antigravity',
      contract: cInfo?.contract || null,
    });
    if (rec.writeError) logGateEvent({ event: 'circuit-breaker-io-error', workspaceDir: ws, error: rec.writeError });
    if (rec.action === 'cleared') ((cbStatus = readCircuitBreakerStatus(ws, state)), persistGateState(sp, state));
  }
  const td = resolveDeliveryTrack({ root: ws, profile, state, fp, contract: cInfo?.contract || null });
  const [reqPlats, realPlats] = [td.targetPlatforms, detectProjectRealPlatforms(ws, profile)];
  if (cInfo) {
    const lp = join(cInfo.auditDir, `verify-latest-${cInfo.contract.taskId}.json`);
    const ld = existsSync(lp) ? safeReadJson(lp, null) : null;
    if (isPlainObject(ld) && ld.ok === false && (state.runtimeVerifyPassedAt || 0) <= statSync(lp).mtimeMs)
      blockers.push(`【红灯合同】${cInfo.contract.taskId}(${ld.code || 'FAILED'})`);
  }
  let passMap = {};
  const platProofs = [];
  if (requiresRuntimeVerify(ws, profile, state, reqPlats)) {
    const baseF = Math.max(latestMut, inv);
    passMap = collectLatestPassAtByPlatform(ws, baseF, fp, inv);
    for (const plat of reqPlats.length ? reqPlats : ['runtime']) {
      const dp = checkProof(plat);
      platProofs.push({ plat, diskProof: dp });
      if (dp.ok) {
        const at = Number(dp.doc?.verifiedAtMs || (dp.path && existsSync(dp.path) ? statSync(dp.path).mtimeMs : 0));
        const nk = normalizeEvidencePlatformToken(plat) || 'runtime';
        if (at > 0) passMap[nk] = Math.max(passMap[nk] || 0, at);
      }
    }
    const evF = checkRecentEvidenceFailure(ws, Math.max(0, baseF - 5000), {
      coveredPlatforms: reqPlats,
      latestPassAtByPlatform: passMap,
    });
    if (state.lastRuntimeVerifyFailed || evF)
      blockers.push(`【底线 1】真机失败(${evF || state.lastRuntimeVerifyFailure || 'EXIT_NON_ZERO'})`);
    for (const { plat, diskProof } of platProofs)
      if (!diskProof.ok)
        blockers.push(`【底线 1】缺${plat}回执(${diskProof.reason})，跑 ${rvCmd(`--platform ${plat}`)}`);
  } else {
    const pp = cInfo ? join(cInfo.auditDir, `verify-pass-${cInfo.contract.taskId}.json`) : null;
    const pd = pp && existsSync(pp) ? safeReadJson(pp, null) : null;
    const freshPass = Boolean(
      pd?.ok === true &&
      verifyReceiptSignature(pd, ws) &&
      !pd.invalidatedByLaterFailure &&
      statSync(pp).mtimeMs >= latestMut - 1500,
    );
    if (state.lastTestFailed) blockers.push(`【保底】测试失败(${state.lastTestFailureReason || 'EXIT_NON_ZERO'})`);
    else if ((latestMut > 0 || hasDrift) && (state.anyTestPassedAt || 0) < latestMut && !freshPass)
      blockers.push('【保底】改后未测');
  }
  const robot = resolveProjectRobotReadiness(ws, profile, reqPlats, realPlats);
  const hasBld =
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
    (state.lastFormalReleaseAt || 0) > 0 ||
    (state.deliveredToDesktopAt || 0) > 0 ||
    (state.lastLiveInstallAt || 0) > 0;
  const robotProofs = [];
  if (
    (hasBld || realPlats.length || robot.invalidEntries.length || robot.validEntries.length) &&
    robot.status === 'MISSING_ROBOT'
  )
    blockers.push(`【底线 1 · MISSING_FULL_ACCEPT_ROBOT】${robot.reason}`);
  else if (robot.status === 'READY') {
    for (const tgt of robot.targets) {
      const fp2 = checkProof(tgt.key, tgt.platform);
      robotProofs.push({ tgt, fullProof: fp2 });
      if (!fp2.ok)
        blockers.push(
          `【底线 1 · 全功能测试机器人】${rvCmd(`--scope full-accept${tgt.platform ? ` --platform ${tgt.platform}` : ''}`, tgt.suites[0])} (${fp2.reason})`,
        );
    }
  }
  if (cbStatus.tripped && (realPlats.length || robot.validEntries.length || cbStatus.corrupt)) {
    if (cbStatus.corrupt) blockers.push(`【底线 1 · 熔断损坏/篡改】(${cbStatus.corruptReason || 'CORRUPT'})`);
    else {
      const onlyVis =
        cbStatus.reasonKinds?.length === 1 &&
        cbStatus.reasonKinds[0] === 'VISUAL_INSPECTION_ONLY' &&
        (!cbStatus.treeDigest || cbStatus.treeDigest === (fp.productCodeDigest || fp.digest)) &&
        !state.lastRuntimeVerifyFailed &&
        !state.lastTestFailed &&
        inv <= cbStatus.trippedAtMs;
      const tgts = robot.targets.length ? robot.targets : [{ key: 'full-accept', platform: null }];
      if (
        !onlyVis &&
        !(
          robot.status === 'READY' &&
          tgts.every((t) => isPostTripAuditedReceipt(checkProof(t.key, t.platform), cbStatus.trippedAtMs))
        )
      )
        blockers.push('【底线 1 · 熔断防洗白锁】重跑 --run-verified --scope full-accept (schema:5)');
    }
  }
  const sep = evaluateSeparationOfPowers(ws, state, fp, profile, {
    host: opts.host || 'antigravity',
    trackDecision: td,
  });
  blockers.push(...sep.blockers);
  const allProofs = [...platProofs.map((r) => r.diskProof), ...robotProofs.map((r) => r.fullProof)];
  const vi = checkVisualInspectionSatisfied({
    state,
    proofs: allProofs,
    profile,
    tier: sep.tier,
    host: opts.host || 'antigravity',
    reqFresh,
    invalidatedAt: inv,
  });
  if (!vi.ok) blockers.push(...vi.blockers);
  if (hasStTamper)
    blockers.push(`【底线 1 · STATE_TAMPER_DETECTED】(${state.stateTamperDetected.reason || 'SIGNATURE_INVALID'})`);
  if (fpUnavail) blockers.push(`【底线 1 · FINGERPRINT_UNAVAILABLE_DRIFT】(${fp.error || 'NULL_DIGEST'})`);
  if (hasSnapTamper)
    blockers.push(
      `【底线 1 · SNAPSHOT_TAMPER_DETECTED】(${state.snapshotTamperDetected.driftedFiles.map((d) => `${d.rel}(${d.kind})`).join(',')})`,
    );
  const prevDeskS = Number(state.desktopBaselineSchema || 0);
  const deskWl = verifyDesktopDeliveryWhitelist(
    state,
    allProofs.filter((p) => p?.ok === true && p?.doc),
    undefined,
    { convId: cid, strictSessionOnly: Boolean(cid) },
  );
  if (!deskWl.ok)
    blockers.push(
      `【底线 1 · DESKTOP_ARTIFACT_NOT_IN_VERIFIED_WHITELIST】(${deskWl.unexpectedFiles.map((f) => f.name).join(',')})`,
    );
  if (!blockers.length) {
    if (fp.productCodeDigest) state.baselineTreeDigest = fp.productCodeDigest;
    if (fp.isGit && fp.head && fp.head !== 'UNBORN') state.baselineHead = fp.head;
    refreshDesktopBaseline(state);
    try {
      recordTrustedProtectedSnapshot(ws);
    } catch {}
    resetCycleWorkFields(state, {
      deliveredToDesktopAt: 0,
      deliveredByConvId: null,
      deliveredTargets: [],
      sessionDesktopWrites: {},
      pendingDesktopPreSnapshot: null,
      lastLiveInstallAt: 0,
      lastLiveInstallPlatforms: [],
      invalidatedByConvId: null,
      activeVerifyTaskIds: {},
      pendingSubagentCalls: [],
      snapshotTamperDetected: null,
      stateTamperDetected: null,
      snapshotTamperClearedAt: Date.now(),
      lastGreenClearedAt: Date.now(),
      bgSuspend: { count: 0, firstAt: 0, lastAt: 0, lastToolAt: 0 },
      circuitBreaker: createEmptyCircuitBreaker(state.circuitBreaker?.totalTrips || 0),
    });
    for (const r of CANONICAL_SUBAGENT_ROLES) {
      state.subagents[r] = mkSubEntry(state.subagents[r]?.count || 0);
      delete state.dispatchedRoles[r];
    }
    clearCircuitBreaker(ws);
    persistGateState(sp, state);
    try {
      runAuditGarbageCollection({ workspaceDir: ws, maxTotalBytes: 512 * 1024 });
    } catch {}
    return {};
  }
  const cpPath = join(ws, '.audit', 'checkpoints', 'latest.json');
  if (
    existsSync(cpPath) &&
    !(state.deliveredToDesktopAt || 0) &&
    !state.lastRuntimeVerifyFailed &&
    !hasSnapTamper &&
    !hasStTamper &&
    !cbStatus.corrupt &&
    deskWl.ok
  ) {
    if (safeReadJson(cpPath, null)?.blockedByHuman === true && statSync(cpPath).mtimeMs >= reqFresh - 1500) {
      if (Number(state.desktopBaselineSchema || 0) !== prevDeskS) persistGateState(sp, state);
      return {};
    }
  }
  const affPlats = computeRequiredPlatforms(ws, profile, state, fp, cInfo?.contract || null);
  const cbPlats = [
    ...new Set(
      [...reqPlats, ...affPlats, ...(!reqPlats.length && !affPlats.length ? realPlats : [])].filter((p) =>
        ['desktop', 'android', 'web', 'server'].includes(p),
      ),
    ),
  ];
  const cbRob = resolveProjectRobotReadiness(ws, profile, cbPlats, realPlats);
  const [cbFail, cbPass, cbPend] = [[], [], []];
  const pMap = new Map(platProofs.map((r) => [r.plat, r.diskProof]));
  for (const plat of cbPlats) {
    const rp = pMap.get(plat) || checkProof(plat);
    const tps = cbRob.targets
      .filter((t) => t.platform === plat || t.platform === null)
      .map((t) => checkProof(t.key, t.platform));
    const ev = checkRecentEvidenceFailure(ws, Math.max(0, reqFresh - 5000), {
      coveredPlatforms: [plat],
      latestPassAtByPlatform: passMap,
    });
    const missR =
      cbRob.status === 'MISSING_ROBOT' &&
      (cbRob.missingPlatforms.includes(plat) || cbRob.missingPlatforms.includes('all'));
    const expF =
      (!rp.ok && FAIL_RE.test(String(rp.reason || ''))) ||
      tps.some((t) => !t.ok && FAIL_RE.test(String(t.reason || '')));
    const okP = (p) => (cbStatus.tripped ? isPostTripAuditedReceipt(p, cbStatus.trippedAtMs) : p.ok === true);
    if (ev || missR || expF) cbFail.push(plat);
    else if (rp.ok && (!tps.length || tps.every(okP))) cbPass.push(plat);
    else cbPend.push(plat);
  }
  return applyStopBlock(
    state,
    sp,
    ws,
    fp,
    blockers,
    (c) =>
      [
        `【停机拦截 (${c}/${MAX_BLOCKS}) · ${td.track.toUpperCase()}】`,
        ...blockers.map((b, i) => `${i + 1}. ${b}`),
        '阻塞请走 report-blocker (>=2选项)。',
      ].join('\n'),
    {
      requiredPlatforms: cbPlats,
      failedPlatforms: cbFail,
      passedPlatforms: cbPass,
      pendingPlatforms: cbPend,
      blockingReasons: blockers.slice(0, 8),
      missingRoles: [...new Set([...(sep.missingRoles || []), ...(sep.staleRoles || [])])],
    },
  );
}

const CLI_BOOL_FLAGS = new Set(
  'amend read-only writable partial-debug allow-partial-debug bootstrap update-map scan-fake-green audit-qa-reports clean-replay auto-entrypoint-probe pure-lf can-write can-exec help require-robot require-full-accept-robot allow-headless-ci dry-run include-rework'.split(
    ' ',
  ),
);
const CLI_QA_NUM_FLAGS = sp(
  'max-unresolved-ratio min-progress-ratio max-consecutive-stalls tail-dead-window min-items-baseline max-left-blank-ratio min-filled-ratio min-passing-screenshots min-screenshot-width min-screenshot-height',
);
const CLI_KNOWN_FLAGS = new Set([
  ...CLI_BOOL_FLAGS,
  ...CLI_QA_NUM_FLAGS,
  ...sp(
    'project project-dir contract task-id request platforms positive negative event-id defer req-ids reason phase coord-dir resource owner ttl-ms now token generation next-owner cmd arg failure-key premise-note premise-evidence verified unverified pending-effects next additional-request defect-id symptom root-cause regression-test first-failure fix-pass verify-cmd verify-arg case supersede-id supersede-reason app-name entry subcommand script report profile platform kind detail decision qa-report bindings bundle-dir manifest min-files category summary evidence option threshold-ms limit format confirm-owner target-cmd target-arg retention-days keep-recent-tasks max-log-bytes max-total-bytes',
  ),
]);
const CLI_USAGE = {
  'audit-qa-report':
    'audit-qa-report [--project <dir>] [--report <path>] [--platform <p>] [--max-unresolved-ratio <n>]',
  'report-blocker': 'report-blocker --project <dir> --category <c> --summary <s> --evidence <e> --option <o>',
  'recover-state': 'recover-state --project <dir> --confirm-owner <r> --cmd <cmd> [--arg <a>]',
};

const cliBool = (v, d = false) => {
  if (v == null) return d;
  if (typeof v === 'boolean') return v;
  const t = String(v).trim().toLowerCase();
  if (/^(?:true|1|yes|on)$/.test(t)) return true;
  if (/^(?:false|0|no|off)$/.test(t)) return false;
  throw new Error(`INVALID_BOOLEAN_FLAG:${v}`);
};
const cliNum = (f, k) => {
  if (f[k] === undefined) return undefined;
  const x = Number(f[k]);
  if (!Number.isFinite(x)) throw new Error(`INVALID_NUMERIC_FLAG:${k}=${f[k]}`);
  return x;
};
const cliStr = (f, k, d = '') => (typeof f[k] === 'string' ? f[k] : d);
const cliCsv = (f, k) =>
  typeof f[k] === 'string'
    ? f[k]
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean)
    : [];
const cliHelp = (cmds, t = '') =>
  [
    'Studio Deterministic Governance Engine CLI (studio-engine.mjs)',
    '6 条最常用一行命令速查: intake | intake --amend | freeze-and-verify | verify-delivery | checkpoint | resume (--project <dir> --contract <path>)',
    ...(t ? [`Command [${t}]: node studio-engine.mjs ${CLI_USAGE[t] || `${t} --project <dir> [options]`}`] : []),
    `Available Commands (${cmds.length}): ${cmds.join(', ')}`,
  ].join('\n');
const inferProj = (p) => {
  if (typeof p !== 'string' || !p.trim()) return '';
  const par = dirname(resolve(p.trim()));
  return /^contract-.+\.json$/i.test(basename(p.trim())) && basename(par) === '.audit' ? dirname(par) : '';
};
const normRealKey = (p) => normalizePathKey(realpathSafe(resolve(p)));

function resolveCliTaskId(proj, f) {
  const expId = cliStr(f, 'task-id').trim();
  if (!f.contract) return expId;
  if (typeof f.contract !== 'string' || !f.contract.trim()) throw new Error('CLI_INVALID_CONTRACT_FILE');
  const raw = f.contract.trim();
  const abs = resolve(isAbsolute(raw) ? raw : proj && existsSync(resolve(proj, raw)) ? resolve(proj, raw) : raw);
  const cId = String(safeReadJson(abs, null)?.taskId || '').trim();
  if (!cId) throw new Error(`CLI_INVALID_CONTRACT_FILE:${raw}`);
  if (proj && String(proj).trim()) {
    const pRoot = resolve(proj);
    const sep = process.platform === 'win32' ? '\\' : '/';
    const cDir = normRealKey(dirname(abs));
    const allowed = [
      resolve(pRoot, '.audit'),
      resolveStudioAuditDir(pRoot, true),
      resolveStudioAuditDir(pRoot, false),
    ].map(normRealKey);
    if (!allowed.some((ad) => cDir === ad || cDir.startsWith(`${ad}${sep}`)))
      throw new Error(`CLI_CONTRACT_PROJECT_SCOPE_MISMATCH:${abs}`);
  }
  if (expId && expId !== cId) throw new Error(`CLI_TASK_ID_CONTRACT_MISMATCH:${expId}!=${cId}`);
  return cId;
}

function parseCliFlags(argv) {
  const [pos, f, m] = [[], {}, {}];
  const push = (k, v) => ((f[k] = v), (m[k] ||= []).push(v));
  const chk = (k) => {
    if (!CLI_KNOWN_FLAGS.has(k)) throw new Error(`UNKNOWN_CLI_FLAG:--${k}`);
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      pos.push(...argv.slice(i + 1));
      break;
    }
    if (a === '-h') {
      f.help = true;
      continue;
    }
    if (!a.startsWith('--')) {
      pos.push(a);
      continue;
    }
    const eq = a.indexOf('=');
    const k = eq > 2 ? a.slice(2, eq) : a.slice(2);
    chk(k);
    if (eq > 2) {
      push(k, a.slice(eq + 1));
      continue;
    }
    const nx = argv[i + 1];
    if (k === 'arg' || k === 'verify-arg' || k === 'target-arg') {
      if (nx !== undefined) (push(k, nx), i++);
    } else if (CLI_BOOL_FLAGS.has(k)) {
      if (nx !== undefined && /^(?:true|false|1|0|yes|no|on|off)$/i.test(nx)) (push(k, nx), i++);
      else f[k] = true;
    } else if (nx !== undefined && !nx.startsWith('--') && nx !== '-h') (push(k, nx), i++);
  }
  return { pos, f, m };
}

export function runStudioEngineCli(argv, cmds = []) {
  const cmd = argv[0];
  const die = (error, code = 2) => {
    console.error(JSON.stringify({ ok: false, error }));
    process.exit(code);
  };
  if (!cmd) {
    console.error(JSON.stringify({ ok: false, error: 'MISSING_COMMAND', commands: cmds }));
    process.exit(2);
  }
  let parsed;
  try {
    parsed = parseCliFlags(argv.slice(1));
  } catch (err) {
    die(err instanceof Error ? err.message : String(err), 2);
  }
  const { pos, f, m } = parsed;
  if (cmd === '--help' || cmd === '-h' || cmd === 'help') {
    if (cmd === 'help' && pos[0] && !cmds.includes(pos[0])) die(`UNKNOWN_COMMAND:${pos[0]}`);
    console.log(cliHelp(cmds, cmd === 'help' ? pos[0] || '' : ''));
    process.exit(0);
  }
  const emit = (r, fail = false) => {
    console.log(JSON.stringify(r, null, 2));
    if (fail) process.exit(1);
  };
  const need = (c, e) => {
    if (!c) throw new Error(e);
  };
  const s = (k, d = '') => cliStr(f, k, d);
  const b = (k, d = false) => cliBool(f[k], d);
  const n = (k) => cliNum(f, k);
  const proj = (allowPos = true) =>
    s('project-dir').trim() ||
    s('project').trim() ||
    (allowPos && typeof pos[0] === 'string' ? pos[0].trim() : '') ||
    inferProj(f.contract);
  const needP = (e) => {
    const p = proj();
    need(p, e);
    return p;
  };
  const pt = () => {
    const p = proj();
    return [p, resolveCliTaskId(p, f)];
  };
  const nowArg = () => (f.now ? Number(f.now) : Date.now());
  try {
    if (b('help')) {
      if (!cmds.includes(cmd)) die(`UNKNOWN_COMMAND:${cmd}`);
      console.log(cliHelp(cmds, cmd));
      process.exit(0);
    }
    const eff = cmd === 'intake' && s('defer').trim() ? 'defer' : cmd;
    const H = {
      defer() {
        const [projectDir, taskId] = pt();
        need(projectDir && taskId, 'CLI_DEFER_REQUIRES_PROJECT_AND_TASK');
        return emit(
          deferContractRequirements({
            projectDir,
            taskId,
            reqIds: (s('defer') || s('req-ids') || pos[1] || '')
              .split(',')
              .map((x) => x.trim())
              .filter(Boolean),
            reason: s('reason'),
            phase: s('phase', 'phase-2'),
          }),
        );
      },
      intake() {
        const hasExp = Boolean(s('project-dir').trim() || s('project').trim());
        const infOnly =
          !hasExp && s('contract').trim() && !f.request && pos.length === 1 && Boolean(inferProj(f.contract));
        const projectDir = proj(!infOnly);
        const plainRequest = s('request') || (hasExp || infOnly ? pos[0] : pos[1]);
        need(projectDir && plainRequest, 'CLI_INTAKE_REQUIRES_PROJECT_AND_REQUEST');
        const common = {
          projectDir,
          platforms: typeof f.platforms === 'string' ? cliCsv(f, 'platforms') : undefined,
          positiveCases: m.positive || [],
          negativeCases: m.negative || [],
          eventId: s('event-id'),
        };
        if (b('amend')) {
          const taskId = resolveCliTaskId(projectDir, f);
          need(taskId, 'CLI_AMEND_REQUIRES_TASK_ID');
          return emit(
            amendOnePageContract({ ...common, taskId, additionalRequest: plainRequest, writable: b('writable') }),
          );
        }
        return emit({
          ok: true,
          ...generateOnePageContract({
            ...common,
            taskId: s('task-id') || undefined,
            readOnly: b('read-only'),
            plainRequest,
          }),
        });
      },
      'acquire-lease'() {
        const coordDir = f['coord-dir'] || pos[0];
        need(coordDir && f.resource && f.owner, 'CLI_ACQUIRE_LEASE_MISSING_ARGS');
        const r = acquireStudioLease({
          coordDir,
          resource: f.resource,
          owner: f.owner,
          ttlMs: f['ttl-ms'] ? Number(f['ttl-ms']) : 120_000,
          now: nowArg(),
        });
        return emit(r, !r.acquired);
      },
      'release-lease'() {
        const coordDir = f['coord-dir'] || pos[0];
        need(coordDir && f.resource && f.token && f.generation, 'CLI_RELEASE_LEASE_MISSING_ARGS');
        return emit(
          releaseStudioLease({
            coordDir,
            resource: f.resource,
            token: f.token,
            generation: Number(f.generation),
            reason: s('reason', 'handover'),
            nextOwner: s('next-owner') || null,
            now: nowArg(),
          }),
        );
      },
      'freeze-and-verify'() {
        const [projectDir, taskId] = pt();
        need(projectDir && taskId && f.cmd, 'CLI_FREEZE_VERIFY_MISSING_ARGS');
        const r = freezeAndVerifyCandidate({
          projectDir,
          taskId,
          verifyCmd: f.cmd,
          verifyArgs: m.arg || [],
          failureKey: s('failure-key', 'default-check'),
          premiseResetNote: s('premise-note'),
          premiseEvidenceRelPath: s('premise-evidence'),
          readOnly: b('read-only'),
          allowPartialDebug: cliBool(f['partial-debug'] ?? f['allow-partial-debug'], false),
        });
        return emit(r, !r.ok);
      },
      checkpoint() {
        const [projectDir, taskId] = pt();
        need(
          projectDir && f['coord-dir'] && f.resource && f.token && f.generation && taskId && f.phase && f.next,
          'CLI_CHECKPOINT_MISSING_ARGS',
        );
        return emit({
          ok: true,
          ...saveStudioCheckpoint({
            projectDir,
            coordDir: f['coord-dir'],
            resource: f.resource,
            lease: { token: f.token, generation: Number(f.generation), owner: s('owner', 'cli-owner') },
            taskId,
            phase: f.phase,
            verified: cliCsv(f, 'verified'),
            unverified: cliCsv(f, 'unverified'),
            pendingEffects: typeof f['pending-effects'] === 'string' ? JSON.parse(f['pending-effects']) : [],
            nextStep: f.next,
            now: nowArg(),
          }),
        });
      },
      resume() {
        const projectDir = proj();
        need(projectDir && f['coord-dir'] && f.resource && f.owner, 'CLI_RESUME_MISSING_ARGS');
        const r = resumeStudioCheckpoint({
          projectDir,
          coordDir: f['coord-dir'],
          resource: f.resource,
          newOwner: f.owner,
          capabilities: { canWrite: b('can-write'), canExec: b('can-exec') },
          additionalRequest: s('additional-request'),
          eventId: s('event-id'),
          now: nowArg(),
        });
        return emit(r, !r.ok);
      },
      'backfill-lesson'() {
        const projectDir = proj();
        need(
          projectDir &&
            f['defect-id'] &&
            f.symptom &&
            f['root-cause'] &&
            f['regression-test'] &&
            f['first-failure'] &&
            f['fix-pass'],
          'CLI_BACKFILL_LESSON_MISSING_ARGS',
        );
        return emit(
          backfillStudioLesson({
            projectDir,
            taskId: resolveCliTaskId(projectDir, f) || undefined,
            defectId: f['defect-id'],
            symptom: f.symptom,
            rootCause: f['root-cause'],
            regressionTestRelPath: f['regression-test'],
            firstFailureEvidenceRelPath: f['first-failure'],
            fixPassEvidenceRelPath: f['fix-pass'],
            regressionVerifyCmd: s('verify-cmd') || undefined,
            regressionVerifyArgs: m['verify-arg'] || undefined,
          }),
        );
      },
      'sync-regressions'() {
        const projectDir = proj();
        need(projectDir && f['defect-id'] && f['regression-test'], 'CLI_SYNC_REGRESSIONS_MISSING_ARGS');
        return emit(
          syncProjectRegressionGate({
            projectDir,
            defectId: f['defect-id'],
            symptom: s('symptom'),
            regressionTestRelPath: f['regression-test'],
            requiredCases: m.case || [],
            verifyCmd: s('verify-cmd') || undefined,
            verifyArgs: m['verify-arg'] || undefined,
            supersedeDefectId: s('supersede-id'),
            supersedeReason: s('supersede-reason'),
          }),
        );
      },
      'audit-verify-skill'() {
        const r = auditOrBootstrapVerifySkill({
          projectDir: needP('CLI_AUDIT_VERIFY_SKILL_MISSING_PROJECT'),
          appName: s('app-name'),
          entryRelPath: s('entry'),
          expectedSubcommand: s('subcommand'),
          bootstrapIfMissing: b('bootstrap'),
          updateOnDrift: b('update-map'),
          scanFakeGreenScripts: b('scan-fake-green', true),
          scriptPaths: m.script || [],
          requireRobot: b('require-robot'),
        });
        return emit(r, !r.ok);
      },
      'audit-qa-report'() {
        let projectDir = s('project-dir').trim() || s('project').trim();
        const reportPaths = [...(m.report || [])];
        for (const p of pos) {
          const t = String(p || '').trim();
          if (!t) continue;
          if (!projectDir && !/\.json$/i.test(t) && existsSync(t) && statSync(t).isDirectory()) projectDir = t;
          else reportPaths.push(t);
        }
        need(projectDir || reportPaths.length, 'CLI_AUDIT_QA_REPORT_MISSING_TARGET');
        const numOpts = Object.fromEntries(
          CLI_QA_NUM_FLAGS.map((fk) => [fk.replace(/-([a-z])/g, (_, c) => c.toUpperCase()), n(fk)]),
        );
        const r = auditQaReport({
          projectDir,
          reportPaths,
          options: {
            ...(m.profile?.length && { profiles: m.profile }),
            ...numOpts,
            targetPlatform: s('platform').trim(),
            allowHeadlessCi: b('allow-headless-ci'),
          },
        });
        return emit(r, !r.ok);
      },
      'record-interaction'() {
        const [projectDir, taskId] = pt();
        need(projectDir && taskId && f.kind, 'CLI_RECORD_INTERACTION_MISSING_ARGS');
        return emit(
          recordTaskInteractionEvent({ projectDir, taskId, kind: f.kind, detail: s('detail'), eventId: s('event-id') }),
        );
      },
      'verify-delivery'() {
        const [projectDir, taskId] = pt();
        need(projectDir && taskId, 'CLI_VERIFY_DELIVERY_MISSING_ARGS');
        const r = evaluateTaskDelivery({
          projectDir,
          taskId,
          cleanReplayVerified: b('clean-replay'),
          allowAutoEntrypointProbe: b('auto-entrypoint-probe', true),
          unverifiedItems: m.unverified || [],
          pendingDecisions: m.decision || [],
          qaReports: [...(m['qa-report'] || []), ...(m.report || [])],
          auditQaReports: b('audit-qa-reports', true),
          bindingManifestPath: s('bindings'),
          requireFullAcceptRobot:
            f['require-full-accept-robot'] !== undefined ? b('require-full-accept-robot') : undefined,
        });
        return emit(r, !r.ok);
      },
      'verify-bundle'() {
        const [bundleDir, manifestPath] = [f['bundle-dir'] || pos[0], f.manifest || pos[1]];
        need(bundleDir && manifestPath, 'CLI_VERIFY_BUNDLE_MISSING_ARGS');
        let minFileCount = 1;
        if (f['min-files'] !== undefined) {
          need(/^\d+$/.test(String(f['min-files']).trim()), `INVALID_MIN_FILES_FLAG:${f['min-files']}`);
          minFileCount = +String(f['min-files']).trim();
        }
        const r = verifyDeliveryBundleIntegrity({ bundleDir, manifestPath, requirePureLf: b('pure-lf'), minFileCount });
        return emit(r, !r.ok);
      },
      'report-blocker'() {
        const projectDir = needP('CLI_REPORT_BLOCKER_MISSING_ARGS');
        need(f.category, 'CLI_REPORT_BLOCKER_MISSING_ARGS');
        return emit(
          writeStructuredBlockerReport(projectDir, {
            category: f.category,
            summary: s('summary'),
            evidence: s('evidence'),
            options: m.option || [],
          }),
        );
      },
      'sweep-zombies'() {
        const thresholdMs = n('threshold-ms');
        const r = sweepOrphanProcesses({
          workspaceDir: needP('CLI_SWEEP_ZOMBIES_MISSING_PROJECT_DIR'),
          dryRun: b('dry-run'),
          ...(thresholdMs !== undefined && { thresholdMs }),
        });
        return emit(r, !r.ok);
      },
      lessons() {
        const [p, lim] = [needP('CLI_LESSONS_MISSING_PROJECT_DIR'), n('limit') ?? 10];
        return s('format').trim().toLowerCase() === 'session'
          ? console.log(formatLessonsForSessionStart(p, lim))
          : emit(readRecentLessons(p, lim));
      },
      'recover-state'() {
        const r = recoverCorruptStudioState({
          workspaceDir: needP('CLI_RECOVER_STATE_MISSING_PROJECT_DIR'),
          confirmOwner: s('confirm-owner'),
          verifyCmd: s('cmd'),
          verifyArgs: m.arg || [],
          targetCmd: s('target-cmd'),
          targetArgs: m['target-arg'] || [],
        });
        return emit(r, !r.ok);
      },
      gc() {
        const r = runAuditGarbageCollection({
          workspaceDir: needP('CLI_GC_MISSING_PROJECT_DIR'),
          retentionDays: n('retention-days') ?? 7,
          keepRecentTasks: n('keep-recent-tasks') ?? 2,
          maxLogBytes: n('max-log-bytes') ?? 96 * 1024,
          maxTotalBytes: n('max-total-bytes') ?? 512 * 1024,
          includeRework: b('include-rework'),
          dryRun: b('dry-run'),
        });
        return emit(r, !r.ok);
      },
    };
    const fn = H[eff];
    if (!fn) die(`UNKNOWN_COMMAND:${cmd}`);
    fn();
  } catch (err) {
    die(err instanceof Error ? err.message : String(err), 1);
  }
}

export function runStudioEngineCliIfMain(argv = process.argv, entryUrl = '', cmds = []) {
  if (argv[1] && entryUrl && normRealKey(argv[1]) === normRealKey(fileURLToPath(entryUrl)))
    runStudioEngineCli(argv.slice(2), cmds);
}

const GUI_PROBE_FLAGS = {
  '--project': 'projectDir',
  '--platform': 'platform',
  '--mode': 'mode',
  '--text-file': 'textFile',
  '--cdp': 'cdpUrl',
  '--adb-serial': 'adbSerial',
  '--out': 'reportOutPath',
  '--shot-out': 'screenshotOutPath',
};

export async function runGuiProbeCli(argv = process.argv.slice(2)) {
  const cli = { screenshots: [], renderedTexts: [], printMarker: true };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--no-marker') cli.printMarker = false;
    else if (a === '--screenshot' && argv[i + 1]) cli.screenshots.push(argv[++i]);
    else if (a === '--text' && argv[i + 1]) cli.renderedTexts.push(argv[++i]);
    else if (GUI_PROBE_FLAGS[a] && argv[i + 1]) cli[GUI_PROBE_FLAGS[a]] = argv[++i];
  }
  const res = await captureAndVerifyGuiEvidence({ ...cli, target: cli });
  process.stdout.write(
    `${JSON.stringify({ ok: res.ok, reportPath: res.reportPath, violationCount: res.selfAudit.violationCount, violations: res.selfAudit.violations }, null, 2)}\n`,
  );
  process.exit(res.ok ? 0 : 1);
}

export async function runGuiProbeCliIfMain(argv = process.argv, entryUrl = '') {
  if (argv[1] && entryUrl && normRealKey(argv[1]) === normRealKey(fileURLToPath(entryUrl)))
    await runGuiProbeCli(argv.slice(2));
}

const HIGH_RISK_RAW_RE =
  /(?:git\s+(?:-[A-Za-z]\s+\S+\s+)*(?:push|tag|reset\s+--hard|clean\s+-[a-z]*f)|gh\s+release|(?:npm|pnpm|yarn|bun|cargo|poetry|vsce|ovsx|jsr)\s+publish|twine\s+upload|gem\s+push|nuget\s+push|docker\s+push|helm\s+push|Desktop|桌面|\.audit[\\/]|verify-pass-|runtime-verify-|gate-circuit-breaker|circuit-breaker\.json|frozen-candidate|studio-project\.json|hooks\.json|rm\s+-rf|\b(?:rmdir|rd|del|sudo\s+rm)\b|Remove-Item|Copy-Item|Start-Process|adb\s+install|tauri\s+build|gradlew?|node\s+|python3?\s+|pwsh|powershell|cmd\s+\/c|deploy|release|install|apply_edits|write_file|edit_file|manage_task|call_mcp_tool)/i;

export function formatHostOutput(event, result, host = 'antigravity') {
  const [h, deny] = [String(host || 'antigravity').toLowerCase(), result.decision === 'deny'];
  if (h === 'claude')
    return event === 'pre-tool'
      ? deny
        ? {
            hookSpecificOutput: {
              hookEventName: 'PreToolUse',
              permissionDecision: 'deny',
              permissionDecisionReason: result.reason,
            },
          }
        : {}
      : event === 'stop' && result.decision === 'continue'
        ? { decision: 'block', reason: result.reason }
        : {};
  if (h === 'cursor')
    return event === 'pre-tool'
      ? deny
        ? { permission: 'deny', userMessage: result.reason, agentMessage: result.reason }
        : { permission: 'allow' }
      : {};
  return event === 'pre-tool'
    ? deny
      ? { decision: 'deny', reason: result.reason }
      : { decision: 'allow' }
    : event === 'stop' && result.decision === 'continue'
      ? { decision: 'continue', reason: result.reason }
      : {};
}

export function parseGateArgs(argv) {
  const out = {
    event: 'stop',
    host: 'antigravity',
    runVerified: false,
    execTarget: false,
    label: '',
    stdinText: '',
    platform: 'desktop',
    platformExplicit: false,
    scope: 'platform',
    project: '',
    artifact: '',
    scenarios: '',
    reports: [],
    commandArgs: [],
  };
  const sep = argv.indexOf('--');
  const own = sep < 0 ? argv : argv.slice(0, sep);
  if (sep >= 0) out.commandArgs = argv.slice(sep + 1);
  const keys = new Set(sp('event host platform scope project artifact scenarios report label stdin'));
  for (let i = 0; i < own.length; i++) {
    const a = own[i];
    if (a === '--run-verified') out.runVerified = true;
    else if (a === '--exec-target') out.execTarget = true;
    else if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const k = eq > 2 ? a.slice(2, eq) : a.slice(2);
      const v = keys.has(k) ? (eq > 2 ? a.slice(eq + 1) : own[i + 1] ? own[++i] : '') : '';
      if (!v) continue;
      if (k === 'report') out.reports.push(v);
      else if (k === 'stdin') out.stdinText = v;
      else ((out[k] = v), k === 'platform' && (out.platformExplicit = true));
    }
  }
  return out;
}

export function recordHookErrorAlertLight(ws, entry) {
  const line = `${JSON.stringify({ at: new Date().toISOString(), ...entry })}\n`;
  const app = (p) => {
    try {
      ensureDir(dirname(p));
      appendFileSync(p, line, 'utf8');
    } catch {}
  };
  if (process.env.STUDIO_HOOK_DISABLE_LOG !== '1')
    app(join(resolveGeminiPaths().geminiDir, 'antigravity', 'scratch', 'studio-delivery-gate.log'));
  if (ws && existsSync(ws)) app(join(ws, '.audit', 'gate-hook-errors.jsonl'));
}

export async function runGateCliAsync(argv = process.argv.slice(2)) {
  if (process.env.STUDIO_HOOK_SIMULATE_FAILURE === '1') process.exit(2);
  const o = parseGateArgs(argv);
  if (o.execTarget) {
    const res = runWitnessedTargetProcess({
      workspaceDir: o.project || process.env.STUDIO_EXEC_WITNESS_ROOT || process.cwd(),
      commandArgs: o.commandArgs,
      stdinText: o.stdinText,
      label: o.label,
    });
    if (res.stdout) process.stdout.write(res.stdout);
    if (res.stderr) process.stderr.write(res.stderr);
    if (res.error) process.stderr.write(`[${res.error}]\n`);
    process.exit(res.exitCode ?? (res.ok ? 0 : 1));
  }
  if (o.runVerified) {
    const res = runVerifiedRuntimeCommand({
      projectDir: o.project || process.cwd(),
      platform: o.platform,
      platformExplicit: o.platformExplicit,
      scope: o.scope,
      artifactPath: o.artifact,
      scenarios: o.scenarios,
      reportPaths: o.reports,
      commandArgs: o.commandArgs,
    });
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    process.exit(res.ok ? 0 : Number(res.exitCode) || 1);
  }
  let raw = process.env._STUDIO_CACHED_STDIN;
  if (raw !== undefined) delete process.env._STUDIO_CACHED_STDIN;
  else
    try {
      raw = readFileSync(0, 'utf8');
    } catch {
      raw = '';
    }
  const trimmed = raw.replace(/^\uFEFF/, '').trim();
  let [payload, parseErr, result] = [{}, null, {}];
  if (trimmed)
    try {
      payload = JSON.parse(trimmed);
    } catch (e) {
      parseErr = e;
    }
  const failPre = (tag, msg) => ({ decision: 'deny', reason: `【Fail-Closed 拦截 · ${tag}】${msg}` });
  if (parseErr && o.event === 'pre-tool') {
    const msg = parseErr instanceof Error ? parseErr.message : String(parseErr);
    recordHookErrorAlertLight('', { event: 'pre-tool-json-parse-error', error: msg });
    result = HIGH_RISK_RAW_RE.test(trimmed) ? failPre('PRE_TOOL_JSON_PARSE_ERROR', msg) : { decision: 'allow' };
  } else {
    try {
      result =
        o.event === 'pre-tool'
          ? evaluatePreToolGate(payload)
          : o.event === 'post-tool'
            ? evaluatePostToolGate(payload)
            : o.event === 'stop'
              ? evaluateStopGate(payload, { host: o.host })
              : {};
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const ws = payload?.cwd || (Array.isArray(payload?.workspacePaths) ? payload.workspacePaths[0] : '') || '';
      recordHookErrorAlertLight(ws, { event: `${o.event}-exception`, error: msg });
      result =
        o.event === 'pre-tool'
          ? HIGH_RISK_RAW_RE.test(trimmed || JSON.stringify(payload))
            ? failPre('PRE_TOOL_EXCEPTION', msg)
            : { decision: 'allow' }
          : {};
    }
  }
  const outDoc =
    o.event === 'post-tool' && result?.statePersistFailed
      ? (recordHookErrorAlertLight(
          payload?.cwd || (Array.isArray(payload?.workspacePaths) ? payload.workspacePaths[0] : '') || '',
          { event: 'post-tool-state-persist-failed', ...result },
        ),
        result)
      : formatHostOutput(o.event, result, o.host);
  process.stdout.write(`${JSON.stringify(outDoc)}\n`);
  process.exit(0);
}

export const runGateCli = (argv = process.argv.slice(2)) => runGateCliAsync(argv);

export async function runGateCliIfMain(argv = process.argv, entryUrl = '') {
  if (argv[1] && entryUrl && normRealKey(argv[1]) === normRealKey(fileURLToPath(entryUrl)))
    await runGateCliAsync(argv.slice(2));
}
