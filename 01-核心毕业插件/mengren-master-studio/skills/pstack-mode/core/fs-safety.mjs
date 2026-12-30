import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const sp = (s) => s.split(' ');

export const toSet = (s) => new Set(sp(s));

export const px = (p) => String(p ?? '').replace(/\\/g, '/');

export const isArr = Array.isArray;

export const toMs = (v) =>
  typeof v === 'number'
    ? Number.isFinite(v) && v > 0
      ? v
      : NaN
    : typeof v === 'string' && v.trim()
      ? Date.parse(v)
      : NaN;

export const parseTimestampMs = (v) => {
  if (typeof v === 'string' && v.trim()) {
    const n = Number(v);
    if (Number.isFinite(n) && n > 0) return n;
  }
  const m = toMs(v);
  return Number.isFinite(m) && m > 0 ? m : 0;
};

export const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

export const SUBDIRS = 'evidence|checkpoints|receipt-reports';

export const AUDIT_PREF =
  'verify-(?:pass|latest)-|delivery-qualified-|runtime-verify-|contract-|first-failure-|qa-report-';

const AUDIT_JSON_NAMES =
  'gate-circuit-breaker|circuit-breaker|frozen-candidate|blocker-report|lessons-regression-index';

export const INTERNAL_AUDIT_LEDGER_FILE_RE =
  /^(?:runtime-verify-|verify-pass-|verify-latest-|delivery-qualified-|contract-|qa-report-|gate-circuit-breaker\.json|lessons-regression-index\.json|latest\.json$)/i;

export const PROTECTED_GATE_FILE_RE = new RegExp(
  `(?:^|[\\\\/])(?:\\.audit[\\\\/](?:(?:${AUDIT_PREF}|frozen-candidate-|blocker-report)[^\\\\/]+\\.(?:json|md)|(?:evidence|receipt-reports)[\\\\/][^\\\\/]+\\.json|checkpoints[\\\\/][^\\\\/]+\\.(?:json|jsonl)|(?:${AUDIT_JSON_NAMES})\\.json)|studio-gate-states[\\\\/][^\\\\/]+\\.json|studio-gate-state-[^\\\\/]+\\.json|\\.studio-seal\\.key|remote-trust-cache\\.json)$`,
  'i',
);

const SELF_PLUGIN_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

const GLOBAL_HOST_HOOK_RE =
  /(?:^|\/)(?:\.gemini\/(?:config\/(?:hooks\.json|tools\/studio-[^/]+\.mjs|\.studio-seal\.key|plugins\/mengren-master-studio(?:\/|$))|antigravity\/studio-portable-install\.json)|\.claude\/(?:settings\.json|tools\/studio-[^/]+\.mjs|skills\/pstack-[^/]+(?:\/|$))|\.cursor\/(?:hooks\.json|tools\/studio-[^/]+\.mjs)|\.agents\/(?:skills\/pstack-[^/]+(?:\/|$)|agents\/pstack-[^/]+\.md)|\.codex\/skills\/pstack-[^/]+(?:\/|$))/i;

export const DEFAULT_IGNORED_DIRS = toSet(
  '.audit .git node_modules target dist build __pycache__ .venv venv .cache .dart_tool .tools .gradle .kotlin .cxx .idea .next .nuxt .turbo .parcel-cache .pytest_cache .mypy_cache .ruff_cache',
);

export const BUILT_IN_PRIVATE_DIR_NAMES = toSet('private-signing .ssh .gnupg secrets');

export const PROTECTED_BUSINESS_ROOTS = toSet(
  'src app lib bin scripts tests test crates packages server client web android ios windows source public assets docs config core modules',
);

export const BUILT_IN_PRIVATE_PATH_RES = [/(?:^|\/)private-signing(?:\/|$)/i, /(?:^|\/)(?:\.ssh|\.gnupg)(?:\/|$)/i];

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

export function computeReceiptSignature(obj, rootDir = '') {
  const clone = { ...(obj && typeof obj === 'object' ? obj : {}) };
  delete clone.integritySig;
  return createHmac('sha256', resolveEffectiveSealKeyInternal(rootDir))
    .update(JSON.stringify(canonicalizePayload(clone)), 'utf8')
    .digest('hex');
}

export function verifyReceiptSignature(obj, rootDir = '') {
  return (
    Boolean(obj && typeof obj === 'object' && typeof obj.integritySig === 'string' && obj.integritySig) &&
    computeReceiptSignature(obj, rootDir) === obj.integritySig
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

export const resolveGeminiPaths = () => {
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

export const unq = (s) =>
  String(s ?? '')
    .trim()
    .replace(/^["']|["']$/g, '');

export const CODE_MARKERS =
  '.git,package.json,Cargo.toml,pyproject.toml,go.mod,pubspec.yaml,.agents/studio-project.json'.split(',');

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

export const isInsideDir = (p, base) => {
  if (!p || !base) return false;
  const [pk, bk] = [normalizePathKey(realpathAnc(p)), normalizePathKey(realpathAnc(base))];
  const sep = process.platform === 'win32' ? '\\' : '/';
  return pk === bk || pk.startsWith(`${bk}${sep}`);
};

export function signAndWriteJson(filePath, doc, rootDir = '') {
  const signed = { ...doc };
  delete signed.integritySig;
  signed.integritySig = computeReceiptSignature(signed, rootDir);
  if (isPlainObject(doc)) doc.integritySig = signed.integritySig;
  atomicWriteJson(filePath, signed);
  return filePath;
}

export function collectProjectSourceHashes(projectDir, options = {}) {
  return collectHashesMeta(projectDir, options).hashes;
}

const CP_DONE_RE = /^(?:completed|done|delivered|closed|finished)$/i;

const CP_EMPTY_NEXT_RE = /^(?:none|null|n\/a|无|已完成|无需续跑|done|completed)$/i;

export const normRel = (r) =>
  String(r || '')
    .trim()
    .replace(/^['"`《「]+|['"`》」]+$/g, '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '');

export const isCpDone = (cp) =>
  Boolean(
    cp &&
    typeof cp === 'object' &&
    CP_DONE_RE.test(String(cp.phase || '').trim()) &&
    !cp.unverified?.length &&
    !(cp.pendingEffects || []).some((e) => e && (e.state === 'UNKNOWN' || e.state === 'IN_FLIGHT')) &&
    (!String(cp.nextStep || '').trim() || CP_EMPTY_NEXT_RE.test(String(cp.nextStep || '').trim())),
  );

export const normRealKey = (p) => normalizePathKey(realpathSafe(resolve(p)));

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
