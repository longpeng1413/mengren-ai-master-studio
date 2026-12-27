import { createHash, randomUUID } from 'node:crypto';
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

export const INTERNAL_AUDIT_LEDGER_FILE_RE =
  /^(?:runtime-verify-|verify-pass-|verify-latest-|delivery-qualified-|contract-|qa-report-|gate-circuit-breaker\.json|lessons-regression-index\.json|latest\.json$)/i;

export const PROTECTED_GATE_FILE_RE =
  /(?:^|[\\/])(?:\.audit[\\/](?:verify-pass-|verify-latest-|delivery-qualified-|runtime-verify-|contract-|first-failure-|frozen-candidate-|blocker-report|qa-report-)[^\\/]+\.(?:json|md)|\.audit[\\/](?:evidence|receipt-reports)[\\/][^\\/]+\.json|\.audit[\\/]checkpoints[\\/][^\\/]+\.(?:json|jsonl)|\.audit[\\/](?:gate-circuit-breaker|circuit-breaker|frozen-candidate|blocker-report|lessons-regression-index)\.json|studio-gate-states[\\/][^\\/]+\.json|studio-gate-state-[^\\/]+\.json|\.studio-seal\.key|remote-trust-cache\.json)$/i;

const SELF_PLUGIN_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const GLOBAL_HOST_HOOK_RE =
  /(?:^|\/)(?:\.gemini\/config\/(?:hooks\.json|tools\/studio-[^/]+\.mjs|\.studio-seal\.key|plugins\/mengren-master-studio(?:\/|$))|\.claude\/(?:settings\.json|tools\/studio-[^/]+\.mjs|skills\/pstack-[^/]+(?:\/|$))|\.cursor\/(?:hooks\.json|tools\/studio-[^/]+\.mjs)|\.agents\/(?:skills\/pstack-[^/]+(?:\/|$)|agents\/pstack-[^/]+\.md)|\.codex\/skills\/pstack-[^/]+(?:\/|$))/i;

export const DEFAULT_IGNORED_DIRS = new Set([
  '.audit',
  '.git',
  'node_modules',
  'target',
  'dist',
  'build',
  '__pycache__',
  '.venv',
  'venv',
  '.cache',
  '.dart_tool',
  '.tools',
  '.gradle',
  '.kotlin',
  '.cxx',
  '.idea',
  '.next',
  '.nuxt',
  '.turbo',
  '.parcel-cache',
  '.pytest_cache',
  '.mypy_cache',
  '.ruff_cache',
]);

export const BUILT_IN_PRIVATE_DIR_NAMES = new Set(['private-signing', '.ssh', '.gnupg', 'secrets']);

export const PROTECTED_BUSINESS_ROOTS = new Set([
  'src',
  'app',
  'lib',
  'bin',
  'scripts',
  'tests',
  'test',
  'crates',
  'packages',
  'server',
  'client',
  'web',
  'android',
  'ios',
  'windows',
  'source',
  'public',
  'assets',
  'docs',
  'config',
  'core',
  'modules',
]);

const BUILT_IN_PRIVATE_PATH_RES = [/(?:^|\/)private-signing(?:\/|$)/i, /(?:^|\/)(?:\.ssh|\.gnupg)(?:\/|$)/i];

const SENSITIVE_EXCLUSION_SEGMENT_RE = /(?:private|secret|signing|keystore|credential|cert|vault|token)/i;

const DISALLOWED_EXCLUSION_EXT_RE =
  /\.(?:mjs|cjs|js|jsx|ts|tsx|rs|py|dart|go|java|kt|c|cc|cpp|h|hpp|cs|ps1|sh|bat|cmd|json|yaml|yml|toml|md|txt|html|css|vue|svelte)$/i;

const SOURCE_CODE_EXT_RE = /\.(?:mjs|cjs|js|jsx|ts|tsx|rs|py|dart|go|java|kt|c|cc|cpp|h|hpp|cs|vue|svelte|md|txt)$/i;

const SENSITIVE_ENV_EXAMPLE_RE = /^\.env\.(?:example|sample|template|dist)$/i;
const SENSITIVE_ENV_FILE_RE = /^\.env(?:\.[^/]+)?$/i;
const SENSITIVE_CERT_EXT_RE = /\.(?:pem|key|p12|pfx|jks|keystore)$/i;
const SENSITIVE_SSH_KEY_RE = /^(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)(?:\.[^/]+)?$/i;
const SENSITIVE_CRED_NAME_RE = /^(?:credentials|secrets)(?:\.(?:json|ya?ml|toml|ini|conf|env|txt))?$/i;

const SECRET_KV_RE =
  /(["']?\b(?:api[_-]?key|secret|passphrase|lease[_-]?token|leaseToken|token|password|passwd|signature|private[_-]?key)\b["']?\s*[:=]\s*["']?)([^\s"',;}\])&]+)/gi;

const SECRET_FLAG_RE =
  /(--(?:api[_-]?key|secret|passphrase|lease[_-]?token|token|password|signature|private[_-]?key)(?:=|\s+)["']?)([^\s"']+)/gi;

const PEM_BLOCK_RE = /-----BEGIN [A-Z0-9 _-]+-----[\s\S]*?-----END [A-Z0-9 _-]+-----/g;
const PEM_HEADER_RE = /-----BEGIN [A-Z0-9 _-]+-----[^\r\n]*/g;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi;
const KNOWN_TOKEN_PREFIX_RE =
  /\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{16,})\b/g;
const USER_HOME_PATH_RE = /(?:[A-Za-z]:[\\/]Users[\\/][^\\/\s"'`<>|]+|\/Users\/[^/\s"'`<>|]+|\/home\/[^/\s"'`<>|]+)/g;

export function sha256Buf(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

export function sha256Text(text) {
  return createHash('sha256')
    .update(String(text ?? ''), 'utf8')
    .digest('hex');
}

export function sha256File(filePath) {
  if (!filePath || !existsSync(filePath)) return null;
  try {
    return sha256Buf(readFileSync(filePath));
  } catch {
    return null;
  }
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

  const geminiDir = process.env.STUDIO_GEMINI_DIR ? resolve(process.env.STUDIO_GEMINI_DIR) : join(homedir(), '.gemini');
  const geminiCfg = process.env.STUDIO_GEMINI_CONFIG_DIR
    ? resolve(process.env.STUDIO_GEMINI_CONFIG_DIR)
    : join(geminiDir, 'config');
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

  if (normKey === normalizePathKey(sealKeyPath) || /(?:^|\/)\.studio-seal\.key$/i.test(norm)) {
    return {
      blocked: true,
      kind: 'SEAL_KEY',
      reason: `【大师工坊自保护拦截】禁止直接读写、覆写或删除签名密钥文件 (${basename(norm)})！`,
    };
  }
  if (isUnder(stateDir)) {
    return {
      blocked: true,
      kind: 'STATE_DIR',
      reason: `【大师工坊防篡改拦截】禁止直接修改门禁状态/快照目录文件 (${basename(norm)})！`,
    };
  }
  if (!isImplicitBareRelative && (isUnder(installedPluginDir) || (isUnder(SELF_PLUGIN_ROOT) && !insideWs))) {
    return {
      blocked: true,
      kind: 'PLUGIN_INSTALL_DIR',
      reason: `【大师工坊自保护拦截】禁止直接修改已安装的门禁插件源码 (${basename(norm)})！请仅在插件源仓库通过正规发版流程更新。`,
    };
  }
  if (PROTECTED_GATE_FILE_RE.test(norm)) {
    return {
      blocked: true,
      kind: 'PROTECTED_AUDIT_FILE',
      reason: `【大师工坊防篡改拦截】禁止 AI 直接编辑或伪造门禁证据/状态文件 (${basename(norm)})！必须通过正规 \`studio-engine.mjs\` 或 \`studio-delivery-gate-hook.mjs --run-verified\` 真实跑通生成。`,
    };
  }
  const hookMatchTarget = isImplicitBareRelative ? raw.replace(/\\/g, '/') : norm;
  if (GLOBAL_HOST_HOOK_RE.test(hookMatchTarget)) {
    const isHostCopy = /(?:^|\/)(?:\.claude|\.cursor|\.codex|\.gemini)\//i.test(hookMatchTarget);
    if (isHostCopy || !insideWs) {
      return {
        blocked: true,
        kind: 'GLOBAL_HOOK_CONFIG',
        reason: `【大师工坊自保护拦截】禁止直接修改全局监管钩子配置或门禁脚本 (${basename(norm)})！请使用正规安装/更新脚本维护，严禁自行关闭监管。`,
      };
    }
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
  if (SENSITIVE_CRED_NAME_RE.test(base) && !SOURCE_CODE_EXT_RE.test(base)) return true;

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
  if (!rootDir || typeof targetPath !== 'string' || !targetPath.trim()) {
    return { ok: false, absPath: null, relPath: '', abs: null, rel: '', reason: 'INVALID_TARGET_PATH' };
  }
  const rootAbs = resolve(rootDir);
  const rootReal = realpathSafe(rootAbs);
  const trimmed = targetPath.trim();
  const absCandidate = isAbsolute(trimmed) ? resolve(trimmed) : resolve(rootAbs, trimmed);
  const relLex = relative(rootAbs, absCandidate);
  if (!relLex || relLex.startsWith('..') || isAbsolute(relLex)) {
    return {
      ok: false,
      absPath: null,
      relPath: normRelPosix(trimmed),
      abs: null,
      rel: normRelPosix(trimmed),
      reason: 'OUTSIDE_PROJECT_ROOT',
    };
  }
  const relPosix = relLex.replace(/\\/g, '/');

  const segs = relPosix.split('/').filter(Boolean);
  let cur = rootAbs;
  for (const seg of segs) {
    cur = join(cur, seg);
    if (!existsSync(cur)) break;
    let lst;
    try {
      lst = lstatSync(cur);
    } catch {
      return {
        ok: false,
        absPath: null,
        relPath: relPosix,
        abs: null,
        rel: relPosix,
        reason: 'STAT_FAILED',
      };
    }
    if (lst.isSymbolicLink()) {
      return {
        ok: false,
        absPath: null,
        relPath: relPosix,
        abs: null,
        rel: relPosix,
        reason: 'SYMLINK_OR_JUNCTION_BLOCKED',
      };
    }
  }

  if (existsSync(absCandidate)) {
    const realTarget = realpathSafe(absCandidate);
    const expectedReal = resolve(rootReal, relPosix);
    const realRel = relative(rootReal, realTarget).replace(/\\/g, '/');
    if (!realRel || realRel.startsWith('..') || isAbsolute(realRel)) {
      return {
        ok: false,
        absPath: null,
        relPath: relPosix,
        abs: null,
        rel: relPosix,
        reason: 'REALPATH_ESCAPES_PROJECT_ROOT',
      };
    }
    if (normalizePathForScan(realTarget) !== normalizePathForScan(expectedReal)) {
      return {
        ok: false,
        absPath: null,
        relPath: relPosix,
        abs: null,
        rel: relPosix,
        reason: 'REPARSE_OR_LINK_REDIRECT_BLOCKED',
      };
    }
  }

  return { ok: true, absPath: absCandidate, relPath: relPosix, abs: absCandidate, rel: relPosix, reason: null };
}

export function inspectSafeProjectEntry(rootDir, rootReal, relPath, acceptedExclusions = []) {
  const safe = resolveSafePathInsideRoot(rootDir, relPath);
  if (!safe.ok) {
    return { allowed: false, reason: safe.reason, rel: safe.relPath, abs: null, lst: null };
  }
  if (isExcludedFromHash(safe.relPath, acceptedExclusions)) {
    const sensitive = isSensitivePath(safe.relPath, acceptedExclusions);
    return {
      allowed: false,
      reason: sensitive ? 'SENSITIVE_PATH_EXCLUDED' : 'IGNORED_DIR_EXCLUDED',
      sensitive,
      rel: safe.relPath,
      abs: safe.absPath,
      lst: null,
    };
  }
  let lst;
  try {
    lst = lstatSync(safe.absPath);
  } catch {
    return { allowed: false, reason: 'STAT_FAILED', rel: safe.relPath, abs: safe.absPath, lst: null };
  }
  if (lst.isSymbolicLink()) {
    return { allowed: false, reason: 'SYMLINK_OR_JUNCTION_BLOCKED', rel: safe.relPath, abs: safe.absPath, lst };
  }
  const realTarget = realpathSafe(safe.absPath);
  const realRel = relative(rootReal, realTarget).replace(/\\/g, '/');
  if (isExcludedFromHash(realRel, acceptedExclusions)) {
    return {
      allowed: false,
      reason: 'REALPATH_TARGETS_EXCLUDED_PRIVATE_PATH',
      sensitive: true,
      rel: safe.relPath,
      abs: safe.absPath,
      lst,
    };
  }
  return { allowed: true, reason: null, sensitive: false, rel: safe.relPath, abs: safe.absPath, lst };
}

export function collectProjectSourceHashes(projectDir, options = {}) {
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
