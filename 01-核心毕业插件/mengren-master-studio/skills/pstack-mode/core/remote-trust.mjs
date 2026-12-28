import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { ensureDir, isPlainObject, safeReadJson } from './fs-safety.mjs';
import { resolveSnapshotBaseDir } from './audit-snapshot.mjs';
import { verifyReceiptSignature, writeSignedRemoteTrustCacheFile } from './receipt.mjs';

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
  const direct = parseHttpCode(resp.httpStatus);
  if (direct !== null) return direct;
  const fromStatus = parseHttpCode(resp.status);
  if (fromStatus !== null) return fromStatus;
  const m = String(resp.error || '').match(/HTTP\s+(\d{3})/i);
  return m ? parseHttpCode(m[1]) : null;
}

function extractValidChecks(rsc) {
  if (!isPlainObject(rsc)) return [];
  const out = [];
  if (Array.isArray(rsc.contexts)) {
    for (const c of rsc.contexts) {
      if (typeof c === 'string' && c.trim()) out.push(c.trim());
    }
  }
  if (Array.isArray(rsc.checks)) {
    for (const c of rsc.checks) {
      if (typeof c === 'string' && c.trim()) out.push(c.trim());
      else if (isPlainObject(c) && typeof c.context === 'string' && c.context.trim()) out.push(c.context.trim());
    }
  }
  return out;
}

function isProtectionNotFound(protectionResp) {
  if (!protectionResp || protectionResp.ok) return false;
  if (extractHttpStatus(protectionResp) === 404) return true;
  return /branch\s+not\s+protected/i.test(String(protectionResp.error || ''));
}

function classifyProtection403(repoResp, protectionResp) {
  if (!repoResp?.ok || !isPlainObject(repoResp.data) || !protectionResp || protectionResp.ok) {
    return { allowFallback: false, kind: null };
  }
  if (extractHttpStatus(protectionResp) !== 403) {
    return { allowFallback: false, kind: null };
  }
  const errText = String(protectionResp.error || '');
  if (/rate\s*limit|abuse\s*detection|secondary\s*rate/i.test(errText)) {
    return { allowFallback: false, kind: 'rate_limit' };
  }
  if (/saml|single\s*sign[- ]?on|\bsso\b/i.test(errText)) {
    return { allowFallback: false, kind: 'sso' };
  }
  if (/ip\s*allow\s*list|allowlist/i.test(errText)) {
    return { allowFallback: false, kind: 'ip_allowlist' };
  }
  if (/\bResource not accessible by personal access token\b/i.test(errText)) {
    return { allowFallback: true, kind: 'pat_403' };
  }
  if (/\bMust have admin rights to Repository\b/i.test(errText)) {
    if (repoResp.data?.permissions?.admin === false) {
      return { allowFallback: true, kind: 'non_admin_403' };
    }
    return { allowFallback: false, kind: 'contradictory_non_admin_403' };
  }
  return { allowFallback: false, kind: 'generic_403' };
}

function buildProtectionWarning(
  branch,
  { tokenAdmin, protectedBranch, hasRequiredChecks, enforceAdmins, allowForcePushes },
) {
  const msgs = [];
  if (tokenAdmin === true) msgs.push('当前 gh 令牌具备仓库管理员权限(admin=true)');
  if (!protectedBranch) msgs.push(`默认分支 ${branch} 尚未开启分支保护`);
  else {
    if (!hasRequiredChecks) msgs.push(`默认分支 ${branch} 尚未配置必过状态检查(required_status_checks)`);
    if (!enforceAdmins) msgs.push(`默认分支 ${branch} 分支保护未勾选“管理员同样受约束”(enforce_admins=false)`);
    if (allowForcePushes === true) msgs.push(`默认分支 ${branch} 仍允许强推(allow_force_pushes=true)`);
  }
  if (msgs.length === 0) return '';
  return `🔴 [安全告警 · 令牌/分支保护风险] ${msgs.join('，')}。请为 AI 使用最小权限令牌（无 admin 权限）并在 GitHub 分支保护勾选 Enforce for administrators 与必过状态检查。`;
}

export function parseGhApiProbe(spawnResult) {
  if (!spawnResult || typeof spawnResult !== 'object') {
    return { ok: false, status: -1, httpStatus: null, error: 'EMPTY_SPAWN_RESULT', data: null };
  }
  if (spawnResult.error) {
    return {
      ok: false,
      status: -1,
      httpStatus: null,
      error: String(spawnResult.error.message || spawnResult.error).slice(0, 300),
      data: null,
    };
  }
  const stdout = String(spawnResult.stdout || '');
  const stderr = String(spawnResult.stderr || '');
  if (spawnResult.status === 0) {
    try {
      return { ok: true, status: 0, httpStatus: 200, error: null, data: JSON.parse(stdout) };
    } catch (err) {
      return {
        ok: false,
        status: 1,
        httpStatus: 200,
        error: `JSON_PARSE_FAILED:${err instanceof Error ? err.message : String(err)}`.slice(0, 300),
        data: null,
      };
    }
  }
  let parsedMsg = '';
  let parsedHttp = null;
  if (stdout.trim()) {
    try {
      const j = JSON.parse(stdout);
      if (isPlainObject(j)) {
        if (typeof j.message === 'string') parsedMsg = j.message.trim();
        parsedHttp = parseHttpCode(j.status);
      }
    } catch {}
  }
  const httpMatch = stderr.match(/\(HTTP\s+(\d{3})\)/i) || stdout.match(/\(HTTP\s+(\d{3})\)/i);
  const httpStatus = (httpMatch ? parseHttpCode(httpMatch[1]) : null) ?? parsedHttp;
  const error = (stderr.trim() || parsedMsg || stdout.trim() || 'GH_API_FAILED').slice(0, 300);
  return {
    ok: false,
    status: spawnResult.status ?? 1,
    httpStatus,
    error,
    data: null,
  };
}

export function shouldProbeBranchFallback(repoResp, protectionResp) {
  return classifyProtection403(repoResp, protectionResp).allowFallback;
}

export function evaluateGitHubProtectionProbe({
  branch = 'main',
  repoResp = null,
  protectionResp = null,
  branchResp = null,
  remoteUrl = null,
} = {}) {
  const issues = [];
  const advisories = [];
  let checked = false;
  let source = 'unverified';
  let tokenAdmin = null;
  let tokenPrivilegeProof = 'unverified';
  let protectedBranch = false;
  let hasRequiredChecks = false;
  let enforceAdmins = false;
  let enforcementLevel = 'unknown';
  let forcePushPolicy = 'unknown';
  let allowForcePushes = null;
  let reason = '';

  if (!repoResp?.ok || !isPlainObject(repoResp.data)) {
    issues.push({
      code: 'TOKEN_PERMISSION_UNVERIFIED',
      detail: `无法查询当前 GitHub 令牌仓库权限 (${repoResp?.error || 'GH_API_FAILED'})`,
    });
    if (!protectionResp?.ok || !isPlainObject(protectionResp.data)) {
      if (isProtectionNotFound(protectionResp)) {
        issues.push({
          code: 'BRANCH_PROTECTION_NOT_ENABLED',
          detail: `分支 ${branch} 未启用分支保护 (${protectionResp?.error || 'HTTP_404'})`,
        });
      } else {
        issues.push({
          code: 'BRANCH_PROTECTION_UNVERIFIABLE',
          detail: `无法核验分支 ${branch} 保护状态 (${protectionResp?.error || 'GH_API_FAILED'})`,
        });
      }
    }
    reason = 'TOKEN_PERMISSION_UNVERIFIED';
  } else {
    const repoAdmin = repoResp.data?.permissions?.admin === true;
    const cls403 = classifyProtection403(repoResp, protectionResp);

    if (protectionResp?.ok && isPlainObject(protectionResp.data)) {
      const p = protectionResp.data;
      checked = true;
      source = 'protection_endpoint';
      protectedBranch = true;
      hasRequiredChecks = extractValidChecks(p.required_status_checks).length > 0;
      enforceAdmins = p.enforce_admins?.enabled === true;
      enforcementLevel = enforceAdmins ? 'everyone' : 'non_admins';
      allowForcePushes = p.allow_force_pushes?.enabled === true;
      forcePushPolicy = allowForcePushes ? 'allowed' : 'forbidden';
      tokenAdmin = repoAdmin;
      tokenPrivilegeProof = repoAdmin ? 'admin_endpoint_accessible' : 'repo_role_non_admin';
      if (repoAdmin) {
        issues.push({
          code: 'TOKEN_HAS_ADMIN_PERMISSION',
          detail: '当前环境使用的 GitHub 令牌具有 admin 权限，不符合最小权限原则（请更换低权限令牌）',
        });
      }
      if (!hasRequiredChecks) {
        issues.push({ code: 'REQUIRED_STATUS_CHECKS_MISSING', detail: `分支 ${branch} 未配置必过 CI 状态检查` });
      }
      if (!enforceAdmins) {
        issues.push({
          code: 'ENFORCE_ADMINS_DISABLED',
          detail: `分支 ${branch} 保护规则未对管理员生效 (enforce_admins=false)`,
        });
      }
      if (allowForcePushes) {
        issues.push({ code: 'FORCE_PUSH_ALLOWED', detail: `分支 ${branch} 仍允许强推 (allow_force_pushes=true)` });
      }
    } else if (isProtectionNotFound(protectionResp)) {
      checked = true;
      source = 'protection_endpoint';
      protectedBranch = false;
      forcePushPolicy = 'unknown';
      allowForcePushes = null;
      issues.push({
        code: 'BRANCH_PROTECTION_NOT_ENABLED',
        detail: `分支 ${branch} 未启用分支保护 (${protectionResp?.error || 'HTTP_404'})`,
      });
      if (repoAdmin) {
        tokenAdmin = true;
        tokenPrivilegeProof = 'admin_endpoint_accessible';
        issues.push({
          code: 'TOKEN_HAS_ADMIN_PERMISSION',
          detail: '当前环境使用的 GitHub 令牌具有 admin 权限，不符合最小权限原则（请更换低权限令牌）',
        });
      } else {
        tokenAdmin = false;
        tokenPrivilegeProof = 'repo_role_non_admin';
      }
    } else if (cls403.allowFallback) {
      const isPat403 = cls403.kind === 'pat_403';
      tokenAdmin = false;
      tokenPrivilegeProof = isPat403 ? 'pat_admin_endpoint_403' : 'repo_role_non_admin';
      if (!branchResp?.ok || !isPlainObject(branchResp.data)) {
        checked = false;
        source = 'unverified';
        reason = 'BRANCH_FALLBACK_FAILED';
        issues.push({
          code: 'BRANCH_PROTECTION_UNVERIFIABLE',
          detail: `低权限回退读取分支 ${branch} 保护状态失败 (${branchResp?.error || 'BRANCH_FALLBACK_FAILED'})`,
        });
      } else {
        const br = branchResp.data;
        checked = true;
        source = 'branch_fallback';
        protectedBranch = br.protected === true && br.protection?.enabled === true;
        if (!protectedBranch) {
          forcePushPolicy = 'unknown';
          allowForcePushes = null;
          issues.push({
            code: 'BRANCH_PROTECTION_NOT_ENABLED',
            detail: `分支 ${branch} 未启用分支保护 (protected=${String(br.protected)}, enabled=${String(br.protection?.enabled)})`,
          });
        } else {
          const rsc = br.protection?.required_status_checks;
          const rawLevel = typeof rsc?.enforcement_level === 'string' ? rsc.enforcement_level.trim() : '';
          enforcementLevel =
            rawLevel === 'everyone' || rawLevel === 'non_admins' || rawLevel === 'off' ? rawLevel : 'unknown';
          enforceAdmins = enforcementLevel === 'everyone';
          hasRequiredChecks = enforcementLevel === 'off' ? false : extractValidChecks(rsc).length > 0;
          forcePushPolicy = 'unverifiable_low_privilege';
          allowForcePushes = null;
          advisories.push({
            code: 'FORCE_PUSH_POLICY_UNVERIFIABLE_LOW_PRIVILEGE',
            detail: '低权限令牌无法直读 allow_force_pushes 字段，请人工确认仓库未勾选 Allow force pushes',
          });
          if (!hasRequiredChecks) {
            issues.push({ code: 'REQUIRED_STATUS_CHECKS_MISSING', detail: `分支 ${branch} 未配置必过 CI 状态检查` });
          }
          if (!enforceAdmins) {
            issues.push({
              code: 'ENFORCE_ADMINS_DISABLED',
              detail: `分支 ${branch} 保护规则未对管理员生效 (enforcement_level=${enforcementLevel})`,
            });
          }
        }
      }
    } else {
      const httpStatus = extractHttpStatus(protectionResp);
      checked = false;
      source = 'unverified';
      tokenAdmin = null;
      tokenPrivilegeProof = 'unverified';
      reason = cls403.kind
        ? `PROTECTION_HTTP_403_${cls403.kind.toUpperCase()}`
        : httpStatus
          ? `PROTECTION_HTTP_${httpStatus}`
          : 'BRANCH_PROTECTION_UNVERIFIABLE';
      issues.push({
        code: 'BRANCH_PROTECTION_UNVERIFIABLE',
        detail: `无法安全核验分支 ${branch} 保护状态 (${reason}: ${protectionResp?.error || 'GH_API_FAILED'})`,
      });
    }
  }

  const ok = checked && issues.length === 0;
  if (!reason) reason = ok ? 'OK' : issues[0]?.code || 'UNVERIFIED';
  const warning =
    !ok && checked
      ? buildProtectionWarning(branch, {
          tokenAdmin,
          protectedBranch,
          hasRequiredChecks,
          enforceAdmins,
          allowForcePushes,
        })
      : '';

  return {
    checked,
    ok,
    branch,
    source,
    tokenAdmin,
    tokenPrivilegeProof,
    protectedBranch,
    hasRequiredChecks,
    enforceAdmins,
    enforcementLevel,
    forcePushPolicy,
    allowForcePushes,
    remoteUrl: remoteUrl || null,
    issues,
    advisories,
    reason,
    warning,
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
    const next = {};
    const now = Date.now();
    if (isPlainObject(doc)) {
      for (const [k, v] of Object.entries(doc)) {
        if (isCacheEntryFresh(v, now) && verifyReceiptSignature(v, '')) {
          next[k] = v;
        }
      }
    }
    const existing = next[cacheKey];
    const sameIdentity =
      isPlainObject(existing) &&
      existing.envSourceFp === envSourceFp &&
      (!existing.tokenFp || !tokenFp || existing.tokenFp === tokenFp);
    if (
      result?.checked === false &&
      sameIdentity &&
      isCacheEntryFresh(existing, now) &&
      existing.result?.checked === true
    ) {
      return existing;
    }
    const ttlMs = result?.checked === false ? NEGATIVE_CACHE_TTL_MS : TOKEN_CACHE_TTL_MS;
    next[cacheKey] = {
      at: now,
      ttlMs,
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
    const mock = JSON.parse(rawMock);
    const isAdmin = mock.admin === true;
    const protectedBranch = mock.protectedBranch !== false;
    const enforceAdmins = mock.enforceAdmins !== false;
    const hasRequiredChecks = mock.hasRequiredChecks !== false;
    if (isAdmin || !protectedBranch || !enforceAdmins || !hasRequiredChecks) {
      const issues = [];
      if (isAdmin) issues.push('当前令牌具备仓库管理员权限(admin=true)');
      if (!protectedBranch) issues.push('默认分支尚未开启分支保护(protectedBranch=false)');
      else {
        if (!hasRequiredChecks) issues.push('默认分支保护尚未配置必过状态检查(required_status_checks)');
        if (!enforceAdmins) issues.push('默认分支保护未勾选“管理员同样受约束”(enforce_admins=false)');
      }
      return {
        checked: true,
        ok: false,
        admin: isAdmin,
        enforceAdmins,
        protectedBranch,
        hasRequiredChecks,
        remoteUrl: mock.remoteUrl || null,
        warning: `🔴 [安全告警 · 令牌/分支保护风险] ${issues.join('，')}，AI 可能绕过服务端 CI 分支保护！请为 AI 配置最小权限令牌（禁止 admin 权限）并在分支保护中勾选 Enforce for administrators 与必过状态检查。`,
      };
    }
    return {
      checked: true,
      ok: true,
      admin: false,
      enforceAdmins: true,
      protectedBranch: true,
      hasRequiredChecks: true,
      remoteUrl: mock.remoteUrl || null,
      warning: '',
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
    s.match(/^git@([^:]+):([^/]+)\/([^/]+?)(?:\.git)?$/i) ||
    s.match(/^ssh:\/\/git@([^/]+)\/([^/]+)\/([^/]+?)(?:\.git)?$/i);
  if (!m) return { host: 'other', owner: null, repo: null };
  const rawHost = m[1].toLowerCase();
  const host = rawHost.includes('github')
    ? 'github'
    : rawHost.includes('gitee')
      ? 'gitee'
      : rawHost.includes('gitlab')
        ? 'gitlab'
        : 'other';
  return { host, owner: m[2], repo: m[3] };
}

function runGhApiProbe(endpoint, timeout = 2500) {
  return parseGhApiProbe(
    spawnSync('gh', ['api', endpoint], {
      encoding: 'utf8',
      timeout,
      windowsHide: true,
    }),
  );
}

export function detectRemoteTrustProfile(workspaceDir) {
  const root = resolve(workspaceDir || process.cwd());

  let remoteUrl = '';
  if (existsSync(join(root, '.git'))) {
    try {
      const r = spawnSync('git', ['-C', root, 'remote', 'get-url', 'origin'], {
        encoding: 'utf8',
        timeout: 2000,
        windowsHide: true,
      });
      if (r.status === 0 && (r.stdout || '').trim()) {
        remoteUrl = r.stdout.trim();
      } else {
        const list = spawnSync('git', ['-C', root, 'remote', '-v'], {
          encoding: 'utf8',
          timeout: 2000,
          windowsHide: true,
        });
        const firstLine = (list.stdout || '').split(/\r?\n/).find((l) => l.trim());
        const m = firstLine?.match(/^\S+\s+(\S+)/);
        if (m) remoteUrl = m[1];
      }
    } catch {}
  }

  const parsed = parseGitRemoteUrl(remoteUrl);
  const hasRemote = Boolean(remoteUrl);
  const mode = hasRemote ? 'remote_ci' : 'local_guard';

  return {
    hasRemote,
    mode,
    remoteUrl: remoteUrl || null,
    remoteHost: parsed.host,
    owner: parsed.owner,
    repo: parsed.repo,
  };
}

export function readCachedRemoteTokenTrust(workspaceDir, remoteInfo = null) {
  if (process.env.STUDIO_TEST_GH_TOKEN_INFO) {
    return evaluateMockTokenInfo(process.env.STUDIO_TEST_GH_TOKEN_INFO);
  }
  const info = remoteInfo || detectRemoteTrustProfile(workspaceDir);
  if (!info.hasRemote || info.remoteHost !== 'github' || !info.owner || !info.repo) {
    return null;
  }
  const cacheKey = `${info.owner}/${info.repo}`.toLowerCase();
  const envSourceFp = computeGhEnvSourceFingerprint();
  const disk = readDiskRemoteTrustCacheEntry(cacheKey, { envSourceFp });
  if (disk) {
    TOKEN_CHECK_CACHE.set(cacheKey, disk);
    return disk.result;
  }
  TOKEN_CHECK_CACHE.delete(cacheKey);
  return null;
}

export function evaluateVerifiedRemoteCiEnforcement(workspaceDir, remoteInfo = null) {
  if (process.env.STUDIO_LOCAL_PUSH_LOCK === '1') {
    return { enforced: false, reason: 'LOCAL_PUSH_LOCK_FORCED' };
  }
  const info = remoteInfo || detectRemoteTrustProfile(workspaceDir);
  if (!info.hasRemote || !info.remoteUrl) {
    return { enforced: false, reason: 'NO_REMOTE' };
  }
  const cached = readCachedRemoteTokenTrust(workspaceDir, info);
  if (!isPlainObject(cached)) {
    return { enforced: false, reason: 'REMOTE_TRUST_CACHE_EMPTY_OR_UNSIGNED' };
  }
  if (
    cached.checked !== true ||
    cached.ok !== true ||
    cached.protectedBranch !== true ||
    cached.hasRequiredChecks !== true ||
    cached.enforceAdmins !== true ||
    cached.admin !== false
  ) {
    return { enforced: false, reason: 'REMOTE_PROTECTION_NOT_VERIFIED_SAFE' };
  }
  if (
    cached.remoteUrl &&
    String(cached.remoteUrl).trim().toLowerCase() !== String(info.remoteUrl).trim().toLowerCase()
  ) {
    return { enforced: false, reason: 'REMOTE_URL_MISMATCH' };
  }
  return { enforced: true, reason: 'VERIFIED_REMOTE_CI_PROTECTION' };
}

export function inspectRemoteTokenPermissions(workspaceDir, remoteInfoOrOpts = null, maybeOpts = null) {
  let remoteInfo = null;
  let opts = {};
  if (isPlainObject(remoteInfoOrOpts)) {
    if ('hasRemote' in remoteInfoOrOpts || 'remoteHost' in remoteInfoOrOpts) {
      remoteInfo = remoteInfoOrOpts;
      opts = isPlainObject(maybeOpts) ? maybeOpts : {};
    } else {
      opts = remoteInfoOrOpts;
    }
  } else if (isPlainObject(maybeOpts)) {
    opts = maybeOpts;
  }
  const forceRefresh = opts.forceRefresh === true;

  const info = remoteInfo || detectRemoteTrustProfile(workspaceDir);
  if (!info.hasRemote) {
    return { checked: false, ok: true, warning: '', reason: 'NO_REMOTE' };
  }
  if (process.env.STUDIO_TOKEN_CHECK_DISABLE === '1') {
    return { checked: false, ok: true, warning: '', reason: 'DISABLED' };
  }

  if (process.env.STUDIO_TEST_GH_TOKEN_INFO) {
    return evaluateMockTokenInfo(process.env.STUDIO_TEST_GH_TOKEN_INFO);
  }

  if (info.remoteHost !== 'github' || !info.owner || !info.repo) {
    return { checked: false, ok: true, warning: '', reason: 'UNSUPPORTED_OR_NON_GITHUB_REMOTE' };
  }

  const cacheKey = `${info.owner}/${info.repo}`.toLowerCase();
  const envSourceFp = computeGhEnvSourceFingerprint();
  if (!forceRefresh) {
    const cached = TOKEN_CHECK_CACHE.get(cacheKey);
    if (isCacheEntryFresh(cached) && isCacheEntryMatchingFingerprints(cached, { envSourceFp })) {
      return cached.result;
    }
    const diskCached = readDiskRemoteTrustCacheEntry(cacheKey, { envSourceFp });
    if (diskCached) {
      TOKEN_CHECK_CACHE.set(cacheKey, diskCached);
      return diskCached.result;
    }
  }

  const tokenFp = computeGhTokenFingerprint();
  let result;
  try {
    const repoResp = runGhApiProbe(`repos/${info.owner}/${info.repo}`);
    let branch = 'main';
    let protectionResp = null;
    let branchResp = null;
    if (repoResp.ok && isPlainObject(repoResp.data)) {
      if (typeof repoResp.data.default_branch === 'string' && repoResp.data.default_branch.trim()) {
        branch = repoResp.data.default_branch.trim();
      }
      protectionResp = runGhApiProbe(
        `repos/${info.owner}/${info.repo}/branches/${encodeURIComponent(branch)}/protection`,
      );
      if (shouldProbeBranchFallback(repoResp, protectionResp)) {
        branchResp = runGhApiProbe(`repos/${info.owner}/${info.repo}/branches/${encodeURIComponent(branch)}`);
      }
    }
    const verdict = evaluateGitHubProtectionProbe({
      branch,
      repoResp,
      protectionResp,
      branchResp,
      remoteUrl: info.remoteUrl,
    });
    result = {
      checked: verdict.checked,
      ok: verdict.ok,
      admin: verdict.tokenAdmin === true,
      tokenAdmin: verdict.tokenAdmin,
      tokenPrivilegeProof: verdict.tokenPrivilegeProof,
      protectedBranch: verdict.protectedBranch,
      enforceAdmins: verdict.enforceAdmins,
      enforcementLevel: verdict.enforcementLevel,
      hasRequiredChecks: verdict.hasRequiredChecks,
      forcePushPolicy: verdict.forcePushPolicy,
      allowForcePushes: verdict.allowForcePushes,
      source: verdict.source,
      remoteUrl: info.remoteUrl,
      advisories: verdict.advisories,
      issues: verdict.issues,
      reason: verdict.reason,
      warning: verdict.warning,
    };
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
  const cleanCmd = String(rawCmd || '')
    .replace(/[\r\n]+/g, ' ')
    .trim();
  const safeName = JSON.stringify(`${labelPrefix} (${cleanCmd})`);
  const needsBlock = /[:#"'`{}[\]|>&*!?@%]/.test(cleanCmd);
  if (needsBlock) {
    return [`      - name: ${safeName}`, '        run: |', `          ${cleanCmd}`];
  }
  return [`      - name: ${safeName}`, `        run: ${cleanCmd}`];
}

export function generateCiWorkflowYaml(profile = null, workspaceDir = '') {
  const root = workspaceDir ? resolve(workspaceDir) : '';
  const hasPkg = Boolean(root && existsSync(join(root, 'package.json')));
  const hasCargo = Boolean(root && existsSync(join(root, 'Cargo.toml')));
  const hasPy = Boolean(
    root && (existsSync(join(root, 'pyproject.toml')) || existsSync(join(root, 'requirements.txt'))),
  );
  const testCmds =
    Array.isArray(profile?.commands?.test) && profile.commands.test.length > 0
      ? profile.commands.test
      : hasPkg
        ? ['npm test']
        : hasCargo
          ? ['cargo test']
          : hasPy
            ? ['pytest']
            : [];
  const acceptCmds =
    Array.isArray(profile?.commands?.fullAccept) && profile.commands.fullAccept.length > 0
      ? profile.commands.fullAccept
      : [];

  const setupSteps = [];
  if (hasPkg) {
    setupSteps.push(
      '      - name: Setup Node.js',
      '        uses: actions/setup-node@v4',
      '        with:',
      '          node-version: "20"',
    );
  }
  if (hasCargo) {
    setupSteps.push('      - name: Setup Rust', '        uses: dtolnay/rust-toolchain@stable');
  }
  if (hasPy) {
    setupSteps.push(
      '      - name: Setup Python',
      '        uses: actions/setup-python@v5',
      '        with:',
      '          python-version: "3.11"',
    );
  }

  const runSteps = [];
  for (const cmd of testCmds) {
    if (typeof cmd === 'string' && cmd.trim()) runSteps.push(...formatYamlStepCommand('Run test', cmd));
  }
  for (const cmd of acceptCmds) {
    if (typeof cmd === 'string' && cmd.trim())
      runSteps.push(...formatYamlStepCommand('Run full acceptance robot', cmd));
  }
  if (runSteps.length === 0) {
    runSteps.push(
      '      - name: Verify project',
      '        run: |',
      '          echo "ERROR: No test/fullAccept commands configured in .agents/studio-project.json" >&2',
      '          exit 1',
    );
  }

  return [
    'name: Studio Server-Side Verification Gate',
    '',
    'on:',
    '  push:',
    '    branches: [ main, master ]',
    '  pull_request:',
    '    branches: [ main, master ]',
    '',
    'jobs:',
    '  verify:',
    '    runs-on: windows-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    ...setupSteps,
    ...runSteps,
    '',
  ].join('\n');
}
