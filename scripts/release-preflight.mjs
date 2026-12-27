import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { isMainEntry, parseCliArgs } from './lib/kit-utils.mjs';

function parseGitHubRepoFromRemote(remoteUrl) {
  const s = String(remoteUrl || '').trim();
  const m =
    /^https?:\/\/github\.com\/([^/\s]+)\/([^/\s]+?)(?:\.git)?\/?$/i.exec(s) ||
    /^git@github\.com:([^/\s]+)\/([^/\s]+?)(?:\.git)?$/i.exec(s);
  if (!m) return null;
  return { owner: m[1], repo: m[2] };
}

function runGhApiJson(endpoint, cwd) {
  const res = spawnSync('gh', ['api', endpoint], {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
    timeout: 15000,
  });
  if (res.error) return { ok: false, status: -1, error: res.error.message, data: null };
  if (res.status !== 0) {
    return {
      ok: false,
      status: res.status ?? 1,
      error: (res.stderr || res.stdout || '').trim().slice(0, 300),
      data: null,
    };
  }
  try {
    return { ok: true, status: 0, error: null, data: JSON.parse(res.stdout) };
  } catch (err) {
    return { ok: false, status: 1, error: `JSON_PARSE_FAILED:${err.message}`, data: null };
  }
}

export function evaluateReleasePreflight({
  repoInfo = null,
  protectionResp = null,
  repoPermResp = null,
  branch = 'main',
  allowUnprotected = false,
} = {}) {
  const issues = [];
  if (!repoInfo || !repoInfo.owner || !repoInfo.repo) {
    issues.push({ code: 'REMOTE_REPO_UNRESOLVED', detail: '无法解析 GitHub 远端仓库 owner/repo' });
  }

  let branchProtected = false;
  let hasRequiredStatusChecks = false;
  let enforceAdmins = false;
  let allowForcePushes = true;
  if (!protectionResp?.ok || !protectionResp.data) {
    issues.push({
      code: 'BRANCH_PROTECTION_NOT_ENABLED',
      detail: `分支 ${branch} 未启用分支保护或无法读取保护规则 (${protectionResp?.error || 'HTTP_404'})`,
    });
  } else {
    branchProtected = true;
    const p = protectionResp.data;
    const checks = [
      ...(Array.isArray(p?.required_status_checks?.contexts) ? p.required_status_checks.contexts : []),
      ...(Array.isArray(p?.required_status_checks?.checks) ? p.required_status_checks.checks : []),
    ];
    hasRequiredStatusChecks = Boolean(p?.required_status_checks && checks.length > 0);
    enforceAdmins = Boolean(p?.enforce_admins?.enabled === true);
    allowForcePushes = Boolean(p?.allow_force_pushes?.enabled === true);
    if (!hasRequiredStatusChecks) {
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
  }

  let tokenIsAdmin = null;
  if (!repoPermResp?.ok || !repoPermResp.data) {
    issues.push({
      code: 'TOKEN_PERMISSION_UNVERIFIED',
      detail: `无法查询当前 GitHub 令牌仓库权限 (${repoPermResp?.error || 'GH_API_FAILED'})`,
    });
  } else {
    tokenIsAdmin = Boolean(repoPermResp.data?.permissions?.admin === true);
    if (tokenIsAdmin) {
      issues.push({
        code: 'TOKEN_HAS_ADMIN_PERMISSION',
        detail: '当前环境使用的 GitHub 令牌具有 admin 权限，不符合最小权限原则（请更换低权限令牌）',
      });
    }
  }

  const passed = issues.length === 0;
  return {
    ok: passed || Boolean(allowUnprotected),
    passed,
    overridden: !passed && Boolean(allowUnprotected),
    branch,
    repo: repoInfo ? `${repoInfo.owner}/${repoInfo.repo}` : null,
    checks: {
      branchProtected,
      hasRequiredStatusChecks,
      enforceAdmins,
      forbidForcePushes: branchProtected && !allowForcePushes,
      tokenLeastPrivilege: tokenIsAdmin === false,
    },
    issues,
  };
}

export function runReleasePreflight({ projectDir = process.cwd(), branch = 'main', allowUnprotected = false } = {}) {
  const root = resolve(projectDir);
  let remoteUrl = '';
  const gitRemote = spawnSync('git', ['-C', root, 'remote', 'get-url', 'origin'], {
    encoding: 'utf8',
    windowsHide: true,
    timeout: 5000,
  });
  if (gitRemote.status === 0) remoteUrl = (gitRemote.stdout || '').trim();
  if (!remoteUrl && existsSync(join(root, 'package.json'))) {
    try {
      const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
      remoteUrl = typeof pkg.repository === 'string' ? pkg.repository : pkg.repository?.url || '';
    } catch {}
  }
  const repoInfo = parseGitHubRepoFromRemote(remoteUrl);
  if (!repoInfo) {
    return evaluateReleasePreflight({ repoInfo: null, branch, allowUnprotected });
  }
  const slug = `${repoInfo.owner}/${repoInfo.repo}`;
  const protectionResp = runGhApiJson(`repos/${slug}/branches/${encodeURIComponent(branch)}/protection`, root);
  const repoPermResp = runGhApiJson(`repos/${slug}`, root);
  return evaluateReleasePreflight({ repoInfo, protectionResp, repoPermResp, branch, allowUnprotected });
}

if (isMainEntry(import.meta.url)) {
  const { flags } = parseCliArgs(process.argv.slice(2), {
    allowedFlags: ['project', 'branch', 'allow-unprotected', 'json'],
    valueFlags: ['project', 'branch'],
  });
  const res = runReleasePreflight({
    projectDir: flags.project || process.cwd(),
    branch: flags.branch || 'main',
    allowUnprotected: Boolean(flags['allow-unprotected']),
  });
  console.log(JSON.stringify(res, null, 2));
  if (!res.ok) process.exit(1);
}
