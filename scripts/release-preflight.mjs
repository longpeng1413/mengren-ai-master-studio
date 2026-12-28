import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  evaluateGitHubProtectionProbe,
  parseGhApiProbe,
  shouldProbeBranchFallback,
} from '../01-核心毕业插件/mengren-master-studio/skills/pstack-mode/core/remote-trust.mjs';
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
  return parseGhApiProbe(res);
}

export function evaluateReleasePreflight({
  repoInfo = null,
  protectionResp = null,
  repoPermResp = null,
  branchResp = null,
  branch = 'main',
  allowUnprotected = false,
} = {}) {
  const issues = [];
  if (!repoInfo || !repoInfo.owner || !repoInfo.repo) {
    issues.push({ code: 'REMOTE_REPO_UNRESOLVED', detail: '无法解析 GitHub 远端仓库 owner/repo' });
  }

  const verdict = evaluateGitHubProtectionProbe({
    branch,
    repoResp: repoPermResp,
    protectionResp,
    branchResp,
  });
  issues.push(...verdict.issues);

  const forbidForcePushes =
    verdict.forcePushPolicy === 'forbidden'
      ? true
      : verdict.forcePushPolicy === 'unverifiable_low_privilege'
        ? null
        : false;

  const passed = issues.length === 0 && verdict.ok;
  return {
    ok: passed || Boolean(allowUnprotected),
    passed,
    overridden: !passed && Boolean(allowUnprotected),
    branch,
    repo: repoInfo && repoInfo.owner && repoInfo.repo ? `${repoInfo.owner}/${repoInfo.repo}` : null,
    source: verdict.source,
    tokenPrivilegeProof: verdict.tokenPrivilegeProof,
    checks: {
      branchProtected: verdict.protectedBranch,
      hasRequiredStatusChecks: verdict.hasRequiredChecks,
      enforceAdmins: verdict.enforceAdmins,
      forbidForcePushes,
      forcePushPolicy: verdict.forcePushPolicy,
      tokenLeastPrivilege: verdict.tokenAdmin === false,
    },
    issues,
    advisories: verdict.advisories,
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
  const repoPermResp = runGhApiJson(`repos/${slug}`, root);
  const protectionResp = runGhApiJson(`repos/${slug}/branches/${encodeURIComponent(branch)}/protection`, root);
  const branchResp = shouldProbeBranchFallback(repoPermResp, protectionResp)
    ? runGhApiJson(`repos/${slug}/branches/${encodeURIComponent(branch)}`, root)
    : null;
  return evaluateReleasePreflight({ repoInfo, protectionResp, repoPermResp, branchResp, branch, allowUnprotected });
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
