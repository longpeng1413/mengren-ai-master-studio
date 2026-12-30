import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  deriveRequiredChecksFromWorkflows,
  evaluateCommitCiProof,
  evaluateGitHubProtectionProbe,
  evaluateTagRulesetProtection,
  parseGhApiProbe,
  resolveEffectiveRemoteTrustPolicy,
  shouldProbeBranchFallback,
} from '../01-核心毕业插件/mengren-master-studio/skills/pstack-mode/core/remote-trust.mjs';
import { isMainEntry, parseCliArgs } from './lib/kit-utils.mjs';

export { deriveRequiredChecksFromWorkflows };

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

export function fetchAllCommitCheckRuns(slug, sha, cwd, apiRunner = runGhApiJson) {
  const encodedSha = encodeURIComponent(sha);
  const first = apiRunner(`repos/${slug}/commits/${encodedSha}/check-runs?per_page=100&page=1`, cwd);
  if (!first?.ok || !first.data || !Array.isArray(first.data.check_runs)) return first;
  const totalCount = Number(first.data.total_count);
  const runs = [...first.data.check_runs];
  if (!Number.isFinite(totalCount) || runs.length >= totalCount || runs.length === 0) return first;
  for (let page = 2; page <= 10 && runs.length < totalCount; page++) {
    const next = apiRunner(`repos/${slug}/commits/${encodedSha}/check-runs?per_page=100&page=${page}`, cwd);
    if (!next?.ok || !next.data || !Array.isArray(next.data.check_runs) || next.data.check_runs.length === 0) {
      break;
    }
    runs.push(...next.data.check_runs);
  }
  return {
    ...first,
    data: { ...first.data, check_runs: runs, total_count: totalCount },
  };
}

export function evaluateReleasePreflight(options = {}) {
  const {
    repoInfo = null,
    protectionResp = null,
    repoPermResp = null,
    branchResp = null,
    tagRulesetResp = null,
    tagRulesetDetailById = null,
    commitCheckRunsResp = null,
    branch = 'main',
    expectedBranch = '',
    targetTagRef = 'refs/tags/v*',
    requiredChecks = [],
    allowedAppIds = [],
    targetCommitSha = null,
    allowUnprotected = false,
  } = options;
  const hasWorkingTreeProp = Object.prototype.hasOwnProperty.call(options, 'workingTreeClean');
  const workingTreeClean = hasWorkingTreeProp ? options.workingTreeClean : true;
  const configIssues = [];
  if (!repoInfo || !repoInfo.owner || !repoInfo.repo) {
    configIssues.push({ code: 'REMOTE_REPO_UNRESOLVED', detail: '无法解析 GitHub 远端仓库 owner/repo' });
  }

  const verdict = evaluateGitHubProtectionProbe({
    branch,
    expectedBranch,
    requiredChecks,
    allowedAppIds,
    repoResp: repoPermResp,
    protectionResp,
    branchResp,
  });
  configIssues.push(...verdict.issues);
  const advisories = [...(verdict.advisories || [])];

  const tagEval = evaluateTagRulesetProtection(tagRulesetResp, { targetTagRef, detailById: tagRulesetDetailById });
  configIssues.push(...tagEval.issues);
  advisories.push(...tagEval.advisories);

  const commitCiCheck = evaluateCommitCiProof({
    targetCommitSha,
    requiredChecks,
    allowedAppIds,
    checkRunsResp: commitCheckRunsResp,
  });

  const forbidForcePushes =
    verdict.forcePushPolicy === 'forbidden'
      ? true
      : verdict.forcePushPolicy === 'unverifiable_low_privilege'
        ? null
        : false;

  const configOk = configIssues.length === 0 && verdict.ok && tagEval.ok;
  const commitCiRequired = Boolean(commitCiCheck.targetCommitSha);
  const commitCiOk = !commitCiRequired || commitCiCheck.ok === true;
  const issues = [...configIssues, ...(commitCiRequired ? commitCiCheck.issues : [])];
  const passed = configOk && commitCiOk;
  const unverifiedReasons = [
    ...(verdict.forcePushPolicy === 'unverifiable_low_privilege'
      ? ['FORCE_PUSH_POLICY_UNVERIFIABLE_LOW_PRIVILEGE']
      : []),
    ...(tagEval.status === 'unverifiable_low_privilege' ? ['TAG_RULESET_UNVERIFIABLE_LOW_PRIVILEGE'] : []),
    ...(tagEval.status === 'not_checked' ? ['TAG_RULESET_NOT_CHECKED'] : []),
    ...(commitCiCheck.status === 'unverifiable_low_privilege' ? ['TARGET_COMMIT_CI_UNVERIFIABLE_LOW_PRIVILEGE'] : []),
  ];
  const workingTreeBlockers =
    workingTreeClean === true
      ? []
      : workingTreeClean === false
        ? ['LOCAL_UNCOMMITTED_CHANGES']
        : ['WORKING_TREE_STATUS_UNKNOWN'];
  const releaseBlockers = [
    ...issues.map((i) => i.code),
    ...(!commitCiCheck.targetCommitSha ? ['TARGET_COMMIT_SHA_MISSING'] : []),
    ...workingTreeBlockers,
    ...(tagEval.status !== 'verified_active'
      ? [`TAG_PROTECTION_${String(tagEval.status || 'UNKNOWN').toUpperCase()}`]
      : []),
  ];
  const releasable =
    configOk &&
    commitCiCheck.ok === true &&
    Boolean(commitCiCheck.targetCommitSha) &&
    workingTreeClean === true &&
    tagEval.status === 'verified_active';
  const releaseEligibility = {
    releasable,
    status: releasable ? (unverifiedReasons.length ? 'releasable_with_advisories' : 'releasable') : 'blocked',
    blockingReasons: [...new Set(releaseBlockers)],
    unverifiedReasons,
  };
  const protectionConfigCheck = {
    ok: configOk,
    verificationState: configOk ? verdict.verificationState : 'failed',
    source: verdict.source,
    branchProtected: verdict.protectedBranch,
    hasRequiredStatusChecks: verdict.hasRequiredChecks,
    enforceAdmins: verdict.enforceAdmins,
    forcePushPolicy: verdict.forcePushPolicy,
    tagProtection: tagEval.tagProtection,
    tagProtectionStatus: tagEval.status,
    matchedTagRulesets: tagEval.matchedRulesets,
    issues: configIssues,
    advisories,
  };

  return {
    ok: passed || Boolean(allowUnprotected),
    passed,
    overridden: !passed && Boolean(allowUnprotected),
    verificationState: passed ? verdict.verificationState : 'failed',
    branch,
    targetCommitSha: commitCiCheck.targetCommitSha,
    repo: repoInfo && repoInfo.owner && repoInfo.repo ? `${repoInfo.owner}/${repoInfo.repo}` : null,
    source: verdict.source,
    tokenPrivilegeProof: verdict.tokenPrivilegeProof,
    observedChecks: verdict.observedChecks || [],
    tagProtection: tagEval.tagProtection,
    checks: {
      branchProtected: verdict.protectedBranch,
      hasRequiredStatusChecks: verdict.hasRequiredChecks,
      enforceAdmins: verdict.enforceAdmins,
      forbidForcePushes,
      forcePushPolicy: verdict.forcePushPolicy,
      tokenLeastPrivilege: verdict.tokenAdmin === false,
      targetCommitCiPassed: commitCiRequired ? commitCiCheck.ok === true : null,
    },
    protectionConfigCheck,
    commitCiCheck,
    releaseEligibility,
    issues,
    advisories,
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
  const gitHead = spawnSync('git', ['-C', root, 'rev-parse', 'HEAD'], {
    encoding: 'utf8',
    windowsHide: true,
    timeout: 5000,
  });
  const targetCommitSha = gitHead.status === 0 ? (gitHead.stdout || '').trim() || null : null;
  const gitDirty = spawnSync('git', ['-C', root, 'status', '--porcelain', '--untracked-files=normal'], {
    encoding: 'utf8',
    windowsHide: true,
    timeout: 5000,
  });
  const workingTreeClean = gitDirty.status === 0 ? !(gitDirty.stdout || '').trim() : null;
  let targetTagRef = 'refs/tags/v*';
  if (existsSync(join(root, 'package.json'))) {
    try {
      const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
      if (!remoteUrl) remoteUrl = typeof pkg.repository === 'string' ? pkg.repository : pkg.repository?.url || '';
      if (typeof pkg.version === 'string' && /^\d+\.\d+\.\d+/.test(pkg.version.trim())) {
        targetTagRef = `refs/tags/v${pkg.version.trim()}`;
      }
    } catch {}
  }
  const policy = resolveEffectiveRemoteTrustPolicy(root);
  const expectedBranch = policy.expectedBranch || '';
  const requiredChecks = policy.requiredChecks || [];
  const allowedAppIds = policy.allowedAppIds || [];
  const repoInfo = parseGitHubRepoFromRemote(remoteUrl);
  if (!repoInfo) {
    return evaluateReleasePreflight({
      repoInfo: null,
      branch,
      expectedBranch,
      targetTagRef,
      requiredChecks,
      allowedAppIds,
      targetCommitSha,
      workingTreeClean,
      allowUnprotected,
    });
  }
  const slug = `${repoInfo.owner}/${repoInfo.repo}`;
  const repoPermResp = runGhApiJson(`repos/${slug}`, root);
  const protectionResp = runGhApiJson(`repos/${slug}/branches/${encodeURIComponent(branch)}/protection`, root);
  const branchResp = shouldProbeBranchFallback(repoPermResp, protectionResp)
    ? runGhApiJson(`repos/${slug}/branches/${encodeURIComponent(branch)}`, root)
    : null;
  const tagRulesetResp = runGhApiJson(`repos/${slug}/rulesets`, root);
  const tagRulesetDetailById = {};
  if (tagRulesetResp?.ok && Array.isArray(tagRulesetResp.data)) {
    for (const r of tagRulesetResp.data) {
      if (r?.target === 'tag' && r?.enforcement === 'active' && r?.id && (!r.conditions || !Array.isArray(r.rules))) {
        const det = runGhApiJson(`repos/${slug}/rulesets/${r.id}`, root);
        if (det?.ok && det.data) tagRulesetDetailById[r.id] = det.data;
      }
    }
  }
  const commitCheckRunsResp = targetCommitSha ? fetchAllCommitCheckRuns(slug, targetCommitSha, root) : null;
  return {
    ...evaluateReleasePreflight({
      repoInfo,
      protectionResp,
      repoPermResp,
      branchResp,
      tagRulesetResp,
      tagRulesetDetailById,
      commitCheckRunsResp,
      branch,
      expectedBranch,
      targetTagRef,
      requiredChecks,
      allowedAppIds,
      targetCommitSha,
      workingTreeClean,
      allowUnprotected,
    }),
    effectivePolicy: {
      expectedBranch: expectedBranch || branch,
      targetTagRef,
      workingTreeClean,
      requiredChecks,
      allowedAppIds,
      derivedFromWorkflows: Boolean(policy.derivedFromWorkflows),
    },
  };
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
  if ((!res.ok || !res.releaseEligibility?.releasable) && !flags['allow-unprotected']) process.exit(1);
}
