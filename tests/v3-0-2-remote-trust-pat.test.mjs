import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = resolve(__dirname, '..');
const MODE_ROOT = join(KIT_ROOT, '01-核心毕业插件', 'mengren-master-studio', 'skills', 'pstack-mode');

const remoteMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'remote-trust.mjs')).href);
const receiptMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'receipt.mjs')).href);
const preflightMod = await import(pathToFileURL(join(KIT_ROOT, 'scripts', 'release-preflight.mjs')).href);

function withTempEnv(overrides, fn) {
  const prev = {};
  for (const [k, v] of Object.entries(overrides)) {
    prev[k] = process.env[k];
    if (v === undefined || v === null) delete process.env[k];
    else process.env[k] = String(v);
  }
  try {
    return fn();
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

function initGitRepo(dir, remoteUrl) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'README.md'), '# demo\n', 'utf8');
  const run = (args) => spawnSync('git', args, { cwd: dir, encoding: 'utf8', windowsHide: true });
  run(['init', '-b', 'main']);
  run(['config', 'user.email', 'test@example.com']);
  run(['config', 'user.name', 'Test User']);
  run(['add', '-A']);
  run(['commit', '-m', 'init']);
  if (remoteUrl) run(['remote', 'add', 'origin', remoteUrl]);
}

const VALID_BRANCH_FALLBACK = {
  ok: true,
  httpStatus: 200,
  data: {
    protected: true,
    protection: {
      enabled: true,
      required_status_checks: {
        checks: [
          { app_id: 15368, context: 'verify (20)' },
          { app_id: 15368, context: 'verify (24)' },
        ],
        contexts: ['verify (20)', 'verify (24)'],
        enforcement_level: 'everyone',
      },
    },
  },
};

const PAT_403_RESP = {
  ok: false,
  status: 1,
  httpStatus: 403,
  error: 'gh: Resource not accessible by personal access token (HTTP 403)',
  data: null,
};

test('V302-1: 核心纯函数导出与 parseGhApiProbe 正确解析 HTTP 状态码（区分进程退出码 1 与真实 HTTP 403/404）', () => {
  assert.equal(typeof remoteMod.parseGhApiProbe, 'function', 'core/remote-trust.mjs 必须导出 parseGhApiProbe');
  assert.equal(
    typeof remoteMod.shouldProbeBranchFallback,
    'function',
    'core/remote-trust.mjs 必须导出 shouldProbeBranchFallback',
  );
  assert.equal(
    typeof remoteMod.evaluateGitHubProtectionProbe,
    'function',
    'core/remote-trust.mjs 必须导出 evaluateGitHubProtectionProbe',
  );

  const p403 = remoteMod.parseGhApiProbe({
    status: 1,
    stdout: JSON.stringify({ message: 'Resource not accessible by personal access token', status: '403' }),
    stderr: 'gh: Resource not accessible by personal access token (HTTP 403)\n',
  });
  assert.equal(p403.ok, false);
  assert.equal(p403.httpStatus, 403);
  assert.match(p403.error, /Resource not accessible by personal access token/i);

  const p404 = remoteMod.parseGhApiProbe({
    status: 1,
    stdout: '{"message":"Branch not protected","status":"404"}',
    stderr: 'gh: Branch not protected (HTTP 404)\n',
  });
  assert.equal(p404.ok, false);
  assert.equal(p404.httpStatus, 404);

  const p200 = remoteMod.parseGhApiProbe({
    status: 0,
    stdout: '{"protected":true}',
    stderr: '',
  });
  assert.equal(p200.ok, true);
  assert.equal(p200.httpStatus, 200);
  assert.equal(p200.data?.protected, true);
});

test('V302-2: 正例 - 仓主无 Administration 权限 Fine-grained PAT + 非 admin 协作者回退均准确放行并诚实标注 forcePushPolicy', () => {
  const repoOwnerResp = { ok: true, httpStatus: 200, data: { default_branch: 'main', permissions: { admin: true } } };
  assert.equal(remoteMod.shouldProbeBranchFallback(repoOwnerResp, PAT_403_RESP), true);

  const verdict = remoteMod.evaluateGitHubProtectionProbe({
    branch: 'main',
    repoResp: repoOwnerResp,
    protectionResp: PAT_403_RESP,
    branchResp: VALID_BRANCH_FALLBACK,
    remoteUrl: 'https://github.com/acme/demo.git',
  });
  assert.equal(verdict.checked, true);
  assert.equal(verdict.ok, true);
  assert.equal(verdict.source, 'branch_fallback');
  assert.equal(verdict.tokenAdmin, false);
  assert.equal(verdict.tokenPrivilegeProof, 'pat_admin_endpoint_403');
  assert.equal(verdict.protectedBranch, true);
  assert.equal(verdict.hasRequiredChecks, true);
  assert.equal(verdict.enforceAdmins, true);
  assert.equal(verdict.enforcementLevel, 'everyone');
  assert.equal(verdict.forcePushPolicy, 'unverifiable_low_privilege');
  assert.equal(verdict.allowForcePushes, null);
  assert.equal(verdict.issues.length, 0);
  assert.ok(
    verdict.advisories.some((a) => a.code === 'FORCE_PUSH_POLICY_UNVERIFIABLE_LOW_PRIVILEGE'),
    '低权限回退必须带非阻断 advisory 说明无法直接读回 allow_force_pushes',
  );

  const pf = preflightMod.evaluateReleasePreflight({
    repoInfo: { owner: 'acme', repo: 'demo' },
    repoPermResp: repoOwnerResp,
    protectionResp: PAT_403_RESP,
    branchResp: VALID_BRANCH_FALLBACK,
  });
  assert.equal(pf.ok, true);
  assert.equal(pf.passed, true);
  assert.equal(pf.source, 'branch_fallback');
  assert.equal(pf.checks.branchProtected, true);
  assert.equal(pf.checks.hasRequiredStatusChecks, true);
  assert.equal(pf.checks.enforceAdmins, true);
  assert.equal(pf.checks.tokenLeastPrivilege, true);
  assert.equal(pf.checks.forbidForcePushes, null, '低权限回退不得虚假宣称 forbidForcePushes=true');
  assert.equal(pf.checks.forcePushPolicy, 'unverifiable_low_privilege');
  assert.equal(pf.issues.length, 0);

  const collabRepoResp = { ok: true, httpStatus: 200, data: { default_branch: 'main', permissions: { admin: false } } };
  const collab403 = {
    ok: false,
    httpStatus: 403,
    error: 'gh: Must have admin rights to Repository. (HTTP 403)',
    data: null,
  };
  assert.equal(remoteMod.shouldProbeBranchFallback(collabRepoResp, collab403), true);
  const collabVerdict = remoteMod.evaluateGitHubProtectionProbe({
    branch: 'main',
    repoResp: collabRepoResp,
    protectionResp: collab403,
    branchResp: VALID_BRANCH_FALLBACK,
  });
  assert.equal(collabVerdict.ok, true);
  assert.equal(collabVerdict.tokenAdmin, false);
  assert.equal(collabVerdict.tokenPrivilegeProof, 'repo_role_non_admin');
});

test('V302-3: 红队反例 - 403 限流 / SAML SSO / IP allowlist / 通用 Forbidden / 复合污染 403 绝不得误判低权限或放行（>=6 变体）', () => {
  const repoOwnerResp = { ok: true, httpStatus: 200, data: { default_branch: 'main', permissions: { admin: true } } };
  const hostile403s = [
    'gh: API rate limit exceeded for user ID 123 (HTTP 403)',
    'gh: You have exceeded a secondary rate limit (HTTP 403)',
    'gh: Resource protected by organization SAML enforcement (HTTP 403)',
    'gh: Your IP is not in the organization IP allow list (HTTP 403)',
    'gh: Forbidden (HTTP 403)',
    'gh: Resource not accessible by personal access token - secondary rate limit triggered (HTTP 403)',
    'gh: Must have admin rights to Repository. (HTTP 403)',
  ];

  for (const errText of hostile403s) {
    const resp = { ok: false, status: 1, httpStatus: 403, error: errText, data: null };
    assert.equal(remoteMod.shouldProbeBranchFallback(repoOwnerResp, resp), false, `敌对 403 不得触发回退: ${errText}`);
    const v = remoteMod.evaluateGitHubProtectionProbe({
      branch: 'main',
      repoResp: repoOwnerResp,
      protectionResp: resp,
      branchResp: VALID_BRANCH_FALLBACK,
    });
    assert.equal(v.ok, false, `敌对 403 必须拒绝: ${errText}`);
    assert.equal(v.checked, false, `敌对 403 必须 Fail-Closed 标记 checked=false: ${errText}`);
    assert.notEqual(v.tokenAdmin, false, `敌对 403 不得洗白 tokenAdmin=false: ${errText}`);

    const pf = preflightMod.evaluateReleasePreflight({
      repoInfo: { owner: 'acme', repo: 'demo' },
      repoPermResp: repoOwnerResp,
      protectionResp: resp,
      branchResp: VALID_BRANCH_FALLBACK,
    });
    assert.equal(pf.ok, false, `preflight 对敌对 403 必须拒绝: ${errText}`);
  }
});

test('V302-4: 红队反例 - /branches/{b} 回退下的 enforcement_level、Ruleset 空壳、未保护分支、空检查数组与回退失败全部 Fail-Closed（>=7 变体）', () => {
  const repoOwnerResp = { ok: true, httpStatus: 200, data: { default_branch: 'main', permissions: { admin: true } } };

  const vNonAdmins = remoteMod.evaluateGitHubProtectionProbe({
    branch: 'main',
    repoResp: repoOwnerResp,
    protectionResp: PAT_403_RESP,
    branchResp: {
      ok: true,
      httpStatus: 200,
      data: {
        protected: true,
        protection: {
          enabled: true,
          required_status_checks: { contexts: ['verify (20)'], enforcement_level: 'non_admins' },
        },
      },
    },
  });
  assert.equal(vNonAdmins.ok, false);
  assert.equal(vNonAdmins.enforceAdmins, false);
  assert.equal(vNonAdmins.tokenAdmin, false);
  assert.ok(vNonAdmins.issues.some((i) => i.code === 'ENFORCE_ADMINS_DISABLED'));

  const vOff = remoteMod.evaluateGitHubProtectionProbe({
    branch: 'main',
    repoResp: repoOwnerResp,
    protectionResp: PAT_403_RESP,
    branchResp: {
      ok: true,
      httpStatus: 200,
      data: {
        protected: true,
        protection: { enabled: true, required_status_checks: { contexts: ['verify (20)'], enforcement_level: 'off' } },
      },
    },
  });
  assert.equal(vOff.ok, false);
  assert.equal(vOff.hasRequiredChecks, false);
  assert.equal(vOff.enforceAdmins, false);

  for (const badLevel of [undefined, '', 'admins_only']) {
    const vBad = remoteMod.evaluateGitHubProtectionProbe({
      branch: 'main',
      repoResp: repoOwnerResp,
      protectionResp: PAT_403_RESP,
      branchResp: {
        ok: true,
        httpStatus: 200,
        data: {
          protected: true,
          protection: {
            enabled: true,
            required_status_checks: { contexts: ['verify (20)'], enforcement_level: badLevel },
          },
        },
      },
    });
    assert.equal(vBad.ok, false, `非法 enforcement_level=${String(badLevel)} 必须拒绝`);
    assert.equal(vBad.enforceAdmins, false);
  }

  const vRulesetShell = remoteMod.evaluateGitHubProtectionProbe({
    branch: 'main',
    repoResp: repoOwnerResp,
    protectionResp: PAT_403_RESP,
    branchResp: {
      ok: true,
      httpStatus: 200,
      data: {
        protected: true,
        protection: {
          enabled: false,
          required_status_checks: { contexts: ['verify (20)'], enforcement_level: 'everyone' },
        },
      },
    },
  });
  assert.equal(vRulesetShell.ok, false);
  assert.equal(vRulesetShell.protectedBranch, false);

  const vUnprotected = remoteMod.evaluateGitHubProtectionProbe({
    branch: 'main',
    repoResp: repoOwnerResp,
    protectionResp: PAT_403_RESP,
    branchResp: { ok: true, httpStatus: 200, data: { protected: false, protection: { enabled: false } } },
  });
  assert.equal(vUnprotected.ok, false);
  assert.equal(vUnprotected.tokenAdmin, false);
  assert.equal(vUnprotected.protectedBranch, false);
  assert.ok(vUnprotected.issues.some((i) => i.code === 'BRANCH_PROTECTION_NOT_ENABLED'));
  assert.equal(
    vUnprotected.issues.some((i) => i.code === 'TOKEN_HAS_ADMIN_PERMISSION'),
    false,
    '无 Administration 权限的 PAT 遇未保护分支时不得误报 TOKEN_HAS_ADMIN_PERMISSION',
  );

  const vEmptyChecks = remoteMod.evaluateGitHubProtectionProbe({
    branch: 'main',
    repoResp: repoOwnerResp,
    protectionResp: PAT_403_RESP,
    branchResp: {
      ok: true,
      httpStatus: 200,
      data: {
        protected: true,
        protection: {
          enabled: true,
          required_status_checks: {
            contexts: ['', '   '],
            checks: [{}, { context: '' }],
            enforcement_level: 'everyone',
          },
        },
      },
    },
  });
  assert.equal(vEmptyChecks.ok, false);
  assert.equal(vEmptyChecks.hasRequiredChecks, false);
  assert.ok(vEmptyChecks.issues.some((i) => i.code === 'REQUIRED_STATUS_CHECKS_MISSING'));

  for (const badFallback of [null, { ok: false, httpStatus: 500, error: 'Internal Server Error', data: null }]) {
    const vFail = remoteMod.evaluateGitHubProtectionProbe({
      branch: 'main',
      repoResp: repoOwnerResp,
      protectionResp: PAT_403_RESP,
      branchResp: badFallback,
    });
    assert.equal(vFail.ok, false);
    assert.equal(vFail.checked, false);
    assert.ok(vFail.issues.some((i) => i.code === 'BRANCH_PROTECTION_UNVERIFIABLE'));
  }

  const vAdmin200 = remoteMod.evaluateGitHubProtectionProbe({
    branch: 'main',
    repoResp: repoOwnerResp,
    protectionResp: {
      ok: true,
      httpStatus: 200,
      data: {
        required_status_checks: { contexts: ['verify (20)'] },
        enforce_admins: { enabled: true },
        allow_force_pushes: { enabled: false },
      },
    },
  });
  assert.equal(vAdmin200.ok, false);
  assert.equal(vAdmin200.tokenAdmin, true);
  assert.ok(vAdmin200.issues.some((i) => i.code === 'TOKEN_HAS_ADMIN_PERMISSION'));
});

test('V302-5: 磁盘缓存防跨令牌污染、禁跨令牌续命、forceRefresh 生效且缓存零明文令牌', () => {
  const sb = mkdtempSync(join(tmpdir(), 'v302-cache-'));
  try {
    const ws = join(sb, 'repo');
    const stateDir = join(sb, 'states');
    const keyFile = join(sb, 'cfg', '.studio-seal.key');
    mkdirSync(stateDir, { recursive: true });
    mkdirSync(dirname(keyFile), { recursive: true });
    writeFileSync(keyFile, `${'b'.repeat(64)}\n`, 'utf8');
    initGitRepo(ws, 'https://github.com/acme/pat-cache-demo.git');

    const secretTokenA = 'mock-env-cred-alpha-99999';
    const secretTokenB = 'mock-env-cred-beta-88888';

    withTempEnv(
      {
        STUDIO_GATE_STATE_DIR: stateDir,
        STUDIO_GATE_SEAL_KEY_FILE: keyFile,
        STUDIO_GATE_SEAL_KEY: undefined,
        STUDIO_TEST_GH_TOKEN_INFO: undefined,
        STUDIO_LOCAL_PUSH_LOCK: undefined,
        GH_TOKEN: secretTokenA,
        GITHUB_TOKEN: undefined,
      },
      () => {
        const cachePath = join(stateDir, 'remote-trust-cache.json');
        const envFpA = remoteMod.computeGhEnvSourceFingerprint();
        assert.match(envFpA, /^env:[0-9a-f]{16}$/, '必须生成单向哈希指纹');

        receiptMod.writeSignedRemoteTrustCacheFile(cachePath, {
          'acme/pat-cache-demo': {
            at: Date.now(),
            ttlMs: 10 * 60 * 1000,
            envSourceFp: envFpA,
            tokenFp: envFpA,
            result: {
              checked: true,
              ok: true,
              admin: false,
              protectedBranch: true,
              enforceAdmins: true,
              hasRequiredChecks: true,
              remoteUrl: 'https://github.com/acme/pat-cache-demo.git',
              warning: '',
            },
          },
        });

        const hitA = remoteMod.readCachedRemoteTokenTrust(ws);
        assert.equal(hitA?.ok, true, '相同令牌指纹应命中磁盘缓存');
        assert.equal(remoteMod.evaluateVerifiedRemoteCiEnforcement(ws).enforced, true);

        process.env.GH_TOKEN = secretTokenB;
        const envFpB = remoteMod.computeGhEnvSourceFingerprint();
        assert.notEqual(envFpB, envFpA, '不同令牌必须生成不同指纹');
        const missB = remoteMod.readCachedRemoteTokenTrust(ws);
        assert.equal(missB, null, '切换 GH_TOKEN 后必须立即使旧缓存失效');
        assert.equal(
          remoteMod.evaluateVerifiedRemoteCiEnforcement(ws).enforced,
          false,
          '切换令牌后必须立刻回退本地推送锁',
        );

        const cachedRemoteInfo = remoteMod.detectRemoteTrustProfile(ws);
        const emptyBinDir = join(sb, 'empty-bin');
        mkdirSync(emptyBinDir, { recursive: true });
        const transientB = withTempEnv({ PATH: emptyBinDir }, () =>
          remoteMod.inspectRemoteTokenPermissions(ws, cachedRemoteInfo),
        );
        assert.equal(transientB.checked, false, '换令牌后 gh 不可用时必须返回 checked=false，绝不得续命旧令牌缓存');
        assert.equal(transientB.ok, false, '换令牌后瞬时失败不得返回 ok=true');
        assert.equal(
          remoteMod.readCachedRemoteTokenTrust(ws, cachedRemoteInfo)?.checked,
          false,
          '换令牌瞬时失败落盘后缓存必须为 checked=false',
        );
        assert.equal(
          remoteMod.evaluateVerifiedRemoteCiEnforcement(ws, cachedRemoteInfo).enforced,
          false,
          '换令牌瞬时失败后必须保持本地推送锁，绝不得借旧令牌缓存放行',
        );
        const diskAfterTransient = JSON.parse(readFileSync(cachePath, 'utf8'));
        assert.equal(
          diskAfterTransient['acme/pat-cache-demo']?.envSourceFp,
          envFpB,
          '换令牌瞬时失败后磁盘缓存应覆写为新令牌指纹，禁止保留旧令牌续命',
        );

        const rawCacheText = readFileSync(cachePath, 'utf8');
        assert.equal(rawCacheText.includes(secretTokenA), false, '缓存不得包含明文令牌 A');
        assert.equal(rawCacheText.includes(secretTokenB), false, '缓存不得包含明文令牌 B');

        process.env.STUDIO_TEST_GH_TOKEN_INFO = JSON.stringify({
          admin: false,
          protectedBranch: true,
          enforceAdmins: true,
          hasRequiredChecks: true,
        });
        const forced = remoteMod.inspectRemoteTokenPermissions(ws, { forceRefresh: true });
        assert.equal(forced.checked, true, '传 { forceRefresh: true } 时不得误判为 NO_REMOTE');
        assert.equal(forced.ok, true);
      },
    );
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});
