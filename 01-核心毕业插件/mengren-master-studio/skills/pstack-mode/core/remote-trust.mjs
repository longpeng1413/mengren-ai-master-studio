import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { atomicWriteJson, ensureDir, isPlainObject, loadProjectProfile, safeReadJson } from './fs-safety.mjs';
import { resolveSnapshotBaseDir } from './audit-snapshot.mjs';

const TOKEN_CHECK_CACHE = new Map();
const TOKEN_CACHE_TTL_MS = 10 * 60 * 1000;

function resolveRemoteTrustCachePath() {
  const baseDir = resolveSnapshotBaseDir();
  ensureDir(baseDir);
  return join(baseDir, 'remote-trust-cache.json');
}

function readDiskRemoteTrustCacheEntry(cacheKey) {
  try {
    const cachePath = resolveRemoteTrustCachePath();
    const doc = safeReadJson(cachePath, null);
    if (!isPlainObject(doc)) return null;
    const entry = doc[cacheKey];
    if (!isPlainObject(entry) || !isPlainObject(entry.result)) return null;
    const at = Number(entry.at || 0);
    if (at <= 0 || Date.now() - at >= TOKEN_CACHE_TTL_MS) return null;
    return entry;
  } catch {
    return null;
  }
}

function writeDiskRemoteTrustCacheEntry(cacheKey, result) {
  try {
    const cachePath = resolveRemoteTrustCachePath();
    const doc = safeReadJson(cachePath, null);
    const next = isPlainObject(doc) ? { ...doc } : {};
    const now = Date.now();
    for (const [k, v] of Object.entries(next)) {
      if (!isPlainObject(v) || now - Number(v.at || 0) >= TOKEN_CACHE_TTL_MS) {
        delete next[k];
      }
    }
    next[cacheKey] = { at: now, result };
    atomicWriteJson(cachePath, next);
  } catch {}
}

function evaluateMockTokenInfo(rawMock) {
  try {
    const mock = JSON.parse(rawMock);
    const isAdmin = mock.admin === true;
    const protectedBranch = mock.protectedBranch !== false;
    const enforceAdmins = mock.enforceAdmins !== false;
    if (isAdmin || !protectedBranch || !enforceAdmins) {
      const issues = [];
      if (isAdmin) issues.push('当前令牌具备仓库管理员权限(admin=true)');
      if (!protectedBranch) issues.push('默认分支尚未开启分支保护(protectedBranch=false)');
      else if (!enforceAdmins) issues.push('默认分支保护未勾选“管理员同样受约束”(enforce_admins=false)');
      return {
        checked: true,
        ok: false,
        admin: isAdmin,
        enforceAdmins,
        protectedBranch,
        warning: `🔴 [安全告警 · 令牌/分支保护风险] ${issues.join('，')}，AI 可能绕过服务端 CI 分支保护！请为 AI 配置最小权限令牌（禁止 admin 权限）并在分支保护中勾选 Enforce for administrators。`,
      };
    }
    return { checked: true, ok: true, admin: false, enforceAdmins, protectedBranch, warning: '' };
  } catch {
    return { checked: false, ok: true, warning: '', reason: 'INVALID_MOCK' };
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

export function detectRemoteTrustProfile(workspaceDir, profile = null) {
  const root = resolve(workspaceDir || process.cwd());
  const prof = isPlainObject(profile) ? profile : loadProjectProfile(root);
  const trustCfg = isPlainObject(prof?.trustModel) ? prof.trustModel : {};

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
  const remoteCiEnforced = hasRemote && trustCfg.remoteCiEnforced === true && process.env.STUDIO_LOCAL_PUSH_LOCK !== '1';

  return {
    hasRemote,
    mode,
    remoteUrl: remoteUrl || null,
    remoteHost: parsed.host,
    owner: parsed.owner,
    repo: parsed.repo,
    remoteCiEnforced,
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
  const mem = TOKEN_CHECK_CACHE.get(cacheKey);
  if (mem && Date.now() - mem.at < TOKEN_CACHE_TTL_MS) return mem.result;
  const disk = readDiskRemoteTrustCacheEntry(cacheKey);
  if (disk) {
    TOKEN_CHECK_CACHE.set(cacheKey, disk);
    return disk.result;
  }
  return null;
}

export function inspectRemoteTokenPermissions(workspaceDir, remoteInfo = null) {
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
  const cached = TOKEN_CHECK_CACHE.get(cacheKey);
  if (cached && Date.now() - cached.at < TOKEN_CACHE_TTL_MS) return cached.result;
  const diskCached = readDiskRemoteTrustCacheEntry(cacheKey);
  if (diskCached) {
    TOKEN_CHECK_CACHE.set(cacheKey, diskCached);
    return diskCached.result;
  }

  let result = { checked: false, ok: true, warning: '', reason: 'GH_UNAVAILABLE' };
  try {
    const repoRes = spawnSync(
      'gh',
      ['api', `repos/${info.owner}/${info.repo}`, '--jq', '{admin:.permissions.admin,defaultBranch:.default_branch}'],
      {
        encoding: 'utf8',
        timeout: 1500,
        windowsHide: true,
      },
    );
    if (repoRes.status === 0 && (repoRes.stdout || '').trim()) {
      const repoJson = JSON.parse(repoRes.stdout.trim());
      const isAdmin = repoJson.admin === true;
      const branch = repoJson.defaultBranch || 'main';
      let protectedBranch = false;
      let enforceAdmins = false;
      const bpRes = spawnSync(
        'gh',
        ['api', `repos/${info.owner}/${info.repo}/branches/${branch}/protection`, '--jq', '{enforceAdmins:.enforce_admins.enabled}'],
        {
          encoding: 'utf8',
          timeout: 1500,
          windowsHide: true,
        },
      );
      if (bpRes.status === 0 && (bpRes.stdout || '').trim()) {
        protectedBranch = true;
        try {
          enforceAdmins = JSON.parse(bpRes.stdout.trim()).enforceAdmins === true;
        } catch {}
      }
      const issues = [];
      if (isAdmin) issues.push('当前 gh 令牌具备仓库管理员权限(admin=true)');
      if (!protectedBranch) issues.push(`默认分支 ${branch} 尚未开启分支保护`);
      else if (!enforceAdmins) issues.push(`默认分支 ${branch} 分支保护未勾选“管理员同样受约束”(enforce_admins=false)`);
      if (issues.length > 0) {
        result = {
          checked: true,
          ok: false,
          admin: isAdmin,
          protectedBranch,
          enforceAdmins,
          warning: `🔴 [安全告警 · 令牌/分支保护风险] ${issues.join('，')}。请为 AI 使用最小权限令牌（无 admin 权限）并在 GitHub 分支保护勾选 Enforce for administrators。`,
        };
      } else {
        result = { checked: true, ok: true, admin: false, protectedBranch: true, enforceAdmins: true, warning: '' };
      }
    }
  } catch {}

  TOKEN_CHECK_CACHE.set(cacheKey, { at: Date.now(), result });
  writeDiskRemoteTrustCacheEntry(cacheKey, result);
  return result;
}

function formatYamlStepCommand(labelPrefix, rawCmd) {
  const cleanCmd = String(rawCmd || '').replace(/[\r\n]+/g, ' ').trim();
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
  const hasPy = Boolean(root && (existsSync(join(root, 'pyproject.toml')) || existsSync(join(root, 'requirements.txt'))));
  const testCmds = Array.isArray(profile?.commands?.test) && profile.commands.test.length > 0
    ? profile.commands.test
    : hasPkg ? ['npm test'] : hasCargo ? ['cargo test'] : hasPy ? ['pytest'] : [];
  const acceptCmds = Array.isArray(profile?.commands?.fullAccept) && profile.commands.fullAccept.length > 0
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
    setupSteps.push(
      '      - name: Setup Rust',
      '        uses: dtolnay/rust-toolchain@stable',
    );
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
    if (typeof cmd === 'string' && cmd.trim()) runSteps.push(...formatYamlStepCommand('Run full acceptance robot', cmd));
  }
  if (runSteps.length === 0) {
    runSteps.push('      - name: Verify project', '        run: echo "Configure test/fullAccept commands in .agents/studio-project.json"');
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
