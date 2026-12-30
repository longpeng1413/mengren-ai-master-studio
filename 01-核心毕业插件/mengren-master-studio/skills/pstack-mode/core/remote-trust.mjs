import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  ensureDir,
  isPlainObject,
  loadProjectProfile,
  safeReadJson,
  toSet,
  verifyReceiptSignature,
} from './fs-safety.mjs';
import { detectProjectRealPlatforms } from './surface.mjs';
import { resolveSnapshotBaseDir } from './audit-snapshot.mjs';
import { writeSignedRemoteTrustCacheFile } from './receipt.mjs';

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
  const [matched, prot, unionRules] = [[], toSet('deletion non_fast_forward update'), new Set()];
  let unv = false;
  for (const r of active) {
    const d = detailById?.[r.id] || r;
    if (!isPlainObject(d.conditions?.ref_name) || !Array.isArray(d.rules)) {
      unv = true;
      continue;
    }
    const [inc, exc] = [d.conditions.ref_name.include || [], d.conditions.ref_name.exclude || []];
    const rt = d.rules.map((x) => String(x?.type || '').trim()).filter((t) => prot.has(t));
    if (
      inc.some((p) => refPatternCoversTag(p, targetTagRef)) &&
      !exc.some((p) => excludeHitsTargetTag(p, targetTagRef)) &&
      rt.length
    ) {
      rt.forEach((t) => unionRules.add(t));
      matched.push({ id: d.id, name: d.name || '', rules: rt, include: inc });
    }
  }
  const covered = unionRules.has('deletion') && (unionRules.has('non_fast_forward') || unionRules.has('update'));
  return covered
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
  const rawRuns = Array.isArray(checkRunsResp.data.check_runs) ? checkRunsResp.data.check_runs : [];
  const totalCount = Number(checkRunsResp.data.total_count);
  if (Number.isFinite(totalCount) && totalCount > rawRuns.length)
    issues.push({ code: 'TARGET_COMMIT_CI_RESULTS_TRUNCATED', detail: `${rawRuns.length}/${totalCount}` });
  const tsOf = (v) => {
    const t = Date.parse(v || '');
    return Number.isFinite(t) ? t : 0;
  };
  const isNewerRun = (cand, prev) => {
    if (!prev) return true;
    const [sc, sp] = [tsOf(cand?.started_at), tsOf(prev?.started_at)];
    const [cc, cp] = [tsOf(cand?.completed_at), tsOf(prev?.completed_at)];
    const [crc, crp] = [tsOf(cand?.created_at), tsOf(prev?.created_at)];
    const [ic, ip] = [Number(cand?.id || 0), Number(prev?.id || 0)];
    if (sc && sp && sc !== sp) return sc > sp;
    if (sc > 0 !== sp > 0) {
      if (crc && crp && crc !== crp) return crc > crp;
      if (ic !== ip) return ic > ip;
      return cand?.status !== 'completed' || cand?.conclusion !== 'success';
    }
    if (!sc && !sp && cc !== cp) return cc > cp;
    if (ic !== ip) return ic > ip;
    return cand?.status !== 'completed' || cand?.conclusion !== 'success';
  };
  for (const r of rawRuns) {
    const name = String(r?.name || '').trim();
    if (!name) continue;
    const rSha = typeof r?.head_sha === 'string' && r.head_sha.trim() ? r.head_sha.trim() : '';
    if (!rSha) {
      issues.push({ code: 'TARGET_COMMIT_CI_HEAD_SHA_MISSING', detail: name });
      failedChecks.push(name);
      continue;
    }
    if (rSha.toLowerCase() !== sha.toLowerCase()) {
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
        created_at: r?.created_at || null,
        completed_at: r?.completed_at || null,
        started_at: r?.started_at || null,
        head_sha: rSha,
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
