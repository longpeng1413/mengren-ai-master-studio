import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmdirSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, resolve } from 'node:path';
import {
  atomicWriteJson,
  collectProjectSourceHashes,
  isPlainObject,
  loadProjectProfile,
  normRelPosix,
  normalizePathKey,
  resolveSafePathInsideRoot,
  safeIsFile,
  safeReadJson,
  scrubText,
  sha256File,
  sha256Text,
  sp,
  verifyReceiptSignature,
} from './fs-safety.mjs';
import { resFrom, spawnCommandCrossPlatform } from './shell-parse.mjs';
import { detectProjectRealPlatforms, hasCmd } from './surface.mjs';
import {
  auditQaReport,
  classifyAcceptanceCommand,
  detectCliSkipFilter,
  discoverProjectQaReports,
  hasRealAndroidDeviceEvidence,
  inspectRootVerdict,
} from './qa-auditor.mjs';
import { scanBalancedBlock, scanVerifyScriptsForFakeGreen, stripJsCommentsPreserveLines } from './script-lint.mjs';
import { classifySuiteTargetPlatforms, inspectProjectFullAcceptRobot } from './robot-registry.mjs';
import { writeProtectedAuditFile } from './audit-snapshot.mjs';
import { normalizeEvidencePlatformToken } from './receipt.mjs';
import {
  SOURCE_CODE_EXT_RE,
  STRICT_TEST_ENTRY_RE,
  TEST_FILE_RE,
  buildBreakerScopeKey,
  collectMandatoryRegressionEntries,
  copyProjectToIsolatedSandbox,
  diffHashMaps,
  executeAndVerifyRegressionTest,
  extractReferencedTestRelPaths,
  findExistingContract,
  freezeAndVerifyCandidate,
  hasMatchedCaseIdentity,
  invalidateTaskVerifyPass,
  isAcceptedRegressionTestFile,
  resolveDefaultRegressionRunner,
  verifyFrozenCandidateUnchanged,
} from './test-runners.mjs';
import { appendManualLessonCard } from './lessons.mjs';
import { drainPendingGateEvents, getGateStatePath, loadGateState } from './blocker-circuit.mjs';
import {
  BLANK_CLAUSE_RE,
  PARAM_ROLE_ALIASES,
  PRIVATE_ABS_RES,
  analyzeRequirementClauseSemantics,
  dedupeBounds,
  extractDeclaredEntrypoints,
  extractDeclaredOutputTargets,
  generateOnePageContract,
  normList,
  readTaskInteractionMetrics,
  trimList,
} from './contract.mjs';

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
          `const [root, entry, sub] = [resolve(import.meta.dirname, '..'), ${JSON.stringify(entry)}, ${JSON.stringify(sub)}];\nif (entry && !existsSync(join(root, entry))) process.exit(1);`,
          "const r = entry ? spawnSync(process.execPath, [join(root, entry), sub], { cwd: root, encoding: 'utf8' }) : { status: 0, stdout: 'ok' };\nmkdirSync(join(root, '.audit'), { recursive: true });",
          `writeFileSync(join(root, '.audit', 'verify-${resolvedApp}-evidence.json'), JSON.stringify({ ok: !r.status, entry, sub, stdout: r.stdout }));\nprocess.exit(r.status ?? 0);\n`,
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
        /const\s*(\[root,\s*entry,\s*sub\]|\[r0,\s*e,\s*s\])\s*=\s*.*?;/,
        `const $1 = [resolve(import.meta.dirname, '..'), ${JSON.stringify(ne)}, ${JSON.stringify(ns)}];`,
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
  const rStartMs = Number(rDoc.startedAtMs || 0);
  const rEndMs = Number(rDoc.finishedAtMs || rDoc.verifiedAtMs || 0);
  const auditWith = (inp, codePref) => {
    const r = auditQaReport({
      ...inp,
      projectDir: rootAbs,
      auditDir,
      options: {
        ...qaAuditOptions,
        requireStructuredRuntimeEvidence: true,
        ...(rStartMs > 0 && { runStartedAtMs: rStartMs }),
        ...(rEndMs > 0 && { runFinishedAtMs: rEndMs }),
      },
    });
    return !r.ok || r.violationCount > 0
      ? fail(`${codePref}:${Object.keys(r.summaryByCode).join(',') || r.code}`, primaryCmd)
      : null;
  };
  if (qaPaths.length) {
    if (qaPaths.some((p) => !existsSync(p))) return fail('RECEIPT_QA_REPORT_MISSING', primaryCmd);
    for (const rp of qaPaths) {
      const ld = safeReadJson(rp, null);
      if (!ld) return fail('RECEIPT_QA_REPORT_INVALID_JSON', primaryCmd);
      if (!isPlainObject(ld) || inspectRootVerdict(ld).kind !== 'pass')
        return fail('RECEIPT_QA_REPORT_NOT_PASSED', primaryCmd);
      loadedQaDocs.push(ld);
    }
    const qErr = auditWith({ reportPaths: qaPaths }, 'RECEIPT_QA_REPORT_FAKE_GREEN');
    if (qErr) return qErr;
  } else if (effMode === 'full-accept') {
    if (Number(rDoc.schema || 0) < 4) return fail('RECEIPT_LEGACY_SCHEMA_REQUIRES_VERIFIED_QA_REPORT', primaryCmd);
    const selfDoc = { ...rDoc, scope: 'full-accept' };
    delete selfDoc.qaAudit;
    const sErr = auditWith(
      { reports: [{ source: 'receipt-inline', data: selfDoc }] },
      'RECEIPT_MISSING_VERIFIED_QA_EVIDENCE',
    );
    if (sErr) return sErr;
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
  if (exp.kind === 'boolean') {
    const want = exp.value ? 'boolean_true' : 'boolean_false';
    return {
      matches: actual === want,
      contradicts: actual !== want,
    };
  }
  if (exp.kind === 'throws' || exp.kind === 'nullish')
    return { matches: actual === exp.kind, contradicts: actual !== exp.kind };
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
  writeScopeCheck = null,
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
  const parseExpectedLiteral = (raw, binds = null) => {
    let s = String(raw || '').trim();
    if (/^[A-Za-z_]\w*$/.test(s) && binds?.has(s)) s = String(binds.get(s) || '').trim();
    if (/^(?:true|false|True|False)$/.test(s)) return { kind: 'boolean', numberValue: null };
    if (/^(?:null|undefined|None|nil)$/i.test(s)) return { kind: 'nullish', numberValue: null };
    const unwrappedNum = s.replace(/^\(\s*([\s\S]+?)\s*\)$/, '$1').trim();
    if (/^[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(unwrappedNum)) {
      const n = Number(unwrappedNum);
      return Number.isFinite(n) ? { kind: 'number', numberValue: n } : { kind: 'expr', numberValue: null };
    }
    if (/^(['"`])(?:\\.|(?!\1)[^\\\r\n])*\1$/.test(s)) return { kind: 'string', numberValue: null };
    if (s.startsWith('[') && s.endsWith(']')) return { kind: 'array', numberValue: null };
    if (s.startsWith('{') && s.endsWith('}')) return { kind: 'object', numberValue: null };
    return { kind: 'expr', numberValue: null };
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
    const expLit = parseExpectedLiteral(exp, binds);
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
      callArgsNumbers: ci ? ci.argsNumbers : numsOf(aRes),
      argsStrings: ci ? [...new Set([...ci.argsStrings, ...strsOf(bTxt)])] : strsOf(aRes),
      hasEmptyOrNullArg: EMPTY_ARG_RE.test(aRes) || strsOf(aRes).some((s) => !s.trim()),
      expectedRaw: exp,
      expectedKind: expLit.kind,
      expectedStrictNumber: expLit.numberValue,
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
    if (p.req.kind === 'write_scope_change') {
      if (writeScopeCheck && !writeScopeCheck.ok)
        return unv(`WRITE_SCOPE_VIOLATION:${writeScopeCheck.violations.join(',')}`);
      return {
        status: 'verified',
        verificationSource: 'write_scope_verified',
        matchTag: 'write_scope_diff_check',
        boundCases: allPassedCases.slice(0, 8),
        boundAssertions: [],
      };
    }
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
      const inArrAll = rel
        .filter((a) => !a.isNegOp)
        .map((a) => ({ a, inA: parseArrLit(a.argsResolved || a.argsRaw), outA: parseArrLit(a.expectedRaw) }))
        .filter((x) => x.inA !== null);
      if (inArrAll.length) {
        if (inArrAll.some(({ outA }) => outA === null)) return unv('DEDUP_NON_ARRAY_OUTPUT_VIOLATED');
        const aa = inArrAll;
        const reqPlain = contract?.plainRequest || '';
        const forbidTrim =
          /(?:不(?:删除|去除|去掉|裁切|裁剪|忽略|修剪)(?:首尾)?空[格白]|保留(?:首尾)?空[格白]|精确去重|严格去重|preserve\s+(?:leading|trailing|white)?space)/i.test(
            reqPlain,
          );
        const explicitTrim =
          !forbidTrim && /(?:去(?:除|掉)?(?:首尾)?空格|修剪(?:首尾)?空格|忽略(?:首尾)?空格|\btrim\b)/i.test(reqPlain);
        const alsoFilterBlank =
          !forbidTrim &&
          /(?:(?:过滤|剔除|去除|去掉|删除|跳过|忽略)[^，,。；;\n]{0,6}(?:空白|空标题|空项|空行|空串)|(?:空白|空标题|空项|空行|空串)[^，,。；;\n]{0,6}(?:过滤|剔除|去除|去掉|删除|跳过|忽略))/i.test(
            reqPlain,
          );
        const allowTrim = explicitTrim || alsoFilterBlank;
        const nv = (v) => (typeof v === 'string' ? `s:${allowTrim ? v.trim() : v}` : `j:${JSON.stringify(v)}`);
        const normIn = (arr) => (alsoFilterBlank ? arr.filter((v) => !(typeof v === 'string' && !v.trim())) : arr);
        const hasDup = (arr) => {
          const vs = normIn(arr).map(nv);
          return vs.length >= 2 && new Set(vs).size < vs.length;
        };
        const outDup = (arr) => new Set(arr.map(nv)).size < arr.length;
        const setConserved = (inA, outA) => {
          if (outDup(outA)) return false;
          const inUniq = new Set(normIn(inA).map(nv));
          const outUniq = new Set(outA.map(nv));
          return outUniq.size === inUniq.size && [...inUniq].every((k) => outUniq.has(k));
        };
        const dedupOrdered = (inA) => {
          const seen = new Set();
          const out = [];
          for (const v of normIn(inA)) {
            const k = nv(v);
            if (!seen.has(k)) (seen.add(k), out.push(k));
          }
          return out;
        };
        const mustKeepOrder =
          p.sem.preserveOrder ||
          /(?:保留原顺序|保持原顺序|保持顺序|保留顺序|保序|首次出现顺序|preserve\s+order|keep\s+order)/i.test(reqPlain);
        if (aa.some(({ inA, outA }) => !setConserved(inA, outA))) return unv('DEDUP_SET_CONSERVATION_VIOLATED');
        if (
          mustKeepOrder &&
          aa.some(({ inA, outA }) => JSON.stringify(outA.map(nv)) !== JSON.stringify(dedupOrdered(inA)))
        )
          return unv('DEDUP_ORDER_INVARIANT_VIOLATED');
        const good = aa.filter(({ inA, outA }) => hasDup(inA) && setConserved(inA, outA));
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
      const allArr = rel
        .map((a) => ({ a, inA: parseArrLit(a.argsResolved || a.argsRaw), outA: parseArrLit(a.expectedRaw) }))
        .filter((x) => x.inA !== null && x.inA.every((v) => typeof v === 'number'));
      if (!allArr.length) return unv('SORT_ORDER_MISSING_ARRAY_ASSERTION');
      const sRef = (arr) => JSON.stringify([...arr].sort((a, b) => (p.sem.sortOrder === 'asc' ? a - b : b - a)));
      if (allArr.some(({ inA, outA }) => !outA || JSON.stringify(outA) !== sRef(inA)))
        return unv('SORT_ORDER_INVARIANT_VIOLATED');
      const good = allArr.filter(
        ({ inA, outA }) => inA.length >= 2 && JSON.stringify(inA) !== sRef(inA) && JSON.stringify(outA) === sRef(inA),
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
      const resolvedBounds = [];
      for (const b of p.numericBounds) {
        const cands = unitScaleCandidates(b, pHint);
        const lim =
          cands.find((c) => allNums.some((n) => eq(n, c))) ||
          cands.find((c) => allNums.some((n) => n > 0 && n >= c * 0.05 && n <= c * 20)) ||
          cands[0];
        if (!Number.isFinite(lim)) return unv(`BOUNDARY_UNRESOLVED:${b.raw}`);
        resolvedBounds.push({
          raw: b.raw,
          op: b.op,
          isMax: b.op === 'max' || b.op === 'lt',
          inc: b.inclusive !== false,
          lim,
        });
      }
      const checkB = (x, rb) =>
        rb.isMax ? (rb.inc ? x <= rb.lim + 1e-9 : x < rb.lim - 1e-9) : rb.inc ? x >= rb.lim - 1e-9 : x > rb.lim + 1e-9;
      const inRegion = (x) => resolvedBounds.every((rb) => checkB(x, rb));
      const hasLower = resolvedBounds.some((rb) => !rb.isMax);
      const allMaxPos = !hasLower && resolvedBounds.every((rb) => rb.isMax && rb.lim > 0);
      const mustAllow = (x) => (hasLower ? inRegion(x) : allMaxPos ? x > 0 && inRegion(x) : inRegion(x));
      const badOut = pts.find((pt) => !inRegion(pt.x) && isAllowOutcome(pt.outcome));
      if (badOut) return unv(`BOUNDARY_OUT_OF_BOUNDS_ALLOWED:${badOut.x}(${badOut.src})`);
      const badIn = pts.find((pt) => mustAllow(pt.x) && isRejectOutcome(pt.outcome));
      if (badIn) return unv(`BOUNDARY_IN_BOUNDS_REJECTED:${badIn.x}(${badIn.src})`);
      for (const rb of resolvedBounds) {
        const badEdge = pts.find(
          (pt) => eq(pt.x, rb.lim) && (inRegion(pt.x) ? isRejectOutcome(pt.outcome) : isAllowOutcome(pt.outcome)),
        );
        if (badEdge) return unv(`BOUNDARY_EDGE_CONTRADICTION:${badEdge.x}`);
      }
      const outRej = pts.filter((pt) => pt.a && !inRegion(pt.x) && isRejectOutcome(pt.outcome));
      if (!outRej.length) return unv(`BOUNDARY_MISSING_OUT_OF_BOUNDS_REJECTION:${resolvedBounds[0].raw}`);
      const inOk = pts.filter((pt) => pt.a && inRegion(pt.x) && isAllowOutcome(pt.outcome));
      if (!inOk.length) return unv(`BOUNDARY_MISSING_IN_BOUNDS_ALLOW:${resolvedBounds[0].raw}`);
      for (const rb of resolvedBounds) {
        if (
          !pts.some(
            (pt) => pt.a && (eq(pt.x, rb.lim) || Math.abs(pt.x - rb.lim) <= Math.max(1, Math.abs(rb.lim) * 0.2)),
          )
        )
          return unv(`BOUNDARY_MISSING_EDGE_POINT:${rb.lim}`);
      }
      return pack([...new Set([...inOk, ...outRej].map((pt) => pt.a))], 'numeric_bound_verified', mb);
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
      const reqPlain = contract?.plainRequest || '';
      const explicitSupportNeg = /(?:支持|允许|包含|包括|接受)\s*负数|负数(?:也|同样)?(?:支持|允许|正常|返回)/i.test(
        reqPlain,
      );
      const hasNegRejectGuard =
        !explicitSupportNeg &&
        /(?:(?:<=?\s*0|小于\s*0|负数|非正|零或负)[^，,。；;\n]{0,12}(?:拒绝|拦截|失败|报错|抛错|无效|非法|不允许|不支持|返回\s*(?:false|null|0|undefined))|(?:拒绝|拦截|禁止|不支持)[^，,。；;\n]{0,8}(?:负数|非正|小于\s*0))/i.test(
          reqPlain,
        );
      const hasZeroRejectGuard =
        /(?:(?:<=?\s*0|为\s*0|等于\s*0|零或负)[^，,。；;\n]{0,12}(?:拒绝|拦截|失败|报错|抛错|无效|非法|不允许|不支持|返回\s*(?:false|null|0|undefined))|(?:拒绝|拦截|禁止|不支持)[^，,。；;\n]{0,8}(?:0|零|为\s*0))/i.test(
          reqPlain,
        );
      const isExemptGuardInput = (ns) =>
        (hasNegRejectGuard && ns.some((x) => x < 0)) || (hasZeroRejectGuard && ns.some((x) => x === 0));
      const strictNumOf = (a) =>
        a.expectedKind === 'number' && Number.isFinite(a.expectedStrictNumber) ? a.expectedStrictNumber : null;
      if (eo.kind === 'multiply_ratio' || eo.kind === 'add_fixed') {
        const candRel = rel.filter((a) => !a.isNegOp && a.argsNumbers.length);
        const prec = p.sem.precision || p.req.constraints?.precision || null;
        const okNum = (a) => {
          const ns = a.callArgsNumbers || a.argsNumbers;
          if (a.isNegativeGuard && isExemptGuardInput(ns)) return true;
          const y = strictNumOf(a);
          if (y === null || a.outcome !== 'other') return false;
          return a.argsNumbers.some((x) => {
            if (eo.kind === 'add_fixed') return eq(x + eo.delta, y, 1e-6);
            const raw = x * eo.ratio;
            const r2 = Math.round(raw * 100) / 100;
            return prec === 'cent'
              ? eq(r2, y, 1e-6)
              : eq(raw, y, 1e-6) || (Math.abs(raw - r2) > 1e-9 && eq(r2, y, 1e-6));
          });
        };
        if (candRel.some((a) => !okNum(a)))
          return unv(
            eo.kind === 'multiply_ratio' ? 'MULTIPLY_RATIO_INVARIANT_VIOLATED' : 'ADD_FIXED_INVARIANT_VIOLATED',
          );
        const numRel = candRel.filter((a) => strictNumOf(a) !== null && a.outcome === 'other');
        const hits =
          eo.kind === 'multiply_ratio' ? numRel.filter((a) => a.argsNumbers.some((x) => Math.abs(x) > 1e-9)) : numRel;
        return hits.length ? okP(hits, 'rule_bound', true) : unv(`缺规则:${eo.kind}`);
      }
      if (eo.kind === 'arithmetic') {
        const candAr = rel.filter((a) => !a.isNegOp && (a.callArgsNumbers || a.argsNumbers).length >= eo.arity);
        const calc = (ns) =>
          eo.op === 'square'
            ? ns[0] * ns[0]
            : eo.op === 'cube'
              ? ns[0] * ns[0] * ns[0]
              : eo.op === 'add'
                ? ns[0] + ns[1]
                : eo.op === 'sub'
                  ? ns[0] - ns[1]
                  : eo.op === 'div'
                    ? ns[1] !== 0
                      ? ns[0] / ns[1]
                      : NaN
                    : ns[0] * ns[1];
        const okAr = (a) => {
          const ns = a.callArgsNumbers || a.argsNumbers;
          if (a.isNegativeGuard && (isExemptGuardInput(ns) || (eo.op === 'div' && ns[1] === 0))) return true;
          const y = strictNumOf(a);
          if (y === null || a.outcome !== 'other') return false;
          const expV = calc(ns);
          return Number.isFinite(expV) && eq(expV, y, 1e-6);
        };
        if (candAr.some((a) => !okAr(a))) return unv(`ARITHMETIC_INVARIANT_VIOLATED:${eo.op}`);
        const arRel = candAr.filter((a) => strictNumOf(a) !== null && a.outcome === 'other');
        return arRel.length ? okP(arRel, 'arithmetic_bound', true) : unv(`缺规则:arithmetic(${eo.op})`);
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
        if (p.sem.numericPredicate) {
          const evalPred = (pred, n) =>
            pred === 'even'
              ? Number.isInteger(n) && n % 2 === 0
              : pred === 'odd'
                ? Number.isInteger(n) && Math.abs(n % 2) === 1
                : pred === 'positive'
                  ? n > 0
                  : pred === 'negative'
                    ? n < 0
                    : n === 0;
          const predRel = rel.filter((a) => {
            const ns = a.callArgsNumbers || a.argsNumbers;
            return !a.isNegOp && ns.length >= 1 && evalPred(p.sem.numericPredicate, ns[0]);
          });
          const badPred = predRel.find((a) => outcomeVsExpected(a.outcome, eo).contradicts);
          if (badPred) return unv(`PREDICATE_INVARIANT_VIOLATED:${p.sem.numericPredicate}`);
          const hitPred = predRel.filter((a) => outcomeVsExpected(a.outcome, eo).matches);
          return hitPred.length ? okP(hitPred, 'predicate_bound', true) : unv(`缺谓词断言:${p.sem.numericPredicate}`);
        }
        const hasCondCue =
          /(?:如果|当|若|为\s*0|<=|>=|<|>|负数|非正|非法|无效|空|缺失|失败|异常|错误|重复|未|不合法|超出|超过|小于|大于|\bif\b|\bwhen\b|\binvalid\b|\bempty\b|\bzero\b|\bnegative\b|\bmissing\b|\bduplicate\b)/i.test(
            cl,
          );
        const hasOppSibling = plans.some((o) => {
          if (o.req.id === p.req.id) return false;
          const oeo = o.sem.structuredRule?.expectedOutcome;
          return oeo && oeo.kind === eo.kind && oeo.value !== eo.value;
        });
        const enforceAll = p.sem.isUnconditionalOutcome || (!hasCondCue && !hasOppSibling);
        const bad = rel.find((a) => !a.isNegOp && outcomeVsExpected(a.outcome, eo).contradicts);
        if (enforceAll && bad) return unv(`CONTRACT_EXPECTATION_MISMATCH:${bad.expectedRaw || bad.outcome}`);
        const hits = rel.filter((a) => !a.isNegOp && outcomeVsExpected(a.outcome, eo).matches);
        return hits.length
          ? okP(hits, 'outcome_bound', true)
          : unv(bad ? `CONTRACT_EXPECTATION_MISMATCH:${bad.expectedRaw}` : `缺规则:${eo.kind}`);
      }
      if (eo.kind === 'filter_out' && /空格|空白|\btrim\b/i.test(cl)) {
        const tp = rel.filter((a) => !a.isNegOp && a.argsStrings.length === 1 && a.expectedStrings.length === 1);
        if (tp.length) {
          if (tp.some((a) => a.expectedStrings[0] !== a.argsStrings[0].trim())) return unv('TRIM_INVARIANT_VIOLATED');
          const good = tp.filter((a) => a.argsStrings[0] !== a.argsStrings[0].trim());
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

function classifyWriteScopeCategory(rel) {
  const r = normRelPosix(rel);
  if (!r) return 'other';
  if (TEST_FILE_RE.test(r)) return 'tests';
  if (/\.(?:[cm]?[jt]sx?|py|rs|go|java|kt|dart|c|cc|cpp|h|hpp|cs|rb|php|swift|vue|svelte|sh|ps1|bat|cmd)$/i.test(r))
    return 'code';
  if (
    /(?:^|\/)(?:AGENTS|CLAUDE|GEMINI|SKILL)\.md$/i.test(r) ||
    /^\.agents\//i.test(r) ||
    /(?:^|\/)(?:rules|agents|skills)\/.*\.(?:md|mdc|json)$/i.test(r)
  )
    return 'rules';
  if (/\.(?:json|ya?ml|toml|ini|env(?:\.[^/]+)?)$/i.test(r)) return 'config';
  if (/\.(?:css|scss|sass|less|styl)$/i.test(r)) return 'style';
  if (/\.(?:md|mdx|txt|rst|adoc)$/i.test(r) || /(?:^|\/)(?:README|CHANGELOG|LICENSE|NOTICE)$/i.test(r)) return 'docs';
  return 'other';
}

function collectFullChangedFilesForScope(root, snapshotBefore, curHashes) {
  const changed = new Set();
  const add = (p) => {
    const r = normRelPosix(String(p || '').replace(/^"|"$/g, ''));
    if (r && r !== '.audit' && !r.startsWith('.audit/')) changed.add(r);
  };
  if (isPlainObject(snapshotBefore) && Object.keys(snapshotBefore).length > 0) {
    for (const r of diffHashMaps(snapshotBefore, curHashes).drifted) add(r);
    return [...changed].sort();
  }
  if (existsSync(join(root, '.git'))) {
    try {
      const gr = spawnCommandCrossPlatform(
        'git',
        ['-C', root, '-c', 'core.quotepath=false', 'status', '--porcelain', '--untracked-files=all'],
        { cwd: root, encoding: 'utf8', windowsHide: true, timeout: 3000 },
      );
      if (gr.status === 0 && gr.stdout) {
        for (const line of gr.stdout.split(/\r?\n/)) {
          if (!line.trim()) continue;
          const body = line.slice(3).trim();
          for (const part of body.includes(' -> ') ? body.split(' -> ') : [body]) add(part);
        }
      }
    } catch {}
  }
  return [...changed].sort();
}

function enforceContractWriteScope(root, contract, curHashes) {
  const ws = contract?.writeScope;
  if (!isPlainObject(ws)) return { ok: true, changedFiles: [], violations: [] };
  const allowed = Array.isArray(ws.allowed) ? ws.allowed.filter(Boolean) : [];
  const forbidden = Array.isArray(ws.forbidden) ? ws.forbidden.filter(Boolean) : [];
  const allowedFiles = Array.isArray(ws.allowedFiles)
    ? ws.allowedFiles.map((f) => normRelPosix(f).toLowerCase()).filter(Boolean)
    : [];
  const forbiddenFiles = Array.isArray(ws.forbiddenFiles)
    ? ws.forbiddenFiles.map((f) => normRelPosix(f).toLowerCase()).filter(Boolean)
    : [];
  if (!allowed.length && !forbidden.length && !allowedFiles.length && !forbiddenFiles.length)
    return { ok: true, changedFiles: [], violations: [] };
  const changedFiles = collectFullChangedFilesForScope(root, contract.sourceSnapshotBefore, curHashes);
  const violations = [];
  const matchFileList = (relLow, list) => list.some((f) => relLow === f);
  for (const rel of changedFiles) {
    const low = rel.toLowerCase();
    const cat = classifyWriteScopeCategory(rel);
    if (matchFileList(low, forbiddenFiles) || forbidden.includes(cat)) {
      violations.push(`FORBIDDEN:${rel}(${cat})`);
      continue;
    }
    if (allowedFiles.length && allowed.length) {
      if (!matchFileList(low, allowedFiles) && !allowed.includes(cat)) {
        violations.push(`OUTSIDE_ALLOWED_SCOPE:${rel}(${cat})`);
      }
      continue;
    }
    if (allowedFiles.length && !matchFileList(low, allowedFiles)) {
      violations.push(`OUTSIDE_ALLOWED_FILES:${rel}`);
      continue;
    }
    if (allowed.length && !allowed.includes(cat)) {
      violations.push(`OUTSIDE_ALLOWED_SCOPE:${rel}(${cat})`);
    }
  }
  return {
    ok: violations.length === 0,
    changedFiles,
    violations,
    preExistingDirtyFiles: Array.isArray(contract?.preExistingDirtyFiles) ? contract.preExistingDirtyFiles : [],
  };
}

function runQaGate({ root, auditDir, taskId, qaReports = [], auditQaReports = true, qaAuditOptions = {} }) {
  if (!auditQaReports) return { blocked: false, summary: null };
  const list = Array.isArray(qaReports) ? qaReports : [];
  const inline = list.filter((x) => x && typeof x === 'object');
  const exp = list.filter((x) => typeof x === 'string' && x.trim()).map((s) => s.trim());
  const paths = exp.length || inline.length ? exp : discoverProjectQaReports(root, auditDir);
  if (!inline.length && !paths.length) return { blocked: false, summary: null };
  for (const d of [...inline, ...paths.map((p) => safeReadJson(p, null)).filter(Boolean)]) {
    if (isPlainObject(d) && !isPlainObject(d.qaAudit) && inspectRootVerdict(d).kind !== 'pass') {
      const rv = inspectRootVerdict(d);
      return {
        blocked: true,
        failure: {
          ok: false,
          code: 'DELIVERY_QA_REPORT_NOT_PASSED',
          taskId,
          reason: `QA 报告未通过(${rv.kind}:${rv.reasons.join(',')})`,
        },
      };
    }
  }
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
  const writeScopeCheck = enforceContractWriteScope(root, contract, curHashes);
  if (!writeScopeCheck.ok)
    return fail('DELIVERY_WRITE_SCOPE_VIOLATION', `越权修改:${writeScopeCheck.violations.join(',')}`, {
      writeScope: contract.writeScope,
      changedFiles: writeScopeCheck.changedFiles,
      violations: writeScopeCheck.violations,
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
      writeScopeCheck,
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

export { inspectProjectFullAcceptRobot } from './robot-registry.mjs';
