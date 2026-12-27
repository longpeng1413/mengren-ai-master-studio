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
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import {
  atomicWriteJson,
  isPlainObject,
  loadProjectProfile,
  normalizePathKey,
  resolveSafePathInsideRoot,
  safeIsFile,
  scrubText,
  sha256File,
  sha256Text,
} from './fs-safety.mjs';
import { appendManualLessonCard } from './lessons.mjs';
import { writeProtectedAuditFile } from './audit-snapshot.mjs';
import { verifyReceiptSignature } from './receipt.mjs';
import {
  auditQaReport,
  classifyAcceptanceCommand,
  detectCliSkipFilter,
  discoverProjectQaReports,
  hasRealAndroidDeviceEvidence,
} from './qa-auditor.mjs';
import { inspectProjectFullAcceptRobot as inspectRobotBase } from './robot-registry.mjs';
import { scanVerifyScriptsForFakeGreen } from './script-lint.mjs';
import { spawnCommandCrossPlatform } from './shell-parse.mjs';
import { detectProjectRealPlatforms } from './surface.mjs';
import {
  analyzeRequirementClauseSemantics,
  extractDeclaredEntrypoints,
  extractDeclaredOutputTargets,
  generateOnePageContract,
  readTaskInteractionMetrics,
} from './contract.mjs';
import {
  buildBreakerScopeKey,
  collectMandatoryRegressionEntries,
  collectProjectSourceHashes,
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
  SOURCE_CODE_EXT_RE,
  STRICT_TEST_ENTRY_RE,
  TEST_FILE_RE,
  verifyFrozenCandidateUnchanged,
} from './test-runners.mjs';

const APP_PLAT_ALIAS = {
  desktop: 'desktop',
  windows: 'desktop',
  'windows-desktop': 'desktop',
  win32: 'desktop',
  macos: 'desktop',
  linux: 'desktop',
  android: 'android',
  mobile: 'android',
  ios: 'android',
  web: 'web',
  browser: 'web',
  server: 'server',
  backend: 'server',
};
const PRIVATE_BUNDLE_RES = [/(?:^|\/)private-signing(?:\/|$)/i, /(?:^|\/)(?:\.ssh|\.gnupg)(?:\/|$)/i];
const NOOP_CMD_RE = /^(?:(?:cmd|powershell|pwsh|bash|sh)(?:\.exe)?\s+.*?)?(?:echo|printf|true|:)\b|^\s*exit\s+0\s*$/i;
const REAL_ROBOT_SIGNAL_RE =
  /\b(?:spawn(?:Sync)?|exec(?:File)?(?:Sync)?|fork|fetch|http|https|net\.|assert|expect|playwright|puppeteer|chromium|cdp|adb|uiautomator|readFile|writeFile|readdir|statSync|existsSync|webdriver|tauri|electron|Invoke-RestMethod|Start-Process|pytest|flutter)\b/i;
const BLANK_RE = /(?:空白|空标题|空标签|空项|空行|空串|空名称|空姓名|空记录|空值|过滤空)/;
const NATIVE_STOP = new Set([
  'the',
  'and',
  'for',
  'with',
  'from',
  'that',
  'this',
  'must',
  'should',
  'return',
  'returns',
  'input',
  'output',
  'true',
  'false',
  'null',
  'none',
  'void',
  'test',
  'tests',
  'case',
  'cases',
  'check',
  'verify',
  'pass',
  'fail',
  'error',
  'assert',
  'expect',
  'equal',
  'equals',
  'value',
  'result',
  'item',
  'items',
  'data',
  'file',
  'path',
  'pubspec',
  'json',
  'yaml',
  'toml',
  'http',
  'https',
  'utf8',
  'windows',
  'android',
  'linux',
  'macos',
  'cli',
  'shift',
  'ctrl',
  'alt',
  'usb',
  'bug',
  'bugs',
  'api',
  'ui',
  'ux',
  'ime',
  'tsf',
  'jni',
  'apk',
  'exe',
  'dll',
  'cpu',
  'gpu',
  'ram',
  'fps',
  'log',
  'logs',
  'key',
  'keys',
  'tab',
  'esc',
  'enter',
  'space',
  'app',
  'ios',
  'web',
  'mac',
  'win',
  'pdf',
  'html',
  'css',
  'sql',
  'mode',
  'sync',
  'list',
  'set',
  'get',
  'ok',
  'err',
  'fix',
  'add',
  'new',
  'old',
]);
const normAppPlat = (r) =>
  APP_PLAT_ALIAS[
    String(r || '')
      .trim()
      .toLowerCase()
  ] || null;
const inferCmdPlat = (c) => {
  const s = String(c || '').toLowerCase();
  const h = [
    /(?:android|mobile|apk|adb)/.test(s) && 'android',
    /(?:desktop|windows|tauri|electron|win32)/.test(s) && 'desktop',
    /(?:\bweb\b|browser)/.test(s) && 'web',
    /(?:\bserver\b|backend)/.test(s) && 'server',
  ].filter(Boolean);
  return h.length === 1 ? h[0] : 'all';
};
const stripTestNoise = (src) =>
  String(src || '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:\\])\/\/.*$/gm, '$1')
    .replace(
      /(\b(?:test|it|describe)(?:\.(?:only|skip|todo|concurrent))?\s*\(\s*)(['"`])(?:\\.|(?!\2)[\s\S])*?\2(\s*,)/g,
      '$1"__T__"$3',
    );

export function inspectProjectFullAcceptRobot(projectDir, profile = null) {
  const res = inspectRobotBase(projectDir, profile);
  const root = resolve(projectDir);
  const validEntries = [];
  const invalidEntries = [...res.invalidEntries];
  const byPlatform = { all: [], desktop: [], android: [], web: [], server: [] };
  for (const e of res.validEntries) {
    const abs = e.scriptPath ? join(root, e.scriptPath) : '';
    if (abs && existsSync(abs)) {
      const body = readFileSync(abs, 'utf8')
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/(^|[^:])\/\/.*$/gm, '$1')
        .replace(/^\s*#.*$/gm, '')
        .trim();
      if (body.length < 40 || !REAL_ROBOT_SIGNAL_RE.test(body)) {
        invalidEntries.push({ ...e, reason: `EMPTY_OR_STUB_ROBOT_SCRIPT:${e.scriptPath}` });
        continue;
      }
    }
    validEntries.push(e);
    (byPlatform[e.platform] || byPlatform.all).push(e);
  }
  return { ...res, validEntries, invalidEntries, byPlatform };
}

function resolveRobotReq(root, override = undefined) {
  const profile = loadProjectProfile(root);
  const robotReadiness = inspectProjectFullAcceptRobot(root, profile);
  const appPlatforms = detectProjectRealPlatforms(root, profile);
  const cmds = profile?.commands;
  const hasRel = Boolean(
    isPlainObject(cmds) &&
    ['release', 'candidateBuild', 'buildRelease', 'package', 'dist'].some((k) => {
      const v = cmds[k];
      return (
        (typeof v === 'string' && v.trim()) || (Array.isArray(v) && v.some((x) => typeof x === 'string' && x.trim()))
      );
    }),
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
            ? `全功能检测机器人配置无效 (${robotReadiness.invalidEntries.map((x) => `${x.command}:${x.reason}`).join('; ')})`
            : '应用型项目缺少有效的全功能检测机器人配置',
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
  if (!entry && existsSync(join(root, 'package.json'))) {
    try {
      const b = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).bin;
      const fb = typeof b === 'string' ? b : isPlainObject(b) ? Object.values(b)[0] : '';
      if (typeof fb === 'string') entry = fb.replace(/^\.\//, '');
    } catch {}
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
      `---\nname: verify-${resolvedApp}\ndescription: 本地项目 ${resolvedApp} 验证与功能地图\n---\n# Launch & Doctor\n- Entry: \`${entry || 'node --test'}\`\n- ActiveSubcommand: \`${sub}\`\n- Helper: \`node ${helperScriptRel} doctor\`\n`,
      'utf8',
    );
    writeFileSync(
      featureMapPath,
      `# ${resolvedApp} 用户视角功能地图\n- 核心入口文件: \`${entry || 'N/A'}\`\n- 当前验证子命令: \`${sub}\`\n- 自动化驱动脚本: \`${helperScriptRel}\`\n`,
      'utf8',
    );
    if (!existsSync(helperScriptAbs))
      writeFileSync(
        helperScriptAbs,
        [
          "import { existsSync, mkdirSync, writeFileSync } from 'node:fs';",
          "import { spawnSync } from 'node:child_process';",
          "import { join, resolve } from 'node:path';",
          "const root = resolve(import.meta.dirname, '..');",
          `const entry = ${JSON.stringify(entry)};`,
          `const sub = ${JSON.stringify(sub)};`,
          "if (entry && !existsSync(join(root, entry))) { console.error('ENTRY_MISSING:' + entry); process.exit(1); }",
          "const run = entry ? spawnSync(process.execPath, [join(root, entry), sub], { cwd: root, encoding: 'utf8' }) : { status: 0, stdout: 'ok' };",
          "mkdirSync(join(root, '.audit'), { recursive: true });",
          `writeFileSync(join(root, '.audit', 'verify-${resolvedApp}-evidence.json'), JSON.stringify({ ok: run.status === 0, entry, sub, stdout: run.stdout }, null, 2));`,
          'process.exit(run.status ?? 0);',
          '',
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
  const line1 = `成品交付：${scrubText(outcomeSummary)}（保持原有成熟操作习惯，零新增按钮/确认/开关/固定等待）。`;
  const defParts = [
    ...(deferredRequirements.length
      ? [`延后需求 ${deferredRequirements.map((d) => `${d.id}(${d.phase || 'phase-2'})`).join('、')}`]
      : []),
    ...(deferredPlatforms.length ? [`延后平台 ${deferredPlatforms.join('、')}`] : []),
  ];
  const line2 = `实测与证据：真实通过用例 ${passedTestsCount} 项（0 跳过 / 0 待办）${cleanReplayVerified ? '，干净副本复跑通过' : ''}，构建指纹 ${(manifestSha256 || '').slice(0, 12)}${unverifiedItems.length ? `；未测/受限项：${unverifiedItems.join('、')}` : ''}${defParts.length ? `；分期延后：${defParts.join('，')}` : ''}，证据：${evidencePath}。`;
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
  let manifest;
  try {
    manifest = JSON.parse(readFileSync(mPath, 'utf8'));
  } catch {
    return { ok: false, code: 'BUNDLE_MANIFEST_CORRUPT_JSON', manifestPath: mPath };
  }
  const exp = isPlainObject(manifest?.files) ? manifest.files : null;
  if (!exp || !Object.keys(exp).length) return { ok: false, code: 'BUNDLE_MANIFEST_EMPTY_FILES' };
  const actualFiles = {};
  const crlfFiles = [];
  const forbiddenFound = [];
  const symlinksFound = [];
  const emptyDirsFound = [];
  const forbidSet = new Set((forbiddenNames || []).map((n) => String(n).toLowerCase()));
  const walk = (dir) => {
    const ents = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    if (dir !== root && !ents.length) emptyDirsFound.push(relative(root, dir).replace(/\\/g, '/'));
    for (const ent of ents) {
      const full = join(dir, ent.name);
      const rel = relative(root, full).replace(/\\/g, '/');
      if (forbidSet.has(ent.name.toLowerCase()) || PRIVATE_BUNDLE_RES.some((r) => r.test(rel.toLowerCase()))) {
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
  const actualKeys = Object.keys(actualFiles);
  const expKeys = Object.keys(exp);
  const missingFiles = expKeys.filter((k) => !Object.hasOwn(actualFiles, k));
  if (actualKeys.length < minFileCount)
    return {
      ok: false,
      code: 'BUNDLE_EMPTY_OR_INCOMPLETE',
      actualFileCount: actualKeys.length,
      expectedFileCount: expKeys.length,
      missingFiles,
    };
  const extraFiles = actualKeys.filter((k) => !Object.hasOwn(exp, k));
  const hashMismatches = expKeys
    .filter((k) => Object.hasOwn(actualFiles, k) && actualFiles[k] !== exp[k])
    .map((k) => ({ path: k, expected: exp[k], actual: actualFiles[k] }));
  const actualTreeSha256 = sha256Text(JSON.stringify(actualFiles));
  const expectedTreeSha256 = manifest.pluginTreeSha256 || sha256Text(JSON.stringify(exp));
  const ok =
    !forbiddenFound.length &&
    !symlinksFound.length &&
    !emptyDirsFound.length &&
    !crlfFiles.length &&
    !missingFiles.length &&
    !extraFiles.length &&
    !hashMismatches.length &&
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
      [...(Array.isArray(rDoc.qaReportPaths) ? rDoc.qaReportPaths : []), rDoc.qaReportPath, rDoc.reportPath]
        .filter((p) => typeof p === 'string' && p.trim())
        .map((p) => (isAbsolute(p.trim()) ? resolve(p.trim()) : resolve(rootAbs, p.trim()))),
    ),
  ];
  const loadedQaDocs = [];
  if (qaPaths.length) {
    if (qaPaths.some((p) => !existsSync(p))) return fail('RECEIPT_QA_REPORT_MISSING', primaryCmd);
    for (const rp of qaPaths) {
      let ld;
      try {
        ld = JSON.parse(readFileSync(rp, 'utf8'));
      } catch {
        return fail('RECEIPT_QA_REPORT_INVALID_JSON', primaryCmd);
      }
      if (!isPlainObject(ld) || ld.ok === false || /^(?:fail|failed|error|aborted|red)$/i.test(String(ld.status || '')))
        return fail('RECEIPT_QA_REPORT_NOT_PASSED', primaryCmd);
      loadedQaDocs.push(ld);
    }
    const qr = auditQaReport({
      reportPaths: qaPaths,
      projectDir: rootAbs,
      auditDir,
      options: { ...qaAuditOptions, requireStructuredRuntimeEvidence: true },
    });
    if (!qr.ok || qr.violationCount > 0)
      return fail(`RECEIPT_QA_REPORT_FAKE_GREEN:${Object.keys(qr.summaryByCode).join(',') || qr.code}`, primaryCmd);
  } else if (effMode === 'full-accept') {
    if (Number(rDoc.schema || 0) < 4) return fail('RECEIPT_LEGACY_SCHEMA_REQUIRES_VERIFIED_QA_REPORT', primaryCmd);
    const selfDoc = { ...rDoc, scope: 'full-accept' };
    delete selfDoc.qaAudit;
    const sr = auditQaReport({
      reports: [{ source: 'receipt-inline', data: selfDoc }],
      projectDir: rootAbs,
      auditDir,
      options: { ...qaAuditOptions, requireStructuredRuntimeEvidence: true },
    });
    if (!sr.ok || sr.violationCount > 0)
      return fail(
        `RECEIPT_MISSING_VERIFIED_QA_EVIDENCE:${Object.keys(sr.summaryByCode).join(',') || sr.code}`,
        primaryCmd,
      );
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
    let rDoc;
    try {
      rDoc = JSON.parse(readFileSync(fi.path, 'utf8'));
    } catch {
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
        ? `全功能回执全部无效 (${rejectedReceipts.map((r) => `${basename(r.path)}:${r.reason}`).join('; ')})`
        : `受影响平台缺少有效全功能回执 (${uncovered.join(', ')})`,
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
  const manifestPath = rawExp
    ? isAbsolute(rawExp)
      ? resolve(rawExp)
      : resolve(rootAbs, rawExp)
    : join(auditDir, `requirement-bindings-${taskId}.json`);
  const empty = { verifiedByReqId: new Map(), boundPlatforms: new Set() };
  const fail = (errors, reason) => ({
    present: true,
    ok: false,
    code: 'DELIVERY_BINDING_MANIFEST_INVALID',
    manifestPath,
    ...empty,
    errors,
    reason,
  });
  if (!existsSync(manifestPath))
    return rawExp
      ? fail([`绑定清单不存在: ${rawExp}`], `工程绑定清单不存在: ${rawExp}`)
      : { present: false, ok: true, manifestPath: null, ...empty, errors: [] };
  let doc;
  try {
    doc = JSON.parse(readFileSync(manifestPath, 'utf8'));
  } catch {
    return fail(['JSON 解析失败'], '工程绑定清单 JSON 解析失败');
  }
  if (
    !isPlainObject(doc) ||
    doc.schema !== 1 ||
    doc.taskId !== contract?.taskId ||
    Number(doc.contractRevision) !== Number(contract?.revision || 1) ||
    !Array.isArray(doc.bindings)
  )
    return fail(['清单头字段或 contractRevision 不匹配'], '工程绑定清单头校验失败');
  const frozenFiles = passDoc?.frozenFiles || {};
  const frozenKeys = new Set(Object.keys(frozenFiles));
  const verifiedByReqId = new Map();
  const boundPlatforms = new Set();
  const errors = [];
  const normArr = (a) =>
    (Array.isArray(a) ? a : [])
      .map((x) =>
        String(x || '')
          .replace(/\\/g, '/')
          .replace(/^\.\//, '')
          .trim(),
      )
      .filter(Boolean);
  for (let i = 0; i < doc.bindings.length; i++) {
    const b = doc.bindings[i];
    if (!isPlainObject(b) || typeof b.reqId !== 'string' || !b.reqId.trim()) {
      errors.push(`bindings[${i}] 缺少 reqId`);
      continue;
    }
    const reqId = b.reqId.trim();
    const itemErr = [];
    let validKinds = 0;
    const biz = normArr(b.businessFiles);
    const tFiles = normArr(b.testFiles);
    const tCases = (Array.isArray(b.testCases) ? b.testCases : []).map((c) => String(c || '').trim()).filter(Boolean);
    for (const bf of biz)
      if (!frozenKeys.has(bf) || !existsSync(join(rootAbs, bf))) itemErr.push(`businessFile 无效: ${bf}`);
    if (tCases.length || tFiles.length) {
      const missC = tCases.filter((c) => !allPassedCases.includes(c) && !hasMatchedCaseIdentity(c, allPassedCases));
      const badF = tFiles.filter((f) => !frozenKeys.has(f) || !existsSync(join(rootAbs, f)));
      if (!tCases.length || !tFiles.length) itemErr.push('testCases 与 testFiles 须同时提供');
      else {
        if (missC.length) itemErr.push(`testCases 未通过: ${missC.join(',')}`);
        if (badF.length) itemErr.push(`testFiles 无效: ${badF.join(',')}`);
        if (!missC.length && !badF.length) validKinds++;
      }
    }
    const receipts = (Array.isArray(b.runtimeReceipts) ? b.runtimeReceipts : [])
      .map((p) => String(p || '').trim())
      .filter(Boolean);
    if (receipts.length) {
      let okAll = true;
      for (const rp of receipts) {
        const abs = isAbsolute(rp) ? resolve(rp) : resolve(rootAbs, rp);
        if (!existsSync(abs)) {
          itemErr.push(`runtimeReceipt 不存在: ${rp}`);
          okAll = false;
          continue;
        }
        try {
          const chk = validateReceiptCore(JSON.parse(readFileSync(abs, 'utf8')), {
            root: rootAbs,
            auditDir,
            passDoc,
            currentHashes: frozenFiles,
            mode: /^runtime-verify-full-accept(?:-[a-z0-9_-]+)?\.json$/i.test(basename(abs))
              ? 'full-accept'
              : 'binding',
          });
          if (!chk.ok) {
            itemErr.push(`runtimeReceipt 无效 (${chk.reason})`);
            okAll = false;
          }
        } catch {
          itemErr.push(`runtimeReceipt JSON 损坏: ${rp}`);
          okAll = false;
        }
      }
      if (okAll) validKinds++;
    }
    const qas = (Array.isArray(b.qaReports) ? b.qaReports : []).map((p) => String(p || '').trim()).filter(Boolean);
    if (qas.length) {
      const rQa = qas.map((p) => (isAbsolute(p) ? resolve(p) : resolve(rootAbs, p)));
      if (rQa.some((p) => !existsSync(p))) itemErr.push('qaReport 不存在');
      else if (!auditQaReport({ reportPaths: rQa, projectDir: rootAbs }).ok) itemErr.push('qaReport 假绿');
      else validKinds++;
    }
    if (!validKinds && !itemErr.length) itemErr.push('缺少真实可执行证据（禁止仅凭 note 放行）');
    if (itemErr.length) {
      errors.push(`${reqId}: ${itemErr.join('；')}`);
      continue;
    }
    verifiedByReqId.set(reqId, {
      reqId,
      verificationSource: 'engineering_binding_manifest',
      manifestPath,
      testCases: tCases,
      testFiles: tFiles,
      runtimeReceipts: receipts,
      qaReports: qas,
      businessFiles: biz,
      executedTests: tFiles.length ? tFiles : allExecutedFiles,
      ...(typeof b.note === 'string' && b.note.trim() ? { note: scrubText(b.note.trim()) } : {}),
    });
    for (const p of Array.isArray(b.platforms) ? b.platforms : [])
      if (typeof p === 'string' && p.trim()) boundPlatforms.add(p.trim());
  }
  return {
    present: true,
    ok: !errors.length,
    code: errors.length ? 'DELIVERY_BINDING_MANIFEST_INVALID' : 'OK',
    manifestPath,
    verifiedByReqId,
    boundPlatforms,
    errors,
    ...(errors.length ? { reason: `工程绑定清单条款校验失败: ${errors.join(' | ')}` } : {}),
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
  const results = [];
  const failedEntries = [];
  const unverifiedEntries = [];
  const testBlob = (executedTestSources || []).join('\n');
  const rec = (bucket, obj) => {
    results.push(obj);
    if (bucket) bucket.push(obj);
  };
  for (const e of declared) {
    if (e.kind === 'unresolved_command') {
      rec(unverifiedEntries, {
        entryId: e.id,
        rawSpec: e.rawSpec,
        status: 'unverified',
        code: e.unparseableReason || 'ENTRYPOINT_UNRESOLVED_OR_UNVERIFIED',
        reason: `无法解析入口命令: ${e.rawSpec}`,
      });
      continue;
    }
    if (e.pathOutOfBounds) {
      rec(failedEntries, {
        entryId: e.id,
        rawSpec: e.rawSpec,
        status: 'failed',
        code: 'ENTRYPOINT_PATH_OUT_OF_BOUNDS',
        reason: `入口越界: ${e.rawSpec}`,
      });
      continue;
    }
    const inside = e.scriptRelPath ? resolveSafePathInsideRoot(root, e.scriptRelPath) : null;
    if (!(e.scriptRelPath ? Boolean(inside?.ok && safeIsFile(inside.absPath)) : Boolean(e.existsInProject))) {
      rec(failedEntries, {
        entryId: e.id,
        rawSpec: e.rawSpec,
        status: 'failed',
        code: 'ENTRYPOINT_MISSING',
        reason: `指定入口不存在: ${e.rawSpec}`,
      });
      continue;
    }
    const cleanTestBody = stripTestNoise(testBlob);
    const epRelEsc = e.scriptRelPath ? e.scriptRelPath.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : '';
    const epBaseEsc = e.scriptRelPath ? basename(e.scriptRelPath).replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : '';
    const epInvokedInTest = Boolean(
      e.scriptRelPath &&
      new RegExp(
        `(?:\\b(?:import|require|spawn(?:Sync)?|execFile(?:Sync)?|exec(?:Sync)?|fork)\\b[^\\n;]{0,160}${epBaseEsc}|['"\`](?:[^'"\`\\r\\n]*[\\\\/])?${epRelEsc}['"\`])`,
        'i',
      ).test(cleanTestBody) &&
      /\b(?:import|require|spawn(?:Sync)?|execFile(?:Sync)?|exec(?:Sync)?|fork)\b/.test(cleanTestBody),
    );
    if (epInvokedInTest) {
      rec(null, {
        entryId: e.id,
        rawSpec: e.rawSpec,
        scriptRelPath: inside?.relPath || e.scriptRelPath,
        status: 'verified',
        verificationSource: 'test_suite_verified',
      });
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
          ? rec(null, {
              entryId: e.id,
              rawSpec: e.rawSpec,
              scriptRelPath: inside.relPath,
              status: 'verified',
              verificationSource: 'sandbox_entrypoint_probe',
            })
          : rec(failedEntries, {
              entryId: e.id,
              rawSpec: e.rawSpec,
              scriptRelPath: inside.relPath,
              status: 'failed',
              code: missOut.length ? 'ENTRYPOINT_OUTPUT_MISSING_OR_STALE' : 'ENTRYPOINT_REQUIRED_ARGS_CALL_FAILED',
              reason: missOut.length ? `未写出目标文件: ${missOut.join(', ')}` : `退出码非 0 (${run.status})`,
            });
        continue;
      } finally {
        try {
          rmSync(sb, { recursive: true, force: true });
        } catch {}
      }
    }
    rec(unverifiedEntries, {
      entryId: e.id,
      rawSpec: e.rawSpec,
      scriptRelPath: inside?.relPath || e.scriptRelPath,
      status: 'unverified',
      code: 'ENTRYPOINT_NOT_VERIFIED_UNEXECUTED',
      reason: `入口 ${e.rawSpec} 未在测试中被调用且无法安全自动探测`,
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
  return failedEntries.length
    ? {
        ok: false,
        code: failedEntries[0].code,
        results,
        failedEntries,
        unverifiedEntries,
        evidencePath,
        reason: failedEntries.map((x) => x.reason).join('；'),
      }
    : unverifiedEntries.length
      ? {
          ok: false,
          code: 'DELIVERY_ENTRYPOINT_UNVERIFIED',
          results,
          failedEntries,
          unverifiedEntries,
          evidencePath,
          reason: unverifiedEntries.map((x) => x.reason).join('；'),
        }
      : { ok: true, code: 'ENTRYPOINTS_VERIFIED', results, failedEntries: [], unverifiedEntries: [], evidencePath };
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

function scanBalancedBlock(text, startIdx, openCh, closeCh, quoteChars = '"\'`') {
  let d = 0;
  let q = '';
  for (let i = startIdx; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '\\') i++;
      else if (c === q) q = '';
    } else if (quoteChars.includes(c)) q = c;
    else if (c === openCh) d++;
    else if (c === closeCh && --d === 0) return i;
  }
  return -1;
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

function evaluateNativeClauseSet({
  root,
  reqs,
  contract,
  executedFiles,
  allPassedCases,
  runnerKind,
  bizArtifacts,
  hasCounterfactual,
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
  const parseCall = (expr, binds) => {
    const u = String(expr || '')
      .trim()
      .replace(/^(?:equals|is|same)\s*\(([\s\S]*)\)$/, '$1')
      .trim();
    const m = /^(?:[A-Za-z_][A-Za-z0-9_]*(?:::\s*|\.))?([A-Za-z_][A-Za-z0-9_]*)\s*\(([\s\S]*)\)$/.exec(u);
    return m && !/^(?:equals|is|same|Some|Ok|Err|int|float|str|String|Vec)$/i.test(m[1])
      ? { callee: m[1], argsRaw: m[2].trim(), argsNumbers: numsOf(m[2]), argsStrings: strsOf(m[2]) }
      : /^[A-Za-z_][A-Za-z0-9_]*$/.test(u) && binds.has(u)
        ? parseCall(binds.get(u), new Map())
        : null;
  };
  const assertions = [];
  const pushFact = (tf, tc, lhs, rhs, binds, neg, raw) => {
    const lc = parseCall(lhs, binds);
    const rc = !lc ? parseCall(rhs, binds) : null;
    const ci = lc || rc;
    const exp = String(rc && !lc ? lhs : rhs || '')
      .trim()
      .replace(/^(?:equals|is|same)\s*\(([\s\S]*)\)$/, '$1')
      .trim();
    const act = rc && !lc ? rhs : lhs;
    assertions.push({
      testFile: tf,
      testCase: tc,
      callee: ci?.callee || null,
      exprIdentifiers: [...new Set([...(ci?.callee ? [ci.callee] : []), ...idsOf(lhs), ...idsOf(rhs)])],
      argsRaw: ci?.argsRaw ?? String(act || '').trim(),
      argsNumbers: ci ? ci.argsNumbers : numsOf(act),
      argsStrings: ci ? ci.argsStrings : strsOf(act),
      expectedRaw: exp,
      expectedNumbers: numsOf(exp),
      expectedStrings: strsOf(exp),
      isNegativeGuard: Boolean(neg),
      rawAssertion: String(raw || '')
        .trim()
        .slice(0, 200),
    });
  };
  const pushExpr = (tf, tc, expr, defExp, binds, forceNeg, raw) => {
    const eq = /^([\s\S]+?)\s*(==|!=)\s*([\s\S]+)$/.exec(expr);
    eq
      ? pushFact(tf, tc, eq[1], eq[3], binds, eq[2] === '!=' || forceNeg, raw)
      : pushFact(tf, tc, expr, defExp, binds, forceNeg, raw);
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
  for (const rel of executedFiles || []) {
    const full = join(root, rel);
    if (!existsSync(full)) continue;
    const src = readFileSync(full, 'utf8');
    const bodies = [];
    if (runnerKind === 'pytest' || runnerKind === 'unittest' || rel.endsWith('.py')) {
      const ls = src.replace(/^[ \t]*#.*$/gm, '').split(/\r?\n/);
      for (let i = 0; i < ls.length; i++) {
        const m = /^([ \t]*)(?:async\s+)?def\s+(test_[A-Za-z0-9_]+)\s*\([^)]*\)\s*:/.exec(ls[i]);
        if (!m) continue;
        const tc = matchTc(m[2], 'py');
        let j = i + 1;
        const blk = [];
        while (j < ls.length && (!ls[j].trim() || /^([ \t]*)/.exec(ls[j])[1].length > m[1].length)) blk.push(ls[j++]);
        if (tc) bodies.push({ tc, body: blk.join('\n'), shouldPanic: false });
        i = j - 1;
      }
    } else {
      const cl = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(?<!:)\/\/.*$/gm, '');
      if (runnerKind === 'cargo' || rel.endsWith('.rs'))
        for (const m of cl.matchAll(
          /((?:#\[[^\]]*\]\s*)*#\[\s*(?:(?:tokio::)?test|rstest|test_case)\b[^\]]*\](?:\s*#\[[^\]]*\])*)\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)[^{]*\{/g,
        )) {
          const tc = matchTc(m[2], 'rs');
          const bs = m.index + m[0].length - 1;
          const end = scanBalancedBlock(cl, bs, '{', '}', '"');
          if (tc && end > bs)
            bodies.push({ tc, body: cl.slice(bs + 1, end), shouldPanic: /#\[\s*should_panic\b/.test(m[1] || '') });
        }
      else if (runnerKind === 'flutter' || rel.endsWith('.dart'))
        for (const m of cl.matchAll(/\b(?:test|testWidgets)\s*\(\s*(['"`])((?:\\.|(?!\1)[^\\\r\n])+)\1\s*,/g)) {
          const tc = matchTc(m[2].trim(), 'dart');
          const op = cl.indexOf('(', m.index);
          const end = scanBalancedBlock(cl, op, '(', ')');
          if (tc && end > op) bodies.push({ tc, body: cl.slice(op, end + 1), shouldPanic: false });
        }
    }
    for (const { tc, body, shouldPanic } of bodies) {
      const binds = new Map();
      if (runnerKind === 'pytest' || runnerKind === 'unittest') {
        for (const bm of body.matchAll(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^\r\n]+)$/gm))
          binds.set(bm[1], bm[2].trim());
        for (const c of extractParenCalls(
          body,
          /\bself\.(assertEqual|assertAlmostEqual|assertNotEqual|assertTrue|assertFalse|assertRaises)\s*\(/g,
        )) {
          const p = splitTopArgs(c.inner);
          if ((c.kind === 'assertEqual' || c.kind === 'assertAlmostEqual') && p.length >= 2)
            pushFact(rel, tc, p[0], p[1], binds, false, c.raw);
          else if (c.kind === 'assertNotEqual' || c.kind === 'assertRaises')
            pushFact(rel, tc, p[0] || '', p[1] || '', binds, true, c.raw);
          else if (p.length)
            pushExpr(rel, tc, p[0], c.kind === 'assertTrue' ? 'True' : 'False', binds, c.kind === 'assertFalse', c.raw);
        }
        for (const am of body.matchAll(/^\s*assert\s+([^\r\n]+)$/gm))
          pushExpr(rel, tc, am[1].split(/,(?=\s*['"])/)[0].trim(), 'True', binds, false, am[0]);
        if (/\bpytest\.raises\s*\(/.test(body)) pushFact(rel, tc, body, 'raises', binds, true, 'pytest.raises(...)');
      } else if (runnerKind === 'cargo') {
        for (const bm of body.matchAll(/\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*:[^=]+)?\s*=\s*([^;]+);/g))
          binds.set(bm[1], bm[2].trim());
        if (shouldPanic) pushFact(rel, tc, body, 'should_panic', binds, true, '#[should_panic]');
        for (const c of extractParenCalls(body, /\b((?:debug_)?assert(?:_eq|_ne)?)!\s*\(/g)) {
          const p = splitTopArgs(c.inner);
          const k = c.kind.replace(/^debug_/, '');
          if ((k === 'assert_eq' || k === 'assert_ne') && p.length >= 2)
            pushFact(rel, tc, p[0], p[1], binds, k === 'assert_ne', c.raw);
          else if (k === 'assert' && p.length) {
            const mm = /^matches!\s*\(([\s\S]+)\)$/.exec(p[0].trim());
            const mp = mm ? splitTopArgs(mm[1]) : null;
            mp && mp.length >= 2
              ? pushFact(rel, tc, mp[0], mp.slice(1).join(', '), binds, false, c.raw)
              : pushExpr(rel, tc, p[0], 'true', binds, false, c.raw);
          }
        }
        for (const c of extractParenCalls(body, /\b(assert_[a-z0-9_]+)\s*\(/gi))
          if (!/^assert_(?:eq|ne)$/i.test(c.kind)) {
            const p = splitTopArgs(c.inner);
            if (p.length) pushFact(rel, tc, p[0], p[1] || c.kind, binds, false, c.raw);
          }
      } else if (runnerKind === 'flutter') {
        for (const bm of body.matchAll(
          /\b(?:final|var|const|[A-Za-z_][A-Za-z0-9_<>?]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);/g,
        ))
          binds.set(bm[1], bm[2].trim());
        for (const c of extractParenCalls(body, /\b(expect)\s*\(/g)) {
          const p = splitTopArgs(c.inner);
          if (p.length >= 2) pushFact(rel, tc, p[0], p[1], binds, /\b(?:throws|isNot|isFalse)\b/i.test(p[1]), c.raw);
        }
      }
    }
  }
  const bizSyms = [
    ...new Set(
      bizArtifacts
        .filter((r) => SOURCE_CODE_EXT_RE.test(r) && existsSync(join(root, r)))
        .flatMap((r) =>
          [
            ...readFileSync(join(root, r), 'utf8').matchAll(
              /\b(?:def|pub\s+fn|fn|const|final|var|class|struct)\s+([A-Za-z_][A-Za-z0-9_]*)\b/g,
            ),
          ].map((m) => m[1]),
        )
        .filter((id) => !NATIVE_STOP.has(id.toLowerCase())),
    ),
  ];
  const bizSet = new Set(bizSyms.map((s) => s.toLowerCase()));
  const symsOf = (t) => {
    const s = String(t || '');
    const cjk = /[\u4e00-\u9fa5]/.test(s);
    const exp = new Set(
      [...s.matchAll(/`([A-Za-z_][A-Za-z0-9_]*)`/g), ...s.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)].map(
        (m) => m[1],
      ),
    );
    return [
      ...new Set(
        [...s.matchAll(/\b([A-Za-z_][A-Za-z0-9_]{2,})\b/g)]
          .map((m) => m[1])
          .filter((id) => {
            const l = id.toLowerCase();
            if (NATIVE_STOP.has(l)) return false;
            const ie = exp.has(id);
            const ib = bizSet.has(l);
            return (
              !((/^[A-Z0-9]{2,}$/.test(id) || (cjk && /^[A-Z][a-z]+$/.test(id))) && !ie && !ib) &&
              (ie || ib || /_/.test(id) || /[a-z][A-Z]/.test(id) || /^[a-z][a-z0-9]{2,}$/.test(id))
            );
          }),
      ),
    ];
  };
  const ioPairsOf = (cl) => {
    const out = [];
    const seen = new Set();
    for (const re of [
      /(?:输入|传入|参数|金额|价格|原价|值为?|给(?:定)?|input|given)\s*(?:为|是|=)?\s*(-?\d+(?:\.\d+)?)[^，,。；;\n]{0,16}?(?:必须|应该|应当|应|要|需|需要|must|should)?\s*(?:返回|输出|等于|得到|结果为|结果是|为|是|return(?:s)?|output(?:s)?|equal(?:s)?|yield(?:s)?|=|->|=>|→)\s*(-?\d+(?:\.\d+)?)/gi,
      /(-?\d+(?:\.\d+)?)\s*(?:->|=>|→)\s*(-?\d+(?:\.\d+)?)/g,
    ])
      for (const m of String(cl || '').matchAll(re)) {
        const k = `${m[1]}->${m[2]}`;
        if (!seen.has(k)) {
          seen.add(k);
          out.push({ input: Number(m[1]), expected: Number(m[2]) });
        }
      }
    return out;
  };
  const cSyms = [...new Set([...symsOf(contract?.plainRequest || ''), ...reqs.flatMap((r) => symsOf(r.clause))])];
  const plans = reqs.map((req) => {
    const sem = analyzeRequirementClauseSemantics(req);
    const cs = symsOf(req.clause);
    const pairs = ioPairsOf(req.clause);
    return {
      req,
      sem,
      targets: cs.length ? cs : cSyms.length ? cSyms : bizSyms,
      pairs,
      isAgg: !pairs.length && reqs.some((o) => o.id !== req.id && ioPairsOf(o.clause).length > 0),
    };
  });
  const byId = new Map();
  const unv = (gapReason) => ({ status: 'unverified', boundCases: [], boundAssertions: [], gapReason });
  const pack = (hits, tag) => ({
    status: 'verified',
    verificationSource: `native_${runnerKind}_${tag}${hasCounterfactual ? '_with_counterfactual' : ''}`,
    boundCases: [...new Set(hits.map((a) => a.testCase))],
    boundAssertions: hits.map((a) => ({
      testCase: a.testCase,
      callee: a.callee,
      argsRaw: a.argsRaw,
      expectedRaw: a.expectedRaw,
    })),
  });
  const childPending = (p) =>
    plans.some((c) => c.req.id !== p.req.id && c.pairs.length && byId.get(c.req.id)?.status !== 'verified');
  const evalP = (p, chkChild) => {
    const tl = new Set(p.targets.map((s) => s.toLowerCase()));
    const rel = assertions.filter(
      (a) =>
        !tl.size ||
        (a.callee && tl.has(a.callee.toLowerCase())) ||
        a.exprIdentifiers.some((id) => tl.has(id.toLowerCase())),
    );
    if (!assertions.length || !rel.length)
      return unv(
        !assertions.length ? `原生 ${runnerKind} 未提取到可核验断言` : `断言未覆盖目标符号 (${p.targets.join(', ')})`,
      );
    if (p.pairs.length) {
      const hits = [];
      const miss = [];
      for (const pr of p.pairs) {
        const h = rel.find(
          (a) =>
            !a.isNegativeGuard &&
            a.argsNumbers.some((n) => Math.abs(n - pr.input) <= 1e-6) &&
            a.expectedNumbers.some((n) => Math.abs(n - pr.expected) <= 1e-6),
        );
        h ? hits.push(h) : miss.push(`${pr.input}->${pr.expected}`);
      }
      return miss.length ? unv(`缺少指定 IO 断言: ${miss.join(', ')}`) : pack(hits, 'io_bound');
    }
    const eo = p.sem.structuredRule?.expectedOutcome;
    if (eo) {
      const hits = rel.filter(
        (a) =>
          !a.isNegativeGuard &&
          a.argsNumbers.length &&
          a.expectedNumbers.length &&
          (eo.kind === 'multiply_ratio'
            ? a.argsNumbers.some(
                (x) =>
                  Math.abs(x) > 1e-9 &&
                  a.expectedNumbers.some(
                    (y) => Math.abs(x * eo.ratio - y) <= Math.max(1e-6, Math.abs(x * eo.ratio) * 0.01),
                  ),
              )
            : eo.kind === 'add_fixed' &&
              a.argsNumbers.some((x) => a.expectedNumbers.some((y) => Math.abs(x + eo.delta - y) <= 1e-6))),
      );
      return !hits.length
        ? unv(`断言未验证期望规则 (${eo.kind})`)
        : chkChild && childPending(p)
          ? unv('关联子需求尚未全部验证通过')
          : pack(hits, 'rule_bound');
    }
    if (p.sem.numericAnchors.length) {
      const hits = rel.filter(
        (a) =>
          !a.isNegativeGuard &&
          p.sem.numericAnchors.some(
            (anc) =>
              a.argsNumbers.some((x) => Math.abs(x - anc) <= 1e-6) ||
              a.expectedNumbers.some((y) => Math.abs(y - anc) <= 1e-6) ||
              a.argsNumbers.some((x) => a.expectedNumbers.some((y) => Math.abs(Math.abs(y - x) - anc) <= 1e-6)),
          ),
      );
      return hits.length ? pack(hits, 'anchor_bound') : unv(`断言未覆盖数值约束 (${p.sem.numericAnchors.join(', ')})`);
    }
    const conc = rel.filter(
      (a) => (a.expectedNumbers.length || a.expectedStrings.length || a.isNegativeGuard) && a.expectedRaw,
    );
    return !conc.length || (chkChild && childPending(p))
      ? unv('缺少具体期望断言比对或关联子需求未通过')
      : pack(conc, 'symbol_bound');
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

function hasNonTrivialBusinessAssertion(blob) {
  const importsLocalOrRuns =
    /(?:from\s+|import\s*\(\s*|require\s*\(\s*)['"`]\.\.?\/|\b(?:spawn(?:Sync)?|exec(?:File)?(?:Sync)?|fork)\s*\(/.test(
      blob,
    );
  if (!importsLocalOrRuns) return false;
  const cleaned = blob
    .replace(
      /\bassert\.(?:deep(?:Strict)?Equal|equal|strictEqual)\s*\(\s*(?:\d+|true|false|null|undefined|['"`][^'"`]*['"`])\s*,\s*(?:\d+|true|false|null|undefined|['"`][^'"`]*['"`])\s*\)/g,
      '',
    )
    .replace(/\bassert\.ok\s*\(\s*(?:true|1|['"`][^'"`]+['"`])\s*\)/g, '')
    .replace(
      /\bexpect\s*\(\s*(?:\d+|true|false|null|undefined|['"`][^'"`]*['"`])\s*\)\.to(?:Be|Equal|StrictEqual)\s*\(\s*(?:\d+|true|false|null|undefined|['"`][^'"`]*['"`])\s*\)/g,
      '',
    );
  return /\bassert\.(?:deep(?:Strict)?Equal|equal|strictEqual|throws|rejects|ok|match|notEqual|notStrictEqual)\s*\(|\bexpect\s*\(/.test(
    cleaned,
  );
}

function checkNodeClause(req, passedCases, testSources) {
  if (!passedCases.length) return false;
  const blob = testSources.map(stripTestNoise).join('\n');
  if (!(
    /\bassert\b|\bexpect\s*\(|process\.exit\s*\(\s*[1-9]/.test(blob) &&
    /\bimport\b|\brequire\s*\(|\bspawn(?:Sync)?\b|\bexec(?:File)?(?:Sync)?\b/.test(blob)
  ))
    return false;
  const cl = String(req.clause || '');
  if (
    req.kind === 'immutability_preserve_data' ||
    (/(?:不改动|不能改动|不得改动|不能修改|不得修改|不改变|不能改变).*(?:原|输入)/.test(cl) &&
      !/(?:输出|返回).*0\s*冲突/.test(cl))
  )
    return (
      /assert\.(?:deep(?:Strict)?Equal|equal|strictEqual)\s*\(\s*(?:orig|original|input|before|snapshot|source)[A-Za-z0-9_]*\b/i.test(
        blob,
      ) || /\bdeep(?:Strict)?Equal\s*\([^)]*,\s*\[[^\]]*['"`]\s*['"`]/.test(blob)
    );
  if (req.kind === 'filter_or_constraint' && BLANK_RE.test(cl))
    return /(['"`])\s*\1/.test(blob) && /assert\.(?:deep(?:Strict)?Equal|equal|strictEqual)\s*\(/.test(blob);
  if (req.kind === 'idempotency_no_duplicate')
    return (
      (blob.match(/\[[^\]]+\]/g) || []).some((a) => {
        const it = [...a.matchAll(/(['"`])([^'"`\r\n]+)\1/g)].map((m) => m[2].trim()).filter(Boolean);
        return it.length >= 2 && new Set(it).size < it.length;
      }) || (blob.match(/\bassert\.(?:deep(?:Strict)?Equal|equal|strictEqual)\s*\(/g) || []).length >= 2
    );
  return hasNonTrivialBusinessAssertion(blob);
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

function runQaGate({ root, auditDir, taskId, qaReports = [], auditQaReports = true, qaAuditOptions = {} }) {
  if (!auditQaReports) return { blocked: false, summary: null };
  const list = Array.isArray(qaReports) ? qaReports : [];
  const inline = list.filter((x) => x && typeof x === 'object');
  const exp = list.filter((x) => typeof x === 'string' && x.trim()).map((s) => s.trim());
  const paths = exp.length || inline.length ? exp : discoverProjectQaReports(root, auditDir);
  if (!inline.length && !paths.length) return { blocked: false, summary: null };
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
        reason: `QA 报告未通过防假绿门禁 (${Object.keys(qa.summaryByCode).join(', ') || qa.code})`,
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
  if (!ci) return fail('DELIVERY_MISSING_CONTRACT', `任务 (${taskId}) 缺少正式验收单`);
  const { contract, auditDir } = ci;
  const curHashes = collectProjectSourceHashes(root);
  const metrics = readTaskInteractionMetrics(auditDir, taskId, { humanRelayCount, midTaskTechQuestions });
  const cleanUnv = (Array.isArray(unverifiedItems) ? unverifiedItems : [])
    .map((x) => String(x || '').trim())
    .filter(Boolean);
  if (cleanUnv.length)
    return fail('DELIVERY_UNVERIFIED_GAPS_REMAINING', `存在未验证缺口: ${cleanUnv.join('；')}`, {
      unverifiedItems: cleanUnv,
      metrics,
    });
  const lp = join(auditDir, `verify-latest-${taskId}.json`);
  if (existsSync(lp)) {
    try {
      const ls = JSON.parse(readFileSync(lp, 'utf8'));
      if (ls && ls.ok !== true)
        return fail('DELIVERY_INVALIDATED_BY_LATEST_FAILURE', `最新验证失败 (${ls.code})`, {
          latestFailureCode: ls.code || 'VERIFY_FAILED',
          metrics,
        });
    } catch {}
  }
  const passPath = join(auditDir, `verify-pass-${taskId}.json`);
  if (contract.readOnly) {
    const roDiff = diffHashMaps(contract.sourceSnapshotBefore, curHashes);
    if (roDiff.drifted.length)
      return fail('DELIVERY_READ_ONLY_SOURCE_MUTATED', '只读任务原项目文件变动', { drifted: roDiff.drifted });
    const uPath = join(auditDir, `verify-unexecuted-${taskId}.json`);
    if (existsSync(uPath) && !existsSync(passPath))
      return fail('READ_ONLY_VERIFICATION_UNEXECUTED_GAP', '只读环境未执行动态命令，原件已保全', {
        verificationStatus: 'UNEXECUTED',
        originalPreserved: true,
        reportPath: uPath,
      });
  }
  if (!existsSync(passPath))
    return fail('DELIVERY_MISSING_VERIFY_PASS', `缺少冻结验证通过记录 (.audit/verify-pass-${taskId}.json)`);
  const passDoc = JSON.parse(readFileSync(passPath, 'utf8'));
  if (!verifyReceiptSignature(passDoc, root))
    return fail(
      'DELIVERY_VERIFY_PASS_SIGNATURE_INVALID',
      `冻结验证通过记录 (.audit/verify-pass-${taskId}.json) 缺少有效签名或已被篡改`,
    );
  if (passDoc.invalidatedByLaterFailure || passDoc.ok !== true)
    return fail('DELIVERY_INVALIDATED_BY_LATEST_FAILURE', '最新验证未通过，旧合格废止', {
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
            outcomeSummary: `只读排查完成（${contract.plainRequest}），原项目文件 100% 零改动`,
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
    return fail('DELIVERY_STALE_VERIFY_PASS_SUPERSEDED_BY_AMENDMENT', '需求修订后尚未重验', {
      expectedRevision: contract.revision || 1,
      actualRevision: passDoc.contractRevision || 1,
    });
  const curContractSha = ci.jsonPath ? sha256File(ci.jsonPath) : null;
  if (!curContractSha || !passDoc.contractSha256 || passDoc.contractSha256 !== curContractSha)
    return fail('DELIVERY_CONTRACT_TAMPERED_OR_DRIFTED', '合同文件缺少 SHA-256 绑定或在冻结验证后被篡改/漂移', {
      expectedContractSha256: passDoc.contractSha256 || null,
      actualContractSha256: curContractSha,
    });
  const mScan = collectMandatoryRegressionEntries(root, auditDir, curHashes);
  if (!mScan.ok)
    return fail('MANDATORY_REGRESSION_MANIFEST_OR_FILE_MISSING', '回归清单损坏或文件缺失', {
      manifestIssues: mScan.issues,
    });
  const verMap = new Map((passDoc.mandatoryRegressionsVerified || []).map((x) => [x.relPath, x]));
  const execSet = new Set([...(passDoc.executedTestFiles || []), ...verMap.keys()]);
  for (const reg of mScan.entries) {
    if (!execSet.has(reg.relPath))
      return fail('DELIVERY_MANDATORY_REGRESSION_NOT_EXECUTED', `必跑回归 (${reg.relPath}) 未执行`, {
        missingRegression: reg.relPath,
      });
    if (reg.requiredCases?.length) {
      const rc = new Set([
        ...(passDoc.testSummary?.passedCases || []),
        ...(verMap.get(reg.relPath)?.passedCases || []),
      ]);
      const miss = reg.requiredCases.find((c) => !hasMatchedCaseIdentity(c, rc));
      if (miss)
        return fail('DELIVERY_MANDATORY_REGRESSION_CASE_MISSING', `必跑回归用例未通过: ${miss}`, {
          missingRegression: reg.relPath,
          missingCase: miss,
        });
    }
  }
  const fChk = verifyFrozenCandidateUnchanged(root, taskId);
  const pDrift = diffHashMaps(passDoc.frozenFiles, curHashes);
  if (!fChk.ok || pDrift.drifted.length)
    return fail('DELIVERY_EVIDENCE_INVALIDATED_BY_SOURCE_DRIFT', '验后源码发生漂移，证据失效', {
      drifted: fChk.drifted.length ? fChk.drifted : pDrift.drifted,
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
    return fail('DELIVERY_TEST_SUMMARY_NOT_STRICT_PASS', '验证存在跳过、仅语法检查或零通过', { testSummary: ts });
  const verifiedArtifacts = {};
  for (const [k, info] of Object.entries(artifactBindings || {})) {
    const p = typeof info === 'string' ? info : info?.path;
    const full = isAbsolute(String(p || '')) ? p : join(root, String(p || ''));
    if (!p || !existsSync(full)) return fail('DELIVERY_ARTIFACT_MISSING', `制品缺失: ${k}`, { artifact: k });
    if (statSync(full).isDirectory()) {
      const bc = info?.manifestPath
        ? verifyDeliveryBundleIntegrity({
            bundleDir: full,
            manifestPath: isAbsolute(info.manifestPath) ? info.manifestPath : join(root, info.manifestPath),
            requirePureLf: Boolean(info.requirePureLf),
            minFileCount: Number(info.minFileCount) || 1,
          })
        : null;
      if (bc && !bc.ok)
        return fail('DELIVERY_BUNDLE_INTEGRITY_FAILED', '打包目录完整性校验失败', { artifact: k, bundleCheck: bc });
      const df = bc ? null : collectProjectSourceHashes(full);
      const cnt = bc ? bc.actualFileCount : Object.keys(df).length;
      if (!cnt) return fail('DELIVERY_EMPTY_ARTIFACT_DIRECTORY', '制品目录为空', { artifact: k });
      verifiedArtifacts[k] = {
        path: String(p),
        treeSha256: bc ? bc.actualTreeSha256 : sha256Text(JSON.stringify(df)),
        fileCount: cnt,
      };
    } else {
      const sha = sha256File(full);
      if (info?.expectedSha256 && sha !== String(info.expectedSha256).toLowerCase())
        return fail('DELIVERY_ARTIFACT_HASH_MISMATCH', '制品哈希不匹配', { artifact: k });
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
  if (!Object.keys(verifiedArtifacts).length) return fail('DELIVERY_EMPTY_ARTIFACTS', '候选中不存在业务制品文件');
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
    return fail('DELIVERY_ALL_REQUIREMENTS_DEFERRED_REJECTED', '全部需求均已延后，拒绝签发合格', {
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
    return fail('DELIVERY_MISSING_FULL_ACCEPT_ROBOT', '缺少有效的全功能检测机器人配置', {
      taskId,
      robotReadiness,
      appPlatforms,
    });
  const testSources = allExecFiles
    .map((rel) => (existsSync(join(root, rel)) ? readFileSync(join(root, rel), 'utf8') : ''))
    .filter(Boolean);
  const totalRealPassed = Math.max(
    Number(ts.realPassedCount) || 0,
    (passDoc.mandatoryRegressionsVerified || []).reduce((a, x) => a + (Number(x.passedCount) || 0), 0),
    allPassedCases.length,
  );
  if (totalRealPassed <= 0) return fail('DELIVERY_NO_EXECUTABLE_VERIFICATION_EVIDENCE', '没有真实通过用例');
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
  const isNative =
    ['cargo', 'flutter', 'pytest', 'unittest'].includes(ts.runnerKind) &&
    Number(ts.realPassedCount || 0) >= 1 &&
    !ts.isSyntaxOnly &&
    allPassedCases.length >= 1;
  const nativeReqs = [];
  for (const req of reqs) {
    const mb = bindingManifest.verifiedByReqId.get(req.id);
    if (mb) {
      requirementBindings[req.id] = {
        clause: req.clause,
        kind: req.kind,
        verificationSource: 'engineering_binding_manifest',
        manifestPath: mb.manifestPath,
        executedTests: mb.executedTests,
        passedCases: mb.testCases,
        runtimeReceipts: mb.runtimeReceipts,
        qaReports: mb.qaReports,
        artifacts: mb.businessFiles.length ? mb.businessFiles : artKeys,
        ...(mb.note ? { note: mb.note } : {}),
      };
      continue;
    }
    const ep = requirementProofs?.[req.id];
    if (ep) {
      ep.verified === true && (!ep.testCase || allPassedCases.includes(ep.testCase))
        ? (requirementBindings[req.id] = {
            clause: req.clause,
            verifiedBy: ep.testCase || ep.evidencePath,
            artifacts: artKeys,
          })
        : unverifiedReqs.push(req.id);
      continue;
    }
    if (isNative) {
      nativeReqs.push(req);
      continue;
    }
    const epCoversReq = declaredEps.length > 0 && epCheck.ok && clauseRelatesToEntrypoint(req, declaredEps);
    if (epCoversReq || checkNodeClause(req, allPassedCases, testSources))
      requirementBindings[req.id] = {
        clause: req.clause,
        kind: req.kind,
        verificationSource: epCoversReq ? 'declared_entrypoint_probe' : 'executed_test_assertions',
        executedTests: allExecFiles,
        passedCases: allPassedCases,
        artifacts: artKeys,
      };
    else unverifiedReqs.push(req.id);
  }
  if (isNative && nativeReqs.length && !unverifiedPlatforms.length) {
    const lPath = join(auditDir, 'lessons-regression-index.json');
    let hasCf = false;
    try {
      if (existsSync(lPath))
        hasCf = JSON.parse(readFileSync(lPath, 'utf8')).some(
          (it) => it?.taskId === taskId && it.counterfactualReintroduction?.verified === true,
        );
    } catch {}
    const { assertions, byId } = evaluateNativeClauseSet({
      root,
      reqs: nativeReqs,
      contract: effContract,
      executedFiles: allExecFiles,
      allPassedCases,
      runnerKind: ts.runnerKind,
      bizArtifacts,
      hasCounterfactual: hasCf,
    });
    const reqEv = {};
    for (const req of nativeReqs) {
      const r = byId.get(req.id) || {
        status: 'unverified',
        boundCases: [],
        boundAssertions: [],
        gapReason: '未匹配原生断言',
      };
      if (r.status === 'verified') {
        requirementBindings[req.id] = {
          clause: req.clause,
          kind: req.kind,
          verificationSource: r.verificationSource,
          executedTests: allExecFiles,
          passedCases: r.boundCases,
          boundAssertions: r.boundAssertions,
          artifacts: artKeys,
        };
        reqEv[req.id] = {
          reqId: req.id,
          clause: req.clause,
          kind: req.kind,
          status: 'verified',
          verificationSource: r.verificationSource,
          passedCases: r.boundCases,
          boundAssertions: r.boundAssertions,
        };
      } else {
        unverifiedReqs.push(req.id);
        requirementGapDetails[req.id] = r.gapReason;
        reqEv[req.id] = {
          reqId: req.id,
          clause: req.clause,
          kind: req.kind,
          status: 'unverified',
          gapReason: r.gapReason,
        };
      }
    }
    requirementEvidencePath = join(auditDir, `requirement-evidence-${taskId}.json`);
    atomicWriteJson(requirementEvidencePath, {
      schema: 2,
      ok: !unverifiedReqs.length,
      taskId,
      runnerKind: ts.runnerKind,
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
      : fail('DELIVERY_PLATFORM_UNVERIFIED', `平台端缺少真实证据: ${unverifiedPlatforms.join(', ')}`, {
          unverifiedPlatforms,
          unverifiedRequirements: unverifiedReqs,
        });
  if (unverifiedReqs.length)
    return fail('DELIVERY_REQUIREMENT_UNVERIFIED', `存在未被本轮测试覆盖的需求项: ${unverifiedReqs.join(', ')}`, {
      unverifiedPlatforms: [],
      unverifiedRequirements: unverifiedReqs,
      requirementGapDetails,
      requirementEvidencePath,
    });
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
  const cbFile = join(auditDir, 'circuit-breaker.json');
  if (existsSync(cbFile)) {
    try {
      const cbObj = JSON.parse(readFileSync(cbFile, 'utf8'));
      if (cbObj && typeof cbObj === 'object' && !Array.isArray(cbObj)) {
        let cbDirty = false;
        for (const [k, v] of Object.entries(cbObj)) {
          if (v?.taskId === taskId && Number(v?.strikes || 0) > 0) {
            cbObj[k] = { ...v, strikes: 0, clearedOnDeliveryAt: new Date().toISOString() };
            cbDirty = true;
          }
        }
        if (cbDirty) writeProtectedAuditFile(root, cbFile, cbObj);
      }
    } catch {}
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
  const reg = resolveSafePathInsideRoot(root, regressionTestRelPath);
  if (!reg.ok || !existsSync(reg.absPath)) throw new Error(`LESSON_MISSING_REGRESSION_TEST:${regressionTestRelPath}`);
  if (!isAcceptedRegressionTestFile(root, reg.relPath)) throw new Error(`LESSON_NOT_A_TEST_FILE:${reg.relPath}`);
  const ff = resolveSafePathInsideRoot(root, firstFailureEvidenceRelPath);
  if (!ff.ok || !existsSync(ff.absPath))
    throw new Error(`LESSON_MISSING_FIRST_FAILURE_EVIDENCE:${firstFailureEvidenceRelPath}`);
  const fp = resolveSafePathInsideRoot(root, fixPassEvidenceRelPath);
  if (!fp.ok || !existsSync(fp.absPath)) throw new Error(`LESSON_MISSING_FIX_PASS_EVIDENCE:${fixPassEvidenceRelPath}`);
  const ffJ = JSON.parse(readFileSync(ff.absPath, 'utf8'));
  const fpJ = JSON.parse(readFileSync(fp.absPath, 'utf8'));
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
    typeof ffJ.capturedAt !== 'string' ||
    !ffJ.capturedAt.trim()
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
  if (
    fpJ.testSummary &&
    (fpJ.testSummary.skipCount > 0 ||
      fpJ.testSummary.todoCount > 0 ||
      (fpJ.testSummary.isTestRunner && fpJ.testSummary.realPassedCount <= 0))
  )
    throw new Error('LESSON_FIX_PASS_CONTAINS_SKIP_OR_ZERO_PASS');
  const fChk = verifyFrozenCandidateUnchanged(root);
  const fpDrift = diffHashMaps(fpJ.frozenFiles, collectProjectSourceHashes(root));
  if (!fChk.ok || fpDrift.drifted.length)
    throw new Error(
      `LESSON_SOURCE_DRIFTED_AFTER_VERIFY:${(fChk.drifted.length ? fChk.drifted : fpDrift.drifted).join(',') || fChk.code}`,
    );
  const curRegHash = sha256File(reg.absPath);
  if (!fpJ.frozenFiles[reg.relPath] || fpJ.frozenFiles[reg.relPath] !== curRegHash)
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
  const list = existsSync(indexPath) ? JSON.parse(readFileSync(indexPath, 'utf8')) : [];
  const item = {
    taskId: boundTaskId,
    defectId,
    active: true,
    recordedAt: new Date().toISOString(),
    symptom: scrubText(symptom),
    rootCause: scrubText(rootCause),
    regressionTestRelPath: reg.relPath,
    regressionTestSha256: curRegHash,
    ...(regressionVerifyCmd ? { regressionVerifyCmd } : {}),
    ...(Array.isArray(regressionVerifyArgs) && regressionVerifyArgs.length ? { regressionVerifyArgs } : {}),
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
    invalidateTaskVerifyPass(auditDir, taskId, 'PERMISSION_GAP_UNVERIFIED', 'permission-preflight');
    const gapPath = join(auditDir, `gap-report-${taskId}.json`);
    const payload = {
      ok: false,
      code: 'PERMISSION_GAP_UNVERIFIED',
      taskId,
      blockedBeforeExecution: !pureLocal,
      localVerificationPassed: localOk,
      unverifiedGaps: missPerms,
      recordedAt: new Date().toISOString(),
    };
    atomicWriteJson(gapPath, payload);
    return { ...payload, gapReportPath: gapPath, history: [] };
  }
  const markPass = (patch) => {
    const vp = join(auditDir, `verify-pass-${taskId}.json`);
    if (existsSync(vp))
      try {
        writeProtectedAuditFile(root, vp, { ...JSON.parse(readFileSync(vp, 'utf8')), ...patch });
      } catch {}
  };
  const history = [];
  for (let iter = 1; iter <= maxIter; iter++) {
    if (Date.now() - startedAt > maxMs) {
      invalidateTaskVerifyPass(auditDir, taskId, 'BUDGET_EXHAUSTED', 'budget-guard');
      const gapPath = join(auditDir, `gap-report-${taskId}.json`);
      atomicWriteJson(gapPath, {
        ok: false,
        code: 'BUDGET_EXHAUSTED',
        taskId,
        iterationsCompleted: iter - 1,
        elapsedMs: Date.now() - startedAt,
        history,
      });
      return { ok: false, code: 'BUDGET_EXHAUSTED', gapReportPath: gapPath, history };
    }
    const issues = [];
    const mainV = freezeAndVerifyCandidate({
      projectDir: root,
      taskId,
      verifyCmd,
      verifyArgs,
      readOnly,
      failureKey: 'primary-verify',
    });
    if (!mainV.ok) issues.push({ source: 'primary_verify', code: mainV.code, detail: mainV });
    else if (adjacentVerifyArgs?.length && !readOnly) {
      const adjV = freezeAndVerifyCandidate({
        projectDir: root,
        taskId,
        verifyCmd,
        verifyArgs: adjacentVerifyArgs,
        allowPartialDebug: true,
        failureKey: 'adjacent-healthy-verify',
      });
      if (!adjV.ok) issues.push({ source: 'adjacent_verify', code: adjV.code, detail: adjV });
      else {
        const fV = freezeAndVerifyCandidate({
          projectDir: root,
          taskId,
          verifyCmd,
          verifyArgs,
          failureKey: 'primary-verify',
        });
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
      const br = existsSync(bp) ? JSON.parse(readFileSync(bp, 'utf8')) : {};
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
