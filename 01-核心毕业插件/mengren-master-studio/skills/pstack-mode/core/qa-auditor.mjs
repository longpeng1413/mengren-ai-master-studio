import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { resolveActiveProfiles } from '../profiles/index.mjs';
import {
  hasOwn,
  isArr,
  isPlainObject,
  loadProjectProfile,
  normRelPosix,
  normalizePathKey,
  resolveSafePathInsideRoot,
  safeReadJson,
  sha256File,
  sp,
  toMs,
  toSet,
  verifyReceiptSignature,
} from './fs-safety.mjs';
import { splitShellSegments } from './shell-parse.mjs';
import { classifyQaReportSurface, extractNodeCommands, formatCommandTokens } from './surface.mjs';
import { inspectImageFileSync } from './visual-audit.mjs';
import { QA_CORRUPTION_SKIP_KEYS, QA_UI_TEXT_FIELD_RE, detectTextCorruption } from './mojibake-audit.mjs';

const isNum = (v) => typeof v === 'number' && Number.isFinite(v);

const trimStr = (v) => (typeof v === 'string' ? v.trim() : '');

const STATUS_KEYS = sp('status result verdict state outcome');

const INTERNAL_AUDIT_RE =
  /^(?:contract|runtime-verify|verify-(?:latest|pass|unexecuted)|debug-verify|first-(?:(?:requirement|entrypoint)-)?failure|(?:entrypoint|requirement)-evidence|delivery-qualified|gap-report|rework-feedback|premise-check|frozen-manifest|lessons-(?:regression-)?index|regression-gate|qa-audit|gate-circuit-breaker|blocker-report)(?:-.+)?\.json$/i;

const QA_REPORT_RE =
  /^(?:verify-.+-evidence|.*(?:qa|e2e|robot|monkey|chaos|accept(?:ance)?).*report.*|qa-evidence-.*)\.json$/i;

const RUNTIME_RECEIPT_FILE_RE = /^runtime-verify-.+\.json$/i;

const POS_TEL_RE =
  /^(?:total(?:Observed|(?:Backend|Network)?Req(?:s|uests))|(?:observed|captured)(?:Req(?:s|uests)|Events)|(?:matched|network)Events|(?:requests|httpRequests|wsMessages)Observed|backendRequestsTotal|telemetryCount)$/i;

const NEG_NET_RE =
  /^(?:(?:max|forbidden|prohibited|blocked|leaked|storm|unexpected|unauthorized|redundant|duplicate)Req(?:s|uests)|forbiddenEndpointReqs|restPolls?|restPollCount|pollCount|rateLimit429Count)$/i;

const UNRES_RATIO_RE = /^(?:unresolved|unparsed|parseError|dropped)Ratio$/i;

const UNRES_CNT_RE = /^(?:unresolved|unparsed|parseError|dropped)Count$/i;

const RES_CNT_RE = /^(?:resolved|parsed|matched|valid)Count$/i;

const NET_TEXT_RE =
  /(?:network|http|api|rest|fetch|xhr|backend|request|reqs?\b|poll|storm|forbidden|leak|rate.?limit|网络|接口|请求|轮询|风暴|禁连|偷连)/i;

export const QA_NEGATIVE_EVENT_HAD_HAS_RE =
  /^(?:had|has)(?:Errors?|Fail(?:ures?)?|Crash(?:es)?|Exceptions?|Leaks?|Timeouts?|Warn(?:ings?)?|Conflicts?|Drifts?|Alerts?|Defects?|Bugs?|Stalls?|Retr(?:y|ies)|Fallbacks?|Overflow|Dropped|Reject(?:ed)?|Violations?|Blank|Empty|NaN|Null|Undefined|Duplicates?|Loop|Storm|Block(?:ed)?)/i;

const PRECOND_ZERO_RE =
  /^(?:(?:target)?FoundCount|matchedTargets?(?:Count)?|(?:tested|executed|verified|asserted)Count|executedSteps|candidatesFound)$/i;

const NEG_LABEL_RE =
  /(?:error|fail|warn|leak|skip|poll|forbidden|violation|crash|timeout|retry|conflict|drift|alert|defect|bug|duplicate|storm|blocked|unresolved|dropped)/i;

const CONT_TEXT_RE =
  /(?:\b(?:pan(?:ning)?|drag(?:ging)?|scroll(?:ing)?|swipe|continuous|stress|soak|poll(?:ing)?|loop|burst|rapid|flick)\b|拖拽|连拖|翻页|滚动|轮询|长按|压测|狂切)/i;

const TRACE_ARR_RE =
  /^(?:perStep|perPan|samples|frames|trace|iterationsLog|stepLogs|panLogs|history|timeline|series|records)$/i;

const RANGE_STR_RE = /^\s*\d+(?:\.\d+)?\s*[~～\-–—]\s*\d+(?:\.\d+)?(?:\s*[a-zA-Z%]+)?\s*$/;

const RANGE_META_RE =
  /^(?:id|taskId|version|date|time|timestamp|(?:created|updated|recorded|started|finished)At|commit|sha|hash|iso|month|year|build|platform|os|arch|nodeVersion)$/i;

const RANGE_METRIC_RE =
  /(?:range|span|count|ms|latency|fps|size|offset|earliest|window|value|metric|duration|delta|pan|step|scroll|drag|load)/i;

const SNAP_KEYS = sp(
  'earliest earliestTime firstTime startTime oldestTime minTime loadedCount scrollLeft scrollTop offset cursor page viewportStart visibleRange',
);

const DELTA_KEYS = sp('delta deltaX deltaY shift offsetDelta');

const PROG_BOOLS = sp('advanced moved changed progressed loadedMore');

const STALL_BOOLS = sp('stalled noChange frozen');

const WIN_ACTUAL = sp('sampleWindowMs observeWindowMs waitWindowMs pollWindowMs captureWindowMs totalWaitMs');

const WIN_REQ = sp('expectedDelayMs debounceMs maskDelayMs loadingDelayMs minWindowMs requiredWindowMs uiDelayMs');

const PASS_ST_RE = /^(?:pass(?:ed)?|ok|success|succeeded|green)$/i;

const HONEST_FAIL_ST_RE =
  /^(?:fail(?:ed)?|error(?:ed)?|crash(?:ed)?|abort(?:ed)?|timed?_?out|red|broken|unhealthy|invalid|rejected|denied|panic|fatal)$/i;

const FAIL_ST_RE =
  /^(?:fail(?:ed)?|error(?:ed)?|skip(?:ped)?|blocked|unverified|warn(?:ing)?|pending|aborted|cancel(?:led|ed)|running|in_?progress|incomplete|partial|timed?_?out|crash(?:ed)?|unknown|red)$/i;

export function inspectRootVerdict(doc) {
  if (!isPlainObject(doc)) return { kind: 'contradictory', reasons: ['NON_OBJECT_ROOT'] };
  const [pos, neg, nonPass, inv] = [[], [], [], []];
  for (const bk of ['ok', 'passed', 'success']) {
    if (!hasOwn(doc, bk) || doc[bk] === undefined) continue;
    if (typeof doc[bk] === 'boolean') (doc[bk] ? pos : neg).push(`${bk}=${doc[bk]}`);
    else if (bk !== 'passed' || (doc[bk] !== null && !isNonNegInt(doc[bk])) || doc[bk] === null)
      inv.push(`${bk}=${JSON.stringify(doc[bk])}`);
  }
  for (const sk of STATUS_KEYS) {
    const raw = doc[sk];
    if (raw === undefined || raw === null) continue;
    const sv = trimStr(raw);
    if (!sv) {
      inv.push(`${sk}=${JSON.stringify(raw)}`);
      continue;
    }
    if (PASS_ST_RE.test(sv)) pos.push(`${sk}=${sv}`);
    else if (HONEST_FAIL_ST_RE.test(sv)) neg.push(`${sk}=${sv}`);
    else nonPass.push(`${sk}=${sv}`);
  }
  if (doc.exitCode !== undefined && doc.exitCode !== null) {
    if (typeof doc.exitCode !== 'number' || !Number.isInteger(doc.exitCode)) {
      inv.push(`exitCode=${JSON.stringify(doc.exitCode)}`);
    } else if (doc.exitCode !== 0) {
      neg.push(`exitCode=${doc.exitCode}`);
    }
  }
  if (inv.length) return { kind: 'contradictory', reasons: inv };
  if (pos.length && (neg.length || nonPass.length)) return { kind: 'contradictory', reasons: [...neg, ...nonPass] };
  if (neg.length && !nonPass.length) return { kind: 'honest_fail', reasons: neg };
  if (nonPass.length) return { kind: 'non_pass', reasons: [...neg, ...nonPass] };
  return { kind: 'pass', reasons: [] };
}

const GRADLE_CONN = '\\bgradlew?(?:\\.bat)?\\b[^\\n]*\\b(?::[\\w:-]+:)?connected[A-Za-z0-9_]*AndroidTest\\b';

const FLUTTER_INT = '\\bflutter\\s+(?:drive|test\\s+integration_test)\\b';

const PWSH_EVAL = '(?:pwsh|powershell)(?:\\.exe)?\\s+(?:[^\\n]*\\s)?-(?:c|Command)\\b';

export const CLI_SKIP_FILTER_RE =
  /(?:^|\s)(?:--?skip(?:-(?:tests?|unit-tests?|e2e))?(?:=|\s|$)|--test-skip-pattern(?:=|\s|$)|--test(?:Path|File)?IgnorePatterns?(?:=|\s|$)|--ignore(?:=|\s|$)|--deselect(?:=|\s|$)|--exclude-tests?(?:=|\s|$)|-x(?:\s+|=)(?::[\w:-]+:)?(?:test(?![/\\])[\w-]*|connected[\w-]*AndroidTest|check[\w-]*|lint[\w-]*)(?:\s|$)|-k(?:\s+|=)(?:["'][^"']*\bnot\b[^"']*["']|not\b))/i;

export const RUNTIME_PROBE_CMD_RE = new RegExp(
  `(?:\\b(?:full[-_]?accept|accept[-_]?robot|e2e[-_]?robot|verify[:_-](?:accept|full)|ui[-_]?probe|chaos[-_]?monkey|playwright|cypress|puppeteer|webdriverio|wdio|appium|detox|maestro|tauri-driver|winappdriver|pywinauto|uiautomation|xdotool)\\b|(?:^|[\\s/\\\\:._-])(?:e2e|robot)(?:[\\s/\\\\:._-]|$)|\\badb\\b(?:\\s+-s\\s+\\S+)?\\s+(?:shell|install|exec-out|forward|reverse|logcat|dumpsys|uiautomator|am\\s+instrument)\\b|${GRADLE_CONN}|${FLUTTER_INT}|(?:^|[\\s/\\\\"'\`])verify-(?!unit\\b|lint\\b|fmt\\b|format\\b|typecheck\\b|static\\b|syntax\\b)[a-z0-9][a-z0-9_-]*(?:\\.(?:mjs|js|cjs|ts|py|sh|ps1|bat|cmd))?(?:[\\s"'\`]|$)|\\b(?:curl|Invoke-(?:RestMethod|WebRequest))\\b[^\\n]*(?:https?:\\/\\/|localhost|127\\.0\\.0\\.1))`,
  'i',
);

export const STATIC_OR_UNIT_CMD_RE = new RegExp(
  `(?:^\\s*(?:[A-Za-z_]\\w*=\\S+\\s+)*(?:(?:npx|bunx|(?:npm|pnpm|yarn|bun)\\s+(?:exec|dlx|x))\\s+(?:--\\s+)?)?(?:cargo\\s+(?:test|nextest|check|clippy|fmt|doc)\\b|(?:\\.[\\\\/])?gradlew?(?:\\.bat)?\\b[^\\n]*\\b(?::[\\w:-]+:)?(?:test\\w*UnitTest|testDebug|testRelease|check|(?:lint|ktlint|compile|assemble)\\w*|detekt)\\b|(?:npm|pnpm|yarn|bun)\\s+(?:(?:run\\s+)?(?:test(?::unit|:ci)?|unit|lint|typecheck|check|format|fmt|compile))(?:\\s|$)|node(?:\\.exe)?\\s+(?:[^\\n]*\\s)?(?:--test|-e|--eval)\\b|(?:vitest|jest|mocha|ava|tap|tsc|eslint|biome|oxlint|prettier|ruff|mypy|pyright|flake8|pylint|ktlint|detekt|rustfmt|shellcheck)\\b|go\\s+(?:test|vet|fmt)\\b|flutter\\s+(?:analyze|test)\\b|python3?\\s+(?:-m\\s+(?:unittest|py_compile|compileall|flake8|mypy|ruff|pytest)|-c)\\b|pytest\\b|${PWSH_EVAL}|(?:dotnet\\s+test|mvn\\s+test|phpunit|rspec)\\b))`,
  'i',
);

const RUNTIME_OVR_RE = new RegExp(
  `^\\s*(?:[A-Za-z_]\\w*=\\S+\\s+)*(?:${FLUTTER_INT}|(?:\\.[\\\\/])?${GRADLE_CONN}|(?:python3?\\s+-m\\s+)?pytest\\b[^\\n]*(?:e2e|robot|accept|ui[-_]?probe))`,
  'i',
);

const INLINE_EVAL_RE = new RegExp(`\\b(?:node(?:\\.exe)?\\s+(?:-e|--eval)\\b|python3?\\s+-c\\b|${PWSH_EVAL})`, 'i');

const QA_NOOP_CMD_RE = /^\s*(?:echo|printf|true|false|exit|noop|write-host|cmd\s+\/c\s+echo)\b/i;

const STATIC_STEP_RE =
  /(?:^|[\s:_-])(?:cargo\s*(?:fmt|clippy|check|test|nextest)|gradlew?\s*[^\n]*test\w*unittest|test(?:debug|release)unittest|unit[\s_-]*tests?|unittest|vitest|jest|mocha|pytest|node\s+--test|eslint|biome|ruff|mypy|flake8|ktlint|detekt|clippy|rustfmt|typecheck|tsc|lint|fmt|format|static[\s_-]*check|compile|test_[a-z0-9_]+|单元测试|静态检查|类型检查|代码格式)(?:[\s:_-]|$)/i;

const RUNTIME_STEP_NAME_HINT_RE =
  /(?:\b(?:e2e|robot|full[-_]?accept|runtime|ui[-_]?probe|adb|device|emulator|window|viewport|render|launch|smoke|drag|pan|scroll|click|tap|swipe|ipc|http|ws)\b|真机|实测|界面|启动)/i;

const PLACEHOLDER_RE =
  /^(?:none|null|nil|n\/a|na|unknown|undefined|mock|fake|dummy|stub|placeholder|todo|tbd|skipped|-|0|test[-_]?device|simulator[-_]?stub)$/i;

const REAL_PLAT_RE =
  /^(?:desktop|windows-desktop|win32|macos|linux|android|ios|web|server|full-accept(?:-[a-z0-9_-]+)?)$/i;

const ANDROID_CMD_RE = new RegExp(
  `(?:\\badb\\b(?:\\s+-[A-Za-z]\\s+\\S+|\\s+-[A-Za-z])*\\s+shell\\s+am\\s+instrument\\b|${GRADLE_CONN}|\\bflutter\\s+drive\\b)`,
  'i',
);

const HEADLESS_CMD_RE = /(?:(?:^|\s)--headless(?:=|\s|$)|-WindowStyle\s+Hidden\b)/i;

const ADB_STRICT_STR = 'adbSerial adbDevice deviceSerial androidDevice emulatorId emulatorSerial';

const ADB_STRICT_KEYS = toSet(ADB_STRICT_STR);

const ADB_ID_KEYS = toSet(`${ADB_STRICT_STR} deviceId`);

const TEL_POS_STR =
  'totalBackendReqs totalBackendRequests totalRequests requestCount totalObserved observedRequests wsFrames wsMessagesObserved ipcCalls uiEvents httpChecks networkEvents capturedRequests capturedEvents';

const TEL_POS_KEYS = toSet(TEL_POS_STR);

const RT_STR_KEYS = toSet(
  `${ADB_STRICT_STR} deviceId windowTitle windowHandle hwnd processName appBinary apkPath endpoint baseUrl ipcChannel screenshotPath logcatPath tracePath`,
);

const RT_NUM_KEYS = toSet(
  `${TEL_POS_STR} pid cliInvocations realSubprocessesExecuted ipcChecks framesRendered renderedFrames totalFrames screenshotsCaptured actionsExecuted windowsInspected devicesVerified processesSpawned`,
);

const RT_BOOL_KEYS = toSet(
  'sandboxVerified realAppLaunched realDeviceVerified windowRendered processAlive adbConnected uiTreeCaptured e2eExecuted processLaunched windowVisible serviceHealthy',
);

const GFX_CORE = 'fps frameTimeP95Ms renderMs renderedFrames totalFrames';

const GFX_NUM_KEYS = toSet(`${GFX_CORE} drawCalls`);

const TRACE_POS_KEYS = toSet(
  `${GFX_CORE} backendReqs totalBackendReqs ipcCalls wsFrames httpChecks networkEvents viewportWidth viewportHeight`,
);

const TRACE_ANY_KEYS = toSet('frameMs pixelDiff scrollX scrollY scrollLeft scrollTop earliest');

const CONTENT_OBJ_KEYS = toSet('contentIntegrity textAudit textIntegrity uiTextAudit');

const CONTENT_ARR_KEYS = toSet('renderedTextSamples visibleTexts uiTextSamples uiTextChecks capturedTexts ocrTexts');

const STEP_TEXT_KEYS = toSet('renderedText visibleText uiText textSample headerText');

const SHOT_STR_KEYS = toSet('shot screenshot screenshotPath imagePath capturePath pngPath');

const SHOT_ARR_KEYS = toSet('screenshots visualEvidence visualChecks capturedScreenshots');

const isSkipped = (n) =>
  n.skipped === true ||
  n.isSkipped === true ||
  n.bypassed === true ||
  n.executed === false ||
  n.ran === false ||
  n.tested === false;

const isBoundary = (o) => o.reachedStart === true || o.reachedEnd === true || o.atBoundary === true;

const isUnderfill = (o) => o.underfilled === true || o.partialPage === true || o.truncatedEarly === true;

const isFailedObj = (o) => o.ok === false || FAIL_ST_RE.test(String(o.status || ''));

const pickNum = (o, ks) => {
  if (!isPlainObject(o)) return null;
  for (const k of ks) if (isNum(o[k])) return o[k];
  return null;
};

const nonPlaceholder = (v) => {
  const t = trimStr(v);
  return Boolean(t) && !PLACEHOLDER_RE.test(t);
};

const isFileSrc = (v) => trimStr(v).toLowerCase() === 'file';

const isFileProbeCmd = (s) => {
  const t = trimStr(s);
  if (!t || !/(?:gui-evidence\.mjs|studio-probes(?:\.mjs)?)/i.test(t)) return false;
  const m = t.match(/--mode(?:=|\s+)["']?([a-z0-9_-]+)["']?/i);
  return m ? m[1].toLowerCase() === 'file' : !/(?:--cdp\b|--adb-serial\b|--playwright\b)/i.test(t);
};

export function detectCliSkipFilter(cmdOrParts) {
  const s = Array.isArray(cmdOrParts)
    ? formatCommandTokens(cmdOrParts[0] || '', cmdOrParts.slice(1))
    : trimStr(cmdOrParts);
  const m = s && CLI_SKIP_FILTER_RE.exec(s);
  return m ? { matched: m[0].trim(), command: s } : null;
}

export function classifyAcceptanceCommand(cmdText) {
  const segs = splitShellSegments(cmdText);
  if (!segs.length) return 'OTHER';
  const ks = segs.map((seg) => {
    const s = trimStr(seg);
    if (!s) return 'OTHER';
    if (INLINE_EVAL_RE.test(s)) return 'STATIC_OR_UNIT';
    if (RUNTIME_OVR_RE.test(s)) return 'RUNTIME_PROBE';
    if (STATIC_OR_UNIT_CMD_RE.test(s)) return 'STATIC_OR_UNIT';
    return RUNTIME_PROBE_CMD_RE.test(s) ? 'RUNTIME_PROBE' : 'OTHER';
  });
  return ks.includes('RUNTIME_PROBE')
    ? 'RUNTIME_PROBE'
    : ks.every((k) => k === 'STATIC_OR_UNIT')
      ? 'STATIC_OR_UNIT'
      : 'OTHER';
}

function hasGfxPayload(val) {
  if (isPlainObject(val))
    return Object.entries(val).some(
      ([k, v]) =>
        isNum(v) &&
        v > 0 &&
        /^(?:totalFrames|renderedFrames|fps|frameTimeP95Ms|p95Ms|p90Ms|p50Ms|avgFrameMs|renderMs|drawCalls)$/i.test(k),
    );
  if (Array.isArray(val)) return val.some(hasGfxPayload);
  return nonPlaceholder(val) && /(?:total\s+frames\s+rendered:\s*[1-9]\d*|fps[:=\s]+[1-9]|p95[:=\s]+[1-9])/i.test(val);
}

const hasGfxMetric = (n) =>
  isPlainObject(n) &&
  Object.entries(n).some(
    ([k, v]) =>
      (GFX_NUM_KEYS.has(k) && isNum(v) && v > 0) || ((k === 'gfxinfo' || k === 'framestats') && hasGfxPayload(v)),
  );

const RT_ARR_RE = /^(?:windows|screenshots|devices|httpChecks|ipcChecks|subprocesses|processes|probes)$/i;

function inspectRuntimeEvidenceObj(obj) {
  if (!isPlainObject(obj) || isFileSrc(obj.evidenceSource)) return { ok: false, hasPositive: false, issues: [] };
  const issues = [];
  let hasPosStr = false;
  let hasPosNum = false;
  let hasPosBool = false;
  let hasPosArr = false;
  const zeroNums = [];
  for (const [k, v] of Object.entries(obj)) {
    if (Array.isArray(v) && RT_ARR_RE.test(k)) {
      if (v.some((x) => (typeof x === 'string' ? nonPlaceholder(x) : isPlainObject(x) && Object.keys(x).length > 0)))
        hasPosArr = true;
      else if (v.length > 0) issues.push({ sub: 'PLACEHOLDER_RUNTIME_EVIDENCE', key: k, value: v.slice(0, 3) });
    } else if (RT_BOOL_KEYS.has(k)) {
      if (typeof v !== 'boolean') issues.push({ sub: 'INVALID_RUNTIME_EVIDENCE_TYPE', key: k, value: v });
      else if (v === false) issues.push({ sub: 'RUNTIME_BOOL_FALSE_UNDER_PASS', key: k, value: v });
      else hasPosBool = true;
    } else if (RT_NUM_KEYS.has(k)) {
      if (!isNum(v) || v < 0 || (k === 'pid' && (!Number.isInteger(v) || v <= 0)))
        issues.push({ sub: 'INVALID_RUNTIME_EVIDENCE_METRIC', key: k, value: v });
      else if (v > 0) hasPosNum = true;
      else zeroNums.push(k);
    } else if (RT_STR_KEYS.has(k)) {
      if (!nonPlaceholder(v)) issues.push({ sub: 'PLACEHOLDER_RUNTIME_EVIDENCE', key: k, value: v });
      else hasPosStr = true;
    }
  }
  if (zeroNums.length && !hasPosNum && !hasPosArr)
    issues.push({ sub: 'ZERO_EXECUTION_RUNTIME_EVIDENCE', key: zeroNums[0], value: zeroNums });
  const hasPositive = !issues.length && (hasPosStr || hasPosNum || hasPosBool || hasPosArr);
  return { ok: !issues.length, hasPositive, issues };
}

function hasRtEvidenceObj(obj) {
  return inspectRuntimeEvidenceObj(obj).hasPositive;
}

const nodeDesc = (n) =>
  isPlainObject(n)
    ? sp('name title action step check assertion label desc description scenario mode kind type id metric')
        .map((k) => trimStr(n[k]))
        .filter(Boolean)
        .join(' ')
    : '';

function isStaticStep(step) {
  if (!isPlainObject(step)) return false;
  const cmds = extractNodeCommands(step, 'step');
  if (cmds.length) {
    const ks = cmds.map((c) => classifyAcceptanceCommand(c.command));
    if (ks.includes('RUNTIME_PROBE')) return false;
    if (ks.every((k) => k === 'STATIC_OR_UNIT')) return true;
  }
  const d = nodeDesc(step);
  return Boolean(d) && !RUNTIME_STEP_NAME_HINT_RE.test(d) && STATIC_STEP_RE.test(d);
}

function hasRtTrace(arr, parent, prof) {
  if (!Array.isArray(arr) || !arr.length || (parent && isStaticStep(parent))) return false;
  const pKeys = new Set(prof?.enabled ? prof.runtimeMetricKeys || [] : []);
  for (const it of arr) {
    if (!isPlainObject(it) || isStaticStep(it)) continue;
    if (isNum(it.x) && isNum(it.y)) return true;
    for (const [k, v] of Object.entries(it)) {
      if (isNum(v) && (TRACE_POS_KEYS.has(k) || pKeys.has(k) ? v > 0 : TRACE_ANY_KEYS.has(k))) return true;
      if (
        (k === 'advanced' && typeof v === 'boolean') ||
        ((k === 'adbSerial' || k === 'adbDevice' || k === 'deviceId') && nonPlaceholder(v))
      )
        return true;
    }
  }
  return false;
}

const isExplicitFail = (d) => {
  const rv = inspectRootVerdict(d);
  return rv.kind === 'honest_fail' || rv.kind === 'non_pass' || rv.kind === 'contradictory';
};

const claimedPass = (n, inh) =>
  isPlainObject(n) &&
  n.ok !== false &&
  n.passed !== false &&
  n.success !== false &&
  !STATUS_KEYS.some((k) => {
    const v = trimStr(n[k]);
    return Boolean(v) && !PASS_ST_RE.test(v);
  }) &&
  (n.ok === true ||
    n.passed === true ||
    n.success === true ||
    STATUS_KEYS.some((k) => PASS_ST_RE.test(trimStr(n[k]))) ||
    Boolean(inh));

export function discoverProjectQaReports(projectDir, optionsOrExtraAuditDir = {}) {
  const extra =
    typeof optionsOrExtraAuditDir === 'string'
      ? optionsOrExtraAuditDir
      : String(optionsOrExtraAuditDir?.extraAuditDir || optionsOrExtraAuditDir?.auditDir || '');
  const dirs = [];
  const seenD = new Set();
  for (const d of [projectDir ? join(resolve(projectDir), '.audit') : '', extra]) {
    if (!d) continue;
    const abs = resolve(d);
    const k = normalizePathKey(abs);
    if (!seenD.has(k) && existsSync(abs)) (seenD.add(k), dirs.push(abs));
  }
  const found = [];
  const seenF = new Set();
  const walk = (dir, dep) => {
    if (dep > 2) return;
    try {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        const full = join(dir, e.name);
        let lst;
        try {
          lst = lstatSync(full);
        } catch {
          continue;
        }
        if (lst.isSymbolicLink()) continue;
        if (lst.isDirectory()) {
          if (
            dep < 2 &&
            e.name !== 'checkpoints' &&
            e.name !== 'archive' &&
            e.name !== 'receipt-reports' &&
            e.name !== 'node_modules' &&
            !/^isolated-/i.test(e.name)
          )
            walk(full, dep + 1);
        } else if (lst.isFile() && !INTERNAL_AUDIT_RE.test(e.name) && QA_REPORT_RE.test(e.name)) {
          const k = normalizePathKey(full);
          if (!seenF.has(k)) (seenF.add(k), found.push(full));
        }
      }
    } catch {}
  };
  dirs.forEach((d) => walk(d, 0));
  if (!found.length && projectDir) {
    const rootAbs = resolve(projectDir);
    for (const d of dirs) {
      let ents = [];
      try {
        ents = readdirSync(d, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const e of ents) {
        if (!e.isFile() || !RUNTIME_RECEIPT_FILE_RE.test(e.name)) continue;
        const rDoc = safeReadJson(join(d, e.name), null);
        if (!isPlainObject(rDoc) || rDoc.ok !== true || !verifyReceiptSignature(rDoc, rootAbs)) continue;
        const orig = Array.isArray(rDoc.originalQaReportPaths) ? rDoc.originalQaReportPaths : [];
        const bound = Array.isArray(rDoc.qaReportPaths) ? rDoc.qaReportPaths : [];
        const list = orig.some((p) => {
          const t = trimStr(p);
          return t && existsSync(isAbsolute(t) ? resolve(t) : resolve(rootAbs, t));
        })
          ? orig
          : bound;
        for (const rawRp of list) {
          const t = trimStr(rawRp);
          if (!t) continue;
          const abs = isAbsolute(t) ? resolve(t) : resolve(rootAbs, t);
          if (!existsSync(abs)) continue;
          const k = normalizePathKey(abs);
          if (!seenF.has(k)) (seenF.add(k), found.push(abs));
        }
      }
    }
  }
  return found.sort();
}

function getTelemetry(node, maxDepth = 0) {
  const out = { hasPositiveField: false, maxPositiveCount: -1, positiveFields: [] };
  const visit = (o, d) => {
    if (!isPlainObject(o)) return;
    for (const [k, v] of Object.entries(o)) {
      if (POS_TEL_RE.test(k) && isNum(v)) {
        out.hasPositiveField = true;
        if (v > out.maxPositiveCount) out.maxPositiveCount = v;
        out.positiveFields.push({ key: k, value: v });
      } else if (
        d < maxDepth &&
        isPlainObject(v) &&
        /^(?:telemetry|network|metrics|summary|networkTelemetry|probe|stats)$/i.test(k)
      )
        visit(v, d + 1);
    }
  };
  visit(node, 0);
  return out;
}

function isRangeVal(k, v) {
  if (typeof v !== 'string' || RANGE_META_RE.test(k) || !RANGE_STR_RE.test(v)) return false;
  if (/[~～–—]/.test(v) || RANGE_METRIC_RE.test(k)) return true;
  const m = /^\s*(\d+)\s*-\s*(\d+)\s*$/.exec(v);
  if (m && +m[1] >= 1900 && +m[1] <= 2100 && +m[2] >= 1 && +m[2] <= 12) return false;
  return /[a-zA-Z%]\s*$/.test(v);
}

function hasMinMax(node) {
  const mins = new Set();
  const maxs = new Set();
  for (const [k, v] of Object.entries(node)) {
    const m = isNum(v) && /^(min|max)([A-Z_]\w*)$/.exec(k);
    if (m) (m[1] === 'min' ? mins : maxs).add(m[2].toLowerCase());
  }
  return [...mins].some((m) => maxs.has(m));
}

function negNetAssertions(node) {
  const neg = [];
  for (const [k, v] of Object.entries(node)) {
    if (!NEG_NET_RE.test(k)) continue;
    if (isNum(v) && v >= 0) neg.push(`${k}=${v}`);
    else if (isPlainObject(v) && sp('max limit expected actual observed').some((f) => typeof v[f] === 'number'))
      neg.push(k);
  }
  if (neg.length) return neg;
  const d = nodeDesc(node);
  if (!d || !NET_TEXT_RE.test(d)) return [];
  const op = trimStr(node.operator).toLowerCase();
  if (/^(?:>=?|gt|gte|!==?)$/.test(op)) return [];
  const bound =
    node.expected === 0 ||
    sp('limit max lte').some((f) => typeof node[f] === 'number') ||
    (/^(?:<=?|lte|lt|===?|eq)$/.test(op) && typeof node.expected === 'number' && node.expected >= 0) ||
    /(?:<=|<|===?\s*0|不超过|为\s*0|零请求|无偷连|无轮询|禁止请求)/i.test(d);
  return bound ? [`semantic:${d.slice(0, 60)}`] : [];
}

function findTraceArr(node) {
  for (const [p, o] of [
    ['', node],
    ...sp('result data details')
      .filter((k) => isPlainObject(node[k]))
      .map((k) => [`${k}.`, node[k]]),
  ]) {
    for (const [k, v] of Object.entries(o))
      if (TRACE_ARR_RE.test(k) && Array.isArray(v)) return { key: `${p}${k}`, arr: v };
  }
  return null;
}

const minBase = (n, cfg) =>
  cfg.activeProfiles.enabled
    ? cfg.activeProfiles.resolveNodeMinBaseline(n)
    : isNum(n?.minItemsBaseline)
      ? n.minItemsBaseline
      : cfg.minItemsBaseline;

function auditTraceSequence({ arr, parentNode, location, cfg, addV }) {
  if (!Array.isArray(arr) || !arr.length || !arr.every(isPlainObject)) return;
  const snapKeys = [...SNAP_KEYS, ...cfg.activeProfiles.snapDiffKeys];
  const deltaKeys = [...DELTA_KEYS, ...cfg.activeProfiles.deltaKeys];
  const loadedKeys = [...cfg.activeProfiles.loadedCountKeys, ...sp('loadedCount count itemsCount fetchedCount')];
  const mb = minBase(parentNode, cfg);
  const planned = pickNum(parentNode, sp('plannedPans expectedSteps totalPans dragCount scrollCount'));
  const allowShort = parentNode?.expectedShortHistory === true;

  let earlyHit = false;
  for (let i = 0; i < arr.length; i++) {
    const it = arr[i];
    if (isUnderfill(it)) {
      earlyHit = true;
      addV('STALLED_OR_TAIL_DEAD', 'EARLY_UNDERFILL_BOUNDARY', `${location}[${i}]`, {
        index: i,
        underfilled: it.underfilled,
        partialPage: it.partialPage,
        truncatedEarly: it.truncatedEarly,
      });
      break;
    }
    if (isBoundary(it) && !allowShort && it.expectedShortHistory !== true) {
      const loaded = pickNum(it, loadedKeys);
      if ((mb > 0 && loaded !== null && loaded < mb) || (i <= 1 && planned !== null && planned >= 4)) {
        earlyHit = true;
        addV('STALLED_OR_TAIL_DEAD', 'EARLY_UNDERFILL_BOUNDARY', `${location}[${i}]`, {
          index: i,
          loaded,
          minBaseline: mb,
          planned,
        });
        break;
      }
    }
  }
  if (arr.length < 2) return;
  let effLen = arr.length;
  if (!earlyHit)
    for (let i = 2; i < arr.length; i++)
      if (isBoundary(arr[i])) {
        effLen = i + 1;
        break;
      }
  const readSnap = (o) => {
    const s = {};
    for (const k of snapKeys) if (o[k] != null) s[k] = o[k];
    return Object.keys(s).length ? s : null;
  };
  const snapDiff = (a, b) => {
    let cmp = 0;
    for (const k of snapKeys) {
      if (a[k] === undefined || b[k] === undefined) continue;
      cmp++;
      if (
        (typeof a[k] === 'object' ? JSON.stringify(a[k]) : a[k]) !==
        (typeof b[k] === 'object' ? JSON.stringify(b[k]) : b[k])
      )
        return true;
    }
    return cmp ? false : null;
  };
  const s0 = {};
  if (isPlainObject(parentNode)) {
    if ((parentNode.startEarliest ?? parentNode.initialEarliest) !== undefined)
      s0.earliest = parentNode.startEarliest ?? parentNode.initialEarliest;
    if (parentNode.startOffset !== undefined) s0.offset = parentNode.startOffset;
    for (const f of cfg.activeProfiles.startSnapFields)
      if (parentNode[f.parentKey] !== undefined) s0[f.snapKey] = parentNode[f.parentKey];
  }
  const startSnap = Object.keys(s0).length ? s0 : null;
  const sts = [];
  for (let i = 0; i < effLen; i++) {
    const it = arr[i];
    let st = null;
    for (const k of STALL_BOOLS)
      if (it[k] === true) st = 'stalled';
      else if (it[k] === false && st === null) st = 'advanced';
    for (const k of PROG_BOOLS)
      if (it[k] === true && st !== 'stalled') st = 'advanced';
      else if (it[k] === false) st = 'stalled';
    if (st === null) {
      const nums = deltaKeys.map((k) => it[k]).filter(isNum);
      if (nums.length) st = nums.some((n) => n !== 0) ? 'advanced' : 'stalled';
    }
    if (st !== null) {
      sts.push(st);
      continue;
    }
    const [cur, base] = [readSnap(it), i === 0 ? startSnap : readSnap(arr[i - 1])];
    const diff = cur && base ? snapDiff(base, cur) : null;
    if (diff !== null) sts.push(diff ? 'advanced' : 'stalled');
  }
  if (!sts.length) return;
  let [maxS, curS, adv] = [0, 0, 0];
  for (const s of sts)
    if (s === 'advanced') (adv++, (curS = 0));
    else if (++curS > maxS) maxS = curS;
  if (maxS >= cfg.maxConsecutiveStalls)
    addV('STALLED_OR_TAIL_DEAD', 'CONSECUTIVE_STALL', location, {
      maxStreak: maxS,
      threshold: cfg.maxConsecutiveStalls,
      effectiveSteps: sts.length,
      advancedCount: adv,
    });
  if (sts.length >= 4) {
    const tail = sts.slice(-cfg.tailDeadWindow);
    const halfAdv = sts.slice(sts.length >> 1).filter((s) => s === 'advanced').length;
    if ((tail.length >= cfg.tailDeadWindow && tail.every((s) => s === 'stalled')) || !halfAdv)
      addV('STALLED_OR_TAIL_DEAD', 'TAIL_DEAD', location, {
        effectiveSteps: sts.length,
        tailDeadWindow: cfg.tailDeadWindow,
        secondHalfAdvanced: halfAdv,
      });
  }
  if (sts.length >= 2 && adv / sts.length < cfg.minProgressRatio)
    addV('STALLED_OR_TAIL_DEAD', 'LOW_PROGRESS_RATIO', location, {
      adv,
      steps: sts.length,
      ratio: Number((adv / sts.length).toFixed(4)),
    });
}

export function hasRealAndroidDeviceEvidence(doc) {
  if (!doc || typeof doc !== 'object') return false;
  const seen = new WeakSet();
  let hasSerial = false;
  let hasRt = false;
  const isAndroid =
    isPlainObject(doc) &&
    ((typeof doc.platform === 'string' && /android/i.test(doc.platform)) ||
      (Array.isArray(doc.coveredPlatforms) && doc.coveredPlatforms.some((p) => /android/i.test(String(p || '')))));
  const chkSerial = (o) => {
    for (const [k, v] of Object.entries(o))
      if ((ADB_STRICT_KEYS.has(k) || ((k === 'deviceId' || k === 'serial') && isAndroid)) && nonPlaceholder(v))
        hasSerial = true;
  };
  const scan = (n, inh) => {
    if (!n || typeof n !== 'object' || seen.has(n)) return;
    seen.add(n);
    if (Array.isArray(n)) return n.forEach((x) => scan(x, inh));
    const cp = claimedPass(n, inh);
    if (!cp || isSkipped(n)) return;
    if (hasGfxMetric(n)) hasRt = true;
    for (const k of sp('runtimeEvidence runtimeProof deviceEvidence device android')) {
      if (isPlainObject(n[k])) (chkSerial(n[k]), hasRtEvidenceObj(n[k]) && (hasRt = true));
    }
    chkSerial(n);
    if (
      Object.entries(n).some(([k, v]) => TEL_POS_KEYS.has(k) && isNum(v) && v > 0) ||
      sp('cases steps scenarios').some((k) => Array.isArray(n[k]) && n[k].length)
    )
      hasRt = true;
    if (extractNodeCommands(n, 'n').some((c) => ANDROID_CMD_RE.test(c.command))) hasSerial = hasRt = true;
    for (const v of Object.values(n)) if (v && typeof v === 'object') scan(v, cp);
  };
  scan(doc, claimedPass(doc, false));
  return hasSerial && hasRt;
}

function auditNodeChecks(node, loc, cp, effTel, localTel, cfg, source, auditedTraces, addV, pushV) {
  let ratioHit = false;
  for (const [k, v] of Object.entries(node)) {
    if (UNRES_RATIO_RE.test(k) && isNum(v) && v > cfg.maxUnresolvedRatio) {
      ratioHit = true;
      addV('TELEMETRY_BLIND', 'HIGH_UNRESOLVED_RATIO', `${loc}.${k}`, {
        field: k,
        ratio: v,
        maxUnresolvedRatio: cfg.maxUnresolvedRatio,
      });
    }
  }
  if (!ratioHit) {
    let unres = null;
    let res = 0;
    for (const [k, v] of Object.entries(node)) {
      if (UNRES_CNT_RE.test(k) && isNum(v)) unres = (unres ?? 0) + v;
      if (RES_CNT_RE.test(k) && isNum(v)) res += v;
    }
    if (unres > 0) {
      const denom = Math.max(
        localTel.hasPositiveField && localTel.maxPositiveCount > 0 ? localTel.maxPositiveCount : 0,
        unres + res,
      );
      if (denom > 0 && unres / denom > cfg.maxUnresolvedRatio) {
        addV('TELEMETRY_BLIND', 'HIGH_UNRESOLVED_RATIO', loc, {
          unres,
          denom,
          ratio: Number((unres / denom).toFixed(4)),
        });
      }
    }
  }

  const negNet = negNetAssertions(node);
  if (negNet.length && (!effTel.hasPositiveField || effTel.maxPositiveCount <= 0)) {
    addV('TELEMETRY_BLIND', 'NO_POSITIVE_BASELINE', loc, {
      negNet,
      obs: effTel.hasPositiveField ? effTel.maxPositiveCount : null,
    });
  }

  if (cp) {
    const skip = [
      ...sp('skipped isSkipped bypassed')
        .filter((k) => node[k] === true)
        .map((k) => `${k}=true`),
      ...sp(
        'tested executed ran asserted verified preconditionMet preconditionsMet targetPresent targetFound elementFound hadTarget hasTarget',
      )
        .filter((k) => node[k] === false)
        .map((k) => `${k}=false`),
    ];
    for (const [k, v] of Object.entries(node)) {
      if (
        v === false &&
        !QA_NEGATIVE_EVENT_HAD_HAS_RE.test(k) &&
        /^(?:had|has)(?:Target|Btn|Button|Element|Control|Locator|Panel|Dialog|Modal|Menu|Tab|Input|Trigger)\w*$/i.test(
          k,
        ) &&
        !skip.includes(`${k}=false`)
      ) {
        skip.push(`${k}=false`);
      }
    }
    const allowZero = node.allowZeroTargets === true || node.expectedTargets === 0;
    if (!allowZero)
      for (const [k, v] of Object.entries(node)) if (PRECOND_ZERO_RE.test(k) && v === 0) skip.push(`${k}=0`);
    if (node.count === 0 && node.allowZero !== true && !allowZero && node.expectedCount !== 0 && node.expected !== 0) {
      const d = nodeDesc(node);
      if (
        sp('target selector action element locator button control').some((k) => Boolean(node[k])) ||
        (Boolean(d) && !NEG_LABEL_RE.test(d))
      )
        skip.push('count=0');
    }
    if (node.allowSkipped !== true)
      for (const k of ['skippedCount', 'skippedSteps'])
        if (typeof node[k] === 'number' && node[k] > 0) skip.push(`${k}=${node[k]}`);
    if (skip.length)
      addV('PRECONDITION_SKIP_FAKE_GREEN', 'PRECONDITION_MISSING_OR_SKIPPED', loc, { skipReasons: skip });
    if (cfg.activeProfiles.enabled)
      cfg.activeProfiles.auditViewportNode({ node, source, location: loc, pushViolation: pushV });

    const ex = sp(
      'allowColdMask allowMask maskExempted failureExempted exempted bypassedGate gateBypassed allowFailure ignoreFailure coldMaskExempted allowHeadlessCi skipVisualCheck ignoreGarbled',
    )
      .filter((k) => node[k] === true)
      .map((k) => `${k}=true`);
    if (ex.length) addV('EXEMPTION_BACKDOOR_USED', 'EXEMPTION_FLAG_ENABLED', loc, { exemptionFlags: ex });
    if (
      ((isNum(node.maskDelta) && node.maskDelta > 0) || node.maskVisible === true || node.coldMaskVisible === true) &&
      node.expectedMaskVisible !== true
    ) {
      addV('EXEMPTION_BACKDOOR_USED', 'UNEXPECTED_MASK_VISIBLE', loc, {
        maskDelta: node.maskDelta,
        maskVisible: node.maskVisible,
        coldMaskVisible: node.coldMaskVisible,
      });
    }
  }

  const desc = nodeDesc(node);
  const single = node.singleStep === true || node.plannedPans === 1 || node.expectedSteps === 1 || node.totalPans === 1;
  const contName = Boolean(desc) && CONT_TEXT_RE.test(desc) && !single;
  const expMulti = pickNum(node, sp('plannedPans expectedSteps totalPans dragCount scrollCount'));
  const genMulti = pickNum(node, sp('pans steps iterations rounds'));
  const multiDecl =
    (expMulti !== null && expMulti > 1) ||
    (genMulti !== null &&
      genMulti > 1 &&
      !sp('steps checks cases scenarios tests').some((k) => Array.isArray(node[k])));
  const startEnd =
    (node.startEarliest !== undefined && node.endEarliest !== undefined) ||
    (node.startOffset !== undefined && node.endOffset !== undefined) ||
    cfg.activeProfiles.startEndPairs.some(([s, e]) => node[s] !== undefined && node[e] !== undefined);
  const rangeKeys = Object.entries(node)
    .filter(([k, v]) => isRangeVal(k, v))
    .map(([k, v]) => `${k}=${v}`);
  const minMax = hasMinMax(node);

  if (contName || multiDecl || startEnd || rangeKeys.length || minMax) {
    const tr = findTraceArr(node);
    if (!tr) addV('BLACKBOX_AGGREGATE_ONLY', 'MISSING_TRACE_ARRAY', loc, { rangeKeys });
    else if (!tr.arr.length) addV('BLACKBOX_AGGREGATE_ONLY', 'EMPTY_TRACE_ARRAY', `${loc}.${tr.key}`, { key: tr.key });
    else {
      const expLen = expMulti ?? (genMulti !== null && genMulti > 1 ? genMulti : null);
      if (expLen !== null && tr.arr.length < expLen) {
        const last = tr.arr[tr.arr.length - 1];
        const mb = minBase(node, cfg);
        const ll = isPlainObject(last)
          ? pickNum(last, [...cfg.activeProfiles.loadedCountKeys, ...sp('loadedCount count itemsCount fetchedCount')])
          : null;
        const uf =
          mb > 0 && ll !== null && ll < mb && node.expectedShortHistory !== true && last?.expectedShortHistory !== true;
        if (!(tr.arr.length >= 3 && isPlainObject(last) && isBoundary(last) && !isUnderfill(last) && !uf)) {
          addV('BLACKBOX_AGGREGATE_ONLY', 'TRACE_LENGTH_MISMATCH', `${loc}.${tr.key}`, {
            key: tr.key,
            len: tr.arr.length,
            expLen,
          });
        }
      }
      if (!auditedTraces.has(tr.arr)) {
        auditedTraces.add(tr.arr);
        auditTraceSequence({ arr: tr.arr, parentNode: node, location: `${loc}.${tr.key}`, cfg, addV });
      }
    }
  }

  const sampleCnt = isNum(node.sampleCount)
    ? node.sampleCount
    : Array.isArray(node.samples)
      ? node.samples.length
      : Array.isArray(node.frames)
        ? node.frames.length
        : Array.isArray(node.trace)
          ? node.trace.length
          : null;
  let actualWin = pickNum(node, WIN_ACTUAL);
  if (actualWin === null && isNum(node.sampleIntervalMs) && node.sampleIntervalMs > 0 && sampleCnt !== null)
    actualWin = node.sampleIntervalMs * sampleCnt;
  const reqDelays = WIN_REQ.map((k) => node[k]).filter((v) => isNum(v) && v > 0);
  const reqDelay = reqDelays.length ? Math.max(...reqDelays) : null;
  if (cp && actualWin !== null && reqDelay !== null && actualWin < reqDelay)
    addV('SAMPLING_WINDOW_TOO_SHORT', 'WINDOW_SHORTER_THAN_DELAY', loc, { actualWin, reqDelay });
  if (
    cp &&
    (node.earlyBreak === true ||
      node.stoppedEarly === true ||
      node.abortedSampling === true ||
      node.windowTruncated === true)
  ) {
    addV('SAMPLING_WINDOW_TOO_SHORT', 'EARLY_BREAK_FLAG', loc, { earlyBreak: true });
  }
  const reqSamples = pickNum(node, ['minSamples', 'expectedSamples']);
  if (cp && reqSamples > 0 && sampleCnt !== null && sampleCnt < reqSamples)
    addV('SAMPLING_WINDOW_TOO_SHORT', 'INSUFFICIENT_SAMPLES', loc, { sampleCnt, reqSamples });
}

function auditLinkedReports(doc, entry, projectDir, auditDir, options, addV) {
  const raw = [];
  if (isPlainObject(doc)) {
    if (Array.isArray(doc.qaReportPaths)) doc.qaReportPaths.forEach((p) => trimStr(p) && raw.push(p.trim()));
    for (const k of ['qaReportPath', 'reportPath']) if (trimStr(doc[k])) raw.push(doc[k].trim());
  }
  if (!raw.length) return { ok: false, result: null };
  const baseDir = projectDir
    ? resolve(projectDir)
    : entry.kind === 'file'
      ? dirname(resolve(entry.source))
      : process.cwd();
  const nextVisited = new Set(options?._visitedPaths instanceof Set ? options._visitedPaths : []);
  if (entry.kind === 'file') nextVisited.add(normalizePathKey(entry.source));
  const resolved = [...new Set(raw.map((p) => (isAbsolute(p) ? resolve(p) : resolve(baseDir, p))))];
  let ok = resolved.length > 0;
  const noRes = { ok: false, result: null };
  const addL = (code, sub, ev) => addV(code, sub, 'root.qaReportPaths', ev, 'FAIL');
  for (const lp of resolved) {
    if (nextVisited.has(normalizePathKey(lp))) {
      ok = false;
      addL('UNIT_ONLY_FAKE_QA_REPORT', 'LINKED_QA_REPORT_CYCLE', { path: lp });
    } else if (!existsSync(lp)) {
      ok = false;
      addL('QA_REPORT_UNREADABLE_OR_INVALID_JSON', 'LINKED_QA_REPORT_MISSING', { path: lp });
    } else {
      let ld;
      try {
        ld = JSON.parse(readFileSync(lp, 'utf8'));
      } catch {
        ok = false;
        addL('QA_REPORT_UNREADABLE_OR_INVALID_JSON', 'LINKED_QA_REPORT_INVALID_JSON', { path: lp });
        continue;
      }
      if (isExplicitFail(ld)) {
        ok = false;
        addL('UNIT_ONLY_FAKE_QA_REPORT', 'LINKED_QA_REPORT_NOT_PASSED', { path: lp, ok: ld.ok, status: ld.status });
      }
    }
  }
  if (!ok) return noRes;
  const la = auditQaReport({
    reportPaths: resolved,
    projectDir: projectDir || baseDir,
    auditDir,
    options: { ...options, requireStructuredRuntimeEvidence: true, _visitedPaths: nextVisited },
  });
  if (!la.ok || la.violationCount > 0) {
    addL('UNIT_ONLY_FAKE_QA_REPORT', 'LINKED_QA_REPORT_AUDIT_FAILED', {
      paths: resolved,
      summaryByCode: la.summaryByCode,
    });
    return noRes;
  }
  return { ok: true, result: la };
}

function auditGuiVisual({
  doc,
  entry,
  projectDir,
  surface,
  cfg,
  hiddenHits,
  shotCands,
  hasContentEv,
  linkedRes,
  visualSummary,
  contentSummary,
  addV,
}) {
  if (surface.downgradeAttempt)
    addV(
      'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
      'GUI_PLATFORM_DISGUISED_AS_CLI',
      'root.platform',
      { declaredPlatform: surface.declaredPlatform },
      'FAIL',
    );
  if (hiddenHits.length && !cfg.allowHeadlessCi)
    addV(
      'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
      'HEADLESS_OR_HIDDEN_WINDOW_FORBIDDEN',
      hiddenHits[0].location,
      { hits: hiddenHits.slice(0, 5) },
      'FAIL',
    );
  const uniqueShots = [];
  const seenShots = new Set();
  for (const c of shotCands) {
    const k = process.platform === 'win32' ? c.path.toLowerCase() : c.path;
    if (!seenShots.has(k)) (seenShots.add(k), uniqueShots.push(c));
  }
  const linkedVis =
    Boolean(linkedRes) &&
    !uniqueShots.length &&
    (linkedRes.visualSummary?.validScreenshots || 0) >= cfg.minPassingScreenshots;
  const linkedCnt =
    Boolean(linkedRes) &&
    !hasContentEv &&
    (linkedRes.contentIntegritySummary?.auditedGuiReports || 0) > 0 &&
    !(linkedRes.contentIntegritySummary?.unauditedGuiReports || 0);

  if (linkedVis) {
    visualSummary.totalReferencedScreenshots += linkedRes.visualSummary.totalReferencedScreenshots;
    visualSummary.validScreenshots += linkedRes.visualSummary.validScreenshots;
    visualSummary.verifiedImages.push(...(linkedRes.visualSummary.verifiedImages || []));
  } else {
    visualSummary.totalReferencedScreenshots += uniqueShots.length;
    if (uniqueShots.length < cfg.minPassingScreenshots) {
      addV(
        'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
        'NO_PASSING_SCREENSHOT_FOUND',
        'root',
        { found: uniqueShots.length, min: cfg.minPassingScreenshots },
        'FAIL',
      );
    } else {
      const allowedRoots = [
        ...(projectDir ? [resolve(projectDir)] : []),
        ...(entry.kind === 'file' ? [dirname(resolve(entry.source))] : []),
      ];
      const ts = (v) => (typeof v === 'string' && Number.isFinite(Date.parse(v)) ? Date.parse(v) : 0);
      const fileFallbackMs = () => {
        try {
          return entry.kind === 'file' && existsSync(entry.source) ? statSync(entry.source).mtimeMs - 1800000 : 0;
        } catch {
          return 0;
        }
      };
      const reportStartMs =
        cfg.runStartedAtMs > 0
          ? cfg.runStartedAtMs
          : ts(doc.startedAt) || (ts(doc.finishedAt) ? ts(doc.finishedAt) - 1800000 : 0) || fileFallbackMs();
      const seenShas = new Set();
      let uniqValid = 0;
      const baseCands = [...allowedRoots, process.cwd()];

      for (const shot of uniqueShots) {
        const t = trimStr(shot.path);
        const baseDir = isAbsolute(t)
          ? allowedRoots[0] || ''
          : baseCands.find((d) => existsSync(resolve(d, t))) || baseCands[0];
        const img = inspectImageFileSync(shot.path, {
          baseDir,
          allowedRoots,
          minWidth: cfg.minScreenshotWidth,
          minHeight: cfg.minScreenshotHeight,
        });
        if (img.ok) {
          let stale = false;
          if (reportStartMs > 0 && img.absPath && existsSync(img.absPath)) {
            try {
              const mtime = statSync(img.absPath).mtimeMs;
              if (mtime > 0 && mtime < reportStartMs - 5000) {
                stale = true;
                visualSummary.invalidScreenshots++;
                addV(
                  'SCREENSHOT_STALE_BEFORE_RUN',
                  'HISTORICAL_SCREENSHOT_REPLAY',
                  shot.location,
                  { path: shot.path, shotMtimeMs: mtime, reportStartMs },
                  'FAIL',
                );
              }
            } catch {}
          }
          if (!stale) {
            const sha = String(img.sha256 || '').toLowerCase();
            if (!sha || !seenShas.has(sha)) {
              if (sha) seenShas.add(sha);
              uniqValid++;
              visualSummary.validScreenshots++;
              const { absPath, sha256, format, width, height, bytes, pixelStats } = img;
              visualSummary.verifiedImages.push({
                source: entry.source,
                location: shot.location,
                path: absPath,
                absPath,
                relPath: normRelPosix(img.relPath || ''),
                sha256,
                format,
                width,
                height,
                bytes,
                pixelStats,
              });
            }
          }
        } else if (img.code === 'DEGENERATE_FULLY_TRANSPARENT' || img.code === 'DEGENERATE_SOLID_OR_BLANK_IMAGE') {
          visualSummary.degenerateScreenshots++;
          addV(
            'SCREENSHOT_DEGENERATE_BLANK_OR_SOLID',
            img.code,
            shot.location,
            { path: shot.path, width: img.width, height: img.height, pixelStats: img.pixelStats },
            'FAIL',
          );
        } else if (img.code === 'RESOLUTION_TOO_SMALL') {
          visualSummary.invalidScreenshots++;
          addV(
            'SCREENSHOT_RESOLUTION_TOO_SMALL',
            img.code,
            shot.location,
            {
              path: shot.path,
              width: img.width,
              height: img.height,
              minWidth: cfg.minScreenshotWidth,
              minHeight: cfg.minScreenshotHeight,
            },
            'FAIL',
          );
        } else {
          visualSummary.invalidScreenshots++;
          addV(
            'SCREENSHOT_FILE_MISSING_OR_INVALID',
            img.code,
            shot.location,
            { path: shot.path, absPath: img.absPath, code: img.code, bytes: img.bytes },
            'FAIL',
          );
        }
      }
      if (uniqValid < cfg.minPassingScreenshots && seenShas.size < uniqueShots.length) {
        addV(
          'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
          'DUPLICATE_SCREENSHOT_REUSE',
          'root',
          { uniqValid, min: cfg.minPassingScreenshots },
          'FAIL',
        );
      }
    }
  }
  if (hasContentEv || linkedCnt) contentSummary.auditedGuiReports++;
  else {
    contentSummary.unauditedGuiReports++;
    addV(
      'GUI_CONTENT_INTEGRITY_UNAUDITED',
      'MISSING_CONTENT_INTEGRITY_EVIDENCE',
      'root',
      { surface: surface.surface, declaredPlatform: surface.declaredPlatform || null },
      'FAIL',
    );
  }
}

const QA_STATUS_FIELDS = sp('status verdict result state outcome');

const QA_DETAIL_KEYS = sp('cases steps checks scenarios tests suites');

const QA_CHILD_COL_RE = /^(?:cases|assertions|steps|checks|scenarios|tests|suites|items|subcases|results)$/i;

const QA_CHILD_SKIP_ST_RE =
  /^(?:skip(?:ped)?|ignored|pending|todo|not_?run|unexecuted|bypassed|omitted|xfailed|disabled)$/i;

const QA_FAIL_CNT_KEYS = sp('failed failedCount failureCount errorCount errorsCount failedCases failedSteps');

const QA_SKIP_CNT_KEYS = sp(
  'skipped skippedCount ignored ignoredCount pending pendingCount todo todoCount skippedCases skippedSteps',
);

function canonicalDeepEqual(a, b) {
  if (Object.is(a, b)) return true;
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || isArr(a) !== isArr(b)) return false;
  if (isArr(a)) return a.length === b.length && a.every((v, i) => canonicalDeepEqual(v, b[i]));
  const ka = Object.keys(a);
  return ka.length === Object.keys(b).length && ka.every((k) => hasOwn(b, k) && canonicalDeepEqual(a[k], b[k]));
}

const isNonAdv = (x) =>
  typeof x === 'string'
    ? Boolean(x.trim())
    : isPlainObject(x)
      ? x.advisory !== true && !/^(?:info|note)$/i.test(String(x.severity || ''))
      : Boolean(x);

const isMeaningfulCase = (c) =>
  isPlainObject(c) &&
  (QA_STATUS_FIELDS.some((k) => trimStr(c[k])) ||
    c.ok !== undefined ||
    c.passed !== undefined ||
    c.success !== undefined ||
    QA_DETAIL_KEYS.some((k) => isArr(c[k]) && c[k].length > 0));

const isCasePass = (c) =>
  isMeaningfulCase(c) &&
  c.ok !== false &&
  c.passed !== false &&
  c.success !== false &&
  (c.exitCode === undefined || c.exitCode === null || (Number.isInteger(c.exitCode) && c.exitCode === 0)) &&
  !isSkipped(c) &&
  !QA_STATUS_FIELDS.some((k) => {
    const v = trimStr(c[k]);
    return Boolean(v) && !PASS_ST_RE.test(v);
  });

const isNonNegInt = (v) => typeof v === 'number' && Number.isInteger(v) && v >= 0;

const hasRuntimeStepSignals = (o) =>
  isPlainObject(o) &&
  (hasOwn(o, 'expected') ||
    hasOwn(o, 'observed') ||
    hasOwn(o, 'actual') ||
    Boolean(trimStr(o.command || o.cmd)) ||
    (isNum(o.x) && isNum(o.y)) ||
    Object.keys(o).some(
      (k) =>
        TRACE_POS_KEYS.has(k) ||
        TRACE_ANY_KEYS.has(k) ||
        SNAP_KEYS.includes(k) ||
        DELTA_KEYS.includes(k) ||
        PROG_BOOLS.includes(k) ||
        STALL_BOOLS.includes(k) ||
        SHOT_STR_KEYS.has(k),
    ));

export function auditQaReport(arg1 = {}, arg2 = undefined, arg3 = undefined) {
  let reports = [];
  let reportPaths = [];
  let projectDir = '';
  let auditDir = '';
  let options = {};
  if (typeof arg1 === 'string') {
    projectDir = arg1;
    for (const it of Array.isArray(arg2) ? arg2 : [arg2]) {
      if (trimStr(it)) reportPaths.push(it.trim());
      else if (it && typeof it === 'object') reports.push(it);
    }
    options = isPlainObject(arg3) ? arg3 : {};
    auditDir = typeof options.auditDir === 'string' ? options.auditDir : '';
  } else if (isPlainObject(arg1)) {
    reports = Array.isArray(arg1.reports) ? arg1.reports : [];
    reportPaths = Array.isArray(arg1.reportPaths) ? arg1.reportPaths : [];
    projectDir = typeof arg1.projectDir === 'string' ? arg1.projectDir : '';
    auditDir = typeof arg1.auditDir === 'string' ? arg1.auditDir : '';
    options = isPlainObject(arg1.options) ? arg1.options : {};
  }

  const prof = projectDir && existsSync(resolve(projectDir)) ? loadProjectProfile(resolve(projectDir)) : null;
  const activeProfiles = resolveActiveProfiles({ projectDir, profile: prof, options });
  const profUiSet = new Set(activeProfiles.uiTextKeys.map((k) => k.toLowerCase()));
  const stepUiKeys = new Set([...STEP_TEXT_KEYS, ...activeProfiles.uiTextKeys]);
  const isUiKey = (k) => QA_UI_TEXT_FIELD_RE.test(k || '') || profUiSet.has(String(k || '').toLowerCase());
  const numOpt = (k, d) => (isNum(options?.[k]) ? options[k] : d);
  const cfg = {
    maxUnresolvedRatio: numOpt('maxUnresolvedRatio', 0.1),
    minProgressRatio: numOpt('minProgressRatio', 0.5),
    maxConsecutiveStalls: numOpt('maxConsecutiveStalls', 3),
    tailDeadWindow: numOpt('tailDeadWindow', 3),
    minItemsBaseline: numOpt('minItemsBaseline', 0),
    activeProfiles,
    targetPlatform: trimStr(options?.targetPlatform),
    allowHeadlessCi: options?.allowHeadlessCi === true,
    minPassingScreenshots: numOpt('minPassingScreenshots', 1),
    minScreenshotWidth: numOpt('minScreenshotWidth', 200),
    minScreenshotHeight: numOpt('minScreenshotHeight', 200),
    requireAndroidDeviceEvidence: options?.requireAndroidDeviceEvidence !== false,
    runStartedAtMs: numOpt('runStartedAtMs', 0),
    runFinishedAtMs: numOpt('runFinishedAtMs', 0),
    maxAgeMs: numOpt('maxAgeMs', 0),
  };

  const sources = [];
  reports.forEach((it, i) => {
    if (isPlainObject(it) && typeof it.source === 'string' && isPlainObject(it.data))
      sources.push({ kind: 'inline', source: it.source, data: it.data });
    else if (it && typeof it === 'object')
      sources.push({
        kind: 'inline',
        source: typeof it.reportName === 'string' ? it.reportName : `inline-report-${i}`,
        data: it,
      });
  });
  let paths = reportPaths
    .map(trimStr)
    .filter(Boolean)
    .map((t) =>
      isAbsolute(t)
        ? resolve(t)
        : projectDir && existsSync(resolve(projectDir, t))
          ? resolve(projectDir, t)
          : resolve(t),
    );
  if (!sources.length && !paths.length && projectDir) paths = discoverProjectQaReports(projectDir, auditDir);
  const seenP = new Set();
  for (const p of paths) {
    const k = normalizePathKey(p);
    if (!seenP.has(k)) (seenP.add(k), sources.push({ kind: 'file', source: p }));
  }

  const surfaceSummary = {
    guiReportCount: 0,
    cliReportCount: 0,
    serverReportCount: 0,
    downgradeAttemptCount: 0,
    overallSurface: 'cli',
    reports: [],
  };
  const visualSummary = {
    required: false,
    ok: true,
    passingCount: 0,
    totalReferencedScreenshots: 0,
    validScreenshots: 0,
    invalidScreenshots: 0,
    degenerateScreenshots: 0,
    verifiedImages: [],
    images: [],
  };
  const contentIntegritySummary = {
    required: false,
    ok: true,
    auditedGuiReports: 0,
    unauditedGuiReports: 0,
    garbledFindingCount: 0,
    garbledCount: 0,
    findings: [],
  };

  if (!sources.length) {
    return {
      ok: false,
      code: 'QA_REPORT_NOT_FOUND',
      reportCount: 0,
      auditedSources: [],
      violationCount: 0,
      violations: [],
      summaryByCode: {},
      surfaceSummary,
      visualSummary,
      contentIntegritySummary,
      visualInspectionSummary: { required: false, inspectPaths: [], verifiedImages: [], note: '' },
    };
  }

  const violations = [];
  const auditedSources = [];
  const pushV = (v) => violations.push(v);
  const effectiveSources = [];
  const seenEffective = new Set();
  const failRec = (src, code, subcode, evidence) => {
    auditedSources.push(src);
    pushV({
      code,
      subcode,
      severity: 'FAIL',
      source: src,
      location: 'root',
      message: subcode,
      fixHint: code,
      evidence,
    });
  };
  const isEnv = (doc) =>
    isPlainObject(doc) &&
    Number(doc.schema || 0) >= 4 &&
    Array.isArray(doc.qaReportPaths) &&
    isPlainObject(doc.qaReportSha256s) &&
    Number.isFinite(Number(doc.verifiedAtMs));

  for (const entry of sources) {
    if (entry.kind === 'file') {
      const isByName = RUNTIME_RECEIPT_FILE_RE.test(basename(entry.source));
      const rDoc = existsSync(entry.source) ? safeReadJson(entry.source, null) : null;
      if (isByName || isEnv(rDoc)) {
        const rRoot = projectDir ? resolve(projectDir) : dirname(dirname(entry.source));
        if (!isPlainObject(rDoc)) {
          failRec(entry.source, 'QA_REPORT_UNREADABLE_OR_INVALID_JSON', 'INVALID_RECEIPT_JSON', { path: entry.source });
          continue;
        }
        if (!verifyReceiptSignature(rDoc, rRoot)) {
          failRec(entry.source, 'RECEIPT_SIGNATURE_INVALID', 'FORGED_OR_TAMPERED_RECEIPT', { path: entry.source });
          continue;
        }
        if (rDoc.ok !== true || Number(rDoc.exitCode) !== 0) {
          failRec(entry.source, 'RECEIPT_NOT_PASSED', 'RECEIPT_FAILED_STATUS', {
            ok: rDoc.ok,
            exitCode: rDoc.exitCode,
          });
          continue;
        }
        const shaMap = isPlainObject(rDoc.qaReportSha256s) ? rDoc.qaReportSha256s : null;
        const rpList = Array.isArray(rDoc.qaReportPaths) ? rDoc.qaReportPaths.map(trimStr).filter(Boolean) : [];
        if (!shaMap || !Object.keys(shaMap).length || !rpList.length) {
          failRec(entry.source, 'RECEIPT_QA_REPORT_MISSING', 'MISSING_BOUND_QA_REPORTS', { path: entry.source });
          continue;
        }
        for (const rawRp of rpList) {
          const abs = isAbsolute(rawRp) ? resolve(rawRp) : resolve(rRoot, rawRp);
          const relKey = normRelPosix(relative(rRoot, abs));
          const expSha = shaMap[relKey] || shaMap[rawRp] || shaMap[abs];
          let lst = null;
          try {
            if (existsSync(abs)) lst = lstatSync(abs);
          } catch {}
          if (
            !resolveSafePathInsideRoot(rRoot, relKey).ok ||
            !lst ||
            lst.isSymbolicLink() ||
            !lst.isFile() ||
            !expSha
          ) {
            failRec(entry.source, 'RECEIPT_QA_REPORT_MISSING', 'BOUND_QA_REPORT_MISSING_OR_UNSAFE', { rawRp, abs });
            continue;
          }
          const actSha = sha256File(abs);
          if (!actSha || actSha !== expSha) {
            failRec(entry.source, 'RECEIPT_QA_REPORT_SHA_MISMATCH', 'BOUND_QA_REPORT_TAMPERED', {
              rawRp,
              expSha,
              actSha,
            });
            continue;
          }
          const k = normalizePathKey(abs);
          const rwStart = toMs(rDoc.startedAtMs ?? rDoc.startedAt);
          const rwEnd = toMs(rDoc.finishedAtMs ?? rDoc.finishedAt ?? rDoc.verifiedAtMs);
          if (!seenEffective.has(k))
            (seenEffective.add(k),
              effectiveSources.push({
                kind: 'file',
                source: abs,
                ...(Number.isFinite(rwStart) && rwStart > 0
                  ? { runWindow: { startedAtMs: rwStart, finishedAtMs: Number.isFinite(rwEnd) ? rwEnd : 0 } }
                  : {}),
              }));
        }
        continue;
      }
    }
    if (
      entry.kind === 'inline' &&
      isEnv(entry.data) &&
      !verifyReceiptSignature(entry.data, projectDir ? resolve(projectDir) : '')
    ) {
      failRec(entry.source, 'RECEIPT_SIGNATURE_INVALID', 'FORGED_OR_TAMPERED_RECEIPT', { source: entry.source });
      continue;
    }
    const k = entry.kind === 'file' ? normalizePathKey(entry.source) : `inline:${entry.source}`;
    if (!seenEffective.has(k)) (seenEffective.add(k), effectiveSources.push(entry));
  }

  for (const entry of effectiveSources) {
    auditedSources.push(entry.source);
    const addV = (code, subcode, location, evidence, severity, msg) =>
      pushV({
        code,
        subcode,
        ...(severity && { severity }),
        source: entry.source,
        location,
        message: msg || subcode,
        fixHint: code,
        evidence,
      });
    let doc = entry.kind === 'inline' ? entry.data : null;
    if (entry.kind !== 'inline') {
      if (!existsSync(entry.source)) {
        addV('QA_REPORT_UNREADABLE_OR_INVALID_JSON', 'FILE_NOT_FOUND', 'root', { path: entry.source });
        continue;
      }
      try {
        doc = JSON.parse(readFileSync(entry.source, 'utf8'));
      } catch (err) {
        addV(
          'QA_REPORT_UNREADABLE_OR_INVALID_JSON',
          'INVALID_JSON',
          'root',
          { path: entry.source },
          undefined,
          err instanceof Error ? err.message : String(err),
        );
        continue;
      }
    }
    if (!doc || typeof doc !== 'object') {
      addV('QA_REPORT_UNREADABLE_OR_INVALID_JSON', 'NON_OBJECT_ROOT', 'root', { type: typeof doc });
      continue;
    }

    const surface = classifyQaReportSurface({
      doc,
      projectDir,
      profile: prof,
      targetPlatform: cfg.targetPlatform,
      options,
    });
    if (surface.surface === 'gui') surfaceSummary.guiReportCount++;
    else if (surface.surface === 'server') surfaceSummary.serverReportCount++;
    else surfaceSummary.cliReportCount++;
    if (surface.downgradeAttempt) surfaceSummary.downgradeAttemptCount++;
    surfaceSummary.reports.push({
      source: entry.source,
      surface: surface.surface,
      isGui: surface.isGui,
      downgradeAttempt: surface.downgradeAttempt,
      declaredPlatform: surface.declaredPlatform || null,
      reason: surface.reason,
    });

    const rootTel = getTelemetry(doc, 2);
    const seen = new WeakSet();
    const auditedTraces = new WeakSet();
    const cmds = [];
    const passedCmds = [];
    const shotCands = [];
    const hiddenHits = [];
    let hasRt = false;
    let hasStructRt = false;
    let hasContentEv = false;

    const recGarbled = (loc, sub, snippet, recoveredPreview) => {
      contentIntegritySummary.garbledFindingCount++;
      const ex = recoveredPreview ? { recoveredPreview } : {};
      contentIntegritySummary.findings.push({ source: entry.source, location: loc, code: sub, snippet, ...ex });
      addV('RENDERED_TEXT_GARBLED_OR_CORRUPTED', sub, loc, { snippet, ...ex }, 'FAIL', `${sub}:${snippet}`);
    };
    const isNegFix = (o) =>
      isPlainObject(o) && (o.isNegativeTest === true || o.expectedGarbled === true || o.redteamFixture === true);

    const rootVerdict = inspectRootVerdict(doc);
    const rootFail = rootVerdict.kind === 'honest_fail';
    const addF = (c, sc, loc, ev) => addV(c, sc, loc, ev, 'FAIL');
    if (rootVerdict.kind === 'contradictory') {
      addF('QA_REPORT_ROOT_VERDICT_CONFLICT', 'CONFLICTING_ROOT_VERDICT', 'root', { reasons: rootVerdict.reasons });
    } else if (rootVerdict.kind === 'non_pass') {
      addF('QA_REPORT_NON_PASS_VERDICT', 'NON_PASS_ROOT_VERDICT', 'root', { reasons: rootVerdict.reasons });
    }
    const [sMs, fMs, isFull] = [toMs(doc.startedAt), toMs(doc.finishedAt), /^full-accept$/i.test(trimStr(doc.scope))];
    const [sOk, fOk] = [Number.isFinite(sMs), Number.isFinite(fMs)];
    const auditCountConsistency = (obj, loc, { childArr = null, leafStats = null } = {}) => {
      if (!isPlainObject(obj)) return;
      const hasPass = isNonNegInt(obj.passed);
      const hasTot = isNonNegInt(obj.total);
      if (hasPass && hasTot) {
        if (obj.passed > obj.total) {
          addF('QA_REPORT_SUMMARY_MISMATCH', 'PASSED_EXCEEDS_TOTAL', loc, {
            declaredPassed: obj.passed,
            declaredTotal: obj.total,
          });
          return;
        }
        if (obj.passed < obj.total && obj.allowSkipped !== true) {
          addF('QA_REPORT_SUMMARY_MISMATCH', 'PASSED_LESS_THAN_TOTAL', loc, {
            declaredPassed: obj.passed,
            declaredTotal: obj.total,
          });
          return;
        }
      }
      if (hasTot && obj.total === 0 && obj.allowZero !== true && obj.expectedTotal !== 0) {
        addF('QA_REPORT_SUMMARY_MISMATCH', 'ZERO_TOTAL_UNDER_PASS', loc, { declaredTotal: 0 });
        return;
      }
      if (isArr(childArr) && childArr.length && (hasPass || hasTot)) {
        const topTotal = childArr.length;
        const topPass = childArr.filter(isCasePass).length;
        const topOk = (!hasPass || obj.passed === topPass) && (!hasTot || obj.total === topTotal);
        const leafOk =
          Boolean(leafStats?.hasNest) &&
          (!hasPass || obj.passed === leafStats.leafPass) &&
          (!hasTot || obj.total === leafStats.leafTot);
        if (!topOk && !leafOk) {
          addF('QA_REPORT_SUMMARY_MISMATCH', 'CROSS_LEVEL_OR_COUNT_MISMATCH', loc, {
            declaredPassed: hasPass ? obj.passed : null,
            declaredTotal: hasTot ? obj.total : null,
            topPassed: topPass,
            topTotal,
            ...(leafStats?.hasNest ? { leafPassed: leafStats.leafPass, leafTotal: leafStats.leafTot } : {}),
          });
        }
      }
      for (const [pk, tk] of [
        ['passedCases', 'totalCases'],
        ['passedSteps', 'totalSteps'],
      ]) {
        const hp = isNonNegInt(obj[pk]);
        const ht = isNonNegInt(obj[tk]);
        if (hp && ht && (obj[pk] > obj[tk] || (obj[pk] < obj[tk] && obj.allowSkipped !== true)))
          addF(
            'QA_REPORT_SUMMARY_MISMATCH',
            obj[pk] > obj[tk] ? 'PASSED_EXCEEDS_TOTAL' : 'PASSED_LESS_THAN_TOTAL',
            loc,
            {
              [pk]: obj[pk],
              [tk]: obj[tk],
            },
          );
        else if (isArr(childArr) && childArr.length && (hp || ht)) {
          const topTotal = childArr.length;
          const topPass = childArr.filter(isCasePass).length;
          const topOk = (!hp || obj[pk] === topPass) && (!ht || obj[tk] === topTotal);
          const leafOk =
            Boolean(leafStats?.hasNest) &&
            (!hp || obj[pk] === leafStats.leafPass) &&
            (!ht || obj[tk] === leafStats.leafTot);
          if (!topOk && !leafOk)
            addF('QA_REPORT_SUMMARY_MISMATCH', 'CROSS_LEVEL_OR_COUNT_MISMATCH', loc, {
              [pk]: hp ? obj[pk] : null,
              [tk]: ht ? obj[tk] : null,
              topPassed: topPass,
              topTotal,
            });
        }
      }
    };

    const collectNestedLeafStats = (arr) => {
      let [leafTot, leafPass, hasNest] = [0, 0, false];
      for (const c of arr) {
        if (!isPlainObject(c)) continue;
        const sk = QA_DETAIL_KEYS.find((k) => isArr(c[k]) && c[k].length);
        if (sk) ((hasNest = true), (leafTot += c[sk].length), (leafPass += c[sk].filter(isCasePass).length));
        else ((leafTot += 1), isCasePass(c) && leafPass++);
      }
      return { leafTot, leafPass, hasNest };
    };

    const SUPPORTED_OP_RE =
      /^(?:===?|strictEqual|deep(?:Strict)?Equal|equal|eq|!==?|not(?:Strict)?Equal|notDeep(?:Strict)?Equal|ne|neq|>|gt|>=|gte|<|lt|<=|lte|includes|contains)$/i;

    const checkExp = (obs, exp, op, loc) => {
      const bad = (sc, code = 'QA_REPORT_EXPECTATION_MISMATCH') =>
        addF(code, sc, loc, {
          operator: op || 'implicit_equal',
          expected: exp,
          observed: obs,
        });
      if (!op || /^(?:===?|strictEqual|deep(?:Strict)?Equal|equal|eq)$/i.test(op))
        return !canonicalDeepEqual(obs, exp) && bad('EXPECTED_NEQ_OBSERVED');
      if (/^(?:!==?|not(?:Strict)?Equal|notDeep(?:Strict)?Equal|ne|neq)$/i.test(op))
        return canonicalDeepEqual(obs, exp) && bad('EXPECTED_EQ_FORBIDDEN');
      if (/^(?:>|gt|>=|gte|<|lt|<=|lte)$/i.test(op)) {
        if (!isNum(obs) || !isNum(exp)) return bad('INCOMPATIBLE_COMPARE_TYPES', 'QA_REPORT_ASSERTION_TYPE_MISMATCH');
        const ok = /^(?:>|gt)$/i.test(op)
          ? obs > exp
          : /^(?:>=|gte)$/i.test(op)
            ? obs >= exp
            : /^(?:<|lt)$/i.test(op)
              ? obs < exp
              : obs <= exp;
        if (!ok) bad('EXPECTED_COMPARE_FAILED');
        return;
      }
      if (/^(?:includes|contains)$/i.test(op)) {
        if (!isArr(obs) && typeof obs !== 'string')
          return bad('INCOMPATIBLE_CONTAINS_TYPES', 'QA_REPORT_ASSERTION_TYPE_MISMATCH');
        const ok = isArr(obs)
          ? obs.some((x) => canonicalDeepEqual(x, exp))
          : (typeof exp === 'string' || isNum(exp)) && obs.includes(String(exp));
        if (!ok) bad('EXPECTED_CONTAINS_FAILED');
        return;
      }
      bad('UNSUPPORTED_ASSERTION_OPERATOR', 'QA_REPORT_UNSUPPORTED_OPERATOR');
    };

    const walk = (node, loc, inh, ancTel, par, key, skipG = false, skipE = false, isCh = false, skipC = false) => {
      if (!node || typeof node !== 'object' || seen.has(node)) return;
      seen.add(node);
      if (isArr(node)) {
        if (TRACE_ARR_RE.test(key || '')) {
          if (inh && hasRtTrace(node, par, cfg.activeProfiles)) hasRt = hasStructRt = true;
          if (!auditedTraces.has(node)) {
            auditedTraces.add(node);
            auditTraceSequence({ arr: node, parentNode: par, location: loc, cfg, addV });
          }
        }
        const [isUi, isShot, isCnt] = [isUiKey(key), SHOT_ARR_KEYS.has(key || ''), CONTENT_ARR_KEYS.has(key || '')];
        const colArr = !rootFail && !skipC && QA_CHILD_COL_RE.test(key || '');
        node.forEach((el, i) => {
          const elLoc = `${loc}[${i}]`;
          if (colArr) {
            if (!isPlainObject(el)) addF('QA_REPORT_INVALID_CASE_ITEM', 'NON_OBJECT_CHILD_ITEM', elLoc, { value: el });
            else if (!Object.keys(el).length || (!isMeaningfulCase(el) && !hasRuntimeStepSignals(el)))
              addF('QA_REPORT_INVALID_CASE_ITEM', 'EMPTY_OR_UNVERIFIED_CHILD_ITEM', elLoc, { item: el });
          }
          if (typeof el === 'string') {
            if (!skipG && !QA_CORRUPTION_SKIP_KEYS.has(key || '')) {
              const cor = detectTextCorruption(el, { isUiTextField: isUi });
              if (!cor.ok) cor.findings.forEach((f) => recGarbled(elLoc, f.code, f.snippet, f.recoveredPreview));
            }
            if (!skipE && !skipG && inh && nonPlaceholder(el)) {
              if (isShot) shotCands.push({ path: el.trim(), location: elLoc });
              if (isCnt) hasContentEv = true;
            }
          } else if (el && typeof el === 'object') {
            if (!skipE && !skipG && !isNegFix(el) && inh && isPlainObject(el)) {
              if (
                isCnt &&
                el.ok !== false &&
                nonPlaceholder(el.text ?? el.renderedText ?? el.visibleText ?? el.uiText ?? el.sample ?? el.value)
              )
                hasContentEv = true;
              if (isShot && !isFailedObj(el)) {
                const p =
                  el.path ?? el.screenshot ?? el.screenshotPath ?? el.shot ?? el.file ?? el.filePath ?? el.imagePath;
                if (nonPlaceholder(p)) shotCands.push({ path: p.trim(), location: elLoc });
              }
            }
            walk(el, elLoc, inh, ancTel, node, key, skipG, skipE, colArr ? true : isCh, skipC);
          }
        });
        return;
      }

      const hasNeg = loc !== 'root' && (isNegFix(node) || /^expected(?:Block|Error|Failure|Reject)/i.test(key || ''));
      const [nextSkipG, nextSkipE, nextSkipC] = [
        skipG || (hasNeg && !CONTENT_OBJ_KEYS.has(key || '')),
        skipE || hasNeg,
        skipC || hasNeg,
      ];
      const cp = claimedPass(node, inh);
      const credit = cp && !isSkipped(node);

      if (!rootFail && !nextSkipC) {
        for (const dk of sp('durationMs duration elapsedMs'))
          if (typeof node[dk] === 'number' && (!Number.isFinite(node[dk]) || node[dk] < 0))
            addF('QA_REPORT_INVALID_DURATION', 'NEGATIVE_DURATION', `${loc}.${dk}`, { [dk]: node[dk] });
        for (const bk of ['ok', 'success'])
          if (hasOwn(node, bk) && node[bk] !== undefined && typeof node[bk] !== 'boolean')
            addF('QA_REPORT_INVALID_BOOLEAN_FLAG', 'NON_BOOLEAN_VERDICT_FLAG', `${loc}.${bk}`, { [bk]: node[bk] });
        if (
          hasOwn(node, 'passed') &&
          node.passed !== undefined &&
          (node.passed === null || (typeof node.passed !== 'boolean' && !isNonNegInt(node.passed)))
        )
          addF('QA_REPORT_INVALID_COUNT', 'INVALID_COUNT_TYPE_OR_RANGE', `${loc}.passed`, { passed: node.passed });
        for (const tk of sp('total totalCases totalSteps passedCases passedSteps'))
          if (hasOwn(node, tk) && node[tk] !== undefined && !isNonNegInt(node[tk]))
            addF('QA_REPORT_INVALID_COUNT', 'INVALID_COUNT_TYPE_OR_RANGE', `${loc}.${tk}`, { [tk]: node[tk] });
        for (const fk of QA_FAIL_CNT_KEYS)
          if (hasOwn(node, fk) && node[fk] !== undefined) {
            if (!isNonNegInt(node[fk]))
              addF('QA_REPORT_INVALID_COUNT', 'INVALID_COUNT_TYPE_OR_RANGE', `${loc}.${fk}`, { [fk]: node[fk] });
            else if (node[fk] > 0)
              addF('QA_REPORT_CHILD_FAILURE', 'POSITIVE_FAILURE_COUNT', `${loc}.${fk}`, { [fk]: node[fk] });
          }
        for (const sk of QA_SKIP_CNT_KEYS)
          if (hasOwn(node, sk) && node[sk] !== undefined) {
            if (!isNonNegInt(node[sk]))
              addF('QA_REPORT_INVALID_COUNT', 'INVALID_COUNT_TYPE_OR_RANGE', `${loc}.${sk}`, { [sk]: node[sk] });
            else if (node.allowSkipped !== true && node[sk] > 0)
              addF('QA_REPORT_CHILD_SKIPPED', 'POSITIVE_SKIPPED_COUNT', `${loc}.${sk}`, { [sk]: node[sk] });
          }
        if (loc !== 'root' && !(loc === 'root.summary')) {
          const childSk = QA_DETAIL_KEYS.find((k) => isArr(node[k]) && node[k].length);
          const childArr = childSk ? node[childSk] : null;
          auditCountConsistency(node, loc, {
            childArr,
            leafStats: childArr ? collectNestedLeafStats(childArr) : null,
          });
        }
        if (cp) {
          for (const rk of sp('runtimeEvidence runtimeProof deviceEvidence')) {
            if (!hasOwn(node, rk) || node[rk] === undefined) continue;
            if (!isPlainObject(node[rk])) {
              addF('QA_REPORT_RUNTIME_EVIDENCE_CONTRADICTION', 'INVALID_RUNTIME_EVIDENCE_OBJECT', `${loc}.${rk}`, {
                value: node[rk],
              });
            } else if (!isFileSrc(node[rk].evidenceSource)) {
              const rChk = inspectRuntimeEvidenceObj(node[rk]);
              for (const iss of rChk.issues)
                addF('QA_REPORT_RUNTIME_EVIDENCE_CONTRADICTION', iss.sub, `${loc}.${rk}.${iss.key}`, {
                  [iss.key]: iss.value,
                });
            }
          }
          for (const bk of sp(
            'processLaunched realAppLaunched windowRendered processAlive e2eExecuted realDeviceVerified sandboxVerified serviceHealthy',
          )) {
            if (hasOwn(node, bk) && node[bk] !== undefined && node[bk] !== true)
              addF(
                'QA_REPORT_RUNTIME_EVIDENCE_CONTRADICTION',
                node[bk] === false ? 'RUNTIME_BOOL_FALSE_UNDER_PASS' : 'INVALID_RUNTIME_EVIDENCE_TYPE',
                `${loc}.${bk}`,
                { [bk]: node[bk] },
              );
          }
        }
        if ((loc === 'root' || isCh) && node.exitCode !== undefined && node.exitCode !== null) {
          if (typeof node.exitCode !== 'number' || !Number.isInteger(node.exitCode))
            addF('QA_REPORT_INVALID_EXIT_CODE', 'NON_NUMERIC_EXIT_CODE', `${loc}.exitCode`, {
              exitCode: node.exitCode,
            });
          else if (node.exitCode !== 0 && !isCh)
            addF('QA_REPORT_CHILD_FAILURE', 'NON_ZERO_EXIT_CODE', `${loc}.exitCode`, { exitCode: node.exitCode });
        }
        if (isArr(node.anomalies) && node.anomalies.length) {
          const badAnom = node.anomalies.filter(isNonAdv);
          if (badAnom.length)
            addF('QA_REPORT_UNRESOLVED_ANOMALIES', 'UNRESOLVED_ANOMALIES_UNDER_PASS', `${loc}.anomalies`, {
              count: badAnom.length,
              sample: badAnom.slice(0, 3),
            });
        }
        for (const ek of sp('errors failures'))
          if (isArr(node[ek]) && node[ek].some(isNonAdv))
            addF('QA_REPORT_CHILD_FAILURE', 'NON_EMPTY_ERRORS', `${loc}.${ek}`, { count: node[ek].length });
        if (
          (typeof node.error === 'string' && node.error.trim()) ||
          (isPlainObject(node.error) && node.error.advisory !== true && Object.keys(node.error).length > 0)
        )
          addF('QA_REPORT_CHILD_FAILURE', 'NON_EMPTY_ERROR', `${loc}.error`, { error: node.error });
        if (isCh) {
          const id = node.id || node.name || null;
          let fail =
            node.ok === false ||
            node.passed === false ||
            node.success === false ||
            (Number.isInteger(node.exitCode) && node.exitCode !== 0);
          let skip = isSkipped(node);
          let badSt = null;
          for (const sf of QA_STATUS_FIELDS) {
            if (node[sf] === undefined || node[sf] === null) continue;
            const sv = trimStr(node[sf]);
            if (!sv) {
              fail = true;
              badSt ||= `${sf}=${JSON.stringify(node[sf])}`;
            } else if (!PASS_ST_RE.test(sv)) {
              if (QA_CHILD_SKIP_ST_RE.test(sv)) ((skip = true), (badSt ||= `${sf}=${sv}`));
              else ((fail = true), (badSt ||= `${sf}=${sv}`));
            }
          }
          if (fail)
            addF('QA_REPORT_CHILD_FAILURE', 'CHILD_FAILED_UNDER_PASS_ROOT', loc, {
              id,
              status: badSt,
              ok: node.ok,
              exitCode: node.exitCode,
            });
          else if (skip)
            addF('QA_REPORT_CHILD_SKIPPED', 'CHILD_SKIPPED_UNDER_PASS_ROOT', loc, { id, status: badSt || 'SKIPPED' });
          if (node.startedAt !== undefined || node.finishedAt !== undefined) {
            const [cs, cf] = [toMs(node.startedAt), toMs(node.finishedAt)];
            const [csOk, cfOk] = [Number.isFinite(cs), Number.isFinite(cf)];
            const badTs =
              (node.startedAt !== undefined && !csOk) || (node.finishedAt !== undefined && !cfOk)
                ? 'CHILD_INVALID_TIMESTAMPS'
                : csOk && cfOk && cf < cs
                  ? 'CHILD_FINISHED_BEFORE_STARTED'
                  : sOk &&
                      fOk &&
                      ((csOk && (cs < sMs - 1000 || cs > fMs + 1000)) || (cfOk && (cf < sMs - 1000 || cf > fMs + 1000)))
                    ? 'CHILD_TIMESTAMP_OUT_OF_ROOT_WINDOW'
                    : '';
            if (badTs)
              addF('QA_REPORT_INVALID_TIMESTAMPS', badTs, loc, {
                startedAt: node.startedAt ?? null,
                finishedAt: node.finishedAt ?? null,
              });
          }
          const hasObsField = hasOwn(node, 'observed') && node.observed !== undefined;
          const hasActField = hasOwn(node, 'actual') && node.actual !== undefined;
          const obsConflict = hasObsField && hasActField && !canonicalDeepEqual(node.observed, node.actual);
          if (obsConflict)
            addF('QA_REPORT_CONFLICTING_OBSERVED_FIELDS', 'OBSERVED_ACTUAL_MISMATCH', loc, {
              observed: node.observed,
              actual: node.actual,
            });
          const hasRawOp = hasOwn(node, 'operator') && node.operator !== undefined && node.operator !== null;
          let opStr = '';
          let badOp = false;
          if (hasRawOp) {
            if (
              typeof node.operator !== 'string' ||
              !node.operator.trim() ||
              !SUPPORTED_OP_RE.test(node.operator.trim())
            ) {
              badOp = true;
              addF('QA_REPORT_UNSUPPORTED_OPERATOR', 'INVALID_OR_UNSUPPORTED_OPERATOR', loc, {
                operator: node.operator,
              });
            } else opStr = node.operator.trim();
          }
          const hasExp = hasOwn(node, 'expected') && node.expected !== undefined;
          const hasObs = hasObsField || hasActField;
          if (!badOp && (hasExp || opStr)) {
            if (!hasExp) addF('QA_REPORT_INCOMPLETE_ASSERTION', 'MISSING_EXPECTED_VALUE', loc, { operator: opStr });
            else if (!hasObs)
              addF('QA_REPORT_INCOMPLETE_ASSERTION', 'MISSING_OBSERVED_VALUE', loc, {
                expected: node.expected,
                operator: opStr || undefined,
              });
            else if (!obsConflict) {
              const obs = hasObsField ? node.observed : node.actual;
              checkExp(obs, node.expected, opStr, loc);
            }
          }
        }
      }

      for (const c of extractNodeCommands(node, loc)) {
        const sh = detectCliSkipFilter(c.command);
        if (sh)
          addV(
            'CLI_SKIP_FILTER_IN_ACCEPTANCE',
            'CLI_SKIP_FILTER_DETECTED',
            c.location,
            { command: c.command, matched: sh.matched },
            'FAIL',
          );
        if (credit && HEADLESS_CMD_RE.test(c.command)) hiddenHits.push({ location: c.location, signal: c.command });
        const rec = { ...c, kind: classifyAcceptanceCommand(c.command), credited: credit };
        cmds.push(rec);
        if (credit) (passedCmds.push(rec), rec.kind === 'RUNTIME_PROBE' && (hasRt = true));
      }

      if (credit) {
        for (const [k, bad] of [
          ['headless', true],
          ['windowVisible', false],
          ['windowHidden', true],
          ['offscreen', true],
          ['minimized', true],
        ]) {
          if (node[k] === bad) hiddenHits.push({ location: `${loc}.${k}`, signal: `${k}=${bad}` });
        }
        if (!nextSkipG && !nextSkipE) {
          for (const sk of SHOT_STR_KEYS) {
            const v = node[sk];
            if (nonPlaceholder(v)) shotCands.push({ path: v.trim(), location: `${loc}.${sk}` });
            else if (isPlainObject(v) && !isNegFix(v) && !isFailedObj(v)) {
              const p = v.path ?? v.file ?? v.filePath ?? v.relPath ?? v.absPath;
              if (nonPlaceholder(p)) shotCands.push({ path: p.trim(), location: `${loc}.${sk}` });
            }
          }
          for (const ck of CONTENT_OBJ_KEYS) {
            const ao = node[ck];
            if (isPlainObject(ao) && !isNegFix(ao) && ao.ok !== false) {
              const cnt = pickNum(ao, sp('checkedCount sampledCount textsChecked totalChecked sampleCount'));
              const gc = pickNum(ao, sp('garbledCount corruptedTextCount mojibakeCount'));
              const arr = isArr(ao.samples) ? ao.samples : isArr(ao.texts) ? ao.texts : null;
              if (
                (cnt > 0 ||
                  Boolean(arr?.some((x) => (typeof x === 'string' ? nonPlaceholder(x) : isPlainObject(x))))) &&
                !gc
              )
                hasContentEv = true;
            }
          }
          if ([...stepUiKeys].some((tk) => nonPlaceholder(node[tk]))) hasContentEv = true;
        }
        for (const gk of sp('garbledCount corruptedTextCount mojibakeCount')) {
          if (isNum(node[gk]) && node[gk] > 0)
            recGarbled(`${loc}.${gk}`, 'EXPLICIT_GARBLED_COUNT_POSITIVE', `${gk}=${node[gk]}`);
        }
        const expFile =
          isFileSrc(node.evidenceSource) ||
          isFileSrc(node.runtimeEvidence?.evidenceSource) ||
          isFileSrc(node.telemetry?.evidenceSource);
        if (expFile || (surface.isGui && isFileProbeCmd(node.command))) {
          addV(
            'FILE_MODE_NOT_RUNTIME_EVIDENCE',
            'PROBE_FILE_MODE_REJECTED',
            loc,
            {
              evidenceSource: node.evidenceSource || node.runtimeEvidence?.evidenceSource || 'file',
              command: node.command || null,
            },
            'FAIL',
          );
        } else if (sp('runtimeEvidence runtimeProof deviceEvidence').some((k) => hasRtEvidenceObj(node[k])))
          hasRt = hasStructRt = true;
        if (
          !hasStructRt &&
          (hasGfxMetric(node) ||
            Object.entries(node).some(
              ([k, v]) => (TEL_POS_KEYS.has(k) && isNum(v) && v > 0) || (ADB_ID_KEYS.has(k) && nonPlaceholder(v)),
            ))
        ) {
          hasRt = hasStructRt = true;
        }
      }

      if (!nextSkipG) {
        for (const [k, v] of Object.entries(node)) {
          if (typeof v !== 'string' || !v || QA_CORRUPTION_SKIP_KEYS.has(k)) continue;
          const isUi = isUiKey(k);
          const cor = detectTextCorruption(isUi ? v : v.replace(/\x1b\[[0-9;]*[A-Za-z]/g, ''), { isUiTextField: isUi });
          if (!cor.ok) cor.findings.forEach((f) => recGarbled(`${loc}.${k}`, f.code, f.snippet, f.recoveredPreview));
        }
      }

      const localTel = getTelemetry(node, 1);
      const effTel = localTel.hasPositiveField ? localTel : ancTel.hasPositiveField ? ancTel : rootTel;
      auditNodeChecks(node, loc, cp, effTel, localTel, cfg, entry.source, auditedTraces, addV, pushV);
      const mapKids = !rootFail && !nextSkipC && !isArr(par) && QA_CHILD_COL_RE.test(key || '');
      for (const [k, v] of Object.entries(node))
        if (v && typeof v === 'object')
          walk(v, `${loc}.${k}`, cp, effTel, node, k, nextSkipG, nextSkipE, mapKids && isPlainObject(v), nextSkipC);
    };

    walk(doc, 'root', claimedPass(doc, false), rootTel, null, '');
    if (!rootFail) {
      if (
        ((isFull && Number(doc.schema) >= 1) || doc.startedAt !== undefined || doc.finishedAt !== undefined) &&
        (!sOk || !fOk)
      )
        addF('QA_REPORT_INVALID_TIMESTAMPS', 'MISSING_TIMESTAMPS', 'root', {
          startedAt: doc.startedAt ?? null,
          finishedAt: doc.finishedAt ?? null,
        });
      else if (sOk && fOk && fMs < sMs)
        addF('QA_REPORT_INVALID_TIMESTAMPS', 'FINISHED_BEFORE_STARTED', 'root', {
          startedAt: doc.startedAt,
          finishedAt: doc.finishedAt,
        });
      const effRunStart = cfg.runStartedAtMs > 0 ? cfg.runStartedAtMs : Number(entry.runWindow?.startedAtMs || 0);
      const effRunEnd = cfg.runFinishedAtMs > 0 ? cfg.runFinishedAtMs : Number(entry.runWindow?.finishedAtMs || 0);
      if (effRunStart > 0 && (sOk || fOk)) {
        if ((sOk && sMs < effRunStart - 5000) || (fOk && fMs < effRunStart - 5000))
          addF('QA_REPORT_STALE_TIMESTAMP', 'REPORT_PREDATES_RUN_WINDOW', 'root', {
            startedAt: doc.startedAt ?? null,
            finishedAt: doc.finishedAt ?? null,
            runStartedAtMs: effRunStart,
          });
        else if (effRunEnd > 0 && ((sOk && sMs > effRunEnd + 60000) || (fOk && fMs > effRunEnd + 60000)))
          addF('QA_REPORT_STALE_TIMESTAMP', 'REPORT_POSTDATES_RUN_WINDOW', 'root', {
            startedAt: doc.startedAt ?? null,
            finishedAt: doc.finishedAt ?? null,
            runFinishedAtMs: effRunEnd,
          });
      }
      if (cfg.maxAgeMs > 0 && (fOk || sOk) && Date.now() - (fOk ? fMs : sMs) > cfg.maxAgeMs)
        addF('QA_REPORT_STALE_TIMESTAMP', 'REPORT_EXCEEDS_MAX_AGE', 'root', {
          startedAt: doc.startedAt ?? null,
          finishedAt: doc.finishedAt ?? null,
          maxAgeMs: cfg.maxAgeMs,
        });
      const detKeys = QA_DETAIL_KEYS.filter((k) => doc[k] !== undefined);
      for (const dk of detKeys)
        if (!isArr(doc[dk]) || !doc[dk].length)
          addF('QA_REPORT_EMPTY_CASES', 'EMPTY_OR_NON_ARRAY_DETAILS', `root.${dk}`, { key: dk });
      if (!detKeys.length && (isFull || Number(doc.passed || 0) > 0 || Number(doc.total || 0) > 0))
        addF('QA_REPORT_EMPTY_CASES', 'MISSING_CASE_DETAILS', 'root', { scope: doc.scope || null });
      const mainKey =
        isArr(doc.cases) && doc.cases.length ? 'cases' : detKeys.find((k) => isArr(doc[k]) && doc[k].length);
      if (mainKey) {
        const mainArr = doc[mainKey];
        const ids = new Set();
        mainArr.forEach((c, ci) => {
          if (!isMeaningfulCase(c))
            return addF('QA_REPORT_INVALID_CASE_ITEM', 'INVALID_OR_EMPTY_CASE_ITEM', `root.${mainKey}[${ci}]`, {
              item: c,
            });
          const cid = trimStr(c.id);
          if (cid) {
            if (ids.has(cid))
              addF('QA_REPORT_DUPLICATE_CASE_ID', 'DUPLICATE_CASE_ID', `root.${mainKey}[${ci}].id`, { id: cid });
            ids.add(cid);
          }
        });
        const leafStats = collectNestedLeafStats(mainArr);
        auditCountConsistency(doc, 'root', { childArr: mainArr, leafStats });
        if (isPlainObject(doc.summary))
          auditCountConsistency(doc.summary, 'root.summary', { childArr: mainArr, leafStats });
      } else {
        auditCountConsistency(doc, 'root');
        if (isPlainObject(doc.summary)) auditCountConsistency(doc.summary, 'root.summary');
      }
    }
    const linked = rootFail
      ? { ok: false, result: null }
      : auditLinkedReports(doc, entry, projectDir, auditDir, options, addV);
    if (
      linked.ok &&
      !hasRt &&
      passedCmds.length &&
      passedCmds.every((c) => c.kind !== 'STATIC_OR_UNIT' && !QA_NOOP_CMD_RE.test(c.command))
    )
      hasRt = hasStructRt = true;
    if (surface.isGui && !rootFail) {
      auditGuiVisual({
        doc,
        entry,
        projectDir,
        surface,
        cfg,
        hiddenHits,
        shotCands,
        hasContentEv,
        linkedRes: linked.result,
        visualSummary,
        contentSummary: contentIntegritySummary,
        addV,
      });
    }
    const platLower = trimStr(doc.platform).toLowerCase() || cfg.targetPlatform.toLowerCase();
    if (
      !rootFail &&
      cfg.requireAndroidDeviceEvidence &&
      (platLower === 'android' || platLower === 'full-accept-android') &&
      !linked.result &&
      !hasRealAndroidDeviceEvidence(doc)
    ) {
      addV(
        'ANDROID_REAL_DEVICE_EVIDENCE_MISSING',
        'NO_REAL_ANDROID_DEVICE_SERIAL',
        'root',
        { declaredPlatform: platLower },
        'FAIL',
      );
    }
    const reqStruct = options?.requireStructuredRuntimeEvidence === true;
    if (!rootFail && !(reqStruct ? hasStructRt : hasRt)) {
      const effCmds = passedCmds.length ? passedCmds : cmds;
      const staticCmds = effCmds.filter((c) => c.kind === 'STATIC_OR_UNIT');
      const steps = sp('steps cases checks suites').flatMap((k) =>
        Array.isArray(doc[k]) ? doc[k].filter(isPlainObject) : [],
      );
      const actSteps = steps.filter(
        (s) =>
          claimedPass(s, true) && s.skipped !== true && s.isSkipped !== true && s.executed !== false && s.ran !== false,
      );
      const dp = trimStr(doc.platform);
      const ds = trimStr(doc.scope);
      const triggers = [];
      if (effCmds.length && staticCmds.length === effCmds.length) triggers.push('ALL_COMMANDS_STATIC_OR_UNIT');
      if ((actSteps.length && actSteps.every(isStaticStep)) || (steps.length && steps.every(isStaticStep)))
        triggers.push('ALL_STEPS_STATIC_OR_UNIT');
      if (REAL_PLAT_RE.test(dp) || /^full-accept$/i.test(ds) || reqStruct)
        triggers.push('PLATFORM_REPORT_MISSING_RUNTIME_EVIDENCE');
      if (triggers.length) {
        addV(
          'UNIT_ONLY_FAKE_QA_REPORT',
          triggers[0],
          'root',
          { triggers, declaredPlatform: dp || null, sampleCommands: staticCmds.slice(0, 5).map((c) => c.command) },
          'FAIL',
        );
      }
    }
  }

  const gCnt = surfaceSummary.guiReportCount;
  surfaceSummary.overallSurface =
    gCnt && (surfaceSummary.cliReportCount || surfaceSummary.serverReportCount)
      ? 'mixed'
      : gCnt
        ? 'gui'
        : surfaceSummary.serverReportCount
          ? 'server'
          : 'cli';
  visualSummary.required = gCnt > 0;
  visualSummary.passingCount = visualSummary.validScreenshots;
  visualSummary.images = visualSummary.verifiedImages;
  visualSummary.ok =
    !visualSummary.required ||
    (visualSummary.validScreenshots >= cfg.minPassingScreenshots &&
      !visualSummary.invalidScreenshots &&
      !visualSummary.degenerateScreenshots);
  contentIntegritySummary.required = gCnt > 0;
  contentIntegritySummary.garbledCount = contentIntegritySummary.garbledFindingCount;
  contentIntegritySummary.ok = contentIntegritySummary.required
    ? contentIntegritySummary.auditedGuiReports > 0 &&
      !contentIntegritySummary.unauditedGuiReports &&
      !contentIntegritySummary.garbledFindingCount
    : !contentIntegritySummary.garbledFindingCount;

  const summaryByCode = {};
  for (const v of violations) summaryByCode[v.code] = (summaryByCode[v.code] || 0) + 1;
  const inspectPaths = [...new Set(visualSummary.verifiedImages.map((img) => img.absPath))];
  return {
    ok: !violations.length,
    code: violations.length ? 'QA_REPORT_FAKE_GREEN_DETECTED' : 'OK',
    reportCount: effectiveSources.length || sources.length,
    auditedSources,
    violationCount: violations.length,
    violations,
    summaryByCode,
    surfaceSummary,
    visualSummary,
    contentIntegritySummary,
    visualInspectionSummary: {
      required: gCnt > 0,
      inspectPaths,
      verifiedImages: visualSummary.verifiedImages,
      note: gCnt
        ? inspectPaths.length
          ? `verified ${inspectPaths.length} screenshots; inspect with read_file`
          : 'no valid passing screenshot'
        : 'non-GUI surface',
    },
  };
}
