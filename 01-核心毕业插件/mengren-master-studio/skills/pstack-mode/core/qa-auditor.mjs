import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { isPlainObject, loadProjectProfile, normRelPosix, normalizePathKey } from './fs-safety.mjs';
import { classifyQaReportSurface } from './surface.mjs';
import { splitShellSegments } from './shell-parse.mjs';
import { inspectImageFileSync } from './visual-audit.mjs';
import { QA_CORRUPTION_SKIP_KEYS, QA_UI_TEXT_FIELD_RE, detectTextCorruption } from './mojibake-audit.mjs';
import { resolveActiveProfiles } from '../profiles/index.mjs';

const ENGINE_INTERNAL_AUDIT_FILE_RE =
  /^(?:contract|verify-latest|verify-pass|verify-unexecuted|debug-verify|first-failure|first-requirement-failure|first-entrypoint-failure|entrypoint-evidence|requirement-evidence|delivery-qualified|gap-report|rework-feedback|premise-check|frozen-manifest|lessons-index|lessons-regression-index|regression-gate|qa-audit|gate-circuit-breaker|blocker-report)(?:-.+)?\.json$/i;
const QA_REPORT_FILENAME_RE =
  /^(?:verify-.+-evidence|.*(?:qa|e2e|robot|monkey|chaos|acceptance).*report.*|runtime-verify-.*|qa-evidence-.*)\.json$/i;
const QA_POSITIVE_TELEMETRY_KEY_RE =
  /^(?:totalObserved|totalBackendReqs|totalBackendRequests|totalRequests|totalReqs|observedRequests|observedReqs|observedEvents|capturedRequests|capturedEvents|matchedEvents|networkEvents|totalNetworkRequests|requestsObserved|backendRequestsTotal|httpRequestsObserved|wsMessagesObserved|telemetryCount)$/i;
const QA_NEGATIVE_NET_KEY_RE =
  /^(?:maxRequests|forbiddenRequests|forbiddenReqs|forbiddenEndpointReqs|prohibitedRequests|prohibitedReqs|blockedRequests|blockedReqs|restPollCount|restPolls|leakedRequests|leakedReqs|stormRequests|unexpectedRequests|unauthorizedRequests|redundantRequests|duplicateRequests|pollCount|rateLimit429Count)$/i;
const QA_UNRESOLVED_RATIO_KEY_RE = /^(?:unresolvedRatio|unparsedRatio|parseErrorRatio|droppedRatio)$/i;
const QA_UNRESOLVED_COUNT_KEY_RE = /^(?:unresolvedCount|unparsedCount|parseErrorCount|droppedCount)$/i;
const QA_RESOLVED_COUNT_KEY_RE = /^(?:resolvedCount|parsedCount|matchedCount|validCount)$/i;
const QA_NET_SEMANTIC_TEXT_RE =
  /(?:network|http|api|rest|fetch|xhr|backend|request|req\b|reqs\b|poll|storm|forbidden|leak|rate.?limit|网络|接口|请求|轮询|风暴|禁连|偷连)/i;
const QA_NEGATIVE_EVENT_HAD_HAS_RE =
  /^(?:had|has)(?:Error|Errors|Fail|Failure|Failures|Crash|Crashes|Exception|Exceptions|Leak|Leaks|Timeout|Timeouts|Warn|Warning|Warnings|Conflict|Conflicts|Drift|Drifts|Alert|Alerts|Defect|Defects|Bug|Bugs|Stall|Stalls|Retry|Retries|Fallback|Fallbacks|Overflow|Dropped|Reject|Rejected|Violation|Violations|Blank|Empty|NaN|Null|Undefined|Duplicate|Duplicates|Loop|Storm|Block|Blocked)/i;
const QA_PRECONDITION_ZERO_COUNT_KEY_RE =
  /^(?:targetFoundCount|foundCount|matchedTargets|matchedTargetCount|testedCount|executedCount|executedSteps|verifiedCount|assertedCount|candidatesFound)$/i;
const QA_NEGATIVE_COUNT_LABEL_RE =
  /(?:error|fail|warn|leak|skip|poll|forbidden|violation|crash|timeout|retry|conflict|drift|alert|defect|bug|duplicate|storm|blocked|unresolved|dropped)/i;
const QA_CONTINUOUS_ACTION_TEXT_RE =
  /(?:\b(?:pan|panning|drag|dragging|scroll|scrolling|swipe|continuous|stress|soak|poll|polling|loop|burst|rapid|flick)\b|拖拽|连拖|翻页|滚动|轮询|长按|压测|狂切)/i;
const QA_TRACE_ARRAY_KEY_RE =
  /^(?:perStep|perPan|samples|frames|trace|iterationsLog|stepLogs|panLogs|history|timeline|series|records)$/i;
const QA_RANGE_STRING_RE = /^\s*\d+(?:\.\d+)?\s*[~～\-–—]\s*\d+(?:\.\d+)?(?:\s*[a-zA-Z%]+)?\s*$/;
const QA_RANGE_META_KEY_RE =
  /^(?:id|taskId|version|date|time|timestamp|createdAt|updatedAt|recordedAt|startedAt|finishedAt|commit|sha|hash|iso|month|year|build|platform|os|arch|nodeVersion)$/i;
const QA_RANGE_METRIC_KEY_RE =
  /(?:range|span|count|ms|latency|fps|size|offset|earliest|window|value|metric|duration|delta|pan|step|scroll|drag|load)/i;
const QA_SNAP_DIFF_KEYS = [
  'earliest', 'earliestTime', 'firstTime', 'startTime', 'oldestTime', 'minTime',
  'loadedCount', 'scrollLeft', 'scrollTop',
  'offset', 'cursor', 'page', 'viewportStart', 'visibleRange',
];
const QA_DELTA_KEYS = ['delta', 'deltaX', 'deltaY', 'shift', 'offsetDelta'];
const QA_PROGRESS_BOOL_KEYS = ['advanced', 'moved', 'changed', 'progressed', 'loadedMore'];
const QA_STALL_BOOL_KEYS = ['stalled', 'noChange', 'frozen'];
const QA_WINDOW_ACTUAL_KEYS = ['sampleWindowMs', 'observeWindowMs', 'waitWindowMs', 'pollWindowMs', 'captureWindowMs', 'totalWaitMs'];
const QA_WINDOW_REQUIRED_KEYS = ['expectedDelayMs', 'debounceMs', 'maskDelayMs', 'loadingDelayMs', 'minWindowMs', 'requiredWindowMs', 'uiDelayMs'];
const QA_PASS_STATUS_RE = /^(?:pass|passed|ok|success|succeeded|green)$/i;
const QA_FAIL_OR_SKIP_STATUS_RE = /^(?:fail|failed|error|errored|skip|skipped|blocked|unverified|warn|warning|pending|aborted|red)$/i;

export const CLI_SKIP_FILTER_RE =
  /(?:^|\s)(?:--?skip(?:-(?:tests?|unit-tests?|e2e))?(?:=|\s|$)|--test-skip-pattern(?:=|\s|$)|--test(?:Path|File)?IgnorePatterns?(?:=|\s|$)|--ignore(?:=|\s|$)|--deselect(?:=|\s|$)|--exclude-tests?(?:=|\s|$)|-x(?:\s+|=)(?::[\w:-]+:)?(?:test(?![/\\])[\w-]*|connected[\w-]*AndroidTest|check[\w-]*|lint[\w-]*)(?:\s|$)|-k(?:\s+|=)(?:["'][^"']*\bnot\b[^"']*["']|not\b))/i;

export const RUNTIME_PROBE_CMD_RE =
  /(?:\b(?:full[-_]?accept|accept[-_]?robot|e2e[-_]?robot|verify[:_-]accept|verify[:_-]full|ui[-_]?probe|chaos[-_]?monkey|playwright|cypress|puppeteer|webdriverio|wdio|appium|detox|maestro|tauri-driver|winappdriver|pywinauto|uiautomation|xdotool)\b|(?:^|[\s/\\:._-])(?:e2e|robot)(?:[\s/\\:._-]|$)|\badb\b(?:\s+-s\s+\S+)?\s+(?:shell|install|exec-out|forward|reverse|logcat|dumpsys|uiautomator|am\s+instrument)\b|\bgradlew?(?:\.bat)?\b[^\n]*\b(?::[\w:-]+:)?connected[A-Za-z0-9_]*AndroidTest\b|\bflutter\s+(?:drive|test\s+integration_test)\b|(?:^|[\s/\\"'`])verify-(?!unit\b|lint\b|fmt\b|format\b|typecheck\b|static\b|syntax\b)[a-z0-9][a-z0-9_-]*(?:\.(?:mjs|js|cjs|ts|py|sh|ps1|bat|cmd))?(?:[\s"'`]|$)|\b(?:curl|Invoke-RestMethod|Invoke-WebRequest)\b[^\n]*(?:https?:\/\/|localhost|127\.0\.0\.1))/i;

export const STATIC_OR_UNIT_CMD_RE =
  /(?:^\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*(?:(?:npx|bunx|(?:npm|pnpm|yarn|bun)\s+(?:exec|dlx|x))\s+(?:--\s+)?)?(?:cargo\s+(?:test|nextest|check|clippy|fmt|doc)\b|(?:\.[\\/])?gradlew?(?:\.bat)?\b[^\n]*\b(?::[\w:-]+:)?(?:test[A-Za-z0-9_]*UnitTest|testDebug|testRelease|check|lint[A-Za-z0-9_]*|ktlint[A-Za-z0-9_]*|detekt|compile[A-Za-z0-9_]*|assemble[A-Za-z0-9_]*)\b|(?:npm|pnpm|yarn|bun)\s+(?:(?:run\s+)?(?:test(?::unit|:ci)?|unit|lint|typecheck|check|format|fmt|compile))(?:\s|$)|node(?:\.exe)?\s+(?:[^\n]*\s)?(?:--test|-e|--eval)\b|(?:vitest|jest|mocha|ava|tap|tsc|eslint|biome|oxlint|prettier|ruff|mypy|pyright|flake8|pylint|ktlint|detekt|rustfmt|shellcheck)\b|go\s+(?:test|vet|fmt)\b|flutter\s+(?:analyze|test)\b|python3?\s+(?:-m\s+(?:unittest|py_compile|compileall|flake8|mypy|ruff|pytest)|-c)\b|pytest\b|(?:pwsh|powershell)(?:\.exe)?\s+(?:[^\n]*\s)?-(?:c|Command)\b|(?:dotnet\s+test|mvn\s+test|phpunit|rspec)\b))/i;

const EXPLICIT_RUNTIME_OVERRIDE_CMD_RE =
  /^\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*(?:flutter\s+(?:drive|test\s+integration_test)\b|(?:\.[\\/])?gradlew?(?:\.bat)?\b[^\n]*\b(?::[\w:-]+:)?connected[A-Za-z0-9_]*AndroidTest\b|(?:python3?\s+-m\s+)?pytest\b[^\n]*(?:e2e|robot|accept|ui[-_]?probe))/i;

const INLINE_EVAL_CMD_RE =
  /\b(?:node(?:\.exe)?\s+(?:-e|--eval)\b|python3?\s+-c\b|(?:pwsh|powershell)(?:\.exe)?\s+(?:[^\n]*\s)?-(?:c|Command)\b)/i;

const NOOP_SHELL_CMD_RE =
  /^\s*(?:echo|printf|true|false|exit|noop|write-host|cmd\s+\/c\s+echo)\b/i;

const STATIC_OR_UNIT_STEP_NAME_RE =
  /(?:^|[\s:_-])(?:cargo\s*(?:fmt|clippy|check|test|nextest)|gradlew?\s*[^\n]*test\w*unittest|testdebugunittest|testreleaseunittest|unit[\s_-]*tests?|unittest|vitest|jest|mocha|pytest|node\s+--test|eslint|biome|ruff|mypy|flake8|ktlint|detekt|clippy|rustfmt|typecheck|tsc|lint|fmt|format|static[\s_-]*check|compile|test_[a-z0-9_]+|单元测试|静态检查|类型检查|代码格式)(?:[\s:_-]|$)/i;

const RUNTIME_STEP_NAME_HINT_RE =
  /(?:e2e|robot|full[-_]?accept|runtime|ui[-_]?probe|adb|device|emulator|window|viewport|render|launch|smoke|drag|pan|scroll|click|tap|swipe|ipc|http|ws|真机|实测|界面|启动)/i;

const PLACEHOLDER_EVIDENCE_VAL_RE =
  /^(?:none|null|nil|n\/a|na|unknown|undefined|mock|fake|dummy|stub|placeholder|todo|tbd|skipped|-|0|test[-_]?device|simulator[-_]?stub)$/i;

const REAL_RUNTIME_PLATFORM_RE =
  /^(?:desktop|windows-desktop|win32|macos|linux|android|ios|web|server|full-accept(?:-[a-z0-9_-]+)?)$/i;

const DIRECT_ANDROID_RUNTIME_CMD_RE =
  /(?:\badb\b(?:\s+-[A-Za-z]\s+\S+|\s+-[A-Za-z])*\s+shell\s+am\s+instrument\b|\bgradlew?(?:\.bat)?\b[^\n]*\b(?::[\w:-]+:)?connected[A-Za-z0-9_]*AndroidTest\b|\bflutter\s+drive\b)/i;

const GUI_HEADLESS_CMD_RE = /(?:(?:^|\s)--headless(?:=|\s|$)|-WindowStyle\s+Hidden\b)/i;

const RUNTIME_EVIDENCE_STR_KEYS = new Set([
  'adbDevice', 'adbSerial', 'deviceId', 'deviceSerial', 'androidDevice', 'emulatorId', 'emulatorSerial',
  'windowTitle', 'windowHandle', 'hwnd', 'processName', 'appBinary', 'apkPath',
  'endpoint', 'baseUrl', 'ipcChannel', 'screenshotPath', 'logcatPath', 'tracePath',
]);

const RUNTIME_EVIDENCE_NUM_KEYS = new Set([
  'pid', 'cliInvocations', 'realSubprocessesExecuted', 'httpChecks', 'ipcChecks', 'ipcCalls',
  'uiEvents', 'framesRendered', 'renderedFrames', 'totalFrames', 'screenshotsCaptured', 'actionsExecuted',
  'windowsInspected', 'devicesVerified', 'processesSpawned', 'totalBackendReqs', 'totalBackendRequests',
  'totalRequests', 'requestCount', 'wsFrames', 'wsMessagesObserved', 'totalObserved', 'observedRequests',
]);

const RUNTIME_EVIDENCE_BOOL_KEYS = new Set([
  'sandboxVerified', 'realAppLaunched', 'realDeviceVerified', 'windowRendered',
  'processAlive', 'adbConnected', 'uiTreeCaptured', 'e2eExecuted', 'processLaunched', 'windowVisible', 'serviceHealthy',
]);

const RUNTIME_TELEMETRY_POS_KEYS = new Set([
  'totalBackendReqs', 'totalBackendRequests', 'totalRequests', 'requestCount',
  'totalObserved', 'observedRequests', 'wsFrames', 'wsMessagesObserved',
  'ipcCalls', 'uiEvents', 'httpChecks', 'networkEvents', 'capturedRequests', 'capturedEvents',
]);

const ANDROID_STRICT_DEVICE_KEYS = new Set([
  'adbSerial', 'adbDevice', 'deviceSerial', 'androidDevice', 'emulatorId', 'emulatorSerial',
]);

const ANDROID_DEVICE_ID_KEYS = new Set([
  'adbSerial', 'adbDevice', 'deviceId', 'deviceSerial', 'androidDevice', 'emulatorId', 'emulatorSerial',
]);

const POSITIVE_VIEWPORT_GFX_NUM_KEYS = new Set([
  'fps', 'frameTimeP95Ms', 'renderMs', 'renderedFrames', 'totalFrames', 'drawCalls',
]);

const TRACE_RUNTIME_METRIC_KEYS = new Set([
  'backendReqs', 'totalBackendReqs', 'ipcCalls', 'wsFrames', 'httpChecks', 'networkEvents',
  'renderedFrames', 'totalFrames', 'frameTimeP95Ms',
  'frameMs', 'fps', 'renderMs', 'viewportWidth', 'viewportHeight', 'pixelDiff',
  'scrollX', 'scrollY', 'scrollLeft', 'scrollTop', 'earliest',
  'advanced', 'adbSerial', 'adbDevice', 'deviceId',
]);

const QA_CONTENT_AUDIT_OBJ_KEYS = new Set(['contentIntegrity', 'textAudit', 'textIntegrity', 'uiTextAudit']);
const QA_CONTENT_SAMPLES_ARR_KEYS = new Set([
  'renderedTextSamples', 'visibleTexts', 'uiTextSamples', 'uiTextChecks', 'capturedTexts', 'ocrTexts',
]);
const QA_STEP_UI_TEXT_KEYS = new Set([
  'renderedText', 'visibleText', 'uiText', 'textSample', 'headerText',
]);
const QA_SCREENSHOT_STR_KEYS = new Set([
  'shot', 'screenshot', 'screenshotPath', 'imagePath', 'capturePath', 'pngPath',
]);
const QA_SCREENSHOT_ARR_KEYS = new Set([
  'screenshots', 'visualEvidence', 'visualChecks', 'capturedScreenshots',
]);

function pickFirstFiniteNumber(obj, keys) {
  if (!isPlainObject(obj)) return null;
  for (const k of keys) {
    if (typeof obj[k] === 'number' && Number.isFinite(obj[k])) return obj[k];
  }
  return null;
}

function summarizeViolationsByCode(violations) {
  const summary = {};
  for (const v of violations) {
    summary[v.code] = (summary[v.code] || 0) + 1;
  }
  return summary;
}

function formatCommandTokensForClassify(cmd, args = []) {
  const parts = [cmd, ...(Array.isArray(args) ? args : [])]
    .map((p) => String(p ?? '').trim())
    .filter(Boolean)
    .map((p) => (/\s/.test(p) && !/^["'].*["']$/.test(p) ? `"${p}"` : p));
  return parts.join(' ');
}

export function detectCliSkipFilter(cmdOrParts) {
  const cmdStr = Array.isArray(cmdOrParts)
    ? formatCommandTokensForClassify(cmdOrParts[0] || '', cmdOrParts.slice(1))
    : String(cmdOrParts || '').trim();
  if (!cmdStr) return null;
  const m = CLI_SKIP_FILTER_RE.exec(cmdStr);
  if (!m) return null;
  return { matched: m[0].trim(), command: cmdStr };
}

function classifySingleCommandSegment(seg) {
  const s = String(seg || '').trim();
  if (!s) return 'OTHER';
  if (INLINE_EVAL_CMD_RE.test(s)) return 'STATIC_OR_UNIT';
  if (EXPLICIT_RUNTIME_OVERRIDE_CMD_RE.test(s)) return 'RUNTIME_PROBE';
  if (STATIC_OR_UNIT_CMD_RE.test(s)) return 'STATIC_OR_UNIT';
  if (RUNTIME_PROBE_CMD_RE.test(s)) return 'RUNTIME_PROBE';
  return 'OTHER';
}

export function classifyAcceptanceCommand(cmdText) {
  const segs = splitShellSegments(cmdText);
  if (segs.length === 0) return 'OTHER';
  const kinds = segs.map(classifySingleCommandSegment);
  if (kinds.includes('RUNTIME_PROBE')) return 'RUNTIME_PROBE';
  if (kinds.every((k) => k === 'STATIC_OR_UNIT')) return 'STATIC_OR_UNIT';
  return 'OTHER';
}

function isNonPlaceholderString(v) {
  if (typeof v !== 'string') return false;
  const trimmed = v.trim();
  return Boolean(trimmed) && !PLACEHOLDER_EVIDENCE_VAL_RE.test(trimmed);
}

function hasPositiveGfxStatsPayload(val) {
  if (isPlainObject(val)) {
    for (const [k, v] of Object.entries(val)) {
      if (typeof v === 'number' && Number.isFinite(v) && v > 0 && /^(?:totalFrames|renderedFrames|fps|frameTimeP95Ms|p95Ms|p90Ms|p50Ms|avgFrameMs|renderMs|drawCalls)$/i.test(k)) {
        return true;
      }
    }
    return false;
  }
  if (Array.isArray(val)) return val.some((item) => hasPositiveGfxStatsPayload(item));
  if (isNonPlaceholderString(val)) {
    return /(?:total\s+frames\s+rendered:\s*[1-9]\d*|fps[:=\s]+[1-9]|p95[:=\s]+[1-9])/i.test(val);
  }
  return false;
}

function hasPositiveViewportOrGfxMetric(node) {
  if (!isPlainObject(node)) return false;
  for (const [k, v] of Object.entries(node)) {
    if (POSITIVE_VIEWPORT_GFX_NUM_KEYS.has(k) && typeof v === 'number' && Number.isFinite(v) && v > 0) {
      return true;
    }
    if ((k === 'gfxinfo' || k === 'framestats') && hasPositiveGfxStatsPayload(v)) {
      return true;
    }
  }
  return false;
}

function isFileModeEvidenceSource(val) {
  return typeof val === 'string' && val.trim().toLowerCase() === 'file';
}

function isFileModeProbeCommand(cmdStr) {
  const s = String(cmdStr || '').trim();
  if (!s) return false;
  if (!/(?:gui-evidence\.mjs|studio-probes(?:\.mjs)?)/i.test(s)) return false;
  const modeMatch = s.match(/--mode(?:=|\s+)["']?([a-z0-9_-]+)["']?/i);
  if (modeMatch) return modeMatch[1].toLowerCase() === 'file';
  return !/(?:--cdp\b|--adb-serial\b|--playwright\b)/i.test(s);
}

function hasPositiveRuntimeEvidenceObject(obj) {
  if (!isPlainObject(obj)) return false;
  if (isFileModeEvidenceSource(obj.evidenceSource)) return false;
  for (const [k, v] of Object.entries(obj)) {
    if (RUNTIME_EVIDENCE_STR_KEYS.has(k) && isNonPlaceholderString(v)) return true;
    if (RUNTIME_EVIDENCE_NUM_KEYS.has(k) && typeof v === 'number' && Number.isFinite(v) && v > 0) return true;
    if (RUNTIME_EVIDENCE_BOOL_KEYS.has(k) && v === true) return true;
    if (Array.isArray(v) && v.length > 0 && /^(?:windows|screenshots|devices|httpChecks|ipcChecks|subprocesses|processes|probes)$/i.test(k)) {
      if (v.some((item) => (typeof item === 'string' ? isNonPlaceholderString(item) : isPlainObject(item) && Object.keys(item).length > 0))) {
        return true;
      }
    }
  }
  return false;
}

function extractCommandStringsFromNode(node, location) {
  const out = [];
  if (!isPlainObject(node)) return out;
  const extraArgs = Array.isArray(node.args)
    ? node.args
    : Array.isArray(node.verifyArgs)
      ? node.verifyArgs
      : [];
  for (const key of ['command', 'cmd', 'execCommand', 'verifyCommand']) {
    const val = node[key];
    if (typeof val === 'string' && val.trim()) {
      const full = extraArgs.length > 0 ? formatCommandTokensForClassify(val, extraArgs) : val.trim();
      out.push({ location: `${location}.${key}`, command: full });
    } else if (Array.isArray(val) && val.length > 0 && val.every((x) => typeof x === 'string')) {
      const full = formatCommandTokensForClassify(val[0], [...val.slice(1), ...extraArgs]);
      if (full) out.push({ location: `${location}.${key}`, command: full });
    }
  }
  if (Array.isArray(node.commands)) {
    for (let i = 0; i < node.commands.length; i++) {
      const item = node.commands[i];
      if (typeof item === 'string' && item.trim()) {
        out.push({ location: `${location}.commands[${i}]`, command: item.trim() });
      }
    }
  } else if (typeof node.commands === 'string' && node.commands.trim()) {
    out.push({ location: `${location}.commands`, command: node.commands.trim() });
  }
  return out;
}

function getNodeDescriptorText(node) {
  if (!isPlainObject(node)) return '';
  const parts = [];
  for (const k of ['name', 'title', 'action', 'step', 'check', 'assertion', 'label', 'desc', 'description', 'scenario', 'mode', 'kind', 'type', 'id', 'metric']) {
    if (typeof node[k] === 'string' && node[k].trim()) parts.push(node[k].trim());
  }
  return parts.join(' ');
}

function isStaticOrUnitStepNode(step) {
  if (!isPlainObject(step)) return false;
  const cmds = extractCommandStringsFromNode(step, 'step');
  if (cmds.length > 0) {
    const kinds = cmds.map((c) => classifyAcceptanceCommand(c.command));
    if (kinds.includes('RUNTIME_PROBE')) return false;
    if (kinds.every((k) => k === 'STATIC_OR_UNIT')) return true;
  }
  const desc = getNodeDescriptorText(step);
  if (!desc) return false;
  if (RUNTIME_STEP_NAME_HINT_RE.test(desc)) return false;
  return STATIC_OR_UNIT_STEP_NAME_RE.test(desc);
}

function hasRealRuntimeTraceSamples(arr, parentNode, activeProfiles = null) {
  if (!Array.isArray(arr) || arr.length === 0) return false;
  if (parentNode && isStaticOrUnitStepNode(parentNode)) return false;
  const profileMetricKeySet = new Set(activeProfiles?.enabled ? activeProfiles.runtimeMetricKeys || [] : []);
  for (const item of arr) {
    if (!isPlainObject(item)) continue;
    if (isStaticOrUnitStepNode(item)) continue;
    if (typeof item.x === 'number' && Number.isFinite(item.x) && typeof item.y === 'number' && Number.isFinite(item.y)) {
      return true;
    }
    for (const [k, v] of Object.entries(item)) {
      const isProfileMetricKey = profileMetricKeySet.has(k);
      if (!TRACE_RUNTIME_METRIC_KEYS.has(k) && !isProfileMetricKey) continue;
      if (typeof v === 'number' && Number.isFinite(v)) {
        if (isProfileMetricKey || k === 'fps' || k === 'frameTimeP95Ms' || k === 'renderMs' || k === 'renderedFrames' || k === 'totalFrames' || k === 'backendReqs' || k === 'totalBackendReqs' || k === 'ipcCalls' || k === 'wsFrames' || k === 'httpChecks' || k === 'networkEvents' || k === 'viewportWidth' || k === 'viewportHeight') {
          if (v > 0) return true;
        } else {
          return true;
        }
      }
      if (typeof v === 'boolean' && k === 'advanced') return true;
      if ((k === 'adbSerial' || k === 'adbDevice' || k === 'deviceId') && isNonPlaceholderString(v)) return true;
    }
  }
  return false;
}

function isQaReportExplicitlyFailed(doc) {
  return (
    isPlainObject(doc) &&
    (doc.ok === false ||
      doc.passed === false ||
      ['status', 'result', 'verdict', 'state'].some(
        (k) => typeof doc[k] === 'string' && QA_FAIL_OR_SKIP_STATUS_RE.test(doc[k].trim()),
      ))
  );
}

function collectReportStepNodes(doc) {
  if (!isPlainObject(doc)) return [];
  const items = [];
  for (const key of ['steps', 'cases', 'checks', 'suites']) {
    if (Array.isArray(doc[key])) {
      for (const el of doc[key]) {
        if (isPlainObject(el)) items.push(el);
      }
    }
  }
  return items;
}

export function discoverProjectQaReports(projectDir, optionsOrExtraAuditDir = {}) {
  const extraAuditDir =
    typeof optionsOrExtraAuditDir === 'string'
      ? optionsOrExtraAuditDir
      : String(optionsOrExtraAuditDir?.extraAuditDir || optionsOrExtraAuditDir?.auditDir || '');
  const dirs = [];
  const seenDirs = new Set();
  const pushDir = (d) => {
    if (!d) return;
    const abs = resolve(d);
    const key = normalizePathKey(abs);
    if (seenDirs.has(key) || !existsSync(abs)) return;
    seenDirs.add(key);
    dirs.push(abs);
  };
  if (projectDir) pushDir(join(resolve(projectDir), '.audit'));
  if (extraAuditDir) pushDir(extraAuditDir);

  const found = [];
  const seenFiles = new Set();
  const walk = (dir, depth) => {
    if (depth > 2) return;
    let entries = [];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      const name = ent.name;
      const full = join(dir, name);
      let lst;
      try {
        lst = lstatSync(full);
      } catch {
        continue;
      }
      if (lst.isSymbolicLink()) continue;
      if (lst.isDirectory()) {
        if (name === 'checkpoints' || name === 'node_modules' || /^isolated-/i.test(name)) continue;
        if (depth < 2) walk(full, depth + 1);
        continue;
      }
      if (!lst.isFile()) continue;
      if (ENGINE_INTERNAL_AUDIT_FILE_RE.test(name)) continue;
      if (!QA_REPORT_FILENAME_RE.test(name)) continue;
      const key = normalizePathKey(full);
      if (!seenFiles.has(key)) {
        seenFiles.add(key);
        found.push(full);
      }
    }
  };
  for (const d of dirs) walk(d, 0);
  found.sort();
  return found;
}

function extractNodeTelemetry(node, maxDepth = 0) {
  const out = { hasPositiveField: false, maxPositiveCount: -1, positiveFields: [] };
  if (!isPlainObject(node)) return out;
  const visit = (obj, depth) => {
    if (!isPlainObject(obj)) return;
    for (const [k, v] of Object.entries(obj)) {
      if (QA_POSITIVE_TELEMETRY_KEY_RE.test(k) && typeof v === 'number' && Number.isFinite(v)) {
        out.hasPositiveField = true;
        if (v > out.maxPositiveCount) out.maxPositiveCount = v;
        out.positiveFields.push({ key: k, value: v });
      } else if (depth < maxDepth && isPlainObject(v) && /^(?:telemetry|network|metrics|summary|networkTelemetry|probe|stats)$/i.test(k)) {
        visit(v, depth + 1);
      }
    }
  };
  visit(node, 0);
  return out;
}

function resolveNodeClaimedPass(node, inheritedPass) {
  if (!isPlainObject(node)) return false;
  if (node.ok === false || node.passed === false) return false;
  for (const k of ['status', 'result', 'verdict', 'state']) {
    if (typeof node[k] === 'string' && QA_FAIL_OR_SKIP_STATUS_RE.test(node[k].trim())) return false;
  }
  if (node.ok === true || node.passed === true) return true;
  for (const k of ['status', 'result', 'verdict', 'state']) {
    if (typeof node[k] === 'string' && QA_PASS_STATUS_RE.test(node[k].trim())) return true;
  }
  return Boolean(inheritedPass);
}

function isRangeLiteralValue(key, val) {
  if (typeof val !== 'string' || QA_RANGE_META_KEY_RE.test(key)) return false;
  if (!QA_RANGE_STRING_RE.test(val)) return false;
  if (/[~～–—]/.test(val)) return true;
  if (QA_RANGE_METRIC_KEY_RE.test(key)) return true;
  const m = /^\s*(\d+)\s*-\s*(\d+)\s*$/.exec(val);
  if (m && Number(m[1]) >= 1900 && Number(m[1]) <= 2100 && Number(m[2]) >= 1 && Number(m[2]) <= 12) return false;
  return /[a-zA-Z%]\s*$/.test(val);
}

function hasMinMaxAggregatePair(node) {
  const mins = new Set();
  const maxs = new Set();
  for (const [k, v] of Object.entries(node)) {
    if (typeof v !== 'number' || !Number.isFinite(v)) continue;
    const minM = /^min([A-Z_][A-Za-z0-9_]*)$/.exec(k);
    if (minM) mins.add(minM[1].toLowerCase());
    const maxM = /^max([A-Z_][A-Za-z0-9_]*)$/.exec(k);
    if (maxM) maxs.add(maxM[1].toLowerCase());
  }
  for (const m of mins) {
    if (maxs.has(m)) return true;
  }
  return false;
}

function detectNegativeNetworkAssertion(node) {
  const negativeKeys = [];
  for (const [k, v] of Object.entries(node)) {
    if (!QA_NEGATIVE_NET_KEY_RE.test(k)) continue;
    if (typeof v === 'number' && Number.isFinite(v) && v >= 0) {
      negativeKeys.push(`${k}=${v}`);
    } else if (
      isPlainObject(v) &&
      (typeof v.max === 'number' || typeof v.limit === 'number' || typeof v.expected === 'number' || typeof v.actual === 'number' || typeof v.observed === 'number')
    ) {
      negativeKeys.push(k);
    }
  }
  if (negativeKeys.length > 0) return negativeKeys;

  const desc = getNodeDescriptorText(node);
  if (!desc || !QA_NET_SEMANTIC_TEXT_RE.test(desc)) return [];
  const op = typeof node.operator === 'string' ? node.operator.trim().toLowerCase() : '';
  if (/^(?:>|>=|gt|gte|!=|!==)$/.test(op)) return [];
  const hasBoundField =
    node.expected === 0 ||
    typeof node.limit === 'number' ||
    typeof node.max === 'number' ||
    typeof node.lte === 'number' ||
    (/^(?:<=|<|lte|lt|===|==|eq)$/.test(op) && typeof node.expected === 'number' && node.expected >= 0);
  const hasBoundText = /(?:<=|<|===?\s*0|不超过|为\s*0|零请求|无偷连|无轮询|禁止请求)/i.test(desc);
  if (hasBoundField || hasBoundText) return [`semantic:${desc.slice(0, 60)}`];
  return [];
}

function findTraceArrayOnNode(node) {
  for (const [k, v] of Object.entries(node)) {
    if (QA_TRACE_ARRAY_KEY_RE.test(k) && Array.isArray(v)) {
      return { key: k, arr: v };
    }
  }
  for (const subKey of ['result', 'data', 'details']) {
    if (isPlainObject(node[subKey])) {
      for (const [k, v] of Object.entries(node[subKey])) {
        if (QA_TRACE_ARRAY_KEY_RE.test(k) && Array.isArray(v)) {
          return { key: `${subKey}.${k}`, arr: v };
        }
      }
    }
  }
  return null;
}

function resolveEffectiveMinBaseline(node, cfg) {
  if (cfg.activeProfiles.enabled) {
    return cfg.activeProfiles.resolveNodeMinBaseline(node);
  }
  if (typeof node?.minItemsBaseline === 'number' && Number.isFinite(node.minItemsBaseline)) {
    return node.minItemsBaseline;
  }
  return Number.isFinite(cfg.minItemsBaseline) ? cfg.minItemsBaseline : 0;
}

function auditTraceSequence({ arr, parentNode, source, location, cfg, pushViolation }) {
  if (!Array.isArray(arr) || arr.length === 0) return;
  if (!arr.every((it) => isPlainObject(it))) return;

  const snapKeys = [...QA_SNAP_DIFF_KEYS, ...cfg.activeProfiles.snapDiffKeys];
  const deltaKeys = [...QA_DELTA_KEYS, ...cfg.activeProfiles.deltaKeys];
  const loadedKeys = [...cfg.activeProfiles.loadedCountKeys, 'loadedCount', 'count', 'itemsCount', 'fetchedCount'];
  const minBaseline = resolveEffectiveMinBaseline(parentNode, cfg);
  const planned = pickFirstFiniteNumber(parentNode, ['plannedPans', 'expectedSteps', 'totalPans', 'dragCount', 'scrollCount']);
  const allowShortHistory = parentNode?.expectedShortHistory === true;

  let earlyUnderfillHit = false;
  for (let i = 0; i < arr.length; i++) {
    const it = arr[i];
    if (it.underfilled === true || it.partialPage === true || it.truncatedEarly === true) {
      earlyUnderfillHit = true;
      pushViolation({
        code: 'STALLED_OR_TAIL_DEAD',
        subcode: 'EARLY_UNDERFILL_BOUNDARY',
        source,
        location: `${location}[${i}]`,
        message: `轨迹第 ${i + 1} 步出现欠充或过早截断标记`,
        fixHint: '核查分页/拉取逻辑与首屏初始化条数，严禁将欠充截断记为通过',
        evidence: { index: i, underfilled: it.underfilled, partialPage: it.partialPage, truncatedEarly: it.truncatedEarly },
      });
      break;
    }
    const atBoundary = it.reachedStart === true || it.reachedEnd === true || it.atBoundary === true;
    if (atBoundary && !allowShortHistory && it.expectedShortHistory !== true) {
      const loaded = pickFirstFiniteNumber(it, loadedKeys);
      if ((minBaseline > 0 && loaded !== null && loaded < minBaseline) || (i <= 1 && planned !== null && planned >= 4)) {
        earlyUnderfillHit = true;
        pushViolation({
          code: 'STALLED_OR_TAIL_DEAD',
          subcode: 'EARLY_UNDERFILL_BOUNDARY',
          source,
          location: `${location}[${i}]`,
          message:
            i <= 1
              ? `轨迹前 2 步即过早触发到顶边界 (${loaded !== null && minBaseline > 0 ? `loaded=${loaded} < ${minBaseline}` : `planned=${planned}`})`
              : `轨迹第 ${i + 1} 步触发到顶边界但数据量欠充 (loaded=${loaded} < ${minBaseline})`,
          fixHint: '检查历史数据是否首屏欠充或错误判定到顶；若确属极短样本须显式标 expectedShortHistory: true',
          evidence: { index: i, loaded, minBaseline, planned },
        });
        break;
      }
    }
  }

  if (arr.length < 2) return;

  let effectiveLen = arr.length;
  if (!earlyUnderfillHit) {
    for (let i = 2; i < arr.length; i++) {
      const it = arr[i];
      if (it.reachedStart === true || it.reachedEnd === true || it.atBoundary === true) {
        effectiveLen = i + 1;
        break;
      }
    }
  }

  const statuses = [];
  const hasProfileStartSnap =
    isPlainObject(parentNode) &&
    cfg.activeProfiles.startSnapFields.some((f) => parentNode[f.parentKey] !== undefined);
  const hasStartSnap =
    isPlainObject(parentNode) &&
    (parentNode.startEarliest !== undefined ||
      parentNode.initialEarliest !== undefined ||
      parentNode.startOffset !== undefined ||
      hasProfileStartSnap);

  const readSnap = (obj) => {
    const snap = {};
    let count = 0;
    for (const k of snapKeys) {
      if (obj[k] !== undefined && obj[k] !== null) {
        snap[k] = obj[k];
        count++;
      }
    }
    return count > 0 ? snap : null;
  };

  const snapChanged = (prev, curr) => {
    if (!prev || !curr) return null;
    let compared = 0;
    for (const k of snapKeys) {
      if (prev[k] !== undefined && curr[k] !== undefined) {
        compared++;
        const a = typeof prev[k] === 'object' ? JSON.stringify(prev[k]) : prev[k];
        const b = typeof curr[k] === 'object' ? JSON.stringify(curr[k]) : curr[k];
        if (a !== b) return true;
      }
    }
    return compared > 0 ? false : null;
  };

  const parentStartSnap = hasStartSnap
    ? (() => {
        const snap = {
          earliest: parentNode.startEarliest ?? parentNode.initialEarliest,
          offset: parentNode.startOffset,
        };
        for (const f of cfg.activeProfiles.startSnapFields) {
          if (parentNode[f.parentKey] !== undefined) {
            snap[f.snapKey] = parentNode[f.parentKey];
          }
        }
        return snap;
      })()
    : null;

  for (let i = 0; i < effectiveLen; i++) {
    const it = arr[i];
    let explicitState = null;
    for (const k of QA_STALL_BOOL_KEYS) {
      if (it[k] === true) explicitState = 'stalled';
      else if (it[k] === false && explicitState === null) explicitState = 'advanced';
    }
    for (const k of QA_PROGRESS_BOOL_KEYS) {
      if (it[k] === true && explicitState !== 'stalled') explicitState = 'advanced';
      else if (it[k] === false) explicitState = 'stalled';
    }
    if (explicitState === null) {
      let hasDelta = false;
      let nonZeroDelta = false;
      for (const k of deltaKeys) {
        if (typeof it[k] === 'number' && Number.isFinite(it[k])) {
          hasDelta = true;
          if (it[k] !== 0) nonZeroDelta = true;
        }
      }
      if (hasDelta) explicitState = nonZeroDelta ? 'advanced' : 'stalled';
    }
    if (explicitState !== null) {
      statuses.push(explicitState);
      continue;
    }
    const currSnap = readSnap(it);
    if (currSnap) {
      if (i === 0 && parentStartSnap) {
        const diff = snapChanged(parentStartSnap, currSnap);
        if (diff !== null) statuses.push(diff ? 'advanced' : 'stalled');
      } else if (i > 0) {
        const prevSnap = readSnap(arr[i - 1]);
        const diff = snapChanged(prevSnap, currSnap);
        if (diff !== null) statuses.push(diff ? 'advanced' : 'stalled');
      }
    }
  }

  if (statuses.length === 0) return;

  let maxStreak = 0;
  let curStreak = 0;
  let advancedCount = 0;
  for (const st of statuses) {
    if (st === 'advanced') {
      advancedCount++;
      curStreak = 0;
    } else {
      curStreak++;
      if (curStreak > maxStreak) maxStreak = curStreak;
    }
  }

  if (maxStreak >= cfg.maxConsecutiveStalls) {
    pushViolation({
      code: 'STALLED_OR_TAIL_DEAD',
      subcode: 'CONSECUTIVE_STALL',
      source,
      location,
      message: `连续停滞 ${maxStreak} 步（阈值 >= ${cfg.maxConsecutiveStalls}），存在拉不动/卡死假通过`,
      fixHint: '排查连续交互中段或后段无状态推进的根因，并逐屏断言推进量',
      evidence: { maxStreak, threshold: cfg.maxConsecutiveStalls, effectiveSteps: statuses.length, advancedCount },
    });
  }

  if (statuses.length >= 4) {
    const tailSlice = statuses.slice(-cfg.tailDeadWindow);
    const tailAllStalled = tailSlice.length >= cfg.tailDeadWindow && tailSlice.every((s) => s === 'stalled');
    const secondHalf = statuses.slice(Math.floor(statuses.length / 2));
    const secondHalfAdvanced = secondHalf.filter((s) => s === 'advanced').length;
    if (tailAllStalled || secondHalfAdvanced === 0) {
      pushViolation({
        code: 'STALLED_OR_TAIL_DEAD',
        subcode: 'TAIL_DEAD',
        source,
        location,
        message: `轨迹尾部彻底死亡（末 ${cfg.tailDeadWindow} 步全停滞或后半段 0 推进）`,
        fixHint: '检查首尾可动但后续失效的边界锁/状态机卡死缺陷，补齐逐屏持续推进验证',
        evidence: { effectiveSteps: statuses.length, tailDeadWindow: cfg.tailDeadWindow, secondHalfAdvanced },
      });
    }
  }

  if (statuses.length >= 2) {
    const ratio = advancedCount / statuses.length;
    if (ratio < cfg.minProgressRatio) {
      pushViolation({
        code: 'STALLED_OR_TAIL_DEAD',
        subcode: 'LOW_PROGRESS_RATIO',
        source,
        location,
        message: `有效推进比例过低 (${(ratio * 100).toFixed(1)}% < ${(cfg.minProgressRatio * 100).toFixed(1)}%)`,
        fixHint: '提升有效推进覆盖并在连续交互每一步验证真实状态前进',
        evidence: { advancedCount, effectiveSteps: statuses.length, progressRatio: Number(ratio.toFixed(4)), minProgressRatio: cfg.minProgressRatio },
      });
    }
  }
}

export function hasRealAndroidDeviceEvidence(doc) {
  if (!doc || typeof doc !== 'object') return false;
  const visited = new WeakSet();
  let hasRealDeviceSerial = false;
  let hasRuntimeSignal = false;
  const isAndroidDoc =
    isPlainObject(doc) &&
    ((typeof doc.platform === 'string' && /android/i.test(doc.platform)) ||
      (Array.isArray(doc.coveredPlatforms) && doc.coveredPlatforms.some((p) => /android/i.test(String(p || '')))));

  const scan = (node, inheritedPass) => {
    if (!node || typeof node !== 'object' || visited.has(node)) return;
    visited.add(node);
    if (Array.isArray(node)) {
      for (const item of node) scan(item, inheritedPass);
      return;
    }
    const claimedPass = resolveNodeClaimedPass(node, inheritedPass);
    const skipped =
      node.skipped === true ||
      node.isSkipped === true ||
      node.bypassed === true ||
      node.executed === false ||
      node.ran === false ||
      node.tested === false;
    if (!claimedPass || skipped) return;

    if (hasPositiveViewportOrGfxMetric(node)) hasRuntimeSignal = true;
    for (const evKey of ['runtimeEvidence', 'runtimeProof', 'deviceEvidence', 'device', 'android']) {
      const evObj = node[evKey];
      if (isPlainObject(evObj)) {
        for (const [ek, ev] of Object.entries(evObj)) {
          if (ANDROID_STRICT_DEVICE_KEYS.has(ek) && isNonPlaceholderString(ev)) hasRealDeviceSerial = true;
          if ((ek === 'deviceId' || ek === 'serial') && isAndroidDoc && isNonPlaceholderString(ev)) {
            hasRealDeviceSerial = true;
          }
        }
        if (hasPositiveRuntimeEvidenceObject(evObj)) hasRuntimeSignal = true;
      }
    }
    for (const [k, v] of Object.entries(node)) {
      if (ANDROID_STRICT_DEVICE_KEYS.has(k) && isNonPlaceholderString(v)) hasRealDeviceSerial = true;
      if ((k === 'deviceId' || k === 'serial') && isAndroidDoc && isNonPlaceholderString(v)) hasRealDeviceSerial = true;
      if (RUNTIME_TELEMETRY_POS_KEYS.has(k) && typeof v === 'number' && Number.isFinite(v) && v > 0) {
        hasRuntimeSignal = true;
      }
    }
    if (Array.isArray(node.cases) && node.cases.length > 0) hasRuntimeSignal = true;
    if (Array.isArray(node.steps) && node.steps.length > 0) hasRuntimeSignal = true;
    if (Array.isArray(node.scenarios) && node.scenarios.length > 0) hasRuntimeSignal = true;
    for (const cmdItem of extractCommandStringsFromNode(node, 'node')) {
      if (DIRECT_ANDROID_RUNTIME_CMD_RE.test(cmdItem.command)) {
        hasRealDeviceSerial = true;
        hasRuntimeSignal = true;
      }
    }
    for (const v of Object.values(node)) {
      if (v && typeof v === 'object') scan(v, claimedPass);
    }
  };
  scan(doc, resolveNodeClaimedPass(doc, false));
  return hasRealDeviceSerial && hasRuntimeSignal;
}

function resolveScreenshotBaseDir(rawPath, entry, projectDir) {
  const trimmed = String(rawPath || '').trim();
  if (isAbsolute(trimmed)) {
    if (projectDir) return resolve(projectDir);
    if (entry.kind === 'file') return dirname(resolve(entry.source));
    return '';
  }
  const candidates = [];
  if (projectDir) candidates.push(resolve(projectDir));
  if (entry.kind === 'file') candidates.push(dirname(resolve(entry.source)));
  candidates.push(process.cwd());
  for (const dir of candidates) {
    if (existsSync(resolve(dir, trimmed))) return dir;
  }
  return candidates[0];
}

function normalizeAuditArgs(arg1, arg2, arg3) {
  if (typeof arg1 === 'string') {
    const projectDir = arg1;
    const reports = [];
    const reportPaths = [];
    if (typeof arg2 === 'string' && arg2.trim()) {
      reportPaths.push(arg2.trim());
    } else if (Array.isArray(arg2)) {
      for (const item of arg2) {
        if (typeof item === 'string' && item.trim()) reportPaths.push(item.trim());
        else if (item && typeof item === 'object') reports.push(item);
      }
    } else if (arg2 && typeof arg2 === 'object') {
      reports.push(arg2);
    }
    const opts = isPlainObject(arg3) ? arg3 : {};
    return {
      reports,
      reportPaths,
      projectDir,
      auditDir: typeof opts.auditDir === 'string' ? opts.auditDir : '',
      options: opts,
    };
  }
  const params = isPlainObject(arg1) ? arg1 : {};
  return {
    reports: Array.isArray(params.reports) ? params.reports : [],
    reportPaths: Array.isArray(params.reportPaths) ? params.reportPaths : [],
    projectDir: typeof params.projectDir === 'string' ? params.projectDir : '',
    auditDir: typeof params.auditDir === 'string' ? params.auditDir : '',
    options: isPlainObject(params.options) ? params.options : {},
  };
}

export function auditQaReport(arg1 = {}, arg2 = undefined, arg3 = undefined) {
  const { reports, reportPaths, projectDir, auditDir, options } = normalizeAuditArgs(arg1, arg2, arg3);
  const resolvedProfile = projectDir && existsSync(resolve(projectDir)) ? loadProjectProfile(resolve(projectDir)) : null;
  const activeProfiles = resolveActiveProfiles({ projectDir, profile: resolvedProfile, options });
  const profileUiTextKeySet = new Set(activeProfiles.uiTextKeys.map((k) => k.toLowerCase()));
  const stepUiTextKeys = new Set([...QA_STEP_UI_TEXT_KEYS, ...activeProfiles.uiTextKeys]);
  const isUiTextKey = (k) => QA_UI_TEXT_FIELD_RE.test(k || '') || profileUiTextKeySet.has(String(k || '').toLowerCase());
  const cfg = {
    maxUnresolvedRatio: Number.isFinite(options?.maxUnresolvedRatio) ? options.maxUnresolvedRatio : 0.10,
    minProgressRatio: Number.isFinite(options?.minProgressRatio) ? options.minProgressRatio : 0.50,
    maxConsecutiveStalls: Number.isFinite(options?.maxConsecutiveStalls) ? options.maxConsecutiveStalls : 3,
    tailDeadWindow: Number.isFinite(options?.tailDeadWindow) ? options.tailDeadWindow : 3,
    minItemsBaseline: Number.isFinite(options?.minItemsBaseline) ? options.minItemsBaseline : 0,
    activeProfiles,
    targetPlatform: typeof options?.targetPlatform === 'string' ? options.targetPlatform.trim() : '',
    allowHeadlessCi: options?.allowHeadlessCi === true,
    minPassingScreenshots: Number.isFinite(options?.minPassingScreenshots) ? options.minPassingScreenshots : 1,
    minScreenshotWidth: Number.isFinite(options?.minScreenshotWidth) ? options.minScreenshotWidth : 200,
    minScreenshotHeight: Number.isFinite(options?.minScreenshotHeight) ? options.minScreenshotHeight : 200,
    requireAndroidDeviceEvidence: options?.requireAndroidDeviceEvidence !== false,
    runStartedAtMs: Number.isFinite(options?.runStartedAtMs) ? options.runStartedAtMs : 0,
  };

  const sources = [];
  for (let i = 0; i < reports.length; i++) {
    const item = reports[i];
    if (isPlainObject(item) && typeof item.source === 'string' && isPlainObject(item.data)) {
      sources.push({ kind: 'inline', source: item.source, data: item.data });
    } else if (item && typeof item === 'object') {
      sources.push({ kind: 'inline', source: typeof item.reportName === 'string' ? item.reportName : `inline-report-${i}`, data: item });
    }
  }

  let resolvedPaths = reportPaths
    .filter((p) => typeof p === 'string' && p.trim())
    .map((p) => {
      const trimmed = p.trim();
      if (isAbsolute(trimmed)) return resolve(trimmed);
      if (projectDir) {
        const fromProj = resolve(projectDir, trimmed);
        if (existsSync(fromProj)) return fromProj;
      }
      return resolve(trimmed);
    });

  if (sources.length === 0 && resolvedPaths.length === 0 && projectDir) {
    resolvedPaths = discoverProjectQaReports(projectDir, auditDir);
  }

  const seenPathKeys = new Set();
  for (const p of resolvedPaths) {
    const key = normalizePathKey(p);
    if (seenPathKeys.has(key)) continue;
    seenPathKeys.add(key);
    sources.push({ kind: 'file', source: p });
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

  if (sources.length === 0) {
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
  const pushViolation = (v) => violations.push(v);

  for (const entry of sources) {
    auditedSources.push(entry.source);
    let doc = null;
    if (entry.kind === 'inline') {
      doc = entry.data;
    } else {
      if (!existsSync(entry.source)) {
        pushViolation({
          code: 'QA_REPORT_UNREADABLE_OR_INVALID_JSON',
          subcode: 'FILE_NOT_FOUND',
          source: entry.source,
          location: 'root',
          message: `QA 报告文件不存在或不可读: ${entry.source}`,
          fixHint: '确认真实 QA 证据文件路径并重新生成合法 JSON 报告',
          evidence: { path: entry.source },
        });
        continue;
      }
      try {
        doc = JSON.parse(readFileSync(entry.source, 'utf8'));
      } catch (err) {
        pushViolation({
          code: 'QA_REPORT_UNREADABLE_OR_INVALID_JSON',
          subcode: 'INVALID_JSON',
          source: entry.source,
          location: 'root',
          message: `QA 报告 JSON 解析失败: ${err instanceof Error ? err.message : String(err)}`,
          fixHint: '修复报告序列化输出，确保产出完整合法 JSON',
          evidence: { path: entry.source },
        });
        continue;
      }
    }

    if (!doc || typeof doc !== 'object') {
      pushViolation({
        code: 'QA_REPORT_UNREADABLE_OR_INVALID_JSON',
        subcode: 'NON_OBJECT_ROOT',
        source: entry.source,
        location: 'root',
        message: 'QA 报告根节点不是对象或数组',
        fixHint: '输出结构化 JSON 对象报告',
        evidence: { type: typeof doc },
      });
      continue;
    }

    const surface = classifyQaReportSurface({
      doc,
      projectDir,
      profile: resolvedProfile,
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

    const rootTelemetry = extractNodeTelemetry(doc, 2);
    const visited = new WeakSet();
    const auditedTraceArrays = new WeakSet();
    const commandRecords = [];
    const passedCommandRecords = [];
    const passingScreenshotCandidates = [];
    const hiddenWindowHits = [];
    let hasRuntimeEvidence = false;
    let hasStructuredRuntimeEvidence = false;
    let hasContentIntegrityEvidence = false;

    const recordGarbledFinding = (location, subcode, snippet, recoveredPreview) => {
      contentIntegritySummary.garbledFindingCount++;
      contentIntegritySummary.findings.push({
        source: entry.source,
        location,
        code: subcode,
        snippet,
        ...(recoveredPreview ? { recoveredPreview } : {}),
      });
      pushViolation({
        code: 'RENDERED_TEXT_GARBLED_OR_CORRUPTED',
        subcode,
        severity: 'FAIL',
        source: entry.source,
        location,
        message: `检测到乱码或损坏文本 (${subcode}: ${snippet}${recoveredPreview ? ` -> 疑似原文 "${recoveredPreview}"` : ''})`,
        fixHint: '修复前端/接口/终端编码与渲染链路，确保零乱码、零 \\uFFFD 与零 NaN/undefined 占位文本',
        evidence: { snippet, ...(recoveredPreview ? { recoveredPreview } : {}) },
      });
    };

    const hasNegativeFixtureFlag = (obj) =>
      isPlainObject(obj) &&
      (obj.isNegativeTest === true || obj.expectedGarbled === true || obj.redteamFixture === true);

    const walk = (
      node,
      location,
      inheritedPass,
      ancestorTelemetry,
      parentObj,
      keyName,
      skipGarbledSubtree = false,
      skipEvidenceCredit = false,
    ) => {
      if (!node || typeof node !== 'object') return;
      if (visited.has(node)) return;
      visited.add(node);

      if (Array.isArray(node)) {
        if (QA_TRACE_ARRAY_KEY_RE.test(keyName || '')) {
          if (inheritedPass && hasRealRuntimeTraceSamples(node, parentObj, cfg.activeProfiles)) {
            hasRuntimeEvidence = true;
            hasStructuredRuntimeEvidence = true;
          }
          if (!auditedTraceArrays.has(node)) {
            auditedTraceArrays.add(node);
            auditTraceSequence({ arr: node, parentNode: parentObj, source: entry.source, location, cfg, pushViolation });
          }
        }
        const isUiArr = isUiTextKey(keyName);
        const isShotArr = QA_SCREENSHOT_ARR_KEYS.has(keyName || '');
        const isContentSamplesArr = QA_CONTENT_SAMPLES_ARR_KEYS.has(keyName || '');
        for (let i = 0; i < node.length; i++) {
          const el = node[i];
          const elLoc = `${location}[${i}]`;
          if (typeof el === 'string') {
            if (!skipGarbledSubtree && !QA_CORRUPTION_SKIP_KEYS.has(keyName || '')) {
              const cor = detectTextCorruption(el, { isUiTextField: isUiArr });
              if (!cor.ok) {
                for (const f of cor.findings) recordGarbledFinding(elLoc, f.code, f.snippet, f.recoveredPreview);
              }
            }
            if (!skipEvidenceCredit && !skipGarbledSubtree) {
              if (inheritedPass && isShotArr && isNonPlaceholderString(el)) {
                passingScreenshotCandidates.push({ path: el.trim(), location: elLoc });
              }
              if (inheritedPass && isContentSamplesArr && isNonPlaceholderString(el)) {
                hasContentIntegrityEvidence = true;
              }
            }
          } else if (el && typeof el === 'object') {
            const elIsNegative = hasNegativeFixtureFlag(el);
            if (!skipEvidenceCredit && !skipGarbledSubtree && !elIsNegative) {
              if (inheritedPass && isContentSamplesArr && isPlainObject(el)) {
                const txt = el.text ?? el.renderedText ?? el.visibleText ?? el.uiText ?? el.sample ?? el.value;
                if (isNonPlaceholderString(txt) && el.ok !== false) hasContentIntegrityEvidence = true;
              }
              if (inheritedPass && isShotArr && isPlainObject(el) && el.ok !== false && !QA_FAIL_OR_SKIP_STATUS_RE.test(String(el.status || ''))) {
                const sp = el.path ?? el.screenshot ?? el.screenshotPath ?? el.shot ?? el.file ?? el.filePath ?? el.imagePath;
                if (isNonPlaceholderString(sp)) {
                  passingScreenshotCandidates.push({ path: sp.trim(), location: elLoc });
                }
              }
            }
            walk(el, elLoc, inheritedPass, ancestorTelemetry, node, keyName, skipGarbledSubtree, skipEvidenceCredit);
          }
        }
        return;
      }

      const isContentAuditNode = QA_CONTENT_AUDIT_OBJ_KEYS.has(keyName || '');
      const hasNodeNegativeFlag = location !== 'root' && hasNegativeFixtureFlag(node);
      const isNegativeFixtureNode = hasNodeNegativeFlag && !isContentAuditNode;
      const nextSkipGarbled = skipGarbledSubtree || isNegativeFixtureNode;
      const nextSkipEvidence = skipEvidenceCredit || hasNodeNegativeFlag;

      const claimedPass = resolveNodeClaimedPass(node, inheritedPass);
      const nodeNotExecuted =
        node.skipped === true ||
        node.isSkipped === true ||
        node.bypassed === true ||
        node.executed === false ||
        node.ran === false ||
        node.tested === false;
      const canCreditRuntime = claimedPass && !nodeNotExecuted;

      for (const cmdItem of extractCommandStringsFromNode(node, location)) {
        const skipHit = detectCliSkipFilter(cmdItem.command);
        if (skipHit) {
          pushViolation({
            code: 'CLI_SKIP_FILTER_IN_ACCEPTANCE',
            subcode: 'CLI_SKIP_FILTER_DETECTED',
            severity: 'FAIL',
            source: entry.source,
            location: cmdItem.location,
            message: `验收报告命令中包含跳测过滤参数 (${skipHit.matched})，禁止在验收阶段跳过用例`,
            fixHint: '移除 --skip / --ignore / --deselect / -x test / -k "not ..." 等跳过参数后重跑完整验收',
            evidence: { command: cmdItem.command, matched: skipHit.matched },
          });
        }
        if (canCreditRuntime && GUI_HEADLESS_CMD_RE.test(cmdItem.command)) {
          hiddenWindowHits.push({ location: cmdItem.location, signal: cmdItem.command });
        }
        const kind = classifyAcceptanceCommand(cmdItem.command);
        const rec = { ...cmdItem, kind, credited: canCreditRuntime };
        commandRecords.push(rec);
        if (canCreditRuntime) {
          passedCommandRecords.push(rec);
          if (kind === 'RUNTIME_PROBE') hasRuntimeEvidence = true;
        }
      }

      if (canCreditRuntime) {
        if (node.headless === true) hiddenWindowHits.push({ location: `${location}.headless`, signal: 'headless=true' });
        if (node.windowVisible === false) hiddenWindowHits.push({ location: `${location}.windowVisible`, signal: 'windowVisible=false' });
        if (node.windowHidden === true) hiddenWindowHits.push({ location: `${location}.windowHidden`, signal: 'windowHidden=true' });
        if (node.offscreen === true) hiddenWindowHits.push({ location: `${location}.offscreen`, signal: 'offscreen=true' });
        if (node.minimized === true) hiddenWindowHits.push({ location: `${location}.minimized`, signal: 'minimized=true' });

        if (!nextSkipGarbled && !nextSkipEvidence) {
          for (const sk of QA_SCREENSHOT_STR_KEYS) {
            const val = node[sk];
            if (isNonPlaceholderString(val)) {
              passingScreenshotCandidates.push({ path: val.trim(), location: `${location}.${sk}` });
            } else if (
              isPlainObject(val) &&
              !hasNegativeFixtureFlag(val) &&
              val.ok !== false &&
              !QA_FAIL_OR_SKIP_STATUS_RE.test(String(val.status || ''))
            ) {
              const nested = val.path ?? val.file ?? val.filePath ?? val.relPath ?? val.absPath;
              if (isNonPlaceholderString(nested)) {
                passingScreenshotCandidates.push({ path: nested.trim(), location: `${location}.${sk}` });
              }
            }
          }

          for (const ck of QA_CONTENT_AUDIT_OBJ_KEYS) {
            const auditObj = node[ck];
            if (isPlainObject(auditObj) && !hasNegativeFixtureFlag(auditObj) && auditObj.ok !== false) {
              const cnt = pickFirstFiniteNumber(auditObj, ['checkedCount', 'sampledCount', 'textsChecked', 'totalChecked', 'sampleCount']);
              const gc = pickFirstFiniteNumber(auditObj, ['garbledCount', 'corruptedTextCount', 'mojibakeCount']);
              const sampleArr = Array.isArray(auditObj.samples) ? auditObj.samples : Array.isArray(auditObj.texts) ? auditObj.texts : null;
              const hasValidSampleArr = Boolean(sampleArr && sampleArr.some((x) => (typeof x === 'string' ? isNonPlaceholderString(x) : isPlainObject(x))));
              if (((cnt !== null && cnt > 0) || hasValidSampleArr) && (gc === null || gc === 0)) {
                hasContentIntegrityEvidence = true;
              }
            }
          }
          for (const tk of stepUiTextKeys) {
            if (isNonPlaceholderString(node[tk])) {
              hasContentIntegrityEvidence = true;
              break;
            }
          }
        }

        for (const gk of ['garbledCount', 'corruptedTextCount', 'mojibakeCount']) {
          if (typeof node[gk] === 'number' && Number.isFinite(node[gk]) && node[gk] > 0) {
            recordGarbledFinding(`${location}.${gk}`, 'EXPLICIT_GARBLED_COUNT_POSITIVE', `${gk}=${node[gk]}`);
          }
        }

        const explicitFileSource =
          isFileModeEvidenceSource(node.evidenceSource) ||
          isFileModeEvidenceSource(node.runtimeEvidence?.evidenceSource) ||
          isFileModeEvidenceSource(node.telemetry?.evidenceSource);
        const nodeUsesFileSource = explicitFileSource || (surface.isGui && isFileModeProbeCommand(node.command));
        if (nodeUsesFileSource) {
          pushViolation({
            code: 'FILE_MODE_NOT_RUNTIME_EVIDENCE',
            subcode: 'PROBE_FILE_MODE_REJECTED',
            severity: 'FAIL',
            source: entry.source,
            location,
            message: 'file 模式探针仅用于离线图片/乱码预检，禁止作为运行态验收证据（请使用 cdp / adb / playwright 或真实窗口探针）',
            fixHint: '通过真实进程驱动（cdp / adb / playwright / 原生窗口探针）采集运行态截图与文本',
            evidence: { evidenceSource: node.evidenceSource || node.runtimeEvidence?.evidenceSource || 'file', command: node.command || null },
          });
        } else {
          for (const evKey of ['runtimeEvidence', 'runtimeProof', 'deviceEvidence']) {
            if (hasPositiveRuntimeEvidenceObject(node[evKey])) {
              hasRuntimeEvidence = true;
              hasStructuredRuntimeEvidence = true;
              break;
            }
          }
        }
        if (!hasStructuredRuntimeEvidence) {
          if (hasPositiveViewportOrGfxMetric(node)) {
            hasRuntimeEvidence = true;
            hasStructuredRuntimeEvidence = true;
          } else {
            for (const [k, v] of Object.entries(node)) {
              if (RUNTIME_TELEMETRY_POS_KEYS.has(k) && typeof v === 'number' && Number.isFinite(v) && v > 0) {
                hasRuntimeEvidence = true;
                hasStructuredRuntimeEvidence = true;
                break;
              }
              if (ANDROID_DEVICE_ID_KEYS.has(k) && isNonPlaceholderString(v)) {
                hasRuntimeEvidence = true;
                hasStructuredRuntimeEvidence = true;
                break;
              }
            }
          }
        }
      }

      if (!nextSkipGarbled) {
        for (const [k, v] of Object.entries(node)) {
          if (typeof v !== 'string' || !v) continue;
          if (QA_CORRUPTION_SKIP_KEYS.has(k)) continue;
          const isUiField = isUiTextKey(k);
          const scanStr = isUiField ? v : v.replace(/\x1b\[[0-9;]*[A-Za-z]/g, '');
          const cor = detectTextCorruption(scanStr, { isUiTextField: isUiField });
          if (!cor.ok) {
            for (const f of cor.findings) {
              recordGarbledFinding(`${location}.${k}`, f.code, f.snippet, f.recoveredPreview);
            }
          }
        }
      }

      const localTelemetry = extractNodeTelemetry(node, 1);
      const effectiveTelemetry = localTelemetry.hasPositiveField
        ? localTelemetry
        : ancestorTelemetry.hasPositiveField
          ? ancestorTelemetry
          : rootTelemetry;

      let ratioViolationHit = false;
      for (const [k, v] of Object.entries(node)) {
        if (QA_UNRESOLVED_RATIO_KEY_RE.test(k) && typeof v === 'number' && Number.isFinite(v) && v > cfg.maxUnresolvedRatio) {
          ratioViolationHit = true;
          pushViolation({
            code: 'TELEMETRY_BLIND',
            subcode: 'HIGH_UNRESOLVED_RATIO',
            source: entry.source,
            location: `${location}.${k}`,
            message: `遥测未解析占比过高 (${(v * 100).toFixed(1)}% > ${(cfg.maxUnresolvedRatio * 100).toFixed(1)}%)`,
            fixHint: '修复探针抓包/日志解析规则，将未解析事件占比压低至阈值以下',
            evidence: { field: k, ratio: v, maxUnresolvedRatio: cfg.maxUnresolvedRatio },
          });
        }
      }

      if (!ratioViolationHit) {
        let unresolvedCnt = null;
        let resolvedCnt = 0;
        for (const [k, v] of Object.entries(node)) {
          if (QA_UNRESOLVED_COUNT_KEY_RE.test(k) && typeof v === 'number' && Number.isFinite(v)) {
            unresolvedCnt = (unresolvedCnt ?? 0) + v;
          }
          if (QA_RESOLVED_COUNT_KEY_RE.test(k) && typeof v === 'number' && Number.isFinite(v)) {
            resolvedCnt += v;
          }
        }
        if (unresolvedCnt !== null && unresolvedCnt > 0) {
          const obsBase = localTelemetry.hasPositiveField && localTelemetry.maxPositiveCount > 0 ? localTelemetry.maxPositiveCount : 0;
          const denom = Math.max(obsBase, unresolvedCnt + resolvedCnt);
          if (denom > 0 && unresolvedCnt / denom > cfg.maxUnresolvedRatio) {
            pushViolation({
              code: 'TELEMETRY_BLIND',
              subcode: 'HIGH_UNRESOLVED_RATIO',
              source: entry.source,
              location,
              message: `未解析事件占比 ${((unresolvedCnt / denom) * 100).toFixed(1)}% 超过阈值 ${(cfg.maxUnresolvedRatio * 100).toFixed(1)}%`,
              fixHint: '核查探针解析格式与过滤规则，避免大量事件丢失导致负向断言失真',
              evidence: { unresolvedCount: unresolvedCnt, denom, ratio: Number((unresolvedCnt / denom).toFixed(4)), maxUnresolvedRatio: cfg.maxUnresolvedRatio },
            });
          }
        }
      }

      const negNetKeys = detectNegativeNetworkAssertion(node);
      if (negNetKeys.length > 0) {
        if (!effectiveTelemetry.hasPositiveField || effectiveTelemetry.maxPositiveCount <= 0) {
          pushViolation({
            code: 'TELEMETRY_BLIND',
            subcode: 'NO_POSITIVE_BASELINE',
            source: entry.source,
            location,
            message: `存在负向网络/轮询断言 (${negNetKeys.join(', ')})，但缺少有效正向观测基线 (>0)`,
            fixHint: '记录并硬断言 totalBackendReqs / totalObserved > 0，确认探针能真实观测到正常流量后再做零偷连/上限断言',
            evidence: { negativeKeys: negNetKeys, observedBaseline: effectiveTelemetry.hasPositiveField ? effectiveTelemetry.maxPositiveCount : null },
          });
        }
      }

      if (claimedPass) {
        const skipReasons = [];
        for (const k of ['skipped', 'isSkipped', 'bypassed']) {
          if (node[k] === true) skipReasons.push(`${k}=true`);
        }
        for (const k of ['tested', 'executed', 'ran', 'asserted', 'verified', 'preconditionMet', 'preconditionsMet']) {
          if (node[k] === false) skipReasons.push(`${k}=false`);
        }
        for (const k of ['targetPresent', 'targetFound', 'elementFound', 'hadTarget', 'hasTarget']) {
          if (node[k] === false) skipReasons.push(`${k}=false`);
        }
        for (const [k, v] of Object.entries(node)) {
          if (
            v === false &&
            !QA_NEGATIVE_EVENT_HAD_HAS_RE.test(k) &&
            /^(?:had|has)(?:Target|Btn|Button|Element|Control|Locator|Panel|Dialog|Modal|Menu|Tab|Input|Trigger)[A-Za-z0-9_]*$/i.test(k)
          ) {
            if (!skipReasons.includes(`${k}=false`)) skipReasons.push(`${k}=false`);
          }
        }
        const allowZeroTargets = node.allowZeroTargets === true || node.expectedTargets === 0;
        if (!allowZeroTargets) {
          for (const [k, v] of Object.entries(node)) {
            if (QA_PRECONDITION_ZERO_COUNT_KEY_RE.test(k) && v === 0) {
              skipReasons.push(`${k}=0`);
            }
          }
        }
        if (node.count === 0 && node.allowZero !== true && !allowZeroTargets && node.expectedCount !== 0 && node.expected !== 0) {
          const desc = getNodeDescriptorText(node);
          const hasTargetSemantic =
            Boolean(node.target || node.selector || node.action || node.element || node.locator || node.button || node.control) ||
            (Boolean(desc) && !QA_NEGATIVE_COUNT_LABEL_RE.test(desc));
          if (hasTargetSemantic) skipReasons.push('count=0');
        }
        if (node.allowSkipped !== true) {
          if (typeof node.skippedCount === 'number' && node.skippedCount > 0) skipReasons.push(`skippedCount=${node.skippedCount}`);
          if (typeof node.skippedSteps === 'number' && node.skippedSteps > 0) skipReasons.push(`skippedSteps=${node.skippedSteps}`);
        }
        if (skipReasons.length > 0) {
          pushViolation({
            code: 'PRECONDITION_SKIP_FAKE_GREEN',
            subcode: 'PRECONDITION_MISSING_OR_SKIPPED',
            source: entry.source,
            location,
            message: `节点宣称通过，但存在前置缺失或静默跳过信号 (${skipReasons.join(', ')})`,
            fixHint: '前置元素/条件不满足时必须直接置为 FAIL 并中止该用例，严禁静默跳过记 PASS',
            evidence: { skipReasons },
          });
        }

        if (cfg.activeProfiles.enabled) {
          cfg.activeProfiles.auditViewportNode({
            node,
            source: entry.source,
            location,
            pushViolation,
          });
        }

        const exemptionFlags = [];
        for (const ek of [
          'allowColdMask', 'allowMask', 'maskExempted', 'failureExempted', 'exempted',
          'bypassedGate', 'gateBypassed', 'allowFailure', 'ignoreFailure', 'coldMaskExempted',
          'allowHeadlessCi', 'skipVisualCheck', 'ignoreGarbled',
        ]) {
          if (node[ek] === true) exemptionFlags.push(`${ek}=true`);
        }
        if (exemptionFlags.length > 0) {
          pushViolation({
            code: 'EXEMPTION_BACKDOOR_USED',
            subcode: 'EXEMPTION_FLAG_ENABLED',
            source: entry.source,
            location,
            message: `节点宣称通过，但启用了放水豁免开关 (${exemptionFlags.join(', ')})`,
            fixHint: '删除验收脚本或报告中的豁免后门开关，禁止自我豁免视觉/乱码/遮罩门禁',
            evidence: { exemptionFlags },
          });
        }
        const unexpectedMask =
          ((typeof node.maskDelta === 'number' && Number.isFinite(node.maskDelta) && node.maskDelta > 0) ||
            node.maskVisible === true ||
            node.coldMaskVisible === true) &&
          node.expectedMaskVisible !== true;
        if (unexpectedMask) {
          pushViolation({
            code: 'EXEMPTION_BACKDOOR_USED',
            subcode: 'UNEXPECTED_MASK_VISIBLE',
            source: entry.source,
            location,
            message: '节点宣称通过，但检测到非预期遮罩闪烁/暴露 (maskDelta > 0 或 maskVisible/coldMaskVisible)',
            fixHint: '根治异常加载遮罩弹出问题，严禁将出现遮罩的场景标记为 PASS',
            evidence: {
              maskDelta: node.maskDelta,
              maskVisible: node.maskVisible,
              coldMaskVisible: node.coldMaskVisible,
            },
          });
        }
      }

      const descText = getNodeDescriptorText(node);
      const isExplicitSingleStep =
        node.singleStep === true || node.plannedPans === 1 || node.expectedSteps === 1 || node.totalPans === 1;
      const hasContinuousName = Boolean(descText) && QA_CONTINUOUS_ACTION_TEXT_RE.test(descText) && !isExplicitSingleStep;
      const explicitMultiStepCount = pickFirstFiniteNumber(node, ['plannedPans', 'expectedSteps', 'totalPans', 'dragCount', 'scrollCount']);
      const genericMultiStepCount = pickFirstFiniteNumber(node, ['pans', 'steps', 'iterations', 'rounds']);
      const hasTopLevelCaseArray =
        Array.isArray(node.steps) || Array.isArray(node.checks) || Array.isArray(node.cases) || Array.isArray(node.scenarios) || Array.isArray(node.tests);
      const hasMultiStepDecl =
        (explicitMultiStepCount !== null && explicitMultiStepCount > 1) ||
        (genericMultiStepCount !== null && genericMultiStepCount > 1 && !hasTopLevelCaseArray);
      const hasProfileStartEndPair = cfg.activeProfiles.startEndPairs.some(
        ([startKey, endKey]) => node[startKey] !== undefined && node[endKey] !== undefined,
      );
      const hasStartEndPair =
        (node.startEarliest !== undefined && node.endEarliest !== undefined) ||
        (node.startOffset !== undefined && node.endOffset !== undefined) ||
        hasProfileStartEndPair;
      const rangeKeys = Object.entries(node)
        .filter(([k, v]) => isRangeLiteralValue(k, v))
        .map(([k, v]) => `${k}=${v}`);
      const hasMinMax = hasMinMaxAggregatePair(node);
      const isContinuousNode = hasContinuousName || hasMultiStepDecl || hasStartEndPair || rangeKeys.length > 0 || hasMinMax;

      if (isContinuousNode) {
        const traceRef = findTraceArrayOnNode(node);
        if (!traceRef) {
          pushViolation({
            code: 'BLACKBOX_AGGREGATE_ONLY',
            subcode: 'MISSING_TRACE_ARRAY',
            source: entry.source,
            location,
            message: '连续交互/多步场景仅报汇总区间或起止值，缺少逐屏/逐步过程轨迹数组',
            fixHint: '补充 perPan / perStep / samples 逐帧轨迹数组并记录每步状态推进与耗时',
            evidence: { hasContinuousName, hasMultiStepDecl, hasStartEndPair, rangeKeys, hasMinMax },
          });
        } else if (traceRef.arr.length === 0) {
          pushViolation({
            code: 'BLACKBOX_AGGREGATE_ONLY',
            subcode: 'EMPTY_TRACE_ARRAY',
            source: entry.source,
            location: `${location}.${traceRef.key}`,
            message: `连续交互轨迹数组 (${traceRef.key}) 为空`,
            fixHint: '记录实际执行的每一步轨迹样本，禁止输出空数组',
            evidence: { traceKey: traceRef.key },
          });
        } else {
          const expectedLen = explicitMultiStepCount ?? (genericMultiStepCount !== null && genericMultiStepCount > 1 ? genericMultiStepCount : null);
          if (expectedLen !== null && traceRef.arr.length < expectedLen) {
            const lastItem = traceRef.arr[traceRef.arr.length - 1];
            const minBaseline = resolveEffectiveMinBaseline(node, cfg);
            const loadedKeys = [...cfg.activeProfiles.loadedCountKeys, 'loadedCount', 'count', 'itemsCount', 'fetchedCount'];
            const lastLoaded = isPlainObject(lastItem)
              ? pickFirstFiniteNumber(lastItem, loadedKeys)
              : null;
            const lastUnderfilledBoundary =
              minBaseline > 0 &&
              lastLoaded !== null &&
              lastLoaded < minBaseline &&
              node.expectedShortHistory !== true &&
              lastItem?.expectedShortHistory !== true;
            const legalBoundaryStop =
              traceRef.arr.length >= 3 &&
              isPlainObject(lastItem) &&
              (lastItem.reachedStart === true || lastItem.reachedEnd === true || lastItem.atBoundary === true) &&
              lastItem.underfilled !== true &&
              lastItem.partialPage !== true &&
              lastItem.truncatedEarly !== true &&
              !lastUnderfilledBoundary;
            if (!legalBoundaryStop) {
              pushViolation({
                code: 'BLACKBOX_AGGREGATE_ONLY',
                subcode: 'TRACE_LENGTH_MISMATCH',
                source: entry.source,
                location: `${location}.${traceRef.key}`,
                message: `过程轨迹步数 (${traceRef.arr.length}) 少于声明步数 (${expectedLen}) 且未合法到顶`,
                fixHint: '补全全部计划步数的逐屏轨迹记录，若中途提前结束须明确失败原因',
                evidence: { traceKey: traceRef.key, actualLength: traceRef.arr.length, expectedLength: expectedLen },
              });
            }
          }
          if (!auditedTraceArrays.has(traceRef.arr)) {
            auditedTraceArrays.add(traceRef.arr);
            auditTraceSequence({
              arr: traceRef.arr,
              parentNode: node,
              source: entry.source,
              location: `${location}.${traceRef.key}`,
              cfg,
              pushViolation,
            });
          }
        }
      }

      const getNodeSampleCount = (n) =>
        typeof n.sampleCount === 'number' && Number.isFinite(n.sampleCount)
          ? n.sampleCount
          : Array.isArray(n.samples)
            ? n.samples.length
            : Array.isArray(n.frames)
              ? n.frames.length
              : Array.isArray(n.trace)
                ? n.trace.length
                : null;
      let actualWindowMs = pickFirstFiniteNumber(node, QA_WINDOW_ACTUAL_KEYS);
      if (actualWindowMs === null && typeof node.sampleIntervalMs === 'number' && Number.isFinite(node.sampleIntervalMs) && node.sampleIntervalMs > 0) {
        const cnt = getNodeSampleCount(node);
        if (cnt !== null) actualWindowMs = node.sampleIntervalMs * cnt;
      }
      let requiredDelayMs = null;
      for (const k of QA_WINDOW_REQUIRED_KEYS) {
        if (typeof node[k] === 'number' && Number.isFinite(node[k]) && node[k] > 0) {
          requiredDelayMs = requiredDelayMs === null ? node[k] : Math.max(requiredDelayMs, node[k]);
        }
      }
      if (claimedPass && actualWindowMs !== null && requiredDelayMs !== null && actualWindowMs < requiredDelayMs) {
        pushViolation({
          code: 'SAMPLING_WINDOW_TOO_SHORT',
          subcode: 'WINDOW_SHORTER_THAN_DELAY',
          source: entry.source,
          location,
          message: `观测采样窗口 (${actualWindowMs}ms) 短于目标 UI/防抖延迟 (${requiredDelayMs}ms)`,
          fixHint: '延长持续观测窗口至大于 UI 延迟/防抖阈值（建议 >= 2x 延迟）后再判定结果',
          evidence: { actualWindowMs, requiredDelayMs },
        });
      }
      if (claimedPass && (node.earlyBreak === true || node.stoppedEarly === true || node.abortedSampling === true || node.windowTruncated === true)) {
        pushViolation({
          code: 'SAMPLING_WINDOW_TOO_SHORT',
          subcode: 'EARLY_BREAK_FLAG',
          source: entry.source,
          location,
          message: '采样过程存在提前早退/窗口截断标记却仍宣称通过',
          fixHint: '移除固定次早退 break，确保跑满完整观测窗口后再产出结论',
          evidence: {
            earlyBreak: node.earlyBreak,
            stoppedEarly: node.stoppedEarly,
            abortedSampling: node.abortedSampling,
            windowTruncated: node.windowTruncated,
          },
        });
      }
      const reqSamples = pickFirstFiniteNumber(node, ['minSamples', 'expectedSamples']);
      if (claimedPass && reqSamples !== null && reqSamples > 0) {
        const actualSamples = getNodeSampleCount(node);
        if (actualSamples !== null && actualSamples < reqSamples) {
          pushViolation({
            code: 'SAMPLING_WINDOW_TOO_SHORT',
            subcode: 'INSUFFICIENT_SAMPLES',
            source: entry.source,
            location,
            message: `有效采样帧数 (${actualSamples}) 低于最低要求 (${reqSamples})`,
            fixHint: '采集足够帧数后再做稳定性或抖动判定',
            evidence: { actualSamples, requiredSamples: reqSamples },
          });
        }
      }

      for (const [k, v] of Object.entries(node)) {
        if (v && typeof v === 'object') {
          walk(v, `${location}.${k}`, claimedPass, effectiveTelemetry, node, k, nextSkipGarbled, nextSkipEvidence);
        }
      }
    };

    walk(doc, 'root', resolveNodeClaimedPass(doc, false), rootTelemetry, null, '', false, false);

    const rootExplicitlyFailed = isQaReportExplicitlyFailed(doc);

    const linkedRawPaths = [];
    if (isPlainObject(doc)) {
      if (Array.isArray(doc.qaReportPaths)) {
        for (const p of doc.qaReportPaths) {
          if (typeof p === 'string' && p.trim()) linkedRawPaths.push(p.trim());
        }
      }
      for (const k of ['qaReportPath', 'reportPath']) {
        if (typeof doc[k] === 'string' && doc[k].trim()) linkedRawPaths.push(doc[k].trim());
      }
    }
    let linkedAuditResult = null;
    if (!rootExplicitlyFailed && linkedRawPaths.length > 0) {
      const baseDir = projectDir ? resolve(projectDir) : entry.kind === 'file' ? dirname(resolve(entry.source)) : process.cwd();
      const visitedLinked = options?._visitedPaths instanceof Set ? options._visitedPaths : new Set();
      const selfKey = entry.kind === 'file' ? normalizePathKey(entry.source) : '';
      const nextVisited = new Set(visitedLinked);
      if (selfKey) nextVisited.add(selfKey);
      const resolvedLinked = [...new Set(linkedRawPaths.map((p) => (isAbsolute(p) ? resolve(p) : resolve(baseDir, p))))];

      let linkedOk = resolvedLinked.length > 0;
      for (const lp of resolvedLinked) {
        if (nextVisited.has(normalizePathKey(lp))) {
          linkedOk = false;
          pushViolation({
            code: 'UNIT_ONLY_FAKE_QA_REPORT',
            subcode: 'LINKED_QA_REPORT_CYCLE',
            severity: 'FAIL',
            source: entry.source,
            location: 'root.qaReportPaths',
            message: `外链 QA 报告存在循环引用: ${lp}`,
            fixHint: '引用真实独立的 QA 验收报告文件，禁止自引用或循环引用',
            evidence: { path: lp },
          });
          continue;
        }
        if (!existsSync(lp)) {
          linkedOk = false;
          pushViolation({
            code: 'QA_REPORT_UNREADABLE_OR_INVALID_JSON',
            subcode: 'LINKED_QA_REPORT_MISSING',
            severity: 'FAIL',
            source: entry.source,
            location: 'root.qaReportPaths',
            message: `外链 QA 报告文件不存在: ${lp}`,
            fixHint: '确保 qaReportPaths 中所有 QA 报告已由真实机器人生成落盘',
            evidence: { path: lp },
          });
          continue;
        }
        let linkedDoc;
        try {
          linkedDoc = JSON.parse(readFileSync(lp, 'utf8'));
        } catch {
          linkedOk = false;
          pushViolation({
            code: 'QA_REPORT_UNREADABLE_OR_INVALID_JSON',
            subcode: 'LINKED_QA_REPORT_INVALID_JSON',
            severity: 'FAIL',
            source: entry.source,
            location: 'root.qaReportPaths',
            message: `外链 QA 报告 JSON 解析失败: ${lp}`,
            fixHint: '修复外链 QA 报告输出为合法 JSON 对象',
            evidence: { path: lp },
          });
          continue;
        }
        if (isQaReportExplicitlyFailed(linkedDoc)) {
          linkedOk = false;
          pushViolation({
            code: 'UNIT_ONLY_FAKE_QA_REPORT',
            subcode: 'LINKED_QA_REPORT_NOT_PASSED',
            severity: 'FAIL',
            source: entry.source,
            location: 'root.qaReportPaths',
            message: `外层报告宣称通过，但外链 QA 报告处于失败/未通过态: ${lp}`,
            fixHint: '修通失败用例并重新生成通过态 QA 报告后再签发外层回执',
            evidence: { path: lp, ok: linkedDoc.ok, status: linkedDoc.status },
          });
        }
      }

      if (linkedOk) {
        const linkedAudit = auditQaReport({
          reportPaths: resolvedLinked,
          projectDir: projectDir || baseDir,
          auditDir,
          options: { ...options, requireStructuredRuntimeEvidence: true, _visitedPaths: nextVisited },
        });
        if (!linkedAudit.ok || linkedAudit.violationCount > 0) {
          linkedOk = false;
          pushViolation({
            code: 'UNIT_ONLY_FAKE_QA_REPORT',
            subcode: 'LINKED_QA_REPORT_AUDIT_FAILED',
            severity: 'FAIL',
            source: entry.source,
            location: 'root.qaReportPaths',
            message: `外链 QA 报告未通过严格运行态审计 (${Object.keys(linkedAudit.summaryByCode).join(', ') || linkedAudit.code})`,
            fixHint: '确保所有外链 QA 报告包含真实结构化运行态证据且 0 违规',
            evidence: { paths: resolvedLinked, summaryByCode: linkedAudit.summaryByCode },
          });
        } else {
          linkedAuditResult = linkedAudit;
        }
      }

      if (linkedOk && !hasRuntimeEvidence) {
        const hasValidNonShellCmd =
          passedCommandRecords.length > 0 &&
          passedCommandRecords.every((c) => c.kind !== 'STATIC_OR_UNIT' && !NOOP_SHELL_CMD_RE.test(c.command));
        if (hasValidNonShellCmd) {
          hasRuntimeEvidence = true;
          hasStructuredRuntimeEvidence = true;
        }
      }
    }

    if (surface.isGui && !rootExplicitlyFailed) {
      if (surface.downgradeAttempt) {
        pushViolation({
          code: 'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
          subcode: 'GUI_PLATFORM_DISGUISED_AS_CLI',
          severity: 'FAIL',
          source: entry.source,
          location: 'root.platform',
          message: `GUI 项目或含视觉信号的报告试图降级伪装为非 GUI 平台 (${surface.declaredPlatform || 'cli'})`,
          fixHint: '禁止将 GUI 验收降级为 CLI/Server/Headless 绕过真窗与截图审计',
          evidence: {
            declaredPlatform: surface.declaredPlatform,
            projectGuiPlatforms: surface.projectGuiPlatforms,
            reportGuiSignals: surface.reportGuiSignals.slice(0, 8),
          },
        });
      }

      if (hiddenWindowHits.length > 0 && !cfg.allowHeadlessCi) {
        pushViolation({
          code: 'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
          subcode: 'HEADLESS_OR_HIDDEN_WINDOW_FORBIDDEN',
          severity: 'FAIL',
          source: entry.source,
          location: hiddenWindowHits[0].location,
          message: `GUI 验收严禁后台盲跑/隐藏窗口 (${hiddenWindowHits.map((h) => h.signal).slice(0, 3).join(', ')})`,
          fixHint: '以真实可见桌面/浏览器窗口运行验收机器人并抓拍通过态真图（仅 CI 显式传 --allow-headless-ci 时例外）',
          evidence: { hiddenWindowHits: hiddenWindowHits.slice(0, 5) },
        });
      }

      const uniqueShots = [];
      const seenShotPaths = new Set();
      for (const cand of passingScreenshotCandidates) {
        const key = process.platform === 'win32' ? cand.path.toLowerCase() : cand.path;
        if (seenShotPaths.has(key)) continue;
        seenShotPaths.add(key);
        uniqueShots.push(cand);
      }

      const linkedProvidesVisual =
        Boolean(linkedAuditResult) &&
        uniqueShots.length === 0 &&
        (linkedAuditResult.visualSummary?.validScreenshots || 0) >= cfg.minPassingScreenshots;
      const linkedProvidesContent =
        Boolean(linkedAuditResult) &&
        !hasContentIntegrityEvidence &&
        (linkedAuditResult.contentIntegritySummary?.auditedGuiReports || 0) > 0 &&
        (linkedAuditResult.contentIntegritySummary?.unauditedGuiReports || 0) === 0;

      if (linkedProvidesVisual) {
        visualSummary.totalReferencedScreenshots += linkedAuditResult.visualSummary.totalReferencedScreenshots;
        visualSummary.validScreenshots += linkedAuditResult.visualSummary.validScreenshots;
        for (const img of linkedAuditResult.visualSummary.verifiedImages || []) {
          visualSummary.verifiedImages.push(img);
        }
      } else {
        visualSummary.totalReferencedScreenshots += uniqueShots.length;
        if (uniqueShots.length < cfg.minPassingScreenshots) {
          pushViolation({
            code: 'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
            subcode: 'NO_PASSING_SCREENSHOT_FOUND',
            severity: 'FAIL',
            source: entry.source,
            location: 'root',
            message: `GUI 验收通过态真图不足 (${uniqueShots.length} < ${cfg.minPassingScreenshots})，严禁无图盲测签发 PASS`,
            fixHint: '在每个关键通过态步骤真实截屏落盘（PNG/JPEG/WebP），并在报告中写入真实截图路径',
            evidence: { foundPassingScreenshots: uniqueShots.length, minPassingScreenshots: cfg.minPassingScreenshots },
          });
        } else {
          const shotAllowedRoots = [];
          if (projectDir) shotAllowedRoots.push(resolve(projectDir));
          if (entry.kind === 'file') shotAllowedRoots.push(dirname(resolve(entry.source)));
          const reportStartMs =
            cfg.runStartedAtMs > 0
              ? cfg.runStartedAtMs
              : isPlainObject(doc) && typeof doc.startedAt === 'string' && Number.isFinite(Date.parse(doc.startedAt))
                ? Date.parse(doc.startedAt)
                : 0;
          const seenValidShotShas = new Set();
          let uniqueValidCountForReport = 0;
          for (const shot of uniqueShots) {
            const baseDir = resolveScreenshotBaseDir(shot.path, entry, projectDir);
            const img = inspectImageFileSync(shot.path, {
              baseDir,
              allowedRoots: shotAllowedRoots,
              minWidth: cfg.minScreenshotWidth,
              minHeight: cfg.minScreenshotHeight,
            });
            if (img.ok) {
              let staleShot = false;
              if (reportStartMs > 0 && img.absPath && existsSync(img.absPath)) {
                try {
                  const shotMtimeMs = statSync(img.absPath).mtimeMs;
                  if (shotMtimeMs > 0 && shotMtimeMs < reportStartMs - 5000) {
                    staleShot = true;
                    visualSummary.invalidScreenshots++;
                    pushViolation({
                      code: 'SCREENSHOT_STALE_BEFORE_RUN',
                      subcode: 'HISTORICAL_SCREENSHOT_REPLAY',
                      severity: 'FAIL',
                      source: entry.source,
                      location: shot.location,
                      message: `通过态截图修改时间早于本次运行开始时间，禁止复用历史旧图 (${shot.path})`,
                      fixHint: '每次运行验收机器人必须重新抓拍当次真实窗口截图',
                      evidence: { path: shot.path, shotMtimeMs, reportStartMs },
                    });
                  }
                } catch {}
              }
              if (!staleShot) {
                const shaKey = String(img.sha256 || '').toLowerCase();
                if (!shaKey || !seenValidShotShas.has(shaKey)) {
                  if (shaKey) seenValidShotShas.add(shaKey);
                  uniqueValidCountForReport++;
                  visualSummary.validScreenshots++;
                  visualSummary.verifiedImages.push({
                    source: entry.source,
                    location: shot.location,
                    path: img.absPath,
                    absPath: img.absPath,
                    relPath: normRelPosix(img.relPath || ''),
                    sha256: img.sha256,
                    format: img.format,
                    width: img.width,
                    height: img.height,
                    bytes: img.bytes,
                    pixelStats: img.pixelStats,
                  });
                }
              }
            } else if (img.code === 'DEGENERATE_FULLY_TRANSPARENT' || img.code === 'DEGENERATE_SOLID_OR_BLANK_IMAGE') {
              visualSummary.degenerateScreenshots++;
              pushViolation({
                code: 'SCREENSHOT_DEGENERATE_BLANK_OR_SOLID',
                subcode: img.code,
                severity: 'FAIL',
                source: entry.source,
                location: shot.location,
                message: `通过态截图像素退化（黑屏/白屏/纯色/全透明）: ${img.reason}`,
                fixHint: '核查窗口是否真正渲染完成并位于可见前台，修复黑屏/空白渲染后重新抓拍真图',
                evidence: { path: shot.path, width: img.width, height: img.height, pixelStats: img.pixelStats },
              });
            } else if (img.code === 'RESOLUTION_TOO_SMALL') {
              visualSummary.invalidScreenshots++;
              pushViolation({
                code: 'SCREENSHOT_RESOLUTION_TOO_SMALL',
                subcode: img.code,
                severity: 'FAIL',
                source: entry.source,
                location: shot.location,
                message: `通过态截图分辨率过小: ${img.reason}`,
                fixHint: `确保真实窗口以正常可见尺寸渲染（>= ${cfg.minScreenshotWidth}x${cfg.minScreenshotHeight}）后再截图`,
                evidence: { path: shot.path, width: img.width, height: img.height, minWidth: cfg.minScreenshotWidth, minHeight: cfg.minScreenshotHeight },
              });
            } else {
              visualSummary.invalidScreenshots++;
              pushViolation({
                code: 'SCREENSHOT_FILE_MISSING_OR_INVALID',
                subcode: img.code,
                severity: 'FAIL',
                source: entry.source,
                location: shot.location,
                message: `通过态截图文件缺失或损坏 (${img.code}): ${img.reason}`,
                fixHint: '确认截屏文件真实落盘且为完整未截断的 PNG/JPEG/WebP 图像',
                evidence: { path: shot.path, absPath: img.absPath, code: img.code, bytes: img.bytes },
              });
            }
          }
          if (uniqueValidCountForReport < cfg.minPassingScreenshots && seenValidShotShas.size < uniqueShots.length) {
            pushViolation({
              code: 'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
              subcode: 'DUPLICATE_SCREENSHOT_REUSE',
              severity: 'FAIL',
              source: entry.source,
              location: 'root',
              message: `去重后唯一通过态截图数量不足 (${uniqueValidCountForReport} < ${cfg.minPassingScreenshots})，禁止复用同一张图充数`,
              fixHint: '不同步骤必须抓拍各自独立的真实界面截图',
              evidence: { uniqueValidCountForReport, minPassingScreenshots: cfg.minPassingScreenshots, referencedCount: uniqueShots.length },
            });
          }
        }
      }

      if (hasContentIntegrityEvidence || linkedProvidesContent) {
        contentIntegritySummary.auditedGuiReports++;
      } else {
        contentIntegritySummary.unauditedGuiReports++;
        pushViolation({
          code: 'GUI_CONTENT_INTEGRITY_UNAUDITED',
          subcode: 'MISSING_CONTENT_INTEGRITY_EVIDENCE',
          severity: 'FAIL',
          source: entry.source,
          location: 'root',
          message: 'GUI 验收报告缺少可见文本内容完整性审计证据，无法证明界面零乱码',
          fixHint: '在报告中补充 contentIntegrity ({ checkedCount > 0, garbledCount: 0 })、renderedTextSamples/visibleTexts 非空样本数组或通过态步骤 renderedText/visibleText',
          evidence: { surface: surface.surface, declaredPlatform: surface.declaredPlatform || null },
        });
      }
    }

    const declaredPlatLower =
      (isPlainObject(doc) && typeof doc.platform === 'string' ? doc.platform.trim().toLowerCase() : '') ||
      cfg.targetPlatform.toLowerCase();
    if (
      !rootExplicitlyFailed &&
      cfg.requireAndroidDeviceEvidence &&
      (declaredPlatLower === 'android' || declaredPlatLower === 'full-accept-android') &&
      !linkedAuditResult &&
      !hasRealAndroidDeviceEvidence(doc)
    ) {
      pushViolation({
        code: 'ANDROID_REAL_DEVICE_EVIDENCE_MISSING',
        subcode: 'NO_REAL_ANDROID_DEVICE_SERIAL',
        severity: 'FAIL',
        source: entry.source,
        location: 'root',
        message: 'Android 验收报告缺少真实设备标识 (adbSerial/adbDevice/deviceId) 与有效运行步骤/图形帧证据',
        fixHint: '在真机或模拟器运行 Android 验收并在报告记录非占位 adbSerial 及运行指标/截图',
        evidence: { declaredPlatform: declaredPlatLower },
      });
    }

    const requireStructured = options?.requireStructuredRuntimeEvidence === true;
    const effectiveHasRuntime = requireStructured ? hasStructuredRuntimeEvidence : hasRuntimeEvidence;

    if (!rootExplicitlyFailed && !effectiveHasRuntime) {
      const effectiveCmds = passedCommandRecords.length > 0 ? passedCommandRecords : commandRecords;
      const staticOrUnitCmds = effectiveCmds.filter((c) => c.kind === 'STATIC_OR_UNIT');
      const allCmdsStaticOrUnit = effectiveCmds.length > 0 && staticOrUnitCmds.length === effectiveCmds.length;
      const stepNodes = collectReportStepNodes(doc);
      const activeStepNodes = stepNodes.filter(
        (s) =>
          resolveNodeClaimedPass(s, true) &&
          s.skipped !== true &&
          s.isSkipped !== true &&
          s.executed !== false &&
          s.ran !== false,
      );
      const allStepsStaticOrUnit =
        (activeStepNodes.length > 0 && activeStepNodes.every((s) => isStaticOrUnitStepNode(s))) ||
        (stepNodes.length > 0 && stepNodes.every((s) => isStaticOrUnitStepNode(s)));
      const declaredPlatform = isPlainObject(doc) && typeof doc.platform === 'string' ? doc.platform.trim() : '';
      const declaredScope = isPlainObject(doc) && typeof doc.scope === 'string' ? doc.scope.trim() : '';
      const platformNeedsRuntime =
        REAL_RUNTIME_PLATFORM_RE.test(declaredPlatform) || /^full-accept$/i.test(declaredScope) || requireStructured;

      const triggers = [];
      if (allCmdsStaticOrUnit) triggers.push('ALL_COMMANDS_STATIC_OR_UNIT');
      if (allStepsStaticOrUnit) triggers.push('ALL_STEPS_STATIC_OR_UNIT');
      if (platformNeedsRuntime) triggers.push('PLATFORM_REPORT_MISSING_RUNTIME_EVIDENCE');

      if (triggers.length > 0) {
        pushViolation({
          code: 'UNIT_ONLY_FAKE_QA_REPORT',
          subcode: triggers[0],
          severity: 'FAIL',
          source: entry.source,
          location: 'root',
          message: 'QA 验收报告仅包含静态检查/单元测试或缺少真实运行态证据，禁止冒充真机/全功能验收通过',
          fixHint: '运行项目全功能检测机器人并输出包含真实运行态探针命令、runtimeEvidence、非零遥测或逐过程采样轨迹的 QA 报告',
          evidence: {
            triggers,
            totalCommands: commandRecords.length,
            staticOrUnitCommands: staticOrUnitCmds.length,
            stepCount: stepNodes.length,
            declaredPlatform: declaredPlatform || null,
            declaredScope: declaredScope || null,
            sampleCommands: staticOrUnitCmds.slice(0, 5).map((c) => c.command),
          },
        });
      }
    }
  }

  surfaceSummary.overallSurface =
    surfaceSummary.guiReportCount > 0 && (surfaceSummary.cliReportCount > 0 || surfaceSummary.serverReportCount > 0)
      ? 'mixed'
      : surfaceSummary.guiReportCount > 0
        ? 'gui'
        : surfaceSummary.serverReportCount > 0
          ? 'server'
          : 'cli';

  visualSummary.required = surfaceSummary.guiReportCount > 0;
  visualSummary.passingCount = visualSummary.validScreenshots;
  visualSummary.images = visualSummary.verifiedImages;
  visualSummary.ok = visualSummary.required
    ? visualSummary.validScreenshots >= cfg.minPassingScreenshots &&
      visualSummary.invalidScreenshots === 0 &&
      visualSummary.degenerateScreenshots === 0
    : true;

  contentIntegritySummary.required = surfaceSummary.guiReportCount > 0;
  contentIntegritySummary.garbledCount = contentIntegritySummary.garbledFindingCount;
  contentIntegritySummary.ok = contentIntegritySummary.required
    ? contentIntegritySummary.auditedGuiReports > 0 &&
      contentIntegritySummary.unauditedGuiReports === 0 &&
      contentIntegritySummary.garbledFindingCount === 0
    : contentIntegritySummary.garbledFindingCount === 0;

  const summaryByCode = summarizeViolationsByCode(violations);
  const inspectPaths = [...new Set(visualSummary.verifiedImages.map((img) => img.absPath))];
  const visualInspectionSummary = {
    required: surfaceSummary.guiReportCount > 0,
    inspectPaths,
    verifiedImages: visualSummary.verifiedImages,
    note:
      surfaceSummary.guiReportCount > 0
        ? inspectPaths.length > 0
          ? `共验证 ${inspectPaths.length} 张真实通过态截图，交付前请按门禁 9 用 read_file 目检确认无乱码与布局错位`
          : '未发现合格通过态截图，禁止签发 GUI 验收通过'
        : '非 GUI 表面，无需视觉目检',
  };

  return {
    ok: violations.length === 0,
    code: violations.length === 0 ? 'OK' : 'QA_REPORT_FAKE_GREEN_DETECTED',
    reportCount: sources.length,
    auditedSources,
    violationCount: violations.length,
    violations,
    summaryByCode,
    surfaceSummary,
    visualSummary,
    contentIntegritySummary,
    visualInspectionSummary,
  };
}
