import { isPlainObject, loadProjectProfile } from '../core/fs-safety.mjs';

export const CHART_PROFILE_ID = 'chart-kline';

export const CHART_SNAP_DIFF_KEYS = Object.freeze(['barCount', 'bars', 'loadedBars', 'totalBars']);

export const CHART_DELTA_KEYS = Object.freeze(['deltaBars', 'newBars', 'addedBars']);

export const CHART_LOADED_COUNT_KEYS = Object.freeze(['bars', 'barCount', 'loadedBars', 'totalBars']);

export const CHART_START_END_PAIRS = Object.freeze([Object.freeze(['startBars', 'endBars'])]);

export const CHART_START_SNAP_FIELDS = Object.freeze([Object.freeze({ parentKey: 'startBars', snapKey: 'bars' })]);

export const CHART_GUI_SIGNAL_KEYS = Object.freeze(['filledRatio', 'leftBlankRatio', 'chartWidthPx', 'chartHeightPx']);

export const CHART_UI_TEXT_KEYS = Object.freeze(['symbolName']);

export const CHART_RUNTIME_METRIC_KEYS = Object.freeze([
  'filledRatio',
  'leftBlankRatio',
  'bars',
  'barCount',
  'deltaBars',
]);

export function isChartProfileEnabled({ projectDir = '', profile = null, options = {} } = {}) {
  const optProfiles = Array.isArray(options?.profiles) ? options.profiles : [];
  if (
    optProfiles.some(
      (p) =>
        String(p || '')
          .trim()
          .toLowerCase() === CHART_PROFILE_ID,
    )
  ) {
    return true;
  }
  const prof = isPlainObject(profile) ? profile : projectDir ? loadProjectProfile(projectDir) : null;
  const projProfiles = Array.isArray(prof?.profiles) ? prof.profiles : [];
  if (
    projProfiles.some(
      (p) =>
        String(p || '')
          .trim()
          .toLowerCase() === CHART_PROFILE_ID,
    )
  ) {
    return true;
  }
  if (
    Number.isFinite(options?.minBarsBaseline) ||
    Number.isFinite(options?.maxLeftBlankRatio) ||
    Number.isFinite(options?.minFilledRatio)
  ) {
    return true;
  }
  return false;
}

export function resolveChartThresholds(options = {}) {
  const minItemsBaseline = Number.isFinite(options?.minBarsBaseline)
    ? options.minBarsBaseline
    : Number.isFinite(options?.minItemsBaseline)
      ? options.minItemsBaseline
      : 50;
  return {
    minItemsBaseline,
    minBarsBaseline: minItemsBaseline,
    maxLeftBlankRatio: Number.isFinite(options?.maxLeftBlankRatio) ? options.maxLeftBlankRatio : 0.15,
    minFilledRatio: Number.isFinite(options?.minFilledRatio) ? options.minFilledRatio : 0.9,
  };
}

export function resolveChartNodeMinBaseline(node, thresholds = {}) {
  if (typeof node?.minBarsBaseline === 'number' && Number.isFinite(node.minBarsBaseline)) {
    return node.minBarsBaseline;
  }
  if (typeof node?.minItemsBaseline === 'number' && Number.isFinite(node.minItemsBaseline)) {
    return node.minItemsBaseline;
  }
  return Number.isFinite(thresholds?.minItemsBaseline) ? thresholds.minItemsBaseline : 50;
}

export function auditChartViewportNode({ node, source, location, thresholds, pushViolation }) {
  if (!isPlainObject(node)) return;
  const legalShortHistory =
    (node.atStart === true || node.reachedStart === true || node.expectedShortHistory === true) &&
    node.prematureAtStart !== true;

  if (node.underfilled === true || node.viewportUnderfilled === true || node.prematureAtStart === true) {
    pushViolation({
      code: 'VIEWPORT_OR_COVERAGE_UNDERFILLED',
      subcode: node.prematureAtStart === true ? 'PREMATURE_AT_START' : 'EXPLICIT_UNDERFILLED_FLAG',
      source,
      location,
      message: '节点宣称通过，但标记了视口欠充或过早触顶信号',
      fixHint: '核查首屏/分页预取容量与边界判定，确保铺满真实视口后再判定通过',
      evidence: {
        underfilled: node.underfilled,
        viewportUnderfilled: node.viewportUnderfilled,
        prematureAtStart: node.prematureAtStart,
      },
    });
    return;
  }

  if (
    typeof node.leftBlankRatio === 'number' &&
    Number.isFinite(node.leftBlankRatio) &&
    node.leftBlankRatio > thresholds.maxLeftBlankRatio &&
    !legalShortHistory
  ) {
    pushViolation({
      code: 'VIEWPORT_OR_COVERAGE_UNDERFILLED',
      subcode: 'LEFT_BLANK_RATIO_EXCEEDED',
      source,
      location: `${location}.leftBlankRatio`,
      message: `视口左侧留白比例 (${(node.leftBlankRatio * 100).toFixed(1)}%) 超出上限 (${(thresholds.maxLeftBlankRatio * 100).toFixed(1)}%) 且未合法到顶`,
      fixHint: '补足首屏/切换周期后的历史拉取条数，确保视口铺满无大面积左留白',
      evidence: { leftBlankRatio: node.leftBlankRatio, maxLeftBlankRatio: thresholds.maxLeftBlankRatio },
    });
  }

  if (
    typeof node.filledRatio === 'number' &&
    Number.isFinite(node.filledRatio) &&
    node.filledRatio < thresholds.minFilledRatio &&
    !legalShortHistory
  ) {
    pushViolation({
      code: 'VIEWPORT_OR_COVERAGE_UNDERFILLED',
      subcode: 'FILLED_RATIO_BELOW_MIN',
      source,
      location: `${location}.filledRatio`,
      message: `视口铺满比例 (${(node.filledRatio * 100).toFixed(1)}%) 低于最低要求 (${(thresholds.minFilledRatio * 100).toFixed(1)}%) 且未合法到顶`,
      fixHint: '确保首屏和连续翻页后的可见区铺满率达到阈值，非极短样本严禁欠充放行',
      evidence: { filledRatio: node.filledRatio, minFilledRatio: thresholds.minFilledRatio },
    });
  }
}

export function scanChartVerifyScript({ codeNoStr, source, offsetToLineNumber, violations }) {
  const rangeTautologyRe =
    /\b(vr|visibleRange|range)\.to\s*-\s*\1\.from\s*<=\s*(?:[A-Za-z_$][A-Za-z0-9_$.]*\.)?(?:barCount|bars\.length|totalBars|loadedBars)\b/g;
  let rm;
  while ((rm = rangeTautologyRe.exec(codeNoStr)) !== null) {
    const lineNo = offsetToLineNumber(codeNoStr, rm.index);
    violations.push({
      code: 'TAUTOLOGICAL_OR_DEAD_ASSERTION',
      subcode: 'VIEWPORT_RANGE_TAUTOLOGY',
      source,
      location: `line:${lineNo}`,
      message: `检测到视口区间恒真比较 (${rm[0]})，无法发现视口欠充或左留白`,
      fixHint: '改为校验 filledRatio >= minFilledRatio 且 leftBlankRatio <= maxLeftBlankRatio',
      evidence: { snippet: rm[0], line: lineNo },
    });
  }

  const hasViewportSemantic =
    /\b(?:viewport|visibleRange|chart|candle|kline|canvas|render(?:ed|ing)?|pagination|paginate|infiniteScroll|scrollContainer|barCount|loadedBars)\b/i.test(
      codeNoStr,
    );
  const hasCoverageGuard =
    /\b(?:filledRatio|leftBlankRatio|effectiveCapacity|visibleCapacity|minFillRatio|minFilledRatio|maxLeftBlankRatio|coverageRatio|fillRatio|viewportFill|blankRatio|underfilled)\b/i.test(
      codeNoStr,
    );
  if (hasViewportSemantic && !hasCoverageGuard) {
    const shallowRe =
      /\b(?:assert(?:\.ok)?\s*\([^;\n]*\b(?:barCount|bars\.length|loadedBars|totalBars|renderedBars|visibleBars|items\.length|rows\.length)\s*(?:>\s*0|>=\s*(?:[1-9]|[12]\d|30)\b)|expect\s*\([^)\n]*\b(?:barCount|bars\.length|loadedBars|totalBars|renderedBars|visibleBars|items\.length|rows\.length)\b[^)\n]*\)\.(?:toBeGreaterThan\s*\(\s*0\s*\)|toBeGreaterThanOrEqual\s*\(\s*(?:[1-9]|[12]\d|30)\s*\)))/g;
    const shM = shallowRe.exec(codeNoStr);
    if (shM) {
      const lineNo = offsetToLineNumber(codeNoStr, shM.index);
      violations.push({
        code: 'SHALLOW_PRESENCE_ONLY_CHECK',
        subcode: 'WEAK_LOWER_BOUND_WITHOUT_FILL_RATIO',
        source,
        location: `line:${lineNo}`,
        message: '视口/渲染类验收脚本仅用弱下界 (>0 / >=1..30) 充数，缺少视口铺满率或左留白比例硬校验',
        fixHint: '补充 filledRatio / leftBlankRatio / effectiveCapacity 视口铺满硬断言，禁止仅测有数据即放行',
        evidence: { snippet: shM[0].slice(0, 80), line: lineNo },
      });
    }
  }
}

export const CHART_KLINE_PROFILE = Object.freeze({
  id: CHART_PROFILE_ID,
  isEnabled: isChartProfileEnabled,
  resolveThresholds: resolveChartThresholds,
  resolveNodeMinBaseline: resolveChartNodeMinBaseline,
  snapDiffKeys: CHART_SNAP_DIFF_KEYS,
  deltaKeys: CHART_DELTA_KEYS,
  loadedCountKeys: CHART_LOADED_COUNT_KEYS,
  startEndPairs: CHART_START_END_PAIRS,
  startSnapFields: CHART_START_SNAP_FIELDS,
  runtimeMetricKeys: CHART_RUNTIME_METRIC_KEYS,
  guiSignalKeys: CHART_GUI_SIGNAL_KEYS,
  uiTextKeys: CHART_UI_TEXT_KEYS,
  auditViewportNode: auditChartViewportNode,
  scanVerifyScript: scanChartVerifyScript,
});
