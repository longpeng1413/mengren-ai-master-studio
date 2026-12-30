import { isPlainObject, loadProjectProfile } from '../core/fs-safety.mjs';

const fr = Object.freeze;
const sp = (s) => fr(s.split(' '));
const fin = Number.isFinite;
const num = (v) => typeof v === 'number' && fin(v);
const normId = (v) =>
  String(v || '')
    .trim()
    .toLowerCase();

export const CHART_PROFILE_ID = 'chart-kline';
export const CHART_SNAP_DIFF_KEYS = sp('barCount bars loadedBars totalBars');
export const CHART_LOADED_COUNT_KEYS = CHART_SNAP_DIFF_KEYS;
export const CHART_DELTA_KEYS = sp('deltaBars newBars addedBars');
export const CHART_START_END_PAIRS = fr([sp('startBars endBars')]);
export const CHART_START_SNAP_FIELDS = fr([fr({ parentKey: 'startBars', snapKey: 'bars' })]);
export const CHART_GUI_SIGNAL_KEYS = sp('filledRatio leftBlankRatio chartWidthPx chartHeightPx');
export const CHART_UI_TEXT_KEYS = sp('symbolName');
export const CHART_RUNTIME_METRIC_KEYS = sp('filledRatio leftBlankRatio bars barCount deltaBars');

export function isChartProfileEnabled({ projectDir = '', profile = null, options: o = {} } = {}) {
  const has = (a) => Array.isArray(a) && a.some((p) => normId(p) === CHART_PROFILE_ID);
  const prof = isPlainObject(profile) ? profile : projectDir ? loadProjectProfile(projectDir) : null;
  return (
    has(o?.profiles) || has(prof?.profiles) || [o?.minBarsBaseline, o?.maxLeftBlankRatio, o?.minFilledRatio].some(fin)
  );
}

export function resolveChartThresholds(o = {}) {
  const minItemsBaseline = fin(o?.minBarsBaseline)
    ? o.minBarsBaseline
    : fin(o?.minItemsBaseline)
      ? o.minItemsBaseline
      : 50;
  return {
    minItemsBaseline,
    minBarsBaseline: minItemsBaseline,
    maxLeftBlankRatio: fin(o?.maxLeftBlankRatio) ? o.maxLeftBlankRatio : 0.15,
    minFilledRatio: fin(o?.minFilledRatio) ? o.minFilledRatio : 0.9,
  };
}

export const resolveChartNodeMinBaseline = (n, th = {}) =>
  num(n?.minBarsBaseline)
    ? n.minBarsBaseline
    : num(n?.minItemsBaseline)
      ? n.minItemsBaseline
      : fin(th?.minItemsBaseline)
        ? th.minItemsBaseline
        : 50;

export function auditChartViewportNode({ node: n, source, location: loc, thresholds: th, pushViolation }) {
  if (!isPlainObject(n)) return;
  const legal =
    (n.atStart === true || n.reachedStart === true || n.expectedShortHistory === true) && n.prematureAtStart !== true;
  const add = (subcode, location, message, evidence) =>
    pushViolation({
      code: 'VIEWPORT_OR_COVERAGE_UNDERFILLED',
      subcode,
      source,
      location,
      message,
      fixHint: 'filledRatio/leftBlankRatio',
      evidence,
    });
  if (n.underfilled === true || n.viewportUnderfilled === true || n.prematureAtStart === true)
    return add(n.prematureAtStart === true ? 'PREMATURE_AT_START' : 'EXPLICIT_UNDERFILLED_FLAG', loc, 'underfilled', {
      underfilled: n.underfilled,
      viewportUnderfilled: n.viewportUnderfilled,
      prematureAtStart: n.prematureAtStart,
    });
  const pct = (v) => `${(v * 100).toFixed(1)}%`;
  if (!legal && num(n.leftBlankRatio) && n.leftBlankRatio > th.maxLeftBlankRatio)
    add(
      'LEFT_BLANK_RATIO_EXCEEDED',
      `${loc}.leftBlankRatio`,
      `leftBlankRatio=${pct(n.leftBlankRatio)}>${pct(th.maxLeftBlankRatio)}`,
      {
        leftBlankRatio: n.leftBlankRatio,
        maxLeftBlankRatio: th.maxLeftBlankRatio,
      },
    );
  if (!legal && num(n.filledRatio) && n.filledRatio < th.minFilledRatio)
    add('FILLED_RATIO_BELOW_MIN', `${loc}.filledRatio`, `filledRatio=${pct(n.filledRatio)}<${pct(th.minFilledRatio)}`, {
      filledRatio: n.filledRatio,
      minFilledRatio: th.minFilledRatio,
    });
}

export function scanChartVerifyScript({ codeNoStr: s, source, offsetToLineNumber, violations }) {
  const push = (code, subcode, idx, message, snippet) => {
    const line = offsetToLineNumber(s, idx);
    violations.push({
      code,
      subcode,
      source,
      location: `line:${line}`,
      message,
      fixHint: code,
      evidence: { snippet, line },
    });
  };
  const tauRe =
    /\b(vr|visibleRange|range)\.to\s*-\s*\1\.from\s*<=\s*(?:[A-Za-z_$][A-Za-z0-9_$.]*\.)?(?:barCount|bars\.length|totalBars|loadedBars)\b/g;
  for (let m; (m = tauRe.exec(s)) !== null;)
    push('TAUTOLOGICAL_OR_DEAD_ASSERTION', 'VIEWPORT_RANGE_TAUTOLOGY', m.index, m[0], m[0]);
  if (
    /\b(?:viewport|visibleRange|chart|candle|kline|canvas|render(?:ed|ing)?|pagination|paginate|infiniteScroll|scrollContainer|barCount|loadedBars)\b/i.test(
      s,
    ) &&
    !/\b(?:filledRatio|leftBlankRatio|effectiveCapacity|visibleCapacity|minFillRatio|minFilledRatio|maxLeftBlankRatio|coverageRatio|fillRatio|viewportFill|blankRatio|underfilled)\b/i.test(
      s,
    )
  ) {
    const cnt = '(?:barCount|bars\\.length|loadedBars|totalBars|renderedBars|visibleBars|items\\.length|rows\\.length)';
    const m = new RegExp(
      `\\b(?:assert(?:\\.ok)?\\s*\\([^;\\n]*\\b${cnt}\\s*(?:>\\s*0|>=\\s*(?:[1-9]|[12]\\d|30)\\b)|expect\\s*\\([^)\\n]*\\b${cnt}\\b[^)\\n]*\\)\\.(?:toBeGreaterThan\\s*\\(\\s*0\\s*\\)|toBeGreaterThanOrEqual\\s*\\(\\s*(?:[1-9]|[12]\\d|30)\\s*\\)))`,
    ).exec(s);
    if (m)
      push('SHALLOW_PRESENCE_ONLY_CHECK', 'WEAK_LOWER_BOUND_WITHOUT_FILL_RATIO', m.index, 'shallow', m[0].slice(0, 80));
  }
}

export const CHART_KLINE_PROFILE = fr({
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

const REG = new Map([[CHART_PROFILE_ID, CHART_KLINE_PROFILE]]);
export const REGISTERED_PROFILES = fr({ [CHART_PROFILE_ID]: CHART_KLINE_PROFILE });
export function registerProfile(def) {
  const id = isPlainObject(def) && typeof def.id === 'string' ? normId(def.id) : '';
  if (!id) throw new Error('INVALID_PROFILE_DEFINITION');
  REG.set(id, { ...def, id });
  return REG.get(id);
}
export const unregisterProfile = (id) => REG.delete(normId(id));
export const getRegisteredProfiles = () => [...REG.values()];

export function resolveActiveProfiles(ctx = {}) {
  const [projectDir, profile, options] = [
    typeof ctx?.projectDir === 'string' ? ctx.projectDir : '',
    ctx?.profile ?? null,
    isPlainObject(ctx?.options) ? ctx.options : {},
  ];
  const cands = new Map(REG);
  for (const d of Array.isArray(ctx?.extraProfiles) ? ctx.extraProfiles : [])
    if (isPlainObject(d) && typeof d.id === 'string' && d.id.trim()) cands.set(normId(d.id), d);
  const [activeProfiles, thresholdsByProfile] = [[], new Map()];
  for (const d of cands.values()) {
    if (!d.isEnabled?.({ projectDir, profile, options })) continue;
    activeProfiles.push(d);
    const th = d.resolveThresholds?.(options);
    thresholdsByProfile.set(d.id, isPlainObject(th) ? th : {});
  }
  const col = (k) => [
    ...new Set(
      activeProfiles.flatMap((p) => (Array.isArray(p[k]) ? p[k] : [])).filter((x) => typeof x === 'string' && x),
    ),
  ];
  const flat = (k, fn) => activeProfiles.flatMap((p) => (Array.isArray(p[k]) ? p[k] : []).filter(fn));
  return {
    activeProfiles,
    activeIds: activeProfiles.map((p) => p.id),
    enabled: activeProfiles.length > 0,
    ...Object.fromEntries(
      'snapDiffKeys deltaKeys loadedCountKeys runtimeMetricKeys guiSignalKeys uiTextKeys'
        .split(' ')
        .map((k) => [k, col(k)]),
    ),
    startEndPairs: flat('startEndPairs', (x) => Array.isArray(x) && x.length === 2),
    startSnapFields: flat(
      'startSnapFields',
      (x) => x && typeof x.parentKey === 'string' && typeof x.snapKey === 'string',
    ),
    thresholdsByProfile,
    resolveThresholds: (o = options) => Object.assign({}, ...activeProfiles.map((p) => p.resolveThresholds?.(o) || {})),
    resolveNodeMinBaseline(node) {
      let best = 0;
      for (const p of activeProfiles) {
        const th = thresholdsByProfile.get(p.id) || {};
        const v = p.resolveNodeMinBaseline
          ? p.resolveNodeMinBaseline(node, th)
          : fin(th.minItemsBaseline)
            ? th.minItemsBaseline
            : 0;
        if (num(v) && v > best) best = v;
      }
      return best;
    },
    auditViewportNode: (a) =>
      activeProfiles.forEach((p) => p.auditViewportNode?.({ ...a, thresholds: thresholdsByProfile.get(p.id) || {} })),
    scanVerifyScript: (a) => activeProfiles.forEach((p) => p.scanVerifyScript?.(a)),
  };
}
