import {
  CHART_DELTA_KEYS,
  CHART_LOADED_COUNT_KEYS,
  CHART_PROFILE_ID,
  CHART_RUNTIME_METRIC_KEYS,
  CHART_SNAP_DIFF_KEYS,
  auditChartViewportNode,
  isChartProfileEnabled,
  resolveChartThresholds,
  scanChartVerifyScript,
} from './chart-kline.mjs';

export const REGISTERED_PROFILES = Object.freeze({
  [CHART_PROFILE_ID]: Object.freeze({
    id: CHART_PROFILE_ID,
    isEnabled: isChartProfileEnabled,
    resolveThresholds: resolveChartThresholds,
    snapDiffKeys: CHART_SNAP_DIFF_KEYS,
    deltaKeys: CHART_DELTA_KEYS,
    loadedCountKeys: CHART_LOADED_COUNT_KEYS,
    runtimeMetricKeys: CHART_RUNTIME_METRIC_KEYS,
    auditViewportNode: auditChartViewportNode,
    scanVerifyScript: scanChartVerifyScript,
  }),
});

export const PROFILE_DELTA_KEYS = CHART_DELTA_KEYS;
export const PROFILE_LOADED_COUNT_KEYS = CHART_LOADED_COUNT_KEYS;
export const PROFILE_RUNTIME_METRIC_KEYS = CHART_RUNTIME_METRIC_KEYS;
export const PROFILE_SNAP_DIFF_KEYS = CHART_SNAP_DIFF_KEYS;

export function isViewportProfileEnabled(ctx = {}) {
  return isChartProfileEnabled(ctx);
}

export function resolveViewportProfileThresholds(options = {}) {
  return resolveChartThresholds(options);
}

export function auditProfileViewportNode(params) {
  return auditChartViewportNode(params);
}

export function scanProfileVerifyScript(params) {
  return scanChartVerifyScript(params);
}
