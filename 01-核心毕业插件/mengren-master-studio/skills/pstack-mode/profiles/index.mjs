import { isPlainObject } from '../core/fs-safety.mjs';
import { CHART_KLINE_PROFILE, CHART_PROFILE_ID } from './chart-kline.mjs';

const fr = Object.freeze;
const fin = Number.isFinite;
const num = (v) => typeof v === 'number' && fin(v);
const normId = (v) =>
  String(v || '')
    .trim()
    .toLowerCase();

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

export * from './chart-kline.mjs';
