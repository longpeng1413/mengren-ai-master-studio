import { CHART_KLINE_PROFILE } from './chart-kline.mjs';

const PROFILE_REGISTRY = new Map([[CHART_KLINE_PROFILE.id, CHART_KLINE_PROFILE]]);

export const REGISTERED_PROFILES = Object.freeze({
  [CHART_KLINE_PROFILE.id]: CHART_KLINE_PROFILE,
});

export function registerProfile(profileDef) {
  if (!profileDef || typeof profileDef !== 'object' || typeof profileDef.id !== 'string' || !profileDef.id.trim()) {
    throw new Error('INVALID_PROFILE_DEFINITION');
  }
  const id = profileDef.id.trim().toLowerCase();
  PROFILE_REGISTRY.set(id, { ...profileDef, id });
  return PROFILE_REGISTRY.get(id);
}

export function unregisterProfile(id) {
  const key = String(id || '')
    .trim()
    .toLowerCase();
  return PROFILE_REGISTRY.delete(key);
}

export function getRegisteredProfiles() {
  return [...PROFILE_REGISTRY.values()];
}

function dedupeStrings(arrays) {
  const out = [];
  const seen = new Set();
  for (const arr of arrays) {
    if (!Array.isArray(arr)) continue;
    for (const item of arr) {
      if (typeof item === 'string' && item && !seen.has(item)) {
        seen.add(item);
        out.push(item);
      }
    }
  }
  return out;
}

export function resolveActiveProfiles(ctx = {}) {
  const projectDir = typeof ctx?.projectDir === 'string' ? ctx.projectDir : '';
  const profile = ctx?.profile ?? null;
  const options = ctx?.options && typeof ctx.options === 'object' ? ctx.options : {};
  const extra = Array.isArray(ctx?.extraProfiles) ? ctx.extraProfiles : [];

  const candidates = new Map();
  for (const [id, def] of PROFILE_REGISTRY.entries()) candidates.set(id, def);
  for (const def of extra) {
    if (def && typeof def === 'object' && typeof def.id === 'string' && def.id.trim()) {
      candidates.set(def.id.trim().toLowerCase(), def);
    }
  }

  const activeProfiles = [];
  const thresholdsByProfile = new Map();
  for (const def of candidates.values()) {
    const enabled =
      typeof def.isEnabled === 'function' ? Boolean(def.isEnabled({ projectDir, profile, options })) : false;
    if (!enabled) continue;
    activeProfiles.push(def);
    const th = typeof def.resolveThresholds === 'function' ? def.resolveThresholds(options) : {};
    thresholdsByProfile.set(def.id, th && typeof th === 'object' ? th : {});
  }

  const snapDiffKeys = dedupeStrings(activeProfiles.map((p) => p.snapDiffKeys));
  const deltaKeys = dedupeStrings(activeProfiles.map((p) => p.deltaKeys));
  const loadedCountKeys = dedupeStrings(activeProfiles.map((p) => p.loadedCountKeys));
  const runtimeMetricKeys = dedupeStrings(activeProfiles.map((p) => p.runtimeMetricKeys));
  const guiSignalKeys = dedupeStrings(activeProfiles.map((p) => p.guiSignalKeys));
  const uiTextKeys = dedupeStrings(activeProfiles.map((p) => p.uiTextKeys));
  const startEndPairs = [];
  const startSnapFields = [];
  for (const p of activeProfiles) {
    if (Array.isArray(p.startEndPairs)) {
      for (const pair of p.startEndPairs) {
        if (Array.isArray(pair) && pair.length === 2) startEndPairs.push(pair);
      }
    }
    if (Array.isArray(p.startSnapFields)) {
      for (const field of p.startSnapFields) {
        if (field && typeof field.parentKey === 'string' && typeof field.snapKey === 'string') {
          startSnapFields.push(field);
        }
      }
    }
  }

  return {
    activeProfiles,
    activeIds: activeProfiles.map((p) => p.id),
    enabled: activeProfiles.length > 0,
    snapDiffKeys,
    deltaKeys,
    loadedCountKeys,
    startEndPairs,
    startSnapFields,
    runtimeMetricKeys,
    guiSignalKeys,
    uiTextKeys,
    thresholdsByProfile,
    resolveThresholds(overrideOpts = options) {
      const merged = {};
      for (const p of activeProfiles) {
        if (typeof p.resolveThresholds === 'function') {
          Object.assign(merged, p.resolveThresholds(overrideOpts));
        }
      }
      return merged;
    },
    resolveNodeMinBaseline(node) {
      let best = 0;
      for (const p of activeProfiles) {
        const th = thresholdsByProfile.get(p.id) || {};
        const val =
          typeof p.resolveNodeMinBaseline === 'function'
            ? p.resolveNodeMinBaseline(node, th)
            : Number.isFinite(th.minItemsBaseline)
              ? th.minItemsBaseline
              : 0;
        if (typeof val === 'number' && Number.isFinite(val) && val > best) {
          best = val;
        }
      }
      return best;
    },
    auditViewportNode({ node, source, location, pushViolation }) {
      for (const p of activeProfiles) {
        if (typeof p.auditViewportNode !== 'function') continue;
        const thresholds = thresholdsByProfile.get(p.id) || {};
        p.auditViewportNode({ node, source, location, thresholds, pushViolation });
      }
    },
    scanVerifyScript({ codeNoStr, source, offsetToLineNumber, violations }) {
      for (const p of activeProfiles) {
        if (typeof p.scanVerifyScript !== 'function') continue;
        p.scanVerifyScript({ codeNoStr, source, offsetToLineNumber, violations });
      }
    },
  };
}
