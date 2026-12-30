import { existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  atomicWriteText,
  ensureDir,
  isPlainObject,
  normRelPosix,
  safeReadJson,
  scrubText,
  sha256Text,
} from './fs-safety.mjs';

const MAX_CARDS = 200;
const MAX_CHARS = 1100;
const NOISE_RE = /^(?:context\s+canceled|signal\s+killed|sigterm|sigint|aborted|canceled|cancelled|econnreset)$/i;
const pickSymptom = (r) => r?.symptom || r?.reason || r?.errorTail || r?.lastErrorTail || r?.error || r?.code || '';
const normPlat = (p) =>
  String(p || 'all')
    .trim()
    .toLowerCase() || 'all';
const cleanLine = (raw, n = 160) => {
  const s = scrubText(String(raw ?? ''))
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim();
  return !s ? '' : n > 0 && s.length > n ? `${s.slice(0, Math.max(1, n - 1)).trimEnd()}…` : s;
};
const normFiles = (files) => {
  const out = [];
  const seen = new Set();
  for (const f of Array.isArray(files) ? files : []) {
    const rel = normRelPosix(String(f || '').trim());
    if (!rel || rel === '.audit' || rel.startsWith('.audit/') || rel.startsWith('..') || seen.has(rel)) continue;
    seen.add(rel);
    if (out.push(rel) >= 6) break;
  }
  return out.sort();
};
const inferRule = (s, files) => {
  const hit = [
    [/(?:garbled|mojibake|ufffd|乱码|编码|gbk|utf-?8)/i, 'UTF-8零乱码'],
    [/(?:blank|black.?screen|white.?screen|degenerate|resolution_too_small|黑屏|白屏|纯色)/i, '前台渲染就绪再截屏'],
    [/(?:econnrefused|port|addrinuse|timeout|timedout|连接拒绝|超时)/i, '先探活端口'],
    [/(?:adb|no devices|device offline|android)/i, '确认adb在线'],
    [/(?:syntaxerror|referenceerror|typeerror|cannot find module|import|ts\d{4}|compile|cargo)/i, '先过语法/类型检查'],
    [/(?:skip|unit_test_cannot_fake|fake_green|telemetry_blind|precondition)/i, '禁跳过或单测替运行探针'],
  ].find(([re]) => re.test(String(s || '')));
  return `${hit ? hit[1] : '改前复核回归'}${files.length ? ` (${files.slice(0, 2).join(',')})` : ''}`;
};

export function extractAutoLessonFromRecovery({ platform = 'all', failureRecord = null, mutatedFiles = [] } = {}) {
  if (!isPlainObject(failureRecord)) return null;
  const symptom = cleanLine(pickSymptom(failureRecord), 140);
  if (!symptom) return null;
  const normP = normPlat(platform || failureRecord.platform);
  const rootFiles = normFiles(mutatedFiles?.length ? mutatedFiles : failureRecord.rootFiles);
  const hint = cleanLine(failureRecord.cmdStr || failureRecord.command || failureRecord.cmdSample || '', 80);
  const full = hint && !symptom.includes(hint.slice(0, 24)) ? cleanLine(`${symptom} [${hint}]`, 160) : symptom;
  const skel = symptom
    .toLowerCase()
    .replace(/\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?z?\b/gi, '<ts>')
    .replace(/\b[0-9a-f]{12,64}\b/gi, '<hex>')
    .replace(/\b\d+\b/g, '<n>')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 120);
  const now = new Date().toISOString();
  return {
    schema: 2,
    id: `auto-${sha256Text(`${normP}|${skel}|${rootFiles.slice(0, 3).join(',')}`).slice(0, 12)}`,
    recordedAt: now,
    updatedAt: now,
    source: 'auto-recovery',
    platform: normP,
    symptom: full,
    rootFiles,
    avoidRule: cleanLine(failureRecord.avoidRule || '', 160) || inferRule(full, rootFiles),
    hitCount: 1,
  };
}

const jsonlPath = (ws) => join(resolve(ws), '.audit', 'lessons.jsonl');

function readCards(p) {
  if (!existsSync(p)) return [];
  try {
    const lst = lstatSync(p);
    if (lst.isSymbolicLink() || !lst.isFile()) return [];
    const out = [];
    for (const l of readFileSync(p, 'utf8').split(/\r?\n/)) {
      if (!l.trim()) continue;
      try {
        const j = JSON.parse(l);
        if (isPlainObject(j) && typeof j.id === 'string' && j.id) out.push(j);
      } catch {}
    }
    return out;
  } catch {
    return [];
  }
}

function upsertCard(ws, inc) {
  const fp = jsonlPath(ws);
  const existing = readCards(fp);
  const idx = existing.findIndex((c) => c.id === inc.id);
  const prev = idx >= 0 ? existing.splice(idx, 1)[0] : null;
  const now = new Date().toISOString();
  const card = {
    ...(prev || {}),
    schema: 2,
    id: inc.id,
    recordedAt: prev?.recordedAt || inc.recordedAt || now,
    updatedAt: inc.updatedAt || (prev ? now : inc.recordedAt || now),
    source: prev?.source || inc.source || 'auto-recovery',
    platform: prev?.platform || inc.platform || 'all',
    symptom: inc.symptom || prev?.symptom,
    rootFiles: normFiles([...(prev?.rootFiles || []), ...(inc.rootFiles || [])]),
    avoidRule: inc.avoidRule || prev?.avoidRule,
    hitCount: prev ? Number(prev.hitCount || 1) + 1 : Number(inc.hitCount || 1),
  };
  existing.push(card);
  ensureDir(join(fp, '..'));
  let ok = false;
  try {
    if (!existsSync(fp) || !lstatSync(fp).isSymbolicLink()) {
      const tr = existing.slice(-MAX_CARDS);
      atomicWriteText(fp, tr.map((c) => JSON.stringify(c)).join('\n') + (tr.length ? '\n' : ''));
      ok = true;
    }
  } catch {}
  return { ok, path: fp, card, deduplicated: Boolean(prev), totalCards: existing.length };
}

export function recordAutoLessonOnRecovery({
  workspaceDir,
  platform = 'all',
  failureRecord = null,
  mutatedFiles = [],
} = {}) {
  if (!workspaceDir) return { ok: false, reason: 'MISSING_WORKSPACE_DIR' };
  const root = resolve(workspaceDir);
  if (NOISE_RE.test(String(pickSymptom(failureRecord)).trim()))
    return { ok: false, reason: 'TRANSIENT_NOISE_FILTERED' };
  const clean = (Array.isArray(mutatedFiles) ? mutatedFiles : [])
    .map((f) =>
      String(f || '')
        .replace(/\\/g, '/')
        .replace(/^\.\//, '')
        .trim(),
    )
    .filter((f) => f && !/^(?:\.audit\/|node_modules\/|\.\.|[A-Za-z]:\/|\/)/.test(f));
  if (!clean.length) return { ok: false, reason: 'NO_BUSINESS_FILES_MUTATED' };
  let hasRepo = false;
  try {
    hasRepo = readdirSync(root).some((n) => n !== '.audit' && n !== '.agents' && n !== '.git');
  } catch {}
  const eff = hasRepo ? clean.filter((f) => existsSync(join(root, f))) : clean;
  if (!eff.length) return { ok: false, reason: 'NO_EXISTING_REPO_FILES' };
  const card = extractAutoLessonFromRecovery({ workspaceDir: root, platform, failureRecord, mutatedFiles: eff });
  return card ? upsertCard(root, card) : { ok: false, reason: 'EMPTY_FAILURE_RECORD' };
}

export function appendManualLessonCard(workspaceDir, c = {}) {
  if (!workspaceDir) return { ok: false, reason: 'MISSING_WORKSPACE_DIR' };
  const symptom = cleanLine(c.symptom || c.title || '', 160);
  const avoidRule = cleanLine(c.avoidRule || c.rootCause || c.fixHint || '', 180);
  if (!symptom && !avoidRule) return { ok: false, reason: 'EMPTY_LESSON_CARD' };
  const platform = normPlat(c.platform);
  const rootFiles = normFiles(c.rootFiles || (c.regressionTestRelPath ? [c.regressionTestRelPath] : []));
  const id =
    c.id ||
    (c.defectId ? `defect-${String(c.defectId).trim()}` : '') ||
    `manual-${sha256Text(`${platform}|${symptom}|${rootFiles.join(',')}`).slice(0, 12)}`;
  const now = new Date().toISOString();
  return upsertCard(workspaceDir, {
    schema: 2,
    id,
    recordedAt: c.recordedAt || now,
    updatedAt: now,
    source: String(c.source || 'backfill-lesson'),
    platform,
    symptom: symptom || avoidRule,
    rootFiles,
    avoidRule: avoidRule || inferRule(symptom, rootFiles),
    hitCount: Number.isFinite(c.hitCount) && c.hitCount > 0 ? c.hitCount : 1,
  });
}

export function readRecentLessons(workspaceDir, limit = 10) {
  if (!workspaceDir || !existsSync(workspaceDir))
    return { ok: true, lessons: [], items: [], totalCount: 0, autoCount: 0, legacyCount: 0 };
  const autoCards = readCards(jsonlPath(workspaceDir));
  const parsed = safeReadJson(join(resolve(workspaceDir), '.audit', 'lessons-regression-index.json'), null);
  const legacyCards = Array.isArray(parsed)
    ? parsed
        .filter((it) => isPlainObject(it) && it.active !== false)
        .map((it, i) => ({
          schema: 1,
          id: it.defectId ? `defect-${it.defectId}` : `legacy-${i + 1}`,
          recordedAt: it.recordedAt || '',
          updatedAt: it.recordedAt || '',
          source: 'legacy-regression-index',
          platform: normPlat(it.platform),
          symptom: cleanLine(it.symptom || '', 140),
          rootFiles: normFiles(it.regressionTestRelPath ? [it.regressionTestRelPath] : []),
          avoidRule: cleanLine(it.rootCause || '', 160),
          hitCount: 1,
        }))
    : [];
  const merged = [...new Map([...legacyCards, ...autoCards].map((c) => [c.id, c])).values()].sort(
    (a, b) =>
      (Date.parse(b.updatedAt || b.recordedAt || '') || 0) - (Date.parse(a.updatedAt || a.recordedAt || '') || 0) ||
      Number(b.hitCount || 1) - Number(a.hitCount || 1),
  );
  const sliced = merged.slice(0, Number.isFinite(limit) && limit > 0 ? Math.floor(limit) : 10);
  return {
    ok: true,
    lessons: sliced,
    items: sliced,
    totalCount: merged.length,
    autoCount: autoCards.length,
    legacyCount: legacyCards.length,
  };
}

export function formatLessonsForSessionStart(workspaceDir, maxCards = 10) {
  const { lessons, totalCount } = readRecentLessons(workspaceDir, maxCards);
  if (!lessons.length) return '';
  const header = `[历史避坑经验 ${totalCount} 条（展示最近 ${lessons.length} 条）]`;
  const lines = [header];
  let totalLen = header.length;
  for (let i = 0; i < lessons.length; i++) {
    const c = lessons[i];
    const plat = c.platform && c.platform !== 'all' ? `[${c.platform}]` : '';
    const rawRule = cleanLine(c.avoidRule || c.symptom || '', 95);
    const rule =
      plat && rawRule.toLowerCase().startsWith(plat.toLowerCase()) ? rawRule.slice(plat.length).trimStart() : rawRule;
    const line = `${i + 1}. ${plat}${rule}${c.rootFiles?.length ? ` (${c.rootFiles.slice(0, 2).join(',')})` : ''}${Number(c.hitCount || 1) > 1 ? ` x${c.hitCount}` : ''}`;
    if (totalLen + line.length + 1 > MAX_CHARS) {
      const rem = MAX_CHARS - totalLen - 4;
      if (rem > 20) lines.push(`${line.slice(0, rem)}…`);
      break;
    }
    lines.push(line);
    totalLen += line.length + 1;
  }
  return lines.join('\n').slice(0, MAX_CHARS);
}
