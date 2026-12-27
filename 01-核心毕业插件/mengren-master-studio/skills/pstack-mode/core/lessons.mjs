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

const MAX_JSONL_CARDS = 200;
const MAX_SESSION_START_CHARS = 1100;

function cleanLine(raw, maxLen = 160) {
  const s = scrubText(String(raw ?? ''))
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim();
  if (!s) return '';
  return maxLen > 0 && s.length > maxLen ? `${s.slice(0, Math.max(1, maxLen - 1)).trimEnd()}…` : s;
}

function normalizeRootFiles(files) {
  const list = Array.isArray(files) ? files : [];
  const out = [];
  const seen = new Set();
  for (const f of list) {
    const rel = normRelPosix(String(f || '').trim());
    if (!rel || rel.startsWith('.audit/') || rel === '.audit' || rel.startsWith('..')) continue;
    if (!seen.has(rel)) {
      seen.add(rel);
      out.push(rel);
    }
    if (out.length >= 6) break;
  }
  out.sort();
  return out;
}

function normalizeSymptomSkeleton(symptom) {
  return String(symptom || '')
    .toLowerCase()
    .replace(/\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?z?\b/gi, '<ts>')
    .replace(/\b[0-9a-f]{12,64}\b/gi, '<hex>')
    .replace(/\b\d+\b/g, '<n>')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 120);
}

function inferAvoidRule(symptom, platform, rootFiles) {
  const s = String(symptom || '');
  const fileHint = rootFiles.length > 0 ? `（重点核对 ${rootFiles.slice(0, 2).join(', ')}）` : '';
  if (/(?:garbled|mojibake|ufffd|乱码|编码|gbk|utf-?8)/i.test(s)) {
    return `严禁绕过 UTF-8 编码声明，改动后必须抓拍真实 UI 文本核验零乱码${fileHint}`;
  }
  if (/(?:blank|black.?screen|white.?screen|degenerate|resolution_too_small|黑屏|白屏|纯色)/i.test(s)) {
    return `确保可见前台窗口渲染就绪后再截屏，避免隐藏窗或首帧未绘制导致黑/白屏${fileHint}`;
  }
  if (/(?:econnrefused|port|addrinuse|timeout|timedout|连接拒绝|超时)/i.test(s)) {
    return `执行前核实本地服务端口存活与就绪探测，超时失败必须先查进程与端口状态${fileHint}`;
  }
  if (/(?:adb|no devices|device offline|android)/i.test(s)) {
    return `Android 真机验收前先确认 adb 设备在线且报告写入真实 adbSerial${fileHint}`;
  }
  if (/(?:syntaxerror|referenceerror|typeerror|cannot find module|import|ts\d{4}|compile|cargo)/i.test(s)) {
    return `改动跨文件导出或类型签名后先跑静态语法/类型检查再触发端到端验证${fileHint}`;
  }
  if (/(?:skip|unit_test_cannot_fake|fake_green|telemetry_blind|precondition)/i.test(s)) {
    return `严禁在验收中跳过前置或用单测顶替运行态探针，须补齐真实端到端证据${fileHint}`;
  }
  return `修改相关逻辑前先复核历史失败场景并运行对应回归验证${fileHint}`;
}

const TRANSIENT_NOISE_SYMPTOM_RE =
  /^(?:context\s+canceled|signal\s+killed|sigterm|sigint|aborted|canceled|cancelled|econnreset)$/i;

export function extractAutoLessonFromRecovery({
  workspaceDir = '',
  platform = 'all',
  failureRecord = null,
  mutatedFiles = [],
} = {}) {
  if (!isPlainObject(failureRecord)) return null;
  const rawSymptom =
    failureRecord.symptom ||
    failureRecord.reason ||
    failureRecord.errorTail ||
    failureRecord.lastErrorTail ||
    failureRecord.error ||
    failureRecord.code ||
    '';
  const symptom = cleanLine(rawSymptom, 140);
  if (!symptom) return null;

  const normPlatform =
    String(platform || failureRecord.platform || 'all')
      .trim()
      .toLowerCase() || 'all';
  const rootFiles = normalizeRootFiles(mutatedFiles?.length ? mutatedFiles : failureRecord.rootFiles || []);
  const cmdHint = cleanLine(failureRecord.cmdStr || failureRecord.command || failureRecord.cmdSample || '', 80);
  const fullSymptom =
    cmdHint && !symptom.includes(cmdHint.slice(0, 24)) ? cleanLine(`${symptom} [${cmdHint}]`, 160) : symptom;
  const avoidRule =
    cleanLine(failureRecord.avoidRule || '', 160) || inferAvoidRule(fullSymptom, normPlatform, rootFiles);

  const skeleton = normalizeSymptomSkeleton(symptom);
  const idSeed = `${normPlatform}|${skeleton}|${rootFiles.slice(0, 3).join(',')}`;
  const id = `auto-${sha256Text(idSeed).slice(0, 12)}`;
  const nowIso = new Date().toISOString();

  return {
    schema: 2,
    id,
    recordedAt: nowIso,
    updatedAt: nowIso,
    source: 'auto-recovery',
    platform: normPlatform,
    symptom: fullSymptom,
    rootFiles,
    avoidRule,
    hitCount: 1,
  };
}

function getLessonsJsonlPath(workspaceDir) {
  return join(resolve(workspaceDir), '.audit', 'lessons.jsonl');
}

function readJsonlCardsRaw(filePath) {
  if (!existsSync(filePath)) return [];
  try {
    const lst = lstatSync(filePath);
    if (lst.isSymbolicLink() || !lst.isFile()) return [];
    const text = readFileSync(filePath, 'utf8');
    const cards = [];
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed);
        if (isPlainObject(parsed) && typeof parsed.id === 'string' && parsed.id) {
          cards.push(parsed);
        }
      } catch {}
    }
    return cards;
  } catch {
    return [];
  }
}

function writeJsonlCards(filePath, cards) {
  ensureDir(join(filePath, '..'));
  try {
    if (existsSync(filePath) && lstatSync(filePath).isSymbolicLink()) return false;
  } catch {
    return false;
  }
  const trimmed = cards.slice(-MAX_JSONL_CARDS);
  const content = trimmed.map((c) => JSON.stringify(c)).join('\n') + (trimmed.length > 0 ? '\n' : '');
  atomicWriteText(filePath, content);
  return true;
}

function upsertLessonCard(workspaceDir, incomingCard) {
  const filePath = getLessonsJsonlPath(workspaceDir);
  const existing = readJsonlCardsRaw(filePath);
  const idx = existing.findIndex((c) => c.id === incomingCard.id);
  let deduplicated = false;
  let savedCard;

  if (idx >= 0) {
    deduplicated = true;
    const prev = existing[idx];
    const mergedFiles = normalizeRootFiles([...(prev.rootFiles || []), ...(incomingCard.rootFiles || [])]);
    savedCard = {
      ...prev,
      schema: 2,
      updatedAt: incomingCard.updatedAt || new Date().toISOString(),
      symptom: incomingCard.symptom || prev.symptom,
      rootFiles: mergedFiles,
      avoidRule: incomingCard.avoidRule || prev.avoidRule,
      hitCount: Number(prev.hitCount || 1) + 1,
    };
    existing.splice(idx, 1);
    existing.push(savedCard);
  } else {
    savedCard = {
      schema: 2,
      id: incomingCard.id,
      recordedAt: incomingCard.recordedAt || new Date().toISOString(),
      updatedAt: incomingCard.updatedAt || incomingCard.recordedAt || new Date().toISOString(),
      source: incomingCard.source || 'auto-recovery',
      platform: incomingCard.platform || 'all',
      symptom: incomingCard.symptom,
      rootFiles: normalizeRootFiles(incomingCard.rootFiles || []),
      avoidRule: incomingCard.avoidRule,
      hitCount: Number(incomingCard.hitCount || 1),
    };
    existing.push(savedCard);
  }

  const ok = writeJsonlCards(filePath, existing);
  return { ok, path: filePath, card: savedCard, deduplicated, totalCards: existing.length };
}

export function recordAutoLessonOnRecovery({
  workspaceDir,
  platform = 'all',
  failureRecord = null,
  mutatedFiles = [],
} = {}) {
  if (!workspaceDir) return { ok: false, reason: 'MISSING_WORKSPACE_DIR' };
  const root = resolve(workspaceDir);
  const rawSym = String(
    failureRecord?.symptom ||
      failureRecord?.reason ||
      failureRecord?.errorTail ||
      failureRecord?.lastErrorTail ||
      failureRecord?.error ||
      failureRecord?.code ||
      '',
  ).trim();
  if (TRANSIENT_NOISE_SYMPTOM_RE.test(rawSym)) {
    return { ok: false, reason: 'TRANSIENT_NOISE_FILTERED' };
  }
  const cleanMutated = (Array.isArray(mutatedFiles) ? mutatedFiles : [])
    .map((f) =>
      String(f || '')
        .replace(/\\/g, '/')
        .replace(/^\.\//, '')
        .trim(),
    )
    .filter(
      (f) =>
        f &&
        !f.startsWith('.audit/') &&
        !f.startsWith('node_modules/') &&
        !f.startsWith('..') &&
        !/^[A-Za-z]:\//.test(f) &&
        !f.startsWith('/'),
    );
  if (cleanMutated.length === 0) return { ok: false, reason: 'NO_BUSINESS_FILES_MUTATED' };
  let hasRepoEntries = false;
  try {
    hasRepoEntries = readdirSync(root).some((n) => n !== '.audit' && n !== '.agents' && n !== '.git');
  } catch {}
  const effectiveFiles = hasRepoEntries
    ? cleanMutated.filter((f) => {
        try {
          return existsSync(join(root, f));
        } catch {
          return false;
        }
      })
    : cleanMutated;
  if (effectiveFiles.length === 0) return { ok: false, reason: 'NO_EXISTING_REPO_FILES' };
  const card = extractAutoLessonFromRecovery({
    workspaceDir: root,
    platform,
    failureRecord,
    mutatedFiles: effectiveFiles,
  });
  if (!card) return { ok: false, reason: 'EMPTY_FAILURE_RECORD' };
  return upsertLessonCard(root, card);
}

export function appendManualLessonCard(workspaceDir, cardInput = {}) {
  if (!workspaceDir) return { ok: false, reason: 'MISSING_WORKSPACE_DIR' };
  const symptom = cleanLine(cardInput.symptom || cardInput.title || '', 160);
  const avoidRule = cleanLine(cardInput.avoidRule || cardInput.rootCause || cardInput.fixHint || '', 180);
  if (!symptom && !avoidRule) return { ok: false, reason: 'EMPTY_LESSON_CARD' };
  const platform =
    String(cardInput.platform || 'all')
      .trim()
      .toLowerCase() || 'all';
  const rootFiles = normalizeRootFiles(
    cardInput.rootFiles || (cardInput.regressionTestRelPath ? [cardInput.regressionTestRelPath] : []),
  );
  const rawId = cardInput.id || (cardInput.defectId ? `defect-${String(cardInput.defectId).trim()}` : '');
  const id = rawId || `manual-${sha256Text(`${platform}|${symptom}|${rootFiles.join(',')}`).slice(0, 12)}`;
  const nowIso = new Date().toISOString();

  return upsertLessonCard(workspaceDir, {
    schema: 2,
    id,
    recordedAt: cardInput.recordedAt || nowIso,
    updatedAt: nowIso,
    source: String(cardInput.source || 'backfill-lesson'),
    platform,
    symptom: symptom || avoidRule,
    rootFiles,
    avoidRule: avoidRule || inferAvoidRule(symptom, platform, rootFiles),
    hitCount: Number.isFinite(cardInput.hitCount) && cardInput.hitCount > 0 ? cardInput.hitCount : 1,
  });
}

function readLegacyLessons(workspaceDir) {
  const legacyPath = join(resolve(workspaceDir), '.audit', 'lessons-regression-index.json');
  if (!existsSync(legacyPath)) return [];
  const parsed = safeReadJson(legacyPath, null);
  if (!Array.isArray(parsed)) return [];
  return parsed
    .filter((item) => isPlainObject(item) && item.active !== false)
    .map((item, idx) => ({
      schema: 1,
      id: item.defectId ? `defect-${item.defectId}` : `legacy-${idx + 1}`,
      recordedAt: item.recordedAt || '',
      updatedAt: item.recordedAt || '',
      source: 'legacy-regression-index',
      platform: String(item.platform || 'all').toLowerCase(),
      symptom: cleanLine(item.symptom || '', 140),
      rootFiles: normalizeRootFiles(item.regressionTestRelPath ? [item.regressionTestRelPath] : []),
      avoidRule: cleanLine(item.rootCause || '', 160),
      hitCount: 1,
    }));
}

export function readRecentLessons(workspaceDir, limit = 10) {
  if (!workspaceDir || !existsSync(workspaceDir)) {
    return { ok: true, lessons: [], items: [], totalCount: 0, autoCount: 0, legacyCount: 0 };
  }
  const autoCards = readJsonlCardsRaw(getLessonsJsonlPath(workspaceDir));
  const legacyCards = readLegacyLessons(workspaceDir);

  const byId = new Map();
  for (const lc of legacyCards) byId.set(lc.id, lc);
  for (const ac of autoCards) byId.set(ac.id, ac);

  const merged = [...byId.values()].sort((a, b) => {
    const ta = Date.parse(a.updatedAt || a.recordedAt || '') || 0;
    const tb = Date.parse(b.updatedAt || b.recordedAt || '') || 0;
    if (tb !== ta) return tb - ta;
    return Number(b.hitCount || 1) - Number(a.hitCount || 1);
  });

  const max = Number.isFinite(limit) && limit > 0 ? Math.floor(limit) : 10;
  const sliced = merged.slice(0, max);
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
  if (lessons.length === 0) return '';

  const header = `[历史避坑经验 ${totalCount} 条（展示最近 ${lessons.length} 条）]`;
  const lines = [header];
  let totalLen = header.length;

  for (let i = 0; i < lessons.length; i++) {
    const c = lessons[i];
    const hits = Number(c.hitCount || 1) > 1 ? ` x${c.hitCount}` : '';
    const plat = c.platform && c.platform !== 'all' ? `[${c.platform}]` : '';
    const files = Array.isArray(c.rootFiles) && c.rootFiles.length > 0 ? ` (${c.rootFiles.slice(0, 2).join(',')})` : '';
    const rawRule = cleanLine(c.avoidRule || c.symptom || '', 95);
    const rule =
      plat && rawRule.toLowerCase().startsWith(plat.toLowerCase()) ? rawRule.slice(plat.length).trimStart() : rawRule;
    const line = `${i + 1}. ${plat}${rule}${files}${hits}`;
    if (totalLen + line.length + 1 > MAX_SESSION_START_CHARS) {
      const remaining = MAX_SESSION_START_CHARS - totalLen - 4;
      if (remaining > 20) lines.push(`${line.slice(0, remaining)}…`);
      break;
    }
    lines.push(line);
    totalLen += line.length + 1;
  }

  return lines.join('\n').slice(0, MAX_SESSION_START_CHARS);
}
