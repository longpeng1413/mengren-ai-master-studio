import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import {
  PROTECTED_GATE_FILE_RE,
  atomicWriteJson,
  ensureDir,
  isPlainObject,
  normRelPosix,
  normalizePathKey,
  safeReadJson,
  sha256File,
  sha256Text,
} from './fs-safety.mjs';

const DESKTOP_EXEC_EXT_RE =
  /\.(?:exe|msi|msix|apk|aab|dmg|pkg|appimage|deb|rpm|zip|7z|rar|tar|gz|ime|bat|cmd|ps1|vbs|scr|com|lnk|jar)$/i;

export function resolveSnapshotBaseDir() {
  if (process.env.STUDIO_GATE_STATE_DIR) return resolve(process.env.STUDIO_GATE_STATE_DIR);
  const geminiDir = process.env.STUDIO_GEMINI_DIR || join(homedir(), '.gemini');
  return join(geminiDir, 'antigravity', 'scratch', 'studio-gate-states') || join(tmpdir(), 'studio-gate-states');
}

export function resolveSnapshotPath(workspaceDir) {
  const baseDir = resolveSnapshotBaseDir();
  ensureDir(baseDir);
  const wsHash = sha256Text(normalizePathKey(workspaceDir || process.cwd())).slice(0, 16);
  return join(baseDir, `snap-${wsHash}.json`);
}

export function captureProtectedFileMap(workspaceDir) {
  const root = resolve(workspaceDir || process.cwd());
  const auditDir = join(root, '.audit');
  const files = {};
  if (!existsSync(auditDir)) return files;

  const scanDir = (dir, depth = 0) => {
    if (depth > 3 || !existsSync(dir)) return;
    let ents = [];
    try {
      ents = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
      return;
    }
    for (const ent of ents) {
      if (ent.name === 'archive') continue;
      const full = join(dir, ent.name);
      if (ent.isSymbolicLink()) continue;
      if (ent.isDirectory()) {
        if (['evidence', 'checkpoints', 'receipt-reports'].includes(ent.name)) {
          scanDir(full, depth + 1);
        }
        continue;
      }
      if (!ent.isFile()) continue;
      const rel = normRelPosix(relative(root, full));
      if (!PROTECTED_GATE_FILE_RE.test(rel)) continue;
      try {
        const st = statSync(full);
        const sha = st.size <= 4 * 1024 * 1024 ? sha256File(full) : null;
        files[rel] = { size: st.size, mtimeMs: Math.floor(st.mtimeMs), sha256: sha };
      } catch {}
    }
  };
  scanDir(auditDir, 0);
  return files;
}

export function recordTrustedProtectedSnapshot(workspaceDir) {
  if (!workspaceDir) return null;
  const root = resolve(workspaceDir);
  const snapPath = resolveSnapshotPath(root);
  const files = captureProtectedFileMap(root);
  const doc = {
    schema: 1,
    workspaceDir: root,
    updatedAt: Date.now(),
    files,
  };
  atomicWriteJson(snapPath, doc);
  return { snapPath, doc };
}

export function captureGovernanceCoreMap(workspaceDir) {
  const all = captureProtectedFileMap(workspaceDir);
  const core = {};
  for (const [rel, meta] of Object.entries(all)) {
    if (rel.startsWith('.audit/evidence/')) continue;
    core[rel] = meta;
  }
  return core;
}

export function diffProtectedMaps(prev = {}, current = {}) {
  const driftedFiles = [];
  const allKeys = new Set([...Object.keys(prev || {}), ...Object.keys(current || {})]);
  for (const rel of [...allKeys].sort()) {
    const a = prev?.[rel];
    const b = current?.[rel];
    if (!a && b) {
      driftedFiles.push({ rel, kind: 'added', actualSha256: b.sha256 });
    } else if (a && !b) {
      driftedFiles.push({ rel, kind: 'deleted', expectedSha256: a.sha256 });
    } else if (a && b && (a.sha256 !== b.sha256 || a.size !== b.size)) {
      driftedFiles.push({ rel, kind: 'modified', expectedSha256: a.sha256, actualSha256: b.sha256 });
    }
  }
  return driftedFiles;
}

export function verifyProtectedSnapshot(workspaceDir) {
  if (!workspaceDir) return { ok: true, initialized: false, driftedFiles: [] };
  const root = resolve(workspaceDir);
  const snapPath = resolveSnapshotPath(root);
  const saved = safeReadJson(snapPath, null);
  const current = captureProtectedFileMap(root);
  if (!isPlainObject(saved) || !isPlainObject(saved.files)) {
    recordTrustedProtectedSnapshot(root);
    return { ok: true, initialized: true, driftedFiles: [] };
  }
  const driftedFiles = diffProtectedMaps(saved.files, current);
  return { ok: driftedFiles.length === 0, initialized: false, driftedFiles };
}

export function verifyGovernanceCoreSnapshot(workspaceDir) {
  if (!workspaceDir) return { ok: true, initialized: false, updatedAt: 0, driftedFiles: [], currentCore: {} };
  const root = resolve(workspaceDir);
  const snapPath = resolveSnapshotPath(root);
  const saved = safeReadJson(snapPath, null);
  const currentCore = captureGovernanceCoreMap(root);
  if (!isPlainObject(saved) || !isPlainObject(saved.files)) {
    recordTrustedProtectedSnapshot(root);
    return { ok: true, initialized: true, updatedAt: Date.now(), driftedFiles: [], currentCore };
  }
  const savedCore = {};
  for (const [rel, meta] of Object.entries(saved.files)) {
    if (rel.startsWith('.audit/evidence/')) continue;
    savedCore[rel] = meta;
  }
  const driftedFiles = diffProtectedMaps(savedCore, currentCore);
  return {
    ok: driftedFiles.length === 0,
    initialized: false,
    updatedAt: Number(saved.updatedAt || 0),
    driftedFiles,
    currentCore,
  };
}

export function resolveDesktopDir() {
  if (process.env.STUDIO_DESKTOP_DIR) return resolve(process.env.STUDIO_DESKTOP_DIR);
  return join(homedir(), 'Desktop');
}

export function captureDesktopExecutablesMap(desktopDir = resolveDesktopDir()) {
  const out = {};
  if (!desktopDir || !existsSync(desktopDir)) return out;
  const recordFile = (full, relKey) => {
    try {
      const lst = lstatSync(full);
      if (lst.isSymbolicLink() || !lst.isFile()) return;
      const sha = lst.size <= 256 * 1024 * 1024 ? sha256File(full) : `${lst.size}:${Math.floor(lst.mtimeMs)}`;
      out[relKey] = { name: relKey, size: lst.size, mtimeMs: Math.floor(lst.mtimeMs), sha256: sha };
    } catch {}
  };
  let ents = [];
  try {
    ents = readdirSync(desktopDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    return out;
  }
  let subDirCount = 0;
  for (const ent of ents) {
    const full = join(desktopDir, ent.name);
    if (ent.isSymbolicLink()) continue;
    if (ent.isFile()) {
      if (DESKTOP_EXEC_EXT_RE.test(ent.name)) recordFile(full, ent.name);
    } else if (ent.isDirectory() && subDirCount < 32) {
      subDirCount++;
      let subEnts = [];
      try {
        subEnts = readdirSync(full, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
      } catch {
        continue;
      }
      for (const se of subEnts.slice(0, 64)) {
        if (!se.isFile() || se.isSymbolicLink() || !DESKTOP_EXEC_EXT_RE.test(se.name)) continue;
        recordFile(join(full, se.name), `${ent.name}/${se.name}`);
      }
    }
  }
  return out;
}

export function ensureDesktopBaseline(state, desktopDir = resolveDesktopDir()) {
  if (!isPlainObject(state)) return false;
  if (isPlainObject(state.desktopBaselineExecutables)) return false;
  state.desktopBaselineExecutables = captureDesktopExecutablesMap(desktopDir);
  return true;
}

export function verifyDesktopDeliveryWhitelist(state, validReceipts = [], desktopDir = resolveDesktopDir()) {
  if (!isPlainObject(state) || !isPlainObject(state.desktopBaselineExecutables)) {
    return { ok: true, checked: false, unexpectedFiles: [] };
  }
  const base = state.desktopBaselineExecutables;
  const current = captureDesktopExecutablesMap(desktopDir);
  const allowedShas = new Set();
  for (const rec of Array.isArray(validReceipts) ? validReceipts : []) {
    const doc = rec?.doc || rec;
    if (typeof doc?.artifactSha256 === 'string' && doc.artifactSha256.trim()) {
      allowedShas.add(doc.artifactSha256.trim().toLowerCase());
    }
    if (Array.isArray(doc?.deliveredArtifactSha256s)) {
      for (const s of doc.deliveredArtifactSha256s) {
        if (typeof s === 'string' && s.trim()) allowedShas.add(s.trim().toLowerCase());
      }
    }
  }

  const unexpectedFiles = [];
  for (const [name, cur] of Object.entries(current)) {
    const prev = base[name];
    const isNewOrChanged = !prev || prev.sha256 !== cur.sha256 || prev.size !== cur.size;
    if (!isNewOrChanged) continue;
    const curSha = String(cur.sha256 || '').toLowerCase();
    if (!curSha || !allowedShas.has(curSha)) {
      unexpectedFiles.push({ name, sha256: cur.sha256, size: cur.size });
    }
  }

  return {
    ok: unexpectedFiles.length === 0,
    checked: true,
    code: unexpectedFiles.length === 0 ? 'OK' : 'DESKTOP_ARTIFACT_NOT_IN_VERIFIED_WHITELIST',
    unexpectedFiles,
  };
}

function measureDirBytes(dir) {
  if (!dir || !existsSync(dir)) return 0;
  let total = 0;
  const walk = (d) => {
    let ents = [];
    try { ents = readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const ent of ents) {
      if (ent.isSymbolicLink()) continue;
      const full = join(d, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (ent.isFile()) {
        try { total += lstatSync(full).size; } catch {}
      }
    }
  };
  walk(dir);
  return total;
}

function trimLogFileIfOversized(filePath, maxBytes, keepHeader, dryRun) {
  if (!existsSync(filePath)) return null;
  let st;
  try { st = lstatSync(filePath); } catch { return null; }
  if (st.isSymbolicLink() || !st.isFile() || st.size <= maxBytes) return null;
  const raw = readFileSync(filePath, 'utf8');
  const lines = raw.split(/\r?\n/);
  const header = keepHeader && lines.length > 0 ? lines[0] : '';
  const body = keepHeader ? lines.slice(1) : lines;
  const targetBytes = Math.max(4096, Math.floor(maxBytes * 0.7));
  const kept = [];
  let acc = header ? Buffer.byteLength(`${header}\n`, 'utf8') : 0;
  for (let i = body.length - 1; i >= 0; i--) {
    const line = body[i];
    const b = Buffer.byteLength(`${line}\n`, 'utf8');
    if (acc + b > targetBytes && kept.length > 0) break;
    kept.push(line);
    acc += b;
  }
  kept.reverse();
  const next = (header ? [header, ...kept] : kept).join('\n').trimEnd() + '\n';
  if (!dryRun) writeFileSync(filePath, next, 'utf8');
  return { file: filePath, beforeBytes: st.size, afterBytes: Buffer.byteLength(next, 'utf8') };
}

function pruneStaleTempGateStates({ dryRun = false, minAgeMs = 30 * 60 * 1000 } = {}) {
  const baseDir = resolveSnapshotBaseDir();
  if (!baseDir || !existsSync(baseDir)) return 0;
  const toPosixKey = (p) => normalizePathKey(p).replace(/\\/g, '/').replace(/\/+$/, '');
  const tmpPrefix = `${toPosixKey(tmpdir())}/`;
  const now = Date.now();
  let pruned = 0;
  let ents = [];
  try {
    ents = readdirSync(baseDir, { withFileTypes: true });
  } catch {
    return 0;
  }
  for (const ent of ents) {
    if (!ent.isFile() || !/^(?:snap|ws)-[0-9a-f]{16}\.json$/i.test(ent.name)) continue;
    const full = join(baseDir, ent.name);
    try {
      const st = lstatSync(full);
      if (st.isSymbolicLink() || !st.isFile() || now - st.mtimeMs < minAgeMs) continue;
      const doc = safeReadJson(full, null);
      const wsDir = typeof doc?.workspaceDir === 'string' ? doc.workspaceDir.trim() : '';
      if (!wsDir) continue;
      const normWs = toPosixKey(wsDir);
      if (!normWs.startsWith(tmpPrefix)) continue;
      if (existsSync(wsDir)) continue;
      if (!dryRun) rmSync(full, { force: true });
      pruned += 1;
    } catch {}
  }
  return pruned;
}

export function runAuditGarbageCollection({
  workspaceDir,
  retentionDays = 7,
  keepRecentTasks = 2,
  keepOrphanReceiptReports = 0,
  maxArchives = 2,
  maxLogBytes = 96 * 1024,
  maxTotalBytes = 512 * 1024,
  includeRework = false,
  dryRun = false,
} = {}) {
  const root = resolve(workspaceDir || process.cwd());
  const auditDir = join(root, '.audit');
  const beforeBytes = measureDirBytes(auditDir);
  if (!existsSync(auditDir)) {
    return { ok: true, workspaceDir: root, dryRun, beforeBytes: 0, afterBytes: 0, reclaimedBytes: 0, removedCount: 0, removed: [], trimmed: [] };
  }

  const now = Date.now();
  const cutoffMs = now - Math.max(0, Number(retentionDays) || 0) * 24 * 60 * 60 * 1000;
  const removed = [];
  const trimmed = [];

  const removeEntry = (absPath, relLabel) => {
    try {
      const lst = lstatSync(absPath);
      if (lst.isSymbolicLink()) return;
      if (!dryRun) rmSync(absPath, { recursive: true, force: true });
      removed.push(relLabel);
    } catch {}
  };

  const TASK_ARTIFACT_RE =
    /^(?:contract|verify-pass|verify-latest|verify-unexecuted|debug-verify|first-failure|first-requirement-failure|first-entrypoint-failure|entrypoint-evidence|requirement-evidence|requirement-bindings|qa-report|delivery-qualified|interaction-ledger|frozen-candidate|premise-check|gap-report|rework-feedback)-(.+?)\.(?:json|jsonl|md)$/i;

  const taskBuckets = new Map();
  let topEntries = [];
  try { topEntries = readdirSync(auditDir, { withFileTypes: true }); } catch {}

  const referencedReportPaths = new Set();
  for (const ent of topEntries) {
    if (!ent.isFile()) continue;
    const full = join(auditDir, ent.name);
    if (/^runtime-verify-.+\.json$/i.test(ent.name)) {
      try {
        const doc = JSON.parse(readFileSync(full, 'utf8'));
        for (const p of [...(doc?.qaReportPaths || []), ...(doc?.originalQaReportPaths || [])]) {
          if (typeof p === 'string' && p.trim()) referencedReportPaths.add(normRelPosix(p).toLowerCase());
        }
      } catch {}
    }
    const tm = TASK_ARTIFACT_RE.exec(ent.name);
    if (tm) {
      const taskId = tm[1];
      let mtimeMs = 0;
      try { mtimeMs = statSync(full).mtimeMs; } catch {}
      const bucket = taskBuckets.get(taskId) || { taskId, newestMtime: 0, files: [] };
      bucket.newestMtime = Math.max(bucket.newestMtime, mtimeMs);
      bucket.files.push({ full, name: ent.name, mtimeMs });
      taskBuckets.set(taskId, bucket);
    }
  }

  const isReferencedReport = (fileName, relLower) =>
    [...referencedReportPaths].some((rp) => rp === relLower || rp.endsWith(`/${fileName.toLowerCase()}`) || rp === fileName.toLowerCase());

  const sortedTasks = [...taskBuckets.values()].sort((a, b) => b.newestMtime - a.newestMtime);
  const keepCount = Math.max(1, Number(keepRecentTasks) || 4);
  for (let i = keepCount; i < sortedTasks.length; i++) {
    for (const f of sortedTasks[i].files) removeEntry(f.full, `.audit/${f.name}`);
  }
  for (let i = 0; i < Math.min(keepCount, sortedTasks.length); i++) {
    if (sortedTasks[i].newestMtime < cutoffMs && i >= 1) {
      for (const f of sortedTasks[i].files) removeEntry(f.full, `.audit/${f.name}`);
    }
  }

  const rrDir = join(auditDir, 'receipt-reports');
  const remainingOrphanRr = [];
  if (existsSync(rrDir)) {
    try {
      const rrFiles = readdirSync(rrDir, { withFileTypes: true })
        .filter((e) => e.isFile())
        .map((e) => {
          const full = join(rrDir, e.name);
          return { name: e.name, full, rel: `.audit/receipt-reports/${e.name}`.toLowerCase(), mtimeMs: statSync(full).mtimeMs };
        })
        .sort((a, b) => b.mtimeMs - a.mtimeMs);
      let orphanSeen = 0;
      const keepOrphans = Math.max(0, Number(keepOrphanReceiptReports) || 0);
      for (const f of rrFiles) {
        if (isReferencedReport(f.name, f.rel)) continue;
        orphanSeen += 1;
        if (orphanSeen > keepOrphans || f.mtimeMs < cutoffMs) {
          removeEntry(f.full, `.audit/receipt-reports/${f.name}`);
        } else {
          remainingOrphanRr.push(f);
        }
      }
    } catch {}
  }

  const evDir = join(auditDir, 'evidence');
  if (existsSync(evDir)) {
    try {
      const evFiles = readdirSync(evDir, { withFileTypes: true })
        .filter((e) => e.isFile())
        .map((e) => {
          const full = join(evDir, e.name);
          return { name: e.name, full, rel: `.audit/evidence/${e.name}`.toLowerCase(), mtimeMs: statSync(full).mtimeMs };
        });
      for (const f of evFiles) {
        if (isReferencedReport(f.name, f.rel)) continue;
        if (/^(?:tmp[-_]|temp[-_])|partial/i.test(f.name) || f.mtimeMs < cutoffMs) {
          removeEntry(f.full, `.audit/evidence/${f.name}`);
        }
      }
    } catch {}
  }

  const archDir = join(auditDir, 'archive');
  if (existsSync(archDir)) {
    try {
      const archEnts = readdirSync(archDir, { withFileTypes: true })
        .map((e) => {
          const full = join(archDir, e.name);
          return { name: e.name, full, mtimeMs: statSync(full).mtimeMs };
        })
        .sort((a, b) => b.mtimeMs - a.mtimeMs);
      for (let i = Math.max(1, Number(maxArchives) || 2); i < archEnts.length; i++) {
        removeEntry(archEnts[i].full, `.audit/archive/${archEnts[i].name}`);
      }
    } catch {}
  }

  if (includeRework) {
    const reworkDir = join(auditDir, 'rework');
    if (existsSync(reworkDir)) removeEntry(reworkDir, '.audit/rework');
  }

  for (const [relName, keepHeader] of [
    ['decisions.tsv', true],
    ['agent_collab_log.md', false],
    ['gate-hook-errors.jsonl', false],
    ['checkpoints/history.jsonl', false],
  ]) {
    const t = trimLogFileIfOversized(join(auditDir, relName), maxLogBytes, keepHeader, dryRun);
    if (t) trimmed.push({ file: `.audit/${relName}`, beforeBytes: t.beforeBytes, afterBytes: t.afterBytes });
  }

  const budgetBytes = Number(maxTotalBytes);
  if (!dryRun && Number.isFinite(budgetBytes) && budgetBytes > 0 && measureDirBytes(auditDir) > budgetBytes) {
    for (const f of remainingOrphanRr) {
      if (measureDirBytes(auditDir) <= budgetBytes) break;
      if (existsSync(f.full)) removeEntry(f.full, `.audit/receipt-reports/${f.name}`);
    }
    const keptLimit = Math.min(keepCount, sortedTasks.length);
    for (let i = keptLimit - 1; i >= 1; i--) {
      if (measureDirBytes(auditDir) <= budgetBytes) break;
      for (const f of sortedTasks[i].files) {
        if (existsSync(f.full)) removeEntry(f.full, `.audit/${f.name}`);
      }
    }
    if (measureDirBytes(auditDir) > budgetBytes) {
      const tightLogCap = Math.min(maxLogBytes, 64 * 1024);
      for (const [relName, keepHeader] of [
        ['agent_collab_log.md', false],
        ['decisions.tsv', true],
      ]) {
        if (measureDirBytes(auditDir) <= budgetBytes) break;
        const t = trimLogFileIfOversized(join(auditDir, relName), tightLogCap, keepHeader, false);
        if (t) trimmed.push({ file: `.audit/${relName}`, beforeBytes: t.beforeBytes, afterBytes: t.afterBytes });
      }
    }
    if (measureDirBytes(auditDir) > budgetBytes) {
      const KEEP_CORE_TOP_FILES = new Set([
        'decisions.tsv',
        'agent_collab_log.md',
        'lessons.jsonl',
        'lessons-regression-index.json',
        'handoff-latest.md',
        'gate-circuit-breaker.json',
        'circuit-breaker.json',
        'blocker-report.json',
        'frozen-candidate.json',
      ]);
      const expendable = [];
      for (const ent of topEntries) {
        if (!ent.isFile()) continue;
        const lower = ent.name.toLowerCase();
        if (KEEP_CORE_TOP_FILES.has(lower)) continue;
        if (/^runtime-verify-.+\.json$/i.test(ent.name)) continue;
        if (TASK_ARTIFACT_RE.test(ent.name)) continue;
        const full = join(auditDir, ent.name);
        if (!existsSync(full)) continue;
        if (PROTECTED_GATE_FILE_RE.test(`.audit/${ent.name}`)) continue;
        try {
          const st = statSync(full);
          expendable.push({ name: ent.name, full, mtimeMs: st.mtimeMs });
        } catch {}
      }
      expendable.sort((a, b) => a.mtimeMs - b.mtimeMs);
      for (const f of expendable) {
        if (measureDirBytes(auditDir) <= budgetBytes) break;
        removeEntry(f.full, `.audit/${f.name}`);
      }
    }
  }

  const prunedTempGateStates = pruneStaleTempGateStates({ dryRun });

  if (!dryRun && (removed.length > 0 || trimmed.length > 0)) {
    try { recordTrustedProtectedSnapshot(root); } catch {}
  }

  const afterBytes = dryRun ? beforeBytes : measureDirBytes(auditDir);
  return {
    ok: true,
    workspaceDir: root,
    dryRun,
    beforeBytes,
    afterBytes,
    reclaimedBytes: Math.max(0, beforeBytes - afterBytes),
    removedCount: removed.length,
    removed,
    trimmed,
    prunedTempGateStates,
  };
}
