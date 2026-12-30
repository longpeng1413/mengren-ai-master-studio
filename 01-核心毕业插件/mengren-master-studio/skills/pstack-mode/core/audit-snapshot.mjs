import { existsSync, lstatSync, readdirSync, readFileSync, renameSync, rmSync, statSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import {
  PROTECTED_GATE_FILE_RE,
  atomicWriteJson,
  atomicWriteText,
  computeSealKeyGuardDigest,
  ensureDir,
  isCpDone,
  isPlainObject,
  normRelPosix,
  normalizePathKey,
  resolveGeminiPaths,
  safeReadJson,
  sha256File,
  sha256Text,
  signAndWriteJson,
  verifyReceiptSignature,
} from './fs-safety.mjs';
import { MODE_ROOT_DIR } from './robot-registry.mjs';

export function writeSignedSnapshotFile(snapPath, snapDoc, rootDir = '') {
  if (!/^snap-[0-9a-f]{16}\.json$/i.test(basename(String(snapPath || '')))) throw new Error('INVALID_SNAPSHOT_PATH');
  return signAndWriteJson(snapPath, snapDoc, rootDir);
}

export const DESKTOP_SCANNER_VERSION = 3;

export const DESKTOP_EXEC_EXT_RE =
  /\.(?:exe|msi|msix|apk|aab|dmg|pkg|appimage|deb|rpm|zip|7z|rar|tar|gz|ime|bat|cmd|ps1|vbs|scr|com|jar)$/i;

const CORE_GUARD_RELS = [
  'hooks/pre-tool.mjs',
  'hooks/post-tool.mjs',
  'hooks/stop.mjs',
  'hooks/run-verified.mjs',
  'core/fs-safety.mjs',
  'core/shell-parse.mjs',
  'core/surface.mjs',
  'core/receipt.mjs',
  'core/danger-guard.mjs',
  'core/robot-registry.mjs',
  'core/blocker-circuit.mjs',
  'core/audit-snapshot.mjs',
  'core/qa-auditor.mjs',
  'core/delivery.mjs',
  'core/remote-trust.mjs',
];

const pickObj = (o, keys) => (isPlainObject(o) ? Object.fromEntries(keys.map((k) => [k, o[k] ?? null])) : null);

export function computeStudioProjectGuardShaFromDoc(d) {
  if (!isPlainObject(d)) return 'INVALID_JSON';
  return sha256Text(
    JSON.stringify({
      ...pickObj(d, [
        'verifySkill',
        'trustModel',
        'visualInspectionPolicy',
        'profiles',
        'defaultTrack',
        'androidTestPackageWhitelist',
      ]),
      android: pickObj(d.android, [
        'testPackageWhitelist',
        'isolatedTestPackages',
        'releasePackageNames',
        'productionPackageNames',
      ]),
      commands: pickObj(d.commands, [
        'robot',
        'fullAccept',
        'accept',
        'fullAcceptByPlatform',
        'preprodDeploy',
        'stagingDeploy',
        'release',
      ]),
    }),
  );
}

export function captureStudioProjectGuardSha(workspaceDir) {
  if (!workspaceDir) return null;
  const p = join(resolve(workspaceDir), '.agents', 'studio-project.json');
  if (!existsSync(p)) return null;
  try {
    return lstatSync(p).isSymbolicLink()
      ? 'SYMLINK_TAMPER'
      : computeStudioProjectGuardShaFromDoc(safeReadJson(p, null));
  } catch {
    return 'READ_ERR';
  }
}

export function computePluginCoreGuardInfo(guardBase = '') {
  const { geminiCfg } = resolveGeminiPaths();
  const installedModeRoot = join(geminiCfg, 'plugins', 'mengren-master-studio', 'skills', 'pstack-mode');
  const base = guardBase ? resolve(guardBase) : existsSync(installedModeRoot) ? installedModeRoot : MODE_ROOT_DIR;
  const files = {};
  for (const rel of CORE_GUARD_RELS) {
    const abs = join(base, ...rel.split('/'));
    if (existsSync(abs)) {
      const h = sha256File(abs);
      if (h) files[rel] = h;
    }
  }
  return { base, baseKey: normalizePathKey(base), files, sha256: sha256Text(JSON.stringify(files)) };
}

export function verifyOfficialPluginInstallBaseline(guardBase = '') {
  const { geminiDir } = resolveGeminiPaths();
  const cur = computePluginCoreGuardInfo(guardBase);
  const missing = CORE_GUARD_RELS.filter((r) => !cur.files[r]);
  if (missing.length)
    return { ok: false, reason: 'PLUGIN_CORE_FILES_INCOMPLETE', missing, diskSha: cur.sha256, guardBase: cur.base };
  const statePath = join(geminiDir, 'antigravity', 'studio-portable-install.json');
  if (!existsSync(statePath))
    return { ok: false, reason: 'INSTALL_STATE_MISSING', diskSha: cur.sha256, guardBase: cur.base };
  try {
    const lst = lstatSync(statePath);
    if (lst.isSymbolicLink() || !lst.isFile())
      return { ok: false, reason: 'INSTALL_STATE_UNSAFE_LINK', diskSha: cur.sha256, guardBase: cur.base };
  } catch {
    return { ok: false, reason: 'INSTALL_STATE_UNREADABLE', diskSha: cur.sha256, guardBase: cur.base };
  }
  const doc = safeReadJson(statePath, null);
  const owned = isPlainObject(doc?.ownedPluginFiles) ? doc.ownedPluginFiles : null;
  if (!owned) return { ok: false, reason: 'INSTALL_STATE_NO_OWNED_FILES', diskSha: cur.sha256, guardBase: cur.base };
  const mismatched = [];
  for (const rel of CORE_GUARD_RELS) {
    const entry = owned[`skills/pstack-mode/${rel}`];
    const expSha =
      typeof entry === 'string'
        ? entry.trim()
        : isPlainObject(entry) &&
            entry.owned !== false &&
            entry.userModified !== true &&
            typeof entry.sha256 === 'string'
          ? entry.sha256.trim()
          : '';
    if (!expSha || expSha !== cur.files[rel]) mismatched.push(rel);
  }
  if (mismatched.length)
    return {
      ok: false,
      reason: 'PLUGIN_CORE_HASH_MISMATCH_OFFICIAL_INSTALL',
      mismatched,
      diskSha: cur.sha256,
      guardBase: cur.base,
    };
  const guard = isPlainObject(doc.pluginCoreGuard) ? doc.pluginCoreGuard : {};
  return {
    ok: true,
    diskSha: cur.sha256,
    guardBase: cur.base,
    version: typeof doc.version === 'string' ? doc.version : null,
    previousPluginCoreSha256:
      typeof guard.previousPluginCoreSha256 === 'string' ? guard.previousPluginCoreSha256 : null,
    upgradeChain: Array.isArray(guard.upgradeChain) ? guard.upgradeChain : [],
  };
}

function isVerifiedOfficialPluginUpgradeChain(prevSha, curSha, guardBase = '') {
  if (!prevSha || !curSha || prevSha === curSha) return false;
  const base = verifyOfficialPluginInstallBaseline(guardBase);
  if (!base.ok || base.diskSha !== curSha) return false;
  const edges = [
    ...base.upgradeChain,
    ...(base.previousPluginCoreSha256 ? [{ from: base.previousPluginCoreSha256, to: base.diskSha }] : []),
  ].filter((e) => isPlainObject(e) && typeof e.from === 'string' && typeof e.to === 'string');
  const visited = new Set([prevSha]);
  const queue = [prevSha];
  let steps = 0;
  while (queue.length && steps++ < 24) {
    const cur = queue.shift();
    for (const e of edges) {
      if (e.from !== cur) continue;
      if (e.to === curSha) return true;
      if (!visited.has(e.to)) {
        visited.add(e.to);
        queue.push(e.to);
      }
    }
  }
  return false;
}

export function syncOfficialPluginUpgradeSnapshot(workspaceDir) {
  if (!workspaceDir) return { ok: false, reason: 'WORKSPACE_REQUIRED' };
  const root = resolve(workspaceDir);
  const loaded = readVerifiedSnapshotDoc(root);
  if (!loaded.exists || !loaded.valid)
    return { ok: false, reason: loaded.exists ? `SNAPSHOT_${loaded.reason}` : 'SNAPSHOT_MISSING' };
  const curFiles = captureProtectedFileMap(root, { includeEvidence: true });
  const fileDrifts = diffProtectedMaps(loaded.doc.files, curFiles);
  if (fileDrifts.length) return { ok: false, reason: 'PROJECT_PROTECTED_FILES_DRIFTED', driftedFiles: fileDrifts };
  const curGuards = captureRuntimeGuards(root);
  const guardDrifts = diffRuntimeGuards(loaded.doc.runtimeGuards, curGuards);
  const nonPluginDrifts = guardDrifts.filter((d) => d.rel !== '<runtime-guard:plugin-core>');
  if (nonPluginDrifts.length)
    return { ok: false, reason: 'NON_PLUGIN_RUNTIME_GUARD_DRIFTED', driftedFiles: nonPluginDrifts };
  const base = verifyOfficialPluginInstallBaseline(curGuards.pluginGuardBase);
  if (!base.ok || base.diskSha !== curGuards.pluginCoreSha256)
    return { ok: false, reason: base.reason || 'PLUGIN_UPGRADE_NOT_VERIFIED', detail: base };
  const nextGuards = {
    ...(isPlainObject(loaded.doc.runtimeGuards) ? loaded.doc.runtimeGuards : curGuards),
    pluginGuardBase: curGuards.pluginGuardBase,
    pluginCoreSha256: curGuards.pluginCoreSha256,
  };
  writeSignedSnapshotFile(
    loaded.snapPath,
    { schema: 2, workspaceDir: root, updatedAt: Date.now(), files: loaded.doc.files, runtimeGuards: nextGuards },
    root,
  );
  return {
    ok: true,
    previousSha256: loaded.doc.runtimeGuards?.pluginCoreSha256 || null,
    currentSha256: curGuards.pluginCoreSha256,
    version: base.version,
  };
}

function captureRuntimeGuards(workspaceDir = '') {
  const info = computePluginCoreGuardInfo();
  return {
    sealKeyGuard: computeSealKeyGuardDigest(),
    pluginGuardBase: info.baseKey,
    pluginCoreSha256: info.sha256,
    studioProjectGuardSha256: captureStudioProjectGuardSha(workspaceDir),
  };
}

function diffRuntimeGuards(prev, cur) {
  if (!isPlainObject(prev) || !isPlainObject(cur)) return [];
  const out = [];
  const cmp = (k, rel, checkDel = true) => {
    if (prev[k] && prev[k] !== cur[k])
      out.push({
        rel,
        kind: !checkDel || cur[k] ? 'modified' : 'deleted',
        expectedSha256: prev[k],
        actualSha256: cur[k] || null,
      });
  };
  cmp('sealKeyGuard', '<runtime-guard:.studio-seal.key>');
  if (prev.pluginGuardBase && cur.pluginGuardBase === prev.pluginGuardBase && cur.pluginCoreSha256)
    cmp('pluginCoreSha256', '<runtime-guard:plugin-core>', false);
  cmp('studioProjectGuardSha256', '<runtime-guard:.agents/studio-project.json>');
  return out;
}

function readVerifiedSnapshotDoc(root) {
  const snapPath = resolveSnapshotPath(root);
  if (!existsSync(snapPath)) return { exists: false, valid: false, snapPath, doc: null, reason: 'MISSING' };
  const saved = safeReadJson(snapPath, null);
  if (!isPlainObject(saved) || !isPlainObject(saved.files))
    return { exists: true, valid: false, snapPath, doc: null, reason: 'CORRUPT_JSON' };
  if (!verifyReceiptSignature(saved, root))
    return { exists: true, valid: false, snapPath, doc: null, reason: 'SIGNATURE_INVALID' };
  return { exists: true, valid: true, snapPath, doc: saved, reason: null };
}

export function resolveSnapshotBaseDir() {
  if (process.env.STUDIO_GATE_STATE_DIR) return resolve(process.env.STUDIO_GATE_STATE_DIR);
  return join(
    process.env.STUDIO_GEMINI_DIR || join(homedir(), '.gemini'),
    'antigravity',
    'scratch',
    'studio-gate-states',
  );
}

function resolveSnapshotPath(workspaceDir) {
  const baseDir = resolveSnapshotBaseDir();
  ensureDir(baseDir);
  return join(baseDir, `snap-${sha256Text(normalizePathKey(workspaceDir || process.cwd())).slice(0, 16)}.json`);
}

function captureProtectedFileMap(workspaceDir, { includeEvidence = true } = {}) {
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
      if (
        ent.name === 'archive' ||
        (!includeEvidence && depth === 0 && ent.name === 'evidence') ||
        ent.isSymbolicLink()
      )
        continue;
      const full = join(dir, ent.name);
      if (ent.isDirectory()) {
        if (['evidence', 'checkpoints', 'receipt-reports'].includes(ent.name)) scanDir(full, depth + 1);
        continue;
      }
      if (!ent.isFile()) continue;
      const rel = normRelPosix(relative(root, full));
      if (!PROTECTED_GATE_FILE_RE.test(rel)) continue;
      try {
        const st = statSync(full);
        files[rel] = {
          size: st.size,
          mtimeMs: Math.floor(st.mtimeMs),
          sha256: st.size <= 4 * 1024 * 1024 ? sha256File(full) : null,
        };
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
  const doc = {
    schema: 2,
    workspaceDir: root,
    updatedAt: Date.now(),
    files: captureProtectedFileMap(root),
    runtimeGuards: captureRuntimeGuards(root),
  };
  writeSignedSnapshotFile(snapPath, doc, root);
  return { snapPath, doc };
}

export function patchTrustedProtectedSnapshot(workspaceDir, updatedRels = []) {
  if (!workspaceDir) return null;
  const root = resolve(workspaceDir);
  const loaded = readVerifiedSnapshotDoc(root);
  if (loaded.exists && !loaded.valid) return null;
  const targets = new Set();
  let refreshStudioProj = false;
  for (const rawItem of Array.isArray(updatedRels) ? updatedRels : []) {
    const s = String(rawItem || '').trim();
    if (!s) continue;
    const rel = isAbsolute(s) ? normRelPosix(relative(root, resolve(s))) : normRelPosix(s);
    if (!rel || rel.startsWith('..') || isAbsolute(rel)) continue;
    if (rel.toLowerCase() === '.agents/studio-project.json') refreshStudioProj = true;
    if (PROTECTED_GATE_FILE_RE.test(rel)) targets.add(rel);
  }
  if (!loaded.exists) {
    const hasUntracked = Object.keys(captureProtectedFileMap(root)).some(
      (k) => !targets.has(k) && !k.startsWith('.audit/evidence/'),
    );
    return hasUntracked ? null : recordTrustedProtectedSnapshot(root);
  }
  const files = { ...loaded.doc.files };
  for (const rel of targets) {
    const abs = resolve(root, ...rel.split('/'));
    if (!existsSync(abs)) {
      delete files[rel];
      continue;
    }
    try {
      const lst = lstatSync(abs);
      if (lst.isSymbolicLink() || !lst.isFile()) {
        delete files[rel];
        continue;
      }
      const st = statSync(abs);
      files[rel] = {
        size: st.size,
        mtimeMs: Math.floor(st.mtimeMs),
        sha256: st.size <= 4 * 1024 * 1024 ? sha256File(abs) : null,
      };
    } catch {}
  }
  const baseGuards = loaded.doc.runtimeGuards ? { ...loaded.doc.runtimeGuards } : captureRuntimeGuards(root);
  if (refreshStudioProj) baseGuards.studioProjectGuardSha256 = captureStudioProjectGuardSha(root);
  const doc = { schema: 2, workspaceDir: root, updatedAt: Date.now(), files, runtimeGuards: baseGuards };
  writeSignedSnapshotFile(loaded.snapPath, doc, root);
  return { snapPath: loaded.snapPath, doc };
}

export function removeApprovedEntriesFromSnapshot(root, removedRels = []) {
  const loaded = readVerifiedSnapshotDoc(root);
  if (!loaded.exists || !loaded.valid) return false;
  const files = { ...loaded.doc.files };
  let mutated = false;
  for (const rawItem of Array.isArray(removedRels) ? removedRels : []) {
    const rel = normRelPosix(rawItem);
    if (rel && Object.prototype.hasOwnProperty.call(files, rel)) {
      delete files[rel];
      mutated = true;
    }
  }
  if (!mutated) return false;
  writeSignedSnapshotFile(
    loaded.snapPath,
    {
      schema: 2,
      workspaceDir: root,
      updatedAt: Date.now(),
      files,
      runtimeGuards: loaded.doc.runtimeGuards || captureRuntimeGuards(root),
    },
    root,
  );
  return true;
}

export function writeProtectedAuditFile(workspaceDir, absPath, data, { isJson = true } = {}) {
  const targetAbs = resolve(absPath);
  ensureDir(dirname(targetAbs));
  if (isJson) atomicWriteJson(targetAbs, data);
  else atomicWriteText(targetAbs, String(data ?? ''));
  if (workspaceDir) {
    try {
      const root = resolve(workspaceDir);
      const rel = normRelPosix(relative(root, targetAbs));
      if (rel && !rel.startsWith('..') && !isAbsolute(rel) && PROTECTED_GATE_FILE_RE.test(rel))
        patchTrustedProtectedSnapshot(root, [rel]);
    } catch {}
  }
  return targetAbs;
}

export function archiveProtectedAuditFile(workspaceDir, absPath, archiveSubDir = '') {
  if (!workspaceDir || !absPath) return { archived: false, dst: null };
  const root = resolve(workspaceDir);
  const srcAbs = resolve(absPath);
  if (!existsSync(srcAbs)) return { archived: false, dst: null };
  try {
    const lst = lstatSync(srcAbs);
    if (lst.isSymbolicLink() || !lst.isFile()) return { archived: false, dst: null };
    const archDir = archiveSubDir ? join(root, '.audit', 'archive', archiveSubDir) : join(root, '.audit', 'archive');
    ensureDir(archDir);
    const dst = join(archDir, basename(srcAbs));
    renameSync(srcAbs, dst);
    const rel = normRelPosix(relative(root, srcAbs));
    if (rel && !rel.startsWith('..') && !isAbsolute(rel) && PROTECTED_GATE_FILE_RE.test(rel))
      patchTrustedProtectedSnapshot(root, [rel]);
    return { archived: true, dst };
  } catch {
    return { archived: false, dst: null };
  }
}

export const captureGovernanceCoreMap = (workspaceDir) =>
  captureProtectedFileMap(workspaceDir, { includeEvidence: false });

export function diffProtectedMaps(prev = {}, current = {}) {
  const driftedFiles = [];
  for (const rel of [...new Set([...Object.keys(prev || {}), ...Object.keys(current || {})])].sort()) {
    const [a, b] = [prev?.[rel], current?.[rel]];
    if (!a && b) driftedFiles.push({ rel, kind: 'added', actualSha256: b.sha256 });
    else if (a && !b) driftedFiles.push({ rel, kind: 'deleted', expectedSha256: a.sha256 });
    else if (a && b && (a.sha256 !== b.sha256 || a.size !== b.size))
      driftedFiles.push({ rel, kind: 'modified', expectedSha256: a.sha256, actualSha256: b.sha256 });
  }
  return driftedFiles;
}

function verifySnap(workspaceDir, coreOnly) {
  if (!workspaceDir)
    return {
      ok: true,
      initialized: false,
      tampered: false,
      driftedFiles: [],
      ...(coreOnly ? { updatedAt: 0, currentCore: {} } : {}),
    };
  const root = resolve(workspaceDir);
  const loaded = readVerifiedSnapshotDoc(root);
  const cur = captureProtectedFileMap(root, { includeEvidence: !coreOnly });
  const extra = (u = 0) => (coreOnly ? { updatedAt: u, currentCore: cur } : {});
  if (loaded.exists && !loaded.valid)
    return {
      ok: false,
      initialized: false,
      tampered: true,
      reason: `SNAPSHOT_${loaded.reason}`,
      driftedFiles: [{ rel: '<snapshot>', kind: 'tampered', reason: loaded.reason }],
      ...extra(),
    };
  if (!loaded.exists) {
    let hasEvidence = false;
    if (coreOnly && !Object.keys(cur).length) {
      try {
        const evDir = join(root, '.audit', 'evidence');
        if (existsSync(evDir))
          hasEvidence = readdirSync(evDir, { withFileTypes: true }).some(
            (e) => e.isFile() && !e.isSymbolicLink() && /\.json$/i.test(e.name),
          );
      } catch {}
    }
    if (Object.keys(cur).length > 0 || hasEvidence)
      return {
        ok: false,
        initialized: false,
        tampered: true,
        reason: 'SNAPSHOT_MISSING_TAMPER',
        driftedFiles: [
          { rel: '<snapshot-missing>', kind: 'deleted' },
          ...Object.keys(cur)
            .slice(0, 9)
            .map((rel) => ({ rel, kind: 'untracked' })),
        ],
        ...extra(),
      };
    recordTrustedProtectedSnapshot(root);
    return { ok: true, initialized: true, tampered: false, driftedFiles: [], ...extra(Date.now()) };
  }
  const saved = coreOnly
    ? Object.fromEntries(Object.entries(loaded.doc.files).filter(([r]) => !r.startsWith('.audit/evidence/')))
    : loaded.doc.files;
  const curGuards = captureRuntimeGuards(root);
  const fileDrifts = diffProtectedMaps(saved, cur);
  const guardDrifts = diffRuntimeGuards(loaded.doc.runtimeGuards, curGuards);
  if (
    !fileDrifts.length &&
    guardDrifts.length === 1 &&
    guardDrifts[0].rel === '<runtime-guard:plugin-core>' &&
    isVerifiedOfficialPluginUpgradeChain(
      guardDrifts[0].expectedSha256,
      guardDrifts[0].actualSha256,
      curGuards.pluginGuardBase,
    )
  ) {
    try {
      const nextGuards = {
        ...(isPlainObject(loaded.doc.runtimeGuards) ? loaded.doc.runtimeGuards : curGuards),
        pluginGuardBase: curGuards.pluginGuardBase,
        pluginCoreSha256: curGuards.pluginCoreSha256,
      };
      writeSignedSnapshotFile(
        loaded.snapPath,
        { schema: 2, workspaceDir: root, updatedAt: Date.now(), files: loaded.doc.files, runtimeGuards: nextGuards },
        root,
      );
      return {
        ok: true,
        initialized: false,
        tampered: false,
        driftedFiles: [],
        pluginUpgradeAutoSynced: true,
        ...extra(Date.now()),
      };
    } catch {}
  }
  const driftedFiles = [...fileDrifts, ...guardDrifts];
  return {
    ok: !driftedFiles.length,
    initialized: false,
    tampered: driftedFiles.length > 0,
    driftedFiles,
    ...extra(Number(loaded.doc.updatedAt || 0)),
  };
}

export const verifyProtectedSnapshot = (workspaceDir) => verifySnap(workspaceDir, false);

export const verifyGovernanceCoreSnapshot = (workspaceDir) => verifySnap(workspaceDir, true);

const resolveDesktopDir = () =>
  process.env.STUDIO_DESKTOP_DIR ? resolve(process.env.STUDIO_DESKTOP_DIR) : join(homedir(), 'Desktop');

const deskTimestamps = (s) =>
  [
    s?.cycleStartAt,
    s?.firstCodeMutatedAt,
    s?.codeMutatedAt,
    s?.deliveredToDesktopAt,
    s?.lastCandidateBuildAt,
    s?.lastBuildAt,
  ]
    .map(Number)
    .filter((t) => Number.isFinite(t) && t > 0);

const hasActiveDesktopWindow = (s) => deskTimestamps(s).length > 0;

const computeDesktopSessionFloorMs = (s) => {
  const c = deskTimestamps(s);
  if (c.length) return Math.min(...c);
  const u = Number(s?.updatedAt || 0);
  return Number.isFinite(u) && u > 0 ? u : Date.now() - 60_000;
};

export function captureDesktopExecutablesMap(desktopDir = resolveDesktopDir()) {
  const out = {};
  if (!desktopDir || !existsSync(desktopDir)) return out;
  const recordFile = (full, relKey) => {
    try {
      const lst = lstatSync(full);
      if (lst.isSymbolicLink() || !lst.isFile()) return;
      out[relKey] = {
        name: relKey,
        size: lst.size,
        birthtimeMs: Math.floor(lst.birthtimeMs || 0),
        mtimeMs: Math.floor(lst.mtimeMs || 0),
        sha256: lst.size <= 256 * 1024 * 1024 ? sha256File(full) : `${lst.size}:${Math.floor(lst.mtimeMs)}`,
      };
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
      try {
        for (const se of readdirSync(full, { withFileTypes: true })
          .sort((a, b) => a.name.localeCompare(b.name))
          .slice(0, 64))
          if (se.isFile() && !se.isSymbolicLink() && DESKTOP_EXEC_EXT_RE.test(se.name))
            recordFile(join(full, se.name), `${ent.name}/${se.name}`);
      } catch {}
    }
  }
  return out;
}

export function refreshDesktopBaseline(state, desktopDir = resolveDesktopDir()) {
  if (!isPlainObject(state)) return false;
  Object.assign(state, {
    desktopBaselineExecutables: captureDesktopExecutablesMap(desktopDir),
    desktopBaselineSchema: DESKTOP_SCANNER_VERSION,
    desktopBaselineCapturedAt: Date.now(),
  });
  return true;
}

export function ensureDesktopBaseline(state, desktopDir = resolveDesktopDir()) {
  if (!isPlainObject(state)) return false;
  if (
    isPlainObject(state.desktopBaselineExecutables) &&
    Number(state.desktopBaselineSchema || 0) === DESKTOP_SCANNER_VERSION
  )
    return false;
  const current = captureDesktopExecutablesMap(desktopDir);
  const hasExisting = isPlainObject(state.desktopBaselineExecutables);
  if (!hasExisting && !hasActiveDesktopWindow(state)) {
    state.desktopBaselineExecutables = current;
  } else {
    const floorMs = computeDesktopSessionFloorMs(state);
    const migrated = hasExisting ? { ...state.desktopBaselineExecutables } : {};
    for (const [name, cur] of Object.entries(current)) {
      const prev = migrated[name];
      if (prev && prev.sha256 === cur.sha256 && prev.size === cur.size) migrated[name] = cur;
      else if (
        !prev &&
        Math.max(Number(cur.birthtimeMs || 0), Number(cur.mtimeMs || 0)) > 0 &&
        Math.max(Number(cur.birthtimeMs || 0), Number(cur.mtimeMs || 0)) < floorMs
      )
        migrated[name] = cur;
    }
    state.desktopBaselineExecutables = migrated;
  }
  state.desktopBaselineSchema = DESKTOP_SCANNER_VERSION;
  state.desktopBaselineCapturedAt = Date.now();
  return true;
}

export function isDesktopExecutablePath(filePath, desktopDir = resolveDesktopDir()) {
  if (!filePath || !desktopDir) return null;
  const absTarget = resolve(filePath);
  const rel = normRelPosix(relative(resolve(desktopDir), absTarget));
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) return null;
  const segs = rel.split('/').filter(Boolean);
  return segs.length > 0 && segs.length <= 2 && DESKTOP_EXEC_EXT_RE.test(segs[segs.length - 1])
    ? { rel, abs: absTarget }
    : null;
}

export function recordSessionDesktopWrites(state, convId, files = []) {
  if (!isPlainObject(state) || !Array.isArray(files) || !files.length) return false;
  const key = String(convId || '__default__');
  if (!isPlainObject(state.sessionDesktopWrites)) state.sessionDesktopWrites = {};
  if (!isPlainObject(state.sessionDesktopWrites[key])) state.sessionDesktopWrites[key] = {};
  const bucket = state.sessionDesktopWrites[key];
  let mutated = false;
  const now = Date.now();
  for (const item of files) {
    if (!item?.name) continue;
    bucket[item.name] = { name: item.name, sha256: item.sha256 || null, size: Number(item.size || 0), writtenAt: now };
    mutated = true;
  }
  const keys = Object.keys(state.sessionDesktopWrites);
  if (keys.length > 20) for (const oldK of keys.slice(0, keys.length - 20)) delete state.sessionDesktopWrites[oldK];
  return mutated;
}

export function verifyDesktopDeliveryWhitelist(state, validReceipts = [], desktopDir = resolveDesktopDir(), opts = {}) {
  const wlRes = (unexpectedFiles = [], checked = true) => ({
    ok: !unexpectedFiles.length,
    checked,
    code: !unexpectedFiles.length ? 'OK' : 'DESKTOP_ARTIFACT_NOT_IN_VERIFIED_WHITELIST',
    unexpectedFiles,
  });
  if (!isPlainObject(state)) return { ok: true, checked: false, unexpectedFiles: [] };
  const convId = String(opts?.convId || '');
  const sm = isPlainObject(state.sessionDesktopWrites) ? state.sessionDesktopWrites : null;
  const ownWrites = convId
    ? isPlainObject(sm?.[convId])
      ? sm[convId]
      : null
    : sm && Object.keys(sm).length
      ? Object.values(sm).reduce((acc, m) => (isPlainObject(m) ? { ...acc, ...m } : acc), {})
      : null;
  const allowedShas = new Set();
  for (const rec of Array.isArray(validReceipts) ? validReceipts : []) {
    const doc = rec?.doc || rec;
    for (const s of [
      doc?.artifactSha256,
      ...(Array.isArray(doc?.deliveredArtifactSha256s) ? doc.deliveredArtifactSha256s : []),
    ])
      if (typeof s === 'string' && s.trim()) allowedShas.add(s.trim().toLowerCase());
  }
  const current = captureDesktopExecutablesMap(desktopDir);
  const checkUnexp = (entries) =>
    entries
      .filter(([, cur, fbSha]) => {
        const s = String(cur.sha256 || fbSha || '').toLowerCase();
        return !s || !allowedShas.has(s);
      })
      .map(([name, cur]) => ({ name, sha256: cur.sha256, size: cur.size }));
  if (ownWrites && Object.keys(ownWrites).length)
    return wlRes(
      checkUnexp(
        Object.entries(ownWrites)
          .filter(([n]) => current[n])
          .map(([n, r]) => [n, current[n], r.sha256]),
      ),
    );
  const deliveredBy = String(state.deliveredByConvId || '');
  if (
    opts?.strictSessionOnly === true ||
    (convId && Number(state.deliveredToDesktopAt || 0) <= 0) ||
    (convId && deliveredBy && deliveredBy !== convId)
  )
    return wlRes();
  if (!isPlainObject(state.desktopBaselineExecutables)) {
    if (!hasActiveDesktopWindow(state)) return { ok: true, checked: false, unexpectedFiles: [] };
    ensureDesktopBaseline(state, desktopDir);
  } else if (Number(state.desktopBaselineSchema || 0) < DESKTOP_SCANNER_VERSION)
    ensureDesktopBaseline(state, desktopDir);
  const base = state.desktopBaselineExecutables;
  return wlRes(
    checkUnexp(
      Object.entries(current)
        .filter(([n, cur]) => !(base[n] && base[n].sha256 === cur.sha256 && base[n].size === cur.size))
        .map(([n, cur]) => [n, cur, '']),
    ),
  );
}

function measureDirBytes(dir) {
  if (!dir || !existsSync(dir)) return 0;
  let total = 0;
  const walk = (d) => {
    try {
      for (const ent of readdirSync(d, { withFileTypes: true })) {
        if (ent.isSymbolicLink()) continue;
        const full = join(d, ent.name);
        if (ent.isDirectory()) walk(full);
        else if (ent.isFile())
          try {
            total += lstatSync(full).size;
          } catch {}
      }
    } catch {}
  };
  walk(dir);
  return total;
}

function planLogTrim(rawText, origBytes, maxBytes, keepHeader) {
  if (origBytes <= maxBytes) return null;
  const lines = String(rawText || '')
    .replace(/\r?\n$/, '')
    .split(/\r?\n/);
  const [header, body] = keepHeader && lines.length ? [lines[0], lines.slice(1)] : ['', lines];
  while (body.length && !body[body.length - 1]) body.pop();
  const cap = Math.min(maxBytes, Math.max(4096, Math.floor(maxBytes * 0.7)));
  const headerBytes = header ? Buffer.byteLength(`${header}\n`, 'utf8') : 0;
  const kept = [];
  let acc = headerBytes;
  for (let i = body.length - 1; i >= 0; i--) {
    const b = Buffer.byteLength(`${body[i]}\n`, 'utf8');
    if (acc + b > cap) break;
    kept.push(body[i]);
    acc += b;
  }
  let bodyOut = kept.reverse();
  if (!bodyOut.length && body.length) {
    const lastBuf = Buffer.from(body[body.length - 1], 'utf8');
    const prefix = '[...truncated] ';
    const avail = Math.max(256, cap - headerBytes - Buffer.byteLength(prefix, 'utf8') - 2);
    const slice = lastBuf.subarray(Math.max(0, lastBuf.length - avail));
    let off = 0;
    while (off < slice.length && (slice[off] & 0xc0) === 0x80) off++;
    bodyOut = [`${prefix}${slice.subarray(off).toString('utf8')}`];
  }
  const nextText = `${(header ? [header, ...bodyOut] : bodyOut).join('\n').trimEnd()}\n`;
  return { nextText, beforeBytes: origBytes, afterBytes: Buffer.byteLength(nextText, 'utf8') };
}

function pruneStaleTempGateStates({ dryRun = false, minAgeMs = 1800_000 } = {}) {
  const baseDir = resolveSnapshotBaseDir();
  if (!baseDir || !existsSync(baseDir)) return 0;
  const toKey = (p) => normalizePathKey(p).replace(/\\/g, '/').replace(/\/+$/, '');
  const tmpPre = `${toKey(tmpdir())}/`;
  const now = Date.now();
  let pruned = 0;
  try {
    for (const ent of readdirSync(baseDir, { withFileTypes: true })) {
      if (!ent.isFile() || !/^(?:snap|ws)-[0-9a-f]{16}\.json$/i.test(ent.name)) continue;
      const full = join(baseDir, ent.name);
      try {
        const st = lstatSync(full);
        if (st.isSymbolicLink() || !st.isFile() || now - st.mtimeMs < minAgeMs) continue;
        const wsDir = String(safeReadJson(full, null)?.workspaceDir || '').trim();
        if (!wsDir || !toKey(wsDir).startsWith(tmpPre) || existsSync(wsDir)) continue;
        if (!dryRun) rmSync(full, { force: true });
        pruned++;
      } catch {}
    }
  } catch {}
  return pruned;
}

const TERMINAL_CONTRACT_STATUS_RE = /^(?:completed|delivered|archived|abandoned|cancelled|canceled|closed)$/i;

const GC_TEMP_EVIDENCE_RE = /^(?:tmp|temp|partial)[-_.]|\.(?:tmp|part|partial)$/i;

const GC_TASK_RE =
  /^(?:contract|verify-pass|verify-latest|verify-unexecuted|debug-verify|first-failure|first-requirement-failure|first-entrypoint-failure|entrypoint-evidence|requirement-evidence|requirement-bindings|qa-report|delivery-qualified|interaction-ledger|frozen-candidate|premise-check|gap-report|rework-feedback)-(.+?)\.(?:json|jsonl|md)$/i;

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
  const mkRes = (ex = {}) => ({
    ok: true,
    workspaceDir: root,
    dryRun,
    beforeBytes,
    afterBytes: beforeBytes,
    reclaimedBytes: 0,
    removedCount: 0,
    removed: [],
    trimmed: [],
    ...ex,
  });
  if (!existsSync(auditDir)) return mkRes({ beforeBytes: 0, afterBytes: 0 });
  const preSnap = verifyProtectedSnapshot(root);
  if (!preSnap.ok)
    return mkRes({
      ok: false,
      code: 'GC_REFUSED_SNAPSHOT_TAMPERED',
      driftedFiles: preSnap.driftedFiles,
      reason: `快照校验失败 (${preSnap.reason || 'SNAPSHOT_DRIFT'})`,
    });

  const cutoffMs = Date.now() - Math.max(0, Number(retentionDays) || 0) * 86_400_000;
  const [removed, trimmed, taskBuckets, refs, activeTaskIds, plannedRm, deliveredIds] = [
    [],
    [],
    new Map(),
    new Set(),
    new Set(),
    new Set(),
    new Set(),
  ];
  let plannedBytes = beforeBytes;
  const planRm = (abs, rel) => {
    if (plannedRm.has(rel)) return;
    try {
      const st = lstatSync(abs);
      if (st.isSymbolicLink()) return;
      const sz = st.isDirectory() ? measureDirBytes(abs) : st.size;
      if (!dryRun) rmSync(abs, { recursive: true, force: true });
      plannedRm.add(rel);
      removed.push(rel);
      plannedBytes = Math.max(0, plannedBytes - sz);
    } catch {}
  };
  let top = [];
  try {
    top = readdirSync(auditDir, { withFileTypes: true });
  } catch {}
  for (const e of top) {
    if (!e.isFile()) continue;
    const full = join(auditDir, e.name);
    const dm = /^delivery-qualified-(.+)\.json$/i.exec(e.name);
    if (dm && safeReadJson(full, null)?.ok === true) deliveredIds.add(dm[1]);
    if (/^runtime-verify-.+\.json$/i.test(e.name)) {
      const doc = safeReadJson(full, null);
      if (typeof doc?.taskId === 'string' && doc.taskId.trim()) activeTaskIds.add(doc.taskId.trim());
      for (const p of [...(doc?.qaReportPaths || []), ...(doc?.originalQaReportPaths || [])])
        if (typeof p === 'string' && p.trim()) refs.add(normRelPosix(p).toLowerCase());
    }
    const tm = GC_TASK_RE.exec(e.name);
    if (tm) {
      let mt = 0;
      try {
        mt = statSync(full).mtimeMs;
      } catch {}
      const b = taskBuckets.get(tm[1]) || { taskId: tm[1], newestMtime: 0, files: [], isPendingContract: false };
      b.newestMtime = Math.max(b.newestMtime, mt);
      b.files.push({ full, name: e.name, mt });
      if (/^contract-.+\.json$/i.test(e.name)) {
        const cdoc = safeReadJson(full, null);
        if (
          cdoc?.plainRequest?.trim?.() &&
          cdoc.requirements?.length &&
          !TERMINAL_CONTRACT_STATUS_RE.test(String(cdoc.status || '').trim())
        )
          b.isPendingContract = true;
      }
      taskBuckets.set(tm[1], b);
    }
  }
  const cpDir = join(auditDir, 'checkpoints');
  if (existsSync(cpDir))
    try {
      for (const f of readdirSync(cpDir))
        if (/^latest(?:-[^/\\]+)?\.json$/i.test(f)) {
          const cp = safeReadJson(join(cpDir, f), null);
          if (cp?.taskId && !isCpDone(cp)) activeTaskIds.add(String(cp.taskId));
        }
    } catch {}
  for (const [tid, b] of taskBuckets) if (b.isPendingContract && !deliveredIds.has(tid)) activeTaskIds.add(tid);
  const isRef = (fn, rel) =>
    [...refs].some((rp) => rp === rel || rp.endsWith(`/${fn.toLowerCase()}`) || rp === fn.toLowerCase());
  const tasks = [...taskBuckets.values()].sort((a, b) => b.newestMtime - a.newestMtime);
  const keepN = Number.isFinite(Number(keepRecentTasks)) ? Math.max(1, Number(keepRecentTasks)) : 2;
  const inactiveTasks = tasks.filter((b) => !activeTaskIds.has(b.taskId));
  inactiveTasks.forEach((b, i) => {
    if (i >= keepN || (i >= 1 && b.newestMtime < cutoffMs)) for (const f of b.files) planRm(f.full, `.audit/${f.name}`);
  });
  const listSub = (sub, filesOnly = true) => {
    const d = join(auditDir, sub);
    if (!existsSync(d)) return [];
    try {
      const items = [];
      for (const e of readdirSync(d, { withFileTypes: true })) {
        if (filesOnly && !e.isFile()) continue;
        const full = join(d, e.name);
        try {
          items.push({ name: e.name, full, rel: `.audit/${sub}/${e.name}`.toLowerCase(), mt: statSync(full).mtimeMs });
        } catch {}
      }
      return items.sort((a, b) => b.mt - a.mt);
    } catch {
      return [];
    }
  };
  const remOrphans = [];
  let oSeen = 0;
  const keepO = Math.max(0, Number(keepOrphanReceiptReports) || 0);
  for (const f of listSub('receipt-reports')) {
    if (isRef(f.name, f.rel)) continue;
    if (++oSeen > keepO || f.mt < cutoffMs) planRm(f.full, `.audit/receipt-reports/${f.name}`);
    else remOrphans.push(f);
  }
  for (const f of listSub('evidence'))
    if (!isRef(f.name, f.rel) && (GC_TEMP_EVIDENCE_RE.test(f.name) || f.mt < cutoffMs))
      planRm(f.full, `.audit/evidence/${f.name}`);
  for (const f of listSub('archive', false).slice(Math.max(1, Number(maxArchives) || 2)))
    planRm(f.full, `.audit/archive/${f.name}`);
  if (includeRework && existsSync(join(auditDir, 'rework'))) planRm(join(auditDir, 'rework'), '.audit/rework');
  const logPlans = new Map();
  const trimLogs = (capB, pairs) => {
    for (const [rel, kh] of pairs) {
      const relKey = `.audit/${rel}`;
      const abs = join(auditDir, rel);
      const prev = logPlans.get(relKey);
      let rawText;
      let origBytes;
      let prevFinalBytes;
      if (prev) {
        ({ rawText, origBytes, afterBytes: prevFinalBytes } = prev);
      } else {
        if (!existsSync(abs)) continue;
        let st;
        try {
          st = lstatSync(abs);
        } catch {
          continue;
        }
        if (st.isSymbolicLink() || !st.isFile() || st.size <= capB) continue;
        rawText = readFileSync(abs, 'utf8');
        origBytes = st.size;
        prevFinalBytes = st.size;
      }
      if (prevFinalBytes <= capB) continue;
      const plan = planLogTrim(rawText, origBytes, capB, kh);
      if (plan && plan.afterBytes < prevFinalBytes) {
        logPlans.set(relKey, {
          abs,
          origBytes,
          rawText,
          keepHeader: kh,
          afterBytes: plan.afterBytes,
          nextText: plan.nextText,
        });
        plannedBytes = Math.max(0, plannedBytes - (prevFinalBytes - plan.afterBytes));
      }
    }
  };
  trimLogs(maxLogBytes, [
    ['decisions.tsv', true],
    ['agent_collab_log.md', false],
    ['gate-hook-errors.jsonl', false],
    ['checkpoints/history.jsonl', false],
  ]);
  const cap = Number(maxTotalBytes);
  const over = () => Number.isFinite(cap) && cap > 0 && plannedBytes > cap;
  if (over()) {
    for (const f of remOrphans) if (over() && existsSync(f.full)) planRm(f.full, `.audit/receipt-reports/${f.name}`);
    for (let i = Math.min(keepN, inactiveTasks.length) - 1; i >= 1 && over(); i--)
      for (const f of inactiveTasks[i].files) if (existsSync(f.full)) planRm(f.full, `.audit/${f.name}`);
    if (over())
      trimLogs(Math.min(maxLogBytes, 65536), [
        ['agent_collab_log.md', false],
        ['decisions.tsv', true],
      ]);
  }
  for (const [file, p] of logPlans) {
    if (!dryRun) atomicWriteText(p.abs, p.nextText);
    trimmed.push({ file, beforeBytes: p.origBytes, afterBytes: p.afterBytes });
  }
  const budgetExceededProtected = over();
  const prunedTempGateStates = pruneStaleTempGateStates({ dryRun });
  if (!dryRun && removed.length)
    try {
      removeApprovedEntriesFromSnapshot(root, removed);
    } catch {}
  if (!dryRun && trimmed.length) {
    const protectedTrimmed = trimmed.map((t) => t.file).filter((f) => PROTECTED_GATE_FILE_RE.test(f));
    if (protectedTrimmed.length)
      try {
        patchTrustedProtectedSnapshot(root, protectedTrimmed);
      } catch {}
  }
  const afterBytes = dryRun ? beforeBytes : measureDirBytes(auditDir);
  return mkRes({
    afterBytes,
    reclaimedBytes: Math.max(0, beforeBytes - afterBytes),
    removedCount: removed.length,
    removed,
    trimmed,
    prunedTempGateStates,
    ...(budgetExceededProtected ? { budgetExceededProtected: true, plannedAfterBytes: plannedBytes } : {}),
  });
}
