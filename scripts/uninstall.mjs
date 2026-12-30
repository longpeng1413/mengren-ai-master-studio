import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertNoForeignSymlinkInChain,
  findLegacyReleaseManifest,
  hashInstalledPluginFile,
  isCliArgError,
  isMainEntry,
  isPathInsideRoot,
  loadApprovedManifest,
  loadLegacyReleaseManifests,
  MANAGED_HOOK_KEYS,
  parseCliArgs,
  pruneEmptyDirs,
  resolveKitPaths,
  sha256File,
  stripHooksJsonKey,
  syncDirectoryExact,
  uniqueTimestampTag,
} from './lib/kit-utils.mjs';
import { runUniversalInstaller, SUPPORTED_TARGETS } from './install-universal.mjs';

const THIS_FILE = fileURLToPath(import.meta.url);
const KIT_ROOT = resolve(dirname(THIS_FILE), '..');

const MANAGED_FILES = [
  ['rules', 'studio-lifecycle-and-bootstrap.md'],
  ['tools', 'studio-resolve-root.mjs'],
  ['tools', 'studio-project-bootstrap.mjs'],
  ['tools', 'studio-session-start-hook.mjs'],
  ['tools', 'studio-delivery-gate-hook.mjs'],
  ['tools', 'studio-probes.mjs'],
  ['tools', 'studio-universal-guard.mjs'],
];

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function readValidState(statePath) {
  if (!existsSync(statePath)) return null;
  try {
    const parsed = JSON.parse(readFileSync(statePath, 'utf8'));
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function readJsonObjectSafe(filePath) {
  if (!existsSync(filePath)) return { exists: false, valid: true, data: {} };
  try {
    const raw = readFileSync(filePath, 'utf8').trim();
    if (!raw) return { exists: true, valid: true, data: {} };
    const parsed = JSON.parse(raw);
    if (!isPlainObject(parsed)) return { exists: true, valid: false, data: null };
    return { exists: true, valid: true, data: parsed };
  } catch {
    return { exists: true, valid: false, data: null };
  }
}

function walkFilesRel(dir, base = dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const ent of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = join(dir, ent.name);
    if (ent.isSymbolicLink()) {
      out.push(relative(base, full).replace(/\\/g, '/'));
    } else if (ent.isDirectory()) {
      walkFilesRel(full, base, out);
    } else if (ent.isFile()) {
      out.push(relative(base, full).replace(/\\/g, '/'));
    }
  }
  return out;
}

function resolveOwnedPluginMap(paths, state) {
  if (isPlainObject(state?.ownedPluginFiles) && Object.keys(state.ownedPluginFiles).length > 0) {
    return { map: state.ownedPluginFiles, directHash: true };
  }
  if (state?.pluginTreeSha256 || state?.pluginShortId || state?.studioVersion) {
    const legacy = findLegacyReleaseManifest(loadLegacyReleaseManifests(paths.kitRoot), {
      pluginTreeSha256: state.pluginTreeSha256,
      pluginShortId: state.pluginShortId || state.studioVersion,
    });
    if (isPlainObject(legacy?.files)) {
      return { map: legacy.files, directHash: false };
    }
  }
  try {
    const approved = loadApprovedManifest(paths.srcManifestPath);
    if (isPlainObject(approved?.files)) {
      return { map: approved.files, directHash: false };
    }
  } catch {}
  return null;
}

function validateBackupManifest(chosenBackup, manifest, paths) {
  if (!isPlainObject(manifest)) {
    throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:NOT_OBJECT`);
  }
  if (!Number.isInteger(manifest.schema) || manifest.schema < 1) {
    throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:INVALID_SCHEMA`);
  }
  if (!Array.isArray(manifest.records) || manifest.records.length === 0) {
    throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:EMPTY_RECORDS`);
  }
  if (manifest.homeDir !== undefined) {
    const mHome = resolve(String(manifest.homeDir || ''));
    const curHome = resolve(paths.homeDir);
    const sameHome = process.platform === 'win32' ? mHome.toLowerCase() === curHome.toLowerCase() : mHome === curHome;
    if (!sameHome) {
      throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:HOME_DIR_MISMATCH`);
    }
  }
  let hasPluginDirRecord = false;
  for (let i = 0; i < manifest.records.length; i++) {
    const rec = manifest.records[i];
    if (!isPlainObject(rec)) {
      throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:RECORD_${i}_NOT_OBJECT`);
    }
    if (!['dir', 'file', 'state-file'].includes(rec.kind)) {
      throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:RECORD_${i}_INVALID_KIND`);
    }
    if (typeof rec.key !== 'string' || !rec.key.trim() || rec.key.includes('..') || isAbsolute(rec.key)) {
      throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:RECORD_${i}_INVALID_KEY`);
    }
    if (typeof rec.existed !== 'boolean') {
      throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:RECORD_${i}_INVALID_EXISTED`);
    }
    if (
      typeof rec.targetPath !== 'string' ||
      !rec.targetPath.trim() ||
      !isPathInsideRoot(paths.homeDir, rec.targetPath)
    ) {
      throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:RECORD_${i}_INVALID_TARGET_PATH`);
    }
    if (rec.kind === 'dir' && rec.key === 'plugin/mengren-master-studio') {
      hasPluginDirRecord = true;
    }
    if (rec.existed) {
      const srcPath = rec.kind === 'dir' ? join(chosenBackup, rec.key) : join(chosenBackup, 'files', rec.key);
      let srcStat = null;
      try {
        srcStat = lstatSync(srcPath);
      } catch {}
      if (!srcStat || srcStat.isSymbolicLink()) {
        throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:MISSING_OR_SYMLINK_BACKUP_SOURCE:${rec.key}`);
      }
      if (rec.kind === 'dir' && !srcStat.isDirectory()) {
        throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:BACKUP_DIR_NOT_DIRECTORY:${rec.key}`);
      }
      if (rec.kind !== 'dir' && !srcStat.isFile()) {
        throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:BACKUP_FILE_NOT_FILE:${rec.key}`);
      }
      if (rec.kind === 'state-file') {
        try {
          const parsedState = JSON.parse(readFileSync(srcPath, 'utf8'));
          if (!isPlainObject(parsedState)) {
            throw new Error('STATE_NOT_OBJECT');
          }
        } catch {
          throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:CORRUPT_BACKUP_STATE_FILE`);
        }
      }
    }
  }
  if (!hasPluginDirRecord) {
    throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:MISSING_PLUGIN_DIR_RECORD`);
  }
}

function matchesOwnedPluginFile(absPath, rel, expectedSha, paths, state, directHash) {
  if (!expectedSha || !existsSync(absPath)) return false;
  try {
    if (lstatSync(absPath).isSymbolicLink()) return false;
    if (directHash) return sha256File(absPath) === expectedSha;
    const actual = hashInstalledPluginFile(absPath, rel, paths.targetPluginDir, {
      srcPluginDir: paths.srcPluginDir,
      preToolUseConsolidated: Boolean(state?.preToolUseConsolidated),
      hasActiveGlobalPreToolUse: true,
    });
    return actual === expectedSha;
  } catch {
    return false;
  }
}

function createPreRollbackSnapper(paths) {
  let snapDir = null;
  return {
    save(relKey, absPath) {
      if (!existsSync(absPath)) return null;
      if (!snapDir) {
        snapDir = join(paths.backupsBaseDir, `pre-rollback-snapshot-${uniqueTimestampTag()}`);
      }
      const dst = join(snapDir, ...relKey.split('/'));
      mkdirSync(dirname(dst), { recursive: true });
      copyFileSync(absPath, dst);
      return dst;
    },
    getDir() {
      return snapDir;
    },
  };
}

function stripHooksSafely(hooksPath, conflicts) {
  try {
    return stripHooksJsonKey(hooksPath, MANAGED_HOOK_KEYS);
  } catch (err) {
    conflicts.push({
      path: hooksPath,
      reason: 'HOOKS_JSON_INVALID_SKIPPED',
      error: err instanceof Error ? err.message : String(err),
    });
    return { changed: false, removedFile: false, skippedInvalid: true };
  }
}

function findBackupDir(paths, restoreMode = 'pristine') {
  const state = readValidState(paths.installStatePath);
  if (restoreMode === 'latest') {
    if (state?.backupDir && existsSync(join(state.backupDir, 'backup-manifest.json'))) {
      return state.backupDir;
    }
    if (!existsSync(paths.backupsBaseDir)) return null;
    const dirs = readdirSync(paths.backupsBaseDir, { withFileTypes: true })
      .filter((e) => e.isDirectory() && e.name.startsWith('studio-portable-pre-install-'))
      .map((e) => e.name)
      .sort();
    for (const d of [...dirs].reverse()) {
      const candidate = join(paths.backupsBaseDir, d);
      if (existsSync(join(candidate, 'backup-manifest.json'))) return candidate;
    }
    return null;
  }

  if (state) {
    if (state.pristineBackupDir && existsSync(join(state.pristineBackupDir, 'backup-manifest.json'))) {
      return state.pristineBackupDir;
    }
    if (state.backupDir && existsSync(join(state.backupDir, 'backup-manifest.json'))) {
      return state.backupDir;
    }
  }
  if (!existsSync(paths.backupsBaseDir)) return null;
  const dirs = readdirSync(paths.backupsBaseDir, { withFileTypes: true })
    .filter((e) => e.isDirectory() && e.name.startsWith('studio-portable-pre-install-'))
    .map((e) => e.name)
    .sort();
  for (const d of dirs) {
    const candidate = join(paths.backupsBaseDir, d);
    const mp = join(candidate, 'backup-manifest.json');
    if (existsSync(mp)) {
      try {
        if (JSON.parse(readFileSync(mp, 'utf8'))?.pristine === true) return candidate;
      } catch {}
    }
  }
  for (const d of [...dirs].reverse()) {
    const candidate = join(paths.backupsBaseDir, d);
    if (existsSync(join(candidate, 'backup-manifest.json'))) return candidate;
  }
  return null;
}

function removeLinkSafely(targetPath) {
  try {
    unlinkSync(targetPath);
  } catch {
    rmSync(targetPath, { recursive: true, force: true });
  }
}

function restoreFailedInstallTransaction({
  chosenBackup,
  manifest,
  paths,
  hadPrevState,
  rollbackMultiAi,
  multiAiTargets,
}) {
  const restored = [];
  let handledStateFile = false;

  for (const rec of manifest.records || []) {
    if (rec.kind === 'dir') {
      if (rec.existed) {
        const srcDir = join(chosenBackup, rec.key);
        syncDirectoryExact(srcDir, rec.targetPath);
        restored.push(`restored-dir:${rec.key}`);
      } else if (existsSync(rec.targetPath)) {
        rmSync(rec.targetPath, { recursive: true, force: true });
        restored.push(`removed-new-dir:${rec.key}`);
      }
    } else if (rec.kind === 'file') {
      if (rec.existed) {
        const srcFile = join(chosenBackup, 'files', rec.key);
        mkdirSync(dirname(rec.targetPath), { recursive: true });
        copyFileSync(srcFile, rec.targetPath);
        restored.push(`restored-file:${rec.key}`);
      } else if (existsSync(rec.targetPath)) {
        rmSync(rec.targetPath, { force: true });
        restored.push(`removed-new-file:${rec.key}`);
      }
    } else if (rec.kind === 'state-file') {
      handledStateFile = true;
      if (hadPrevState && rec.existed) {
        const srcFile = join(chosenBackup, 'files', rec.key);
        mkdirSync(dirname(rec.targetPath), { recursive: true });
        copyFileSync(srcFile, rec.targetPath);
        restored.push(`restored-state:${rec.key}`);
      } else if (!hadPrevState && existsSync(rec.targetPath)) {
        rmSync(rec.targetPath, { force: true });
        restored.push(`removed-new-state:${rec.key}`);
      }
    }
  }

  if (!handledStateFile && !hadPrevState && existsSync(paths.installStatePath)) {
    rmSync(paths.installStatePath, { force: true });
  }

  if (!hadPrevState) {
    try {
      const mp = join(chosenBackup, 'backup-manifest.json');
      if (existsSync(mp)) {
        const m = JSON.parse(readFileSync(mp, 'utf8'));
        if (m?.pristine === true) {
          m.pristine = false;
          m.failedInstallRolledBackAt = new Date().toISOString();
          writeFileSync(mp, JSON.stringify(m, null, 2) + '\n', 'utf8');
        }
      }
    } catch {}
  }

  let multiAiUninstall = null;
  if (rollbackMultiAi !== false) {
    const explicitTargets = Array.isArray(multiAiTargets) ? multiAiTargets : [];
    const candidateSet = new Set(explicitTargets.filter((t) => t !== 'antigravity' && SUPPORTED_TARGETS.includes(t)));
    if (candidateSet.size > 0) {
      try {
        multiAiUninstall = runUniversalInstaller({
          action: 'uninstall',
          target: [...candidateSet].join(','),
          homeDir: paths.homeDir,
        });
      } catch (err) {
        multiAiUninstall = { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    }
  }

  return { ok: true, mode: 'restore-backup', backupDir: chosenBackup, restored, multiAiUninstall };
}

export function restoreFromBackup({
  backupDir,
  targetHome,
  kitRoot = KIT_ROOT,
  rollbackMultiAi = 'auto',
  multiAiTargets = null,
  isFailedInstallRollback = false,
  hadPrevState = false,
  restoreMode = 'pristine',
} = {}) {
  const paths = resolveKitPaths({ kitRoot, targetHome });
  const effectiveRestoreMode = restoreMode === 'latest' ? 'latest' : 'pristine';
  const chosenBackup = backupDir ? resolve(backupDir) : findBackupDir(paths, effectiveRestoreMode);
  if (!chosenBackup || !existsSync(join(chosenBackup, 'backup-manifest.json'))) {
    throw new Error(`BACKUP_MANIFEST_NOT_FOUND:${chosenBackup || paths.backupsBaseDir}`);
  }
  let manifest;
  try {
    manifest = JSON.parse(readFileSync(join(chosenBackup, 'backup-manifest.json'), 'utf8'));
  } catch (err) {
    throw new Error(`BACKUP_MANIFEST_INVALID:${chosenBackup}:${err instanceof Error ? err.message : String(err)}`);
  }
  validateBackupManifest(chosenBackup, manifest, paths);

  for (const rec of manifest.records) {
    assertNoForeignSymlinkInChain(rec.targetPath, { stopAtDir: paths.homeDir, allowOwnedSymlink: false });
  }
  assertNoForeignSymlinkInChain(paths.installStatePath, { stopAtDir: paths.homeDir, allowOwnedSymlink: false });

  if (isFailedInstallRollback) {
    return restoreFailedInstallTransaction({
      chosenBackup,
      manifest,
      paths,
      hadPrevState,
      rollbackMultiAi,
      multiAiTargets,
    });
  }

  const prevState = readValidState(paths.installStatePath);
  const ownedPluginInfo = resolveOwnedPluginMap(paths, prevState);
  const hasOwnedConfigMap = isPlainObject(prevState?.ownedConfigFiles);
  const snapper = createPreRollbackSnapper(paths);
  const restored = [];
  const conflicts = [];
  const preservedUserChanges = [];
  const stateRecord = manifest.records.find((r) => r.kind === 'state-file') || null;

  for (const rec of manifest.records || []) {
    if (rec.kind === 'state-file') continue;

    if (rec.kind === 'dir') {
      const srcDir = join(chosenBackup, rec.key);
      const targetExists = existsSync(rec.targetPath);
      let targetIsLink = false;
      try {
        targetIsLink = lstatSync(rec.targetPath).isSymbolicLink();
      } catch {}
      if (targetIsLink) {
        throw new Error(`USER_SYMLINK_CONFLICT:${rec.targetPath}`);
      }

      const backupRelSet = new Set(rec.existed && existsSync(srcDir) ? walkFilesRel(srcDir) : []);
      const curRels = targetExists ? walkFilesRel(rec.targetPath) : [];
      const protectedRels = new Set();

      for (const rel of curRels) {
        const abs = join(rec.targetPath, ...rel.split('/'));
        const expectedSha = ownedPluginInfo?.map?.[rel];
        const isUnmodifiedOwned =
          expectedSha && matchesOwnedPluginFile(abs, rel, expectedSha, paths, prevState, ownedPluginInfo.directHash);
        if (isUnmodifiedOwned) {
          if (!backupRelSet.has(rel)) {
            rmSync(abs, { force: true });
          }
        } else {
          const snapPath = snapper.save(`plugin/${rel}`, abs);
          protectedRels.add(rel);
          preservedUserChanges.push(`${rec.key}/${rel}`);
          if (backupRelSet.has(rel)) {
            conflicts.push({
              path: abs,
              reason: 'USER_MODIFIED_CONFLICTS_WITH_BACKUP',
              snapshotPath: snapPath,
            });
          }
        }
      }

      if (rec.existed && existsSync(srcDir)) {
        mkdirSync(rec.targetPath, { recursive: true });
        for (const rel of backupRelSet) {
          if (protectedRels.has(rel)) continue;
          const srcF = join(srcDir, ...rel.split('/'));
          const dstF = join(rec.targetPath, ...rel.split('/'));
          mkdirSync(dirname(dstF), { recursive: true });
          copyFileSync(srcF, dstF);
        }
        pruneEmptyDirs(rec.targetPath, rec.targetPath);
        restored.push(`restored-dir:${rec.key}`);
      } else {
        pruneEmptyDirs(rec.targetPath);
        restored.push(
          protectedRels.size > 0 ? `cleaned-dir-preserving-user-files:${rec.key}` : `removed-new-dir:${rec.key}`,
        );
      }
      continue;
    }

    if (rec.kind === 'file' && rec.key === 'hooks.json') {
      const curExists = existsSync(rec.targetPath);
      const curSha = curExists ? sha256File(rec.targetPath) : null;
      const postInstallSha = prevState?.hooksPostInstallSha256 || null;
      const userModifiedHooks = Boolean(curExists && postInstallSha && curSha !== postInstallSha);

      if (userModifiedHooks) {
        const snapPath = snapper.save('files/hooks.json', rec.targetPath);
        const curParsed = readJsonObjectSafe(rec.targetPath);
        if (curParsed.valid && curParsed.data) {
          const srcFile = join(chosenBackup, 'files', rec.key);
          const origParsed = rec.existed ? readJsonObjectSafe(srcFile) : { exists: false, valid: true, data: {} };
          const origDoc = origParsed.valid && origParsed.data ? origParsed.data : {};
          const merged = {};
          for (const [k, v] of Object.entries(origDoc)) {
            if (!MANAGED_HOOK_KEYS.includes(k)) merged[k] = v;
          }
          for (const [k, v] of Object.entries(curParsed.data)) {
            if (!MANAGED_HOOK_KEYS.includes(k)) merged[k] = v;
          }
          if (Object.keys(merged).length === 0 && !rec.existed) {
            rmSync(rec.targetPath, { force: true });
          } else {
            mkdirSync(dirname(rec.targetPath), { recursive: true });
            writeFileSync(rec.targetPath, JSON.stringify(merged, null, 2) + '\n', 'utf8');
          }
          preservedUserChanges.push('hooks.json');
          conflicts.push({
            path: rec.targetPath,
            reason: 'HOOKS_MODIFIED_AFTER_INSTALL_MERGED',
            snapshotPath: snapPath,
          });
          restored.push('merged-hooks-preserving-user-edits:hooks.json');
        } else {
          preservedUserChanges.push('hooks.json');
          conflicts.push({
            path: rec.targetPath,
            reason: 'HOOKS_INVALID_JSON_PRESERVED',
            snapshotPath: snapPath,
          });
        }
        continue;
      }

      if (rec.existed) {
        const srcFile = join(chosenBackup, 'files', rec.key);
        mkdirSync(dirname(rec.targetPath), { recursive: true });
        copyFileSync(srcFile, rec.targetPath);
        restored.push(`restored-file:${rec.key}`);
      } else if (curExists) {
        rmSync(rec.targetPath, { force: true });
        restored.push(`removed-new-file:${rec.key}`);
      }
      continue;
    }

    if (rec.kind === 'file') {
      const curExists = existsSync(rec.targetPath);
      const srcFile = join(chosenBackup, 'files', rec.key);
      const ownedRec = hasOwnedConfigMap ? prevState.ownedConfigFiles[rec.key] || null : null;

      if (ownedRec) {
        const preservedCustom = ownedRec.owned === false || ownedRec.userModified === true;
        if (curExists && (preservedCustom || (ownedRec.sha256 && sha256File(rec.targetPath) !== ownedRec.sha256))) {
          const snapPath = snapper.save(`files/${rec.key}`, rec.targetPath);
          preservedUserChanges.push(rec.key);
          conflicts.push({
            path: rec.targetPath,
            reason: preservedCustom ? 'USER_MODIFIED_PRESERVED' : 'USER_MODIFIED_AFTER_INSTALL',
            snapshotPath: snapPath,
          });
          continue;
        }
      } else if (hasOwnedConfigMap) {
        if (!rec.existed && curExists) {
          const snapPath = snapper.save(`files/${rec.key}`, rec.targetPath);
          preservedUserChanges.push(rec.key);
          conflicts.push({
            path: rec.targetPath,
            reason: 'USER_CREATED_AFTER_INSTALL',
            snapshotPath: snapPath,
          });
          continue;
        }
        if (rec.existed && curExists && existsSync(srcFile) && sha256File(rec.targetPath) !== sha256File(srcFile)) {
          const snapPath = snapper.save(`files/${rec.key}`, rec.targetPath);
          preservedUserChanges.push(rec.key);
          conflicts.push({
            path: rec.targetPath,
            reason: 'USER_MODIFIED_UNOWNED_FILE',
            snapshotPath: snapPath,
          });
          continue;
        }
        if (!curExists) continue;
      }

      if (rec.existed) {
        mkdirSync(dirname(rec.targetPath), { recursive: true });
        copyFileSync(srcFile, rec.targetPath);
        restored.push(`restored-file:${rec.key}`);
      } else if (curExists) {
        rmSync(rec.targetPath, { force: true });
        restored.push(`removed-new-file:${rec.key}`);
      }
    }
  }

  let restoredStateMode = 'uninstalled';
  if (stateRecord?.existed) {
    const srcStateFile = join(chosenBackup, 'files', stateRecord.key);
    mkdirSync(dirname(stateRecord.targetPath), { recursive: true });
    copyFileSync(srcStateFile, stateRecord.targetPath);
    restored.push(`restored-state:${stateRecord.key}`);
    restoredStateMode = 'previous-installed';
  } else if (existsSync(paths.installStatePath)) {
    rmSync(paths.installStatePath, { force: true });
    restored.push('removed-state:studio-portable-install.json');
  }
  try {
    const mp = join(chosenBackup, 'backup-manifest.json');
    if (existsSync(mp)) {
      const m = JSON.parse(readFileSync(mp, 'utf8'));
      if (m?.pristine === true) {
        m.pristine = false;
        m.restoredAt = new Date().toISOString();
        writeFileSync(mp, JSON.stringify(m, null, 2) + '\n', 'utf8');
      }
    }
  } catch {}

  let multiAiUninstall = null;
  if (rollbackMultiAi !== false) {
    try {
      const stateTargets = Array.isArray(prevState?.syncedMultiAiTargets) ? prevState.syncedMultiAiTargets : [];
      const explicitTargets = Array.isArray(multiAiTargets) ? multiAiTargets : [];
      const candidateSet = new Set(
        [...stateTargets, ...explicitTargets].filter((t) => t !== 'antigravity' && SUPPORTED_TARGETS.includes(t)),
      );
      if (candidateSet.size > 0) {
        multiAiUninstall = runUniversalInstaller({
          action: 'uninstall',
          target: [...candidateSet].join(','),
          homeDir: paths.homeDir,
        });
      }
    } catch (err) {
      multiAiUninstall = { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  }

  return {
    ok: true,
    mode: 'restore-backup',
    restoreMode: effectiveRestoreMode,
    restoredStateMode,
    backupDir: chosenBackup,
    restored,
    conflicts,
    preservedUserChanges,
    preRollbackSnapshotDir: snapper.getDir(),
    multiAiUninstall,
  };
}

function removeOwnedConfigFile(relKey, absPath, state, removed, preservedUserFiles, conflicts, label = relKey) {
  if (!existsSync(absPath)) return;
  const hasOwnedMap = isPlainObject(state?.ownedConfigFiles);
  if (hasOwnedMap) {
    const rec = state.ownedConfigFiles[relKey];
    if (!rec) {
      preservedUserFiles.push(relKey);
      conflicts.push({ path: absPath, reason: 'NOT_OWNED_BY_INSTALL_STATE' });
      return;
    }
    if (rec.owned === false || rec.userModified === true) {
      preservedUserFiles.push(relKey);
      conflicts.push({ path: absPath, reason: 'USER_MODIFIED_PRESERVED' });
      return;
    }
    if (rec.sha256 && sha256File(absPath) !== rec.sha256) {
      preservedUserFiles.push(relKey);
      conflicts.push({ path: absPath, reason: 'USER_MODIFIED_AFTER_INSTALL' });
      return;
    }
  }
  rmSync(absPath, { force: true });
  removed.push(label);
}

export function runUninstall({
  kitRoot = KIT_ROOT,
  targetHome,
  restoreBackup = false,
  backupDir,
  restoreMode = 'pristine',
} = {}) {
  const paths = resolveKitPaths({ kitRoot, targetHome });
  if (restoreBackup) {
    return restoreFromBackup({ backupDir, targetHome: paths.homeDir, kitRoot, restoreMode });
  }

  const state = readValidState(paths.installStatePath);
  const removed = [];
  const skippedUnowned = [];
  const preservedUserFiles = [];
  const conflicts = [];

  assertNoForeignSymlinkInChain(paths.targetPluginDir, { stopAtDir: paths.homeDir, allowOwnedSymlink: false });
  assertNoForeignSymlinkInChain(paths.hooksPath, { stopAtDir: paths.homeDir, allowOwnedSymlink: false });
  for (const parts of MANAGED_FILES) {
    assertNoForeignSymlinkInChain(join(paths.geminiConfigDir, ...parts), {
      stopAtDir: paths.homeDir,
      allowOwnedSymlink: false,
    });
  }

  if (!state) {
    if (existsSync(paths.targetPluginDir)) {
      skippedUnowned.push('plugins/mengren-master-studio');
      conflicts.push({ path: paths.targetPluginDir, reason: 'NO_INSTALL_STATE_OWNERSHIP' });
    }
    for (const parts of MANAGED_FILES) {
      const p = join(paths.geminiConfigDir, ...parts);
      if (existsSync(p)) {
        const key = parts.join('/');
        skippedUnowned.push(key);
        conflicts.push({ path: p, reason: 'NO_INSTALL_STATE_OWNERSHIP' });
      }
    }
    const hookStrip = stripHooksSafely(paths.hooksPath, conflicts);
    return {
      ok: true,
      mode: 'clean-uninstall',
      homeDir: paths.homeDir,
      removed,
      skippedUnowned,
      preservedUserFiles,
      conflicts,
      hooksJson: hookStrip,
      multiAiUninstall: null,
      note: '未检测到有效安装清单，已保护所有未知目录与文件，仅安全剥离受管 hooks 键',
    };
  }

  if (existsSync(paths.targetPluginDir)) {
    let targetIsLink = false;
    try {
      targetIsLink = lstatSync(paths.targetPluginDir).isSymbolicLink();
    } catch {}

    if (targetIsLink) {
      throw new Error(`USER_SYMLINK_CONFLICT:${paths.targetPluginDir}`);
    } else {
      const ownedPluginInfo = resolveOwnedPluginMap(paths, state);
      if (!ownedPluginInfo) {
        skippedUnowned.push('plugins/mengren-master-studio');
        conflicts.push({ path: paths.targetPluginDir, reason: 'NO_PLUGIN_OWNERSHIP_MAP' });
      } else {
        const curRels = walkFilesRel(paths.targetPluginDir);
        let removedPluginFiles = 0;
        for (const rel of curRels) {
          const abs = join(paths.targetPluginDir, ...rel.split('/'));
          const expectedSha = ownedPluginInfo.map[rel];
          if (expectedSha && matchesOwnedPluginFile(abs, rel, expectedSha, paths, state, ownedPluginInfo.directHash)) {
            rmSync(abs, { force: true });
            removedPluginFiles += 1;
          } else {
            preservedUserFiles.push(`plugins/mengren-master-studio/${rel}`);
            conflicts.push({
              path: abs,
              reason: expectedSha ? 'USER_MODIFIED_AFTER_INSTALL' : 'USER_ADDED_FILE',
            });
          }
        }
        pruneEmptyDirs(paths.targetPluginDir);
        if (!existsSync(paths.targetPluginDir)) {
          removed.push('plugins/mengren-master-studio');
        } else if (removedPluginFiles > 0) {
          removed.push(`plugins/mengren-master-studio (${removedPluginFiles} owned files)`);
        }
      }
    }
  }

  for (const parts of MANAGED_FILES) {
    const relKey = parts.join('/');
    removeOwnedConfigFile(relKey, join(paths.geminiConfigDir, ...parts), state, removed, preservedUserFiles, conflicts);
  }

  if (Array.isArray(state.installedOptionalRules)) {
    for (const rf of state.installedOptionalRules) {
      removeOwnedConfigFile(`rules/${rf}`, join(paths.rulesDir, rf), state, removed, preservedUserFiles, conflicts);
    }
  }

  if (state.geminiMdAction === 'created_from_recommended_template') {
    removeOwnedConfigFile(
      'GEMINI.md',
      paths.geminiMdPath,
      state,
      removed,
      preservedUserFiles,
      conflicts,
      'GEMINI.md (created by kit)',
    );
  }

  const hookStrip = stripHooksSafely(paths.hooksPath, conflicts);
  if (state.pristineBackupDir) {
    try {
      const mp = join(state.pristineBackupDir, 'backup-manifest.json');
      if (existsSync(mp)) {
        const m = JSON.parse(readFileSync(mp, 'utf8'));
        if (m?.pristine === true) {
          m.pristine = false;
          m.uninstalledAt = new Date().toISOString();
          writeFileSync(mp, JSON.stringify(m, null, 2) + '\n', 'utf8');
        }
      }
    } catch {}
  }
  if (existsSync(paths.installStatePath)) {
    rmSync(paths.installStatePath, { force: true });
  }

  let multiAiUninstall = null;
  try {
    const stateTargets = Array.isArray(state.syncedMultiAiTargets) ? state.syncedMultiAiTargets : [];
    const candidateSet = new Set(stateTargets.filter((t) => t !== 'antigravity' && SUPPORTED_TARGETS.includes(t)));
    if (candidateSet.size > 0) {
      multiAiUninstall = runUniversalInstaller({
        action: 'uninstall',
        target: [...candidateSet].join(','),
        homeDir: paths.homeDir,
      });
    }
  } catch (err) {
    multiAiUninstall = { ok: false, error: err instanceof Error ? err.message : String(err) };
  }

  return {
    ok: true,
    mode: 'clean-uninstall',
    homeDir: paths.homeDir,
    removed,
    skippedUnowned,
    preservedUserFiles,
    conflicts,
    hooksJson: hookStrip,
    multiAiUninstall,
    note: '未改动用户原有其他插件、其他 hooks 条目、用户修改文件与已有 GEMINI.md',
  };
}

const UNINSTALL_ALLOWED_FLAGS = [
  'target-home',
  'home',
  'restore-backup',
  'restore-pristine',
  'restore-latest',
  'backup-dir',
];

if (isMainEntry(import.meta.url)) {
  try {
    const { flags, targetHome } = parseCliArgs(process.argv.slice(2), UNINSTALL_ALLOWED_FLAGS);
    if (flags['restore-pristine'] && flags['restore-latest']) {
      const err = new Error('CONFLICTING_CLI_FLAGS:--restore-pristine and --restore-latest');
      err.code = 'UNKNOWN_CLI_FLAG';
      throw err;
    }
    const restoreMode = flags['restore-latest'] ? 'latest' : 'pristine';
    const restoreBackup = Boolean(flags['restore-backup'] || flags['restore-pristine'] || flags['restore-latest']);
    const res = runUninstall({
      kitRoot: KIT_ROOT,
      targetHome: targetHome || flags['target-home'],
      restoreBackup,
      backupDir: flags['backup-dir'],
      restoreMode,
    });
    console.log(JSON.stringify(res, null, 2));
  } catch (err) {
    const code = isCliArgError(err) ? err.code : undefined;
    console.error(
      JSON.stringify(
        { ok: false, ...(code ? { code } : {}), error: err instanceof Error ? err.message : String(err) },
        null,
        2,
      ),
    );
    process.exit(isCliArgError(err) ? 2 : 1);
  }
}
