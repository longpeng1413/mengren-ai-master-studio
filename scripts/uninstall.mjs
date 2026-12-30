import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isCliArgError,
  isMainEntry,
  MANAGED_HOOK_KEYS,
  parseCliArgs,
  resolveKitPaths,
  stripHooksJsonKey,
  syncDirectoryExact,
} from './lib/kit-utils.mjs';
import { listOwnedUniversalTargets, runUniversalInstaller, SUPPORTED_TARGETS } from './install-universal.mjs';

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

function findLatestBackupDir(paths) {
  if (existsSync(paths.installStatePath)) {
    try {
      const state = JSON.parse(readFileSync(paths.installStatePath, 'utf8'));
      if (state.pristineBackupDir && existsSync(join(state.pristineBackupDir, 'backup-manifest.json'))) {
        return state.pristineBackupDir;
      }
      if (state.backupDir && existsSync(join(state.backupDir, 'backup-manifest.json'))) {
        return state.backupDir;
      }
    } catch {}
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

export function restoreFromBackup({
  backupDir,
  targetHome,
  kitRoot = KIT_ROOT,
  rollbackMultiAi = 'auto',
  multiAiTargets = null,
} = {}) {
  const paths = resolveKitPaths({ kitRoot, targetHome });
  const chosenBackup = backupDir ? resolve(backupDir) : findLatestBackupDir(paths);
  if (!chosenBackup || !existsSync(join(chosenBackup, 'backup-manifest.json'))) {
    throw new Error(`BACKUP_MANIFEST_NOT_FOUND:${chosenBackup || paths.backupsBaseDir}`);
  }
  let prevState = null;
  if (existsSync(paths.installStatePath)) {
    try {
      prevState = JSON.parse(readFileSync(paths.installStatePath, 'utf8'));
    } catch {}
  }
  const manifest = JSON.parse(readFileSync(join(chosenBackup, 'backup-manifest.json'), 'utf8'));
  const restored = [];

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
    }
  }

  if (existsSync(paths.installStatePath)) {
    rmSync(paths.installStatePath, { force: true });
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
      const ownedTargets = listOwnedUniversalTargets({ homeDir: paths.homeDir });
      const stateTargets = Array.isArray(prevState?.syncedMultiAiTargets) ? prevState.syncedMultiAiTargets : [];
      const explicitTargets = Array.isArray(multiAiTargets) ? multiAiTargets : [];
      const candidateSet = new Set(
        [...ownedTargets, ...stateTargets, ...explicitTargets].filter(
          (t) => t !== 'antigravity' && SUPPORTED_TARGETS.includes(t),
        ),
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
  return { ok: true, mode: 'restore-backup', backupDir: chosenBackup, restored, multiAiUninstall };
}

export function runUninstall({ kitRoot = KIT_ROOT, targetHome, restoreBackup = false, backupDir } = {}) {
  const paths = resolveKitPaths({ kitRoot, targetHome });
  if (restoreBackup) {
    return restoreFromBackup({ backupDir, targetHome: paths.homeDir, kitRoot });
  }

  let state = null;
  if (existsSync(paths.installStatePath)) {
    try {
      state = JSON.parse(readFileSync(paths.installStatePath, 'utf8'));
    } catch {}
  }

  const removed = [];
  if (existsSync(paths.targetPluginDir)) {
    rmSync(paths.targetPluginDir, { recursive: true, force: true });
    removed.push('plugins/mengren-master-studio');
  }

  for (const parts of MANAGED_FILES) {
    const p = join(paths.geminiConfigDir, ...parts);
    if (existsSync(p)) {
      rmSync(p, { force: true });
      removed.push(parts.join('/'));
    }
  }

  if (Array.isArray(state?.installedOptionalRules)) {
    for (const rf of state.installedOptionalRules) {
      const p = join(paths.rulesDir, rf);
      if (existsSync(p)) {
        rmSync(p, { force: true });
        removed.push(`rules/${rf}`);
      }
    }
  }

  if (state?.geminiMdAction === 'created_from_recommended_template' && existsSync(paths.geminiMdPath)) {
    rmSync(paths.geminiMdPath, { force: true });
    removed.push('GEMINI.md (created by kit)');
  }

  const hookStrip = stripHooksJsonKey(paths.hooksPath, MANAGED_HOOK_KEYS);
  if (state?.pristineBackupDir) {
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
    const ownedTargets = listOwnedUniversalTargets({ homeDir: paths.homeDir });
    const stateTargets = Array.isArray(state?.syncedMultiAiTargets) ? state.syncedMultiAiTargets : [];
    const candidateSet = new Set(
      [...ownedTargets, ...stateTargets].filter((t) => t !== 'antigravity' && SUPPORTED_TARGETS.includes(t)),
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

  return {
    ok: true,
    mode: 'clean-uninstall',
    homeDir: paths.homeDir,
    removed,
    hooksJson: hookStrip,
    multiAiUninstall,
    note: '未改动用户原有其他插件、其他 hooks 条目与已有 GEMINI.md',
  };
}

const UNINSTALL_ALLOWED_FLAGS = ['target-home', 'home', 'restore-backup', 'backup-dir'];

if (isMainEntry(import.meta.url)) {
  try {
    const { flags, targetHome } = parseCliArgs(process.argv.slice(2), UNINSTALL_ALLOWED_FLAGS);
    const res = runUninstall({
      kitRoot: KIT_ROOT,
      targetHome: targetHome || flags['target-home'],
      restoreBackup: Boolean(flags['restore-backup']),
      backupDir: flags['backup-dir'],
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
