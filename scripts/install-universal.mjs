import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  rmdirSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isCliArgError,
  isKnownLegacyAgentsRulesSha,
  isMainEntry,
  loadLegacyReleaseManifests,
  parseCliArgs as parseSharedCliArgs,
  PLUGIN_DIR_NAME,
  PLUGIN_VERSION,
  pruneEmptyDirs,
} from './lib/kit-utils.mjs';

export const BLOCK_START = '<!-- MENGREN-MASTER-STUDIO:START -->';
export const BLOCK_END = '<!-- MENGREN-MASTER-STUDIO:END -->';
export const UNIVERSAL_MANIFEST_NAME = '.studio-universal-manifest.json';
const ANTIGRAVITY_MANIFEST_NAME = '.studio-antigravity-manifest.json';
const ANTIGRAVITY_BACKUP_DIR_NAME = '.studio-antigravity-backup';
export const GUARD_MARKERS = [
  'studio-universal-guard.mjs',
  'studio-pre-tool-guard.mjs',
  'studio-delivery-gate-hook.mjs',
];
export const SUPPORTED_TARGETS = [
  'antigravity',
  'claude',
  'codex',
  'cursor',
  'deepseek',
  'kimi',
  'trae',
  'workbuddy',
  'copilot',
  'agents',
];

const THIS_DIR = dirname(fileURLToPath(new URL(import.meta.url)));
export const KIT_ROOT = resolve(THIS_DIR, '..');
export const BUNDLED_PLUGIN_SOURCE = join(KIT_ROOT, PLUGIN_DIR_NAME, 'mengren-master-studio');
export const BUNDLED_UNIVERSAL_GUARD = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-universal-guard.mjs');
export const BUNDLED_DELIVERY_GATE = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-delivery-gate-hook.mjs');
export const BUNDLED_PROBES = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-probes.mjs');
export const BUNDLED_RESOLVE_ROOT = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-resolve-root.mjs');

function backupHostFileOnce(hostDir, relName, absPath) {
  if (!existsSync(absPath)) return;
  const dst = join(hostDir, '.studio-pre-multi-backup', relName);
  if (existsSync(dst)) return;
  try {
    ensureDir(dirname(dst));
    copyFileSync(absPath, dst);
  } catch {}
}

function ensureDir(dirPath) {
  mkdirSync(dirPath, { recursive: true });
}

function samePhysicalPath(a, b) {
  if (!existsSync(a) || !existsSync(b)) {
    return resolve(a).toLowerCase() === resolve(b).toLowerCase();
  }
  try {
    return realpathSync(a).toLowerCase() === realpathSync(b).toLowerCase();
  } catch {
    return resolve(a).toLowerCase() === resolve(b).toLowerCase();
  }
}

function isSymlink(targetPath) {
  try {
    return lstatSync(targetPath).isSymbolicLink();
  } catch {
    return false;
  }
}

export function resolveDefaultSourceRoot(homeDir = homedir()) {
  const installedPlugin = join(resolve(homeDir), '.gemini', 'config', 'plugins', 'mengren-master-studio');
  if (existsSync(join(installedPlugin, 'plugin.json'))) {
    return installedPlugin;
  }
  return BUNDLED_PLUGIN_SOURCE;
}

export function resolveUniversalGuardScript(sourceRoot, homeDir = homedir()) {
  const globalGuard = join(resolve(homeDir), '.gemini', 'config', 'tools', 'studio-universal-guard.mjs');
  if (existsSync(globalGuard)) return globalGuard;
  if (existsSync(BUNDLED_UNIVERSAL_GUARD)) return BUNDLED_UNIVERSAL_GUARD;
  return join(sourceRoot, 'hooks', 'studio-pre-tool-guard.mjs');
}

export function resolveDeliveryGateScript(homeDir = homedir()) {
  const globalGate = join(resolve(homeDir), '.gemini', 'config', 'tools', 'studio-delivery-gate-hook.mjs');
  if (existsSync(globalGate)) return globalGate;
  return BUNDLED_DELIVERY_GATE;
}

export function resolveProbesScript(homeDir = homedir()) {
  const globalProbes = join(resolve(homeDir), '.gemini', 'config', 'tools', 'studio-probes.mjs');
  if (existsSync(globalProbes)) return globalProbes;
  return BUNDLED_PROBES;
}

export function removeEntrySafely(targetPath) {
  let stat;
  try {
    stat = lstatSync(targetPath);
  } catch {
    return false;
  }
  if (stat.isSymbolicLink()) {
    try {
      unlinkSync(targetPath);
    } catch {
      rmdirSync(targetPath);
    }
    return true;
  }
  if (stat.isDirectory()) {
    rmSync(targetPath, { recursive: true, force: true });
    return true;
  }
  unlinkSync(targetPath);
  return true;
}

function removeDirIfEmpty(dirPath) {
  try {
    if (existsSync(dirPath) && readdirSync(dirPath).length === 0) {
      rmdirSync(dirPath);
    }
  } catch {}
}

export function listSourceSkills(sourceRoot) {
  const skillsRoot = join(sourceRoot, 'skills');
  if (!existsSync(skillsRoot)) return [];
  return readdirSync(skillsRoot, { withFileTypes: true })
    .filter((d) => d.isDirectory() && d.name.startsWith('pstack-') && existsSync(join(skillsRoot, d.name, 'SKILL.md')))
    .map((d) => d.name)
    .sort();
}

export function listSourceAgents(sourceRoot) {
  const agentsRoot = join(sourceRoot, 'agents');
  if (!existsSync(agentsRoot)) return [];
  return readdirSync(agentsRoot, { withFileTypes: true })
    .filter((d) => d.isFile() && d.name.startsWith('pstack-') && d.name.endsWith('.md'))
    .map((d) => d.name)
    .sort();
}

function sha256FileSafe(absPath) {
  try {
    return createHash('sha256').update(readFileSync(absPath)).digest('hex');
  } catch {
    return '';
  }
}

function validateSourceRoot(sourceRoot) {
  const required = [
    join(sourceRoot, 'plugin.json'),
    join(sourceRoot, 'rules', 'AGENTS.md'),
    join(sourceRoot, 'skills', 'pstack-mode', 'SKILL.md'),
    join(sourceRoot, 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs'),
  ];
  for (const p of required) {
    if (!existsSync(p)) {
      throw new Error(`INVALID_SOURCE_ROOT:${sourceRoot} (missing ${relative(sourceRoot, p).replace(/\\/g, '/')})`);
    }
  }
}

function loadHostManifest(hostRoot) {
  const mp = join(hostRoot, UNIVERSAL_MANIFEST_NAME);
  if (!existsSync(mp)) return null;
  try {
    const parsed = JSON.parse(readFileSync(mp, 'utf8').replace(/^\uFEFF/, ''));
    if (parsed && typeof parsed === 'object') return parsed;
  } catch {}
  return null;
}

function sha256Text(text) {
  return createHash('sha256')
    .update(Buffer.from(String(text), 'utf8'))
    .digest('hex');
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function validateHostHooksShape(target, filePath, doc) {
  if (!isPlainObject(doc)) {
    throw new Error(`INVALID_HOST_CONFIG_SHAPE:${target}:${filePath}:root_must_be_object`);
  }
  if (doc.hooks !== undefined) {
    if (!isPlainObject(doc.hooks)) {
      throw new Error(`INVALID_HOST_CONFIG_SHAPE:${target}:${filePath}:hooks_must_be_object`);
    }
    if (target === 'claude') {
      for (const ev of ['PreToolUse', 'PostToolUse', 'Stop']) {
        if (doc.hooks[ev] !== undefined && !Array.isArray(doc.hooks[ev])) {
          throw new Error(`INVALID_HOST_CONFIG_SHAPE:claude:${filePath}:hooks.${ev}_must_be_array`);
        }
      }
    } else if (target === 'cursor') {
      if (doc.hooks.beforeShellExecution !== undefined && !Array.isArray(doc.hooks.beforeShellExecution)) {
        throw new Error(`INVALID_HOST_CONFIG_SHAPE:cursor:${filePath}:hooks.beforeShellExecution_must_be_array`);
      }
    }
  }
}

function createEmptyManifest(version = PLUGIN_VERSION) {
  return { schema: 1, version, skills: {}, files: {}, mdMeta: {} };
}

function saveHostManifest(hostRoot, manifest) {
  ensureDir(hostRoot);
  manifest.updatedAt = new Date().toISOString();
  writeFileSync(join(hostRoot, UNIVERSAL_MANIFEST_NAME), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
}

function removeHostManifest(hostRoot) {
  removeEntrySafely(join(hostRoot, UNIVERSAL_MANIFEST_NAME));
}

function walkFilesRel(dir, base = dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const ent of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = join(dir, ent.name);
    if (ent.isDirectory()) walkFilesRel(full, base, out);
    else if (ent.isFile()) out.push(relative(base, full).replace(/\\/g, '/'));
  }
  return out;
}

function backupOwnedConflict(hostRoot, relBackup, absPath) {
  if (!existsSync(absPath)) return null;
  const dst = join(hostRoot, '.studio-pre-multi-backup', relBackup);
  if (!existsSync(dst)) {
    ensureDir(dirname(dst));
    copyFileSync(absPath, dst);
  }
  return relBackup.replace(/\\/g, '/');
}

function syncFileOwned(srcFile, dstFile, relKey, hostRoot, manifest, { preserveExistingUser = false } = {}) {
  ensureDir(dirname(dstFile));
  if (samePhysicalPath(srcFile, dstFile)) return 'in-place';
  if (!manifest.files || typeof manifest.files !== 'object') manifest.files = {};
  const prevRec = manifest.files[relKey] || null;
  const srcSha = sha256FileSafe(srcFile);

  if (existsSync(dstFile) && !isSymlink(dstFile)) {
    const curSha = sha256FileSafe(dstFile);
    if (!prevRec) {
      if (preserveExistingUser) {
        const backupRel = backupOwnedConflict(hostRoot, join('owned', relKey), dstFile);
        manifest.files[relKey] = {
          owned: false,
          existedBefore: true,
          preservedUserFile: true,
          backupRel,
          sha256: curSha,
        };
        return 'preserved-user';
      }
      const backupRel = backupOwnedConflict(hostRoot, join('owned', relKey), dstFile);
      copyFileSync(srcFile, dstFile);
      manifest.files[relKey] = { owned: true, existedBefore: true, backupRel, sha256: srcSha };
      return 'copy-backed-up';
    }
    if (prevRec.owned === false) {
      return 'preserved-user';
    }
    if (prevRec.sha256 && curSha !== prevRec.sha256 && curSha !== srcSha) {
      const backupRel = backupOwnedConflict(hostRoot, join('user-modified', relKey), dstFile);
      if (preserveExistingUser) {
        manifest.files[relKey] = {
          ...prevRec,
          owned: false,
          userModified: true,
          userModifiedBackupRel: backupRel,
          sha256: curSha,
        };
        return 'preserved-user-modified';
      }
    }
  }
  if (isSymlink(dstFile)) removeEntrySafely(dstFile);
  copyFileSync(srcFile, dstFile);
  manifest.files[relKey] = {
    owned: true,
    existedBefore: Boolean(prevRec?.existedBefore),
    backupRel: prevRec?.backupRel || null,
    sha256: srcSha,
  };
  return 'copy';
}

function writeManagedTextFileOwned(dstFile, content, relKey, hostRoot, manifest, { preserveExistingUser = true } = {}) {
  ensureDir(dirname(dstFile));
  if (!manifest.files || typeof manifest.files !== 'object') manifest.files = {};
  const prevRec = manifest.files[relKey] || null;
  const contentSha = sha256Text(content);

  if (existsSync(dstFile) && !isSymlink(dstFile)) {
    const curSha = sha256FileSafe(dstFile);
    if (!prevRec) {
      if (preserveExistingUser) {
        const backupRel = backupOwnedConflict(hostRoot, join('owned', relKey), dstFile);
        manifest.files[relKey] = {
          owned: false,
          existedBefore: true,
          preservedUserFile: true,
          backupRel,
          sha256: curSha,
        };
        return 'preserved-user';
      }
      const backupRel = backupOwnedConflict(hostRoot, join('owned', relKey), dstFile);
      writeFileSync(dstFile, content, 'utf8');
      manifest.files[relKey] = {
        owned: true,
        existedBefore: true,
        backupRel,
        originalSha256: curSha,
        sha256: contentSha,
      };
      return 'written-backed-up';
    }
    if (prevRec.owned === false) {
      return 'preserved-user';
    }
    if (prevRec.sha256 && curSha !== prevRec.sha256 && curSha !== contentSha) {
      const backupRel = backupOwnedConflict(hostRoot, join('user-modified', relKey), dstFile);
      if (preserveExistingUser) {
        manifest.files[relKey] = {
          ...prevRec,
          owned: false,
          userModified: true,
          userModifiedBackupRel: backupRel,
          sha256: curSha,
        };
        return 'preserved-user-modified';
      }
    }
  }
  if (isSymlink(dstFile)) throw new Error(`USER_SYMLINK_CONFLICT:${dstFile}`);
  writeFileSync(dstFile, content, 'utf8');
  manifest.files[relKey] = {
    owned: true,
    existedBefore: Boolean(prevRec?.existedBefore),
    backupRel: prevRec?.backupRel || null,
    sha256: contentSha,
  };
  return 'written';
}

function removeOwnedFile(dstFile, relKey, hostRoot, manifest) {
  if (!manifest || !manifest.files || !manifest.files[relKey]) return false;
  const rec = manifest.files[relKey];
  if (rec.owned === false) return false;
  const existsNow = existsSync(dstFile) || isSymlink(dstFile);
  if (existsNow && !isSymlink(dstFile) && rec.sha256) {
    const curSha = sha256FileSafe(dstFile);
    if (curSha && curSha !== rec.sha256) return false;
  }
  if (rec.existedBefore && rec.backupRel) {
    const bSrc = join(hostRoot, '.studio-pre-multi-backup', rec.backupRel);
    if (existsSync(bSrc)) {
      ensureDir(dirname(dstFile));
      copyFileSync(bSrc, dstFile);
      return true;
    }
    return false;
  }
  if (!existsNow) return false;
  return removeEntrySafely(dstFile);
}

function mergeOwnedSkillFilesPreservingExistingDir(hostRoot, name, srcSkillDir, dstSkillDir, dstIsLink, prevRec) {
  if (dstIsLink) removeEntrySafely(dstSkillDir);
  ensureDir(dstSkillDir);
  const prevOwned = prevRec?.ownedFiles && typeof prevRec.ownedFiles === 'object' ? prevRec.ownedFiles : {};
  const nextOwned = {};
  for (const rel of walkFilesRel(srcSkillDir)) {
    const srcFile = join(srcSkillDir, rel);
    const dstFile = join(dstSkillDir, rel);
    const srcSha = sha256FileSafe(srcFile);
    const prevF = prevOwned[rel] || null;
    if (prevF && prevF.owned === false) {
      nextOwned[rel] = { ...prevF };
      continue;
    }
    let existedBefore = Boolean(prevF?.existedBefore);
    let backupRel = prevF?.backupRel || null;
    let originalSha256 = prevF?.originalSha256 || null;
    if (existsSync(dstFile) && !isSymlink(dstFile)) {
      const curSha = sha256FileSafe(dstFile);
      if (!prevF) {
        existedBefore = true;
        originalSha256 = curSha;
        backupRel = backupOwnedConflict(hostRoot, join('owned', 'skills', name, rel), dstFile);
      } else if (prevF.sha256 && curSha !== prevF.sha256 && curSha !== srcSha) {
        const userModifiedBackupRel = backupOwnedConflict(
          hostRoot,
          join('user-modified', 'skills', name, rel),
          dstFile,
        );
        nextOwned[rel] = {
          ...prevF,
          owned: false,
          userModified: true,
          userModifiedBackupRel,
          sha256: curSha,
        };
        continue;
      }
    }
    ensureDir(dirname(dstFile));
    if (isSymlink(dstFile)) throw new Error(`USER_SYMLINK_CONFLICT:${dstFile}`);
    copyFileSync(srcFile, dstFile);
    nextOwned[rel] = {
      owned: true,
      sha256: srcSha,
      existedBefore,
      backupRel,
      ...(originalSha256 ? { originalSha256 } : {}),
    };
  }
  return nextOwned;
}

function isOwnedPluginSymlink(srcDir, dstDir, prevRec) {
  if (!isSymlink(dstDir)) return false;
  if (prevRec?.isLink === true) return true;
  return samePhysicalPath(srcDir, dstDir);
}

function mountSkillsOwned(sourceRoot, skillsDestDir, mode, hostRoot, manifest) {
  const skills = listSourceSkills(sourceRoot);
  if (!manifest.skills || typeof manifest.skills !== 'object') manifest.skills = {};
  const modes = new Set();
  for (const name of skills) {
    const srcSkillDir = join(sourceRoot, 'skills', name);
    const dstSkillDir = join(skillsDestDir, name);
    if (!isSymlink(dstSkillDir) && samePhysicalPath(srcSkillDir, dstSkillDir)) {
      modes.add('in-place');
      continue;
    }
    const prevRec = manifest.skills[name] || null;
    const dstExists = existsSync(dstSkillDir) || isSymlink(dstSkillDir);
    const dstIsLink = isSymlink(dstSkillDir);
    if (dstIsLink && !isOwnedPluginSymlink(srcSkillDir, dstSkillDir, prevRec)) {
      throw new Error(`USER_SYMLINK_CONFLICT:${dstSkillDir}`);
    }
    const dirExistedBefore = prevRec ? Boolean(prevRec.dirExistedBefore) : dstExists && !dstIsLink;

    if (mode === 'link' && (!dstExists || (dstIsLink && isOwnedPluginSymlink(srcSkillDir, dstSkillDir, prevRec)))) {
      ensureDir(dirname(dstSkillDir));
      if (dstIsLink) removeEntrySafely(dstSkillDir);
      try {
        const linkType = process.platform === 'win32' ? 'junction' : 'dir';
        symlinkSync(srcSkillDir, dstSkillDir, linkType);
        manifest.skills[name] = { mode: linkType, isLink: true, dirExistedBefore: false, ownedFiles: {} };
        modes.add(linkType);
        continue;
      } catch {}
    }

    const nextOwned = mergeOwnedSkillFilesPreservingExistingDir(
      hostRoot,
      name,
      srcSkillDir,
      dstSkillDir,
      dstIsLink,
      prevRec,
    );
    const effectiveMode = mode === 'link' ? (dstExists ? 'copy-preserve-user' : 'copy-fallback') : 'copy';
    manifest.skills[name] = { mode: effectiveMode, isLink: false, dirExistedBefore, ownedFiles: nextOwned };
    modes.add(effectiveMode);
  }
  return { count: skills.length, mode: [...modes].join(',') || mode };
}

function unmountSkillsOwned(skillsDestDir, hostRoot, manifest) {
  if (!manifest || !manifest.skills || typeof manifest.skills !== 'object') return 0;
  let removed = 0;
  for (const [name, rec] of Object.entries(manifest.skills)) {
    const dstSkillDir = join(skillsDestDir, name);
    if (!existsSync(dstSkillDir) && !isSymlink(dstSkillDir)) continue;
    if (isSymlink(dstSkillDir)) {
      if (rec.isLink === true && removeEntrySafely(dstSkillDir)) removed += 1;
      continue;
    }
    const ownedFiles = rec.ownedFiles && typeof rec.ownedFiles === 'object' ? rec.ownedFiles : {};
    let touchedAny = false;
    for (const [rel, f] of Object.entries(ownedFiles)) {
      if (!f || f.owned === false) continue;
      const dstFile = join(dstSkillDir, rel);
      const existsNow = existsSync(dstFile) || isSymlink(dstFile);
      if (existsNow && !isSymlink(dstFile) && f.sha256) {
        const curSha = sha256FileSafe(dstFile);
        if (curSha && curSha !== f.sha256) continue;
      }
      if (f.existedBefore && f.backupRel) {
        const bSrc = join(hostRoot, '.studio-pre-multi-backup', f.backupRel);
        if (existsSync(bSrc)) {
          ensureDir(dirname(dstFile));
          copyFileSync(bSrc, dstFile);
          touchedAny = true;
        }
        continue;
      }
      if (!existsNow) continue;
      if (removeEntrySafely(dstFile)) touchedAny = true;
    }
    pruneEmptyDirs(dstSkillDir);
    if (touchedAny || !existsSync(dstSkillDir)) removed += 1;
  }
  pruneEmptyDirs(skillsDestDir);
  return removed;
}

function inspectModeEngineHealth(sourceRoot, skillsDestDir) {
  const srcModeDir = join(sourceRoot, 'skills', 'pstack-mode');
  const dstModeDir = join(skillsDestDir, 'pstack-mode');
  const requiredModules = walkFilesRel(srcModeDir).filter((rel) => rel.endsWith('.mjs'));
  const missingModules = [];
  const brokenModules = [];
  const brokenOptionalModules = [];

  if (!existsSync(dstModeDir) && !isSymlink(dstModeDir)) {
    return {
      engineRunnable: false,
      filesComplete: false,
      syntaxAndImportsValid: false,
      capabilityOk: false,
      missingModules: requiredModules,
      brokenModules,
      brokenOptionalModules,
    };
  }
  if (isSymlink(dstModeDir) && !samePhysicalPath(srcModeDir, dstModeDir)) {
    return {
      engineRunnable: false,
      filesComplete: false,
      syntaxAndImportsValid: false,
      capabilityOk: false,
      unownedLink: true,
      missingModules,
      brokenModules: ['skills/pstack-mode(UNOWNED_SYMLINK)'],
      brokenOptionalModules,
    };
  }

  const absModules = [];
  for (const rel of requiredModules) {
    const abs = join(dstModeDir, ...rel.split('/'));
    let ok = false;
    try {
      if (existsSync(abs)) {
        const lst = lstatSync(abs);
        if (lst.isSymbolicLink() && !samePhysicalPath(join(srcModeDir, ...rel.split('/')), abs)) {
          brokenModules.push(`${rel}(UNOWNED_SYMLINK)`);
          continue;
        }
        const st = statSync(abs);
        ok = st.isFile() && st.size > 0;
      }
    } catch {}
    if (!ok) missingModules.push(rel);
    else absModules.push({ rel, abs });
  }

  const enginePath = join(dstModeDir, 'scripts', 'studio-engine.mjs');
  let syntaxAndImportsValid = false;
  let capabilityOk = false;

  if (
    missingModules.length === 0 &&
    brokenModules.length === 0 &&
    requiredModules.length > 0 &&
    existsSync(enginePath)
  ) {
    const checkScript = [
      "import { pathToFileURL } from 'node:url';",
      'const items = JSON.parse(process.argv[1]);',
      'const broken = [];',
      'for (const item of items) {',
      '  try {',
      '    const mod = await import(pathToFileURL(item.abs).href);',
      '    if (item.rel === "scripts/studio-engine.mjs") {',
      '      if (typeof mod.runStudioEngineCli !== "function" || typeof mod.auditQaReport !== "function" || typeof mod.evaluateTaskDelivery !== "function") {',
      '        broken.push({ rel: item.rel, err: "MISSING_ENGINE_EXPORTS" });',
      '      }',
      '    } else if (item.rel === "hooks/gate-entry.mjs") {',
      '      if (typeof mod.evaluatePreToolGate !== "function" || typeof mod.evaluatePostToolGate !== "function" || typeof mod.evaluateStopGate !== "function") {',
      '        broken.push({ rel: item.rel, err: "MISSING_GATE_ENTRY_EXPORTS" });',
      '      }',
      '    } else if (item.rel === "probes/gui-evidence.mjs") {',
      '      if (typeof mod.verifyGuiSnapshotSync !== "function" || typeof mod.captureAndVerifyGuiEvidence !== "function") {',
      '        broken.push({ rel: item.rel, err: "MISSING_PROBE_EXPORTS" });',
      '      }',
      '    }',
      '  } catch (e) {',
      '    broken.push({ rel: item.rel, err: String(e?.message || e).slice(0, 160) });',
      '  }',
      '}',
      'process.stdout.write(JSON.stringify({ ok: broken.length === 0, broken }));',
    ].join('\n');

    const modProbe = spawnSync(
      process.execPath,
      ['--input-type=module', '-e', checkScript, JSON.stringify(absModules)],
      {
        encoding: 'utf8',
        windowsHide: true,
        timeout: 12000,
        env: { ...process.env, STUDIO_HOOK_DISABLE_LOG: '1', STUDIO_DISABLE_COLLAB_LOG: '1' },
      },
    );
    if (modProbe.status === 0 && !modProbe.error) {
      try {
        const parsed = JSON.parse((modProbe.stdout || '').trim());
        if (parsed && Array.isArray(parsed.broken)) {
          for (const b of parsed.broken) {
            if (b.rel.startsWith('profiles/')) brokenOptionalModules.push(`${b.rel}:${b.err}`);
            else brokenModules.push(`${b.rel}:${b.err}`);
          }
          syntaxAndImportsValid =
            parsed.ok === true && brokenModules.length === 0 && brokenOptionalModules.length === 0;
        }
      } catch {
        brokenModules.push('module-probe:INVALID_JSON_OUTPUT');
      }
    } else {
      brokenModules.push(`module-probe:${String(modProbe.stderr || modProbe.error || modProbe.status).slice(0, 160)}`);
    }

    const helpProbe = spawnSync(process.execPath, [enginePath, '--help'], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 5000,
      env: { ...process.env, STUDIO_HOOK_DISABLE_LOG: '1' },
    });
    const helpOut = String(helpProbe.stdout || '');
    capabilityOk =
      helpProbe.status === 0 &&
      !helpProbe.error &&
      !/ERR_MODULE_NOT_FOUND|SyntaxError/.test(helpProbe.stderr || '') &&
      helpOut.includes('studio-engine.mjs') &&
      helpOut.includes('intake') &&
      helpOut.includes('verify-delivery') &&
      helpOut.includes('audit-qa-report') &&
      helpOut.includes('freeze-and-verify');
  }

  return {
    engineRunnable:
      missingModules.length === 0 &&
      brokenModules.length === 0 &&
      brokenOptionalModules.length === 0 &&
      syntaxAndImportsValid &&
      capabilityOk,
    filesComplete: missingModules.length === 0,
    syntaxAndImportsValid,
    capabilityOk,
    missingModules,
    brokenModules,
    brokenOptionalModules,
  };
}

function inspectMountedSkillsHealth(sourceRoot, skillsDestDir) {
  const skills = listSourceSkills(sourceRoot);
  const skillsMounted = skills.filter((n) => existsSync(join(skillsDestDir, n, 'SKILL.md'))).length;
  const registered = skills.length > 0 && skillsMounted === skills.length;
  const {
    engineRunnable,
    filesComplete,
    syntaxAndImportsValid,
    capabilityOk,
    missingModules,
    brokenModules,
    brokenOptionalModules,
  } = inspectModeEngineHealth(sourceRoot, skillsDestDir);
  let versionMatched = false;
  try {
    const srcVer = JSON.parse(readFileSync(join(sourceRoot, 'plugin.json'), 'utf8')).version || PLUGIN_VERSION;
    const dstSkillMd = join(skillsDestDir, 'pstack-mode', 'SKILL.md');
    versionMatched = existsSync(dstSkillMd) && readFileSync(dstSkillMd, 'utf8').includes(`v${srcVer}`);
  } catch {}
  return {
    total: skills.length,
    skillsMounted,
    registered,
    engineRunnable,
    filesComplete,
    syntaxAndImportsValid,
    capabilityOk,
    versionMatched,
    missingModules,
    brokenModules,
    brokenOptionalModules,
  };
}

function countMountedSkills(sourceRoot, skillsDestDir) {
  return listSourceSkills(sourceRoot).filter((n) => existsSync(join(skillsDestDir, n, 'SKILL.md'))).length;
}

function stripOneTrailingNewline(str) {
  if (str.endsWith('\r\n')) return str.slice(0, -2);
  if (str.endsWith('\n')) return str.slice(0, -1);
  return str;
}

function stripOneLeadingNewline(str) {
  if (str.startsWith('\r\n')) return str.slice(2);
  if (str.startsWith('\n')) return str.slice(1);
  return str;
}

function findAllIndices(haystack, needle) {
  const out = [];
  let pos = 0;
  while (pos <= haystack.length) {
    const idx = haystack.indexOf(needle, pos);
    if (idx === -1) break;
    out.push(idx);
    pos = idx + needle.length;
  }
  return out;
}

let cachedLegacyManifests = null;
function getLegacyManifests() {
  if (!cachedLegacyManifests) {
    cachedLegacyManifests = loadLegacyReleaseManifests(KIT_ROOT);
  }
  return cachedLegacyManifests;
}

const KNOWN_BLOCK_HEADER_LINE_RES = [
  /^> \*\*猛人大师研发工坊 v\d+\.\d+\.\d+（通用插件自动同步块，请勿手改起止标记）\*\*$/,
  /^> - 当前宿主为 /,
  /^> - 确定性治理引擎路径：`[^`\r\n]+`$/,
  /^> - 内置 GUI 标准探针：`[^`\r\n]+`(?:（及全局 `tools\/studio-probes\.mjs`）)?$/,
  /^> - 五岗角色定义目录：`[^`\r\n]+`$/,
  /^> - v\d+\.\d+\.\d+ /,
  /^> - 六位一体实名播报/,
  /^> - 反假绿 /,
  /^> - 严禁打补丁/,
];

function isProvenUnmodifiedManagedBlock(blockText, { sourceRoot = BUNDLED_PLUGIN_SOURCE } = {}) {
  const norm = String(blockText || '').replace(/\r\n/g, '\n');
  if (!norm.startsWith(`${BLOCK_START}\n`) || !norm.endsWith(`\n${BLOCK_END}`)) return false;
  const inner = norm.slice(BLOCK_START.length + 1, norm.length - BLOCK_END.length - 1);
  const splitIdx = inner.indexOf('\n\n');
  if (splitIdx === -1) return false;
  const headerLines = inner.slice(0, splitIdx).split('\n');
  const coreBody = inner.slice(splitIdx + 2).trim();
  if (headerLines.length < 4 || headerLines.length > 14) return false;
  if (!KNOWN_BLOCK_HEADER_LINE_RES[0].test(headerLines[0])) return false;
  for (let i = 1; i < headerLines.length; i++) {
    const line = headerLines[i];
    if (!KNOWN_BLOCK_HEADER_LINE_RES.slice(1).some((re) => re.test(line))) return false;
  }
  const coreSha = sha256Text(coreBody);
  try {
    const curAgentsPath = join(sourceRoot || BUNDLED_PLUGIN_SOURCE, 'rules', 'AGENTS.md');
    if (existsSync(curAgentsPath)) {
      const curSha = sha256Text(readFileSync(curAgentsPath, 'utf8').replace(/\r\n/g, '\n').trim());
      if (coreSha === curSha) return true;
    }
  } catch {}
  return isKnownLegacyAgentsRulesSha(getLegacyManifests(), coreSha);
}

export function inspectManagedBlockState(
  content,
  expectedBlockSha = null,
  { sourceRoot = BUNDLED_PLUGIN_SOURCE } = {},
) {
  const text = String(content ?? '');
  const startIndices = findAllIndices(text, BLOCK_START);
  const endIndices = findAllIndices(text, BLOCK_END);
  if (startIndices.length === 0 && endIndices.length === 0) {
    return { state: 'none' };
  }
  if (startIndices.length !== 1 || endIndices.length !== 1 || startIndices[0] >= endIndices[0]) {
    const reason =
      startIndices.length === 1 && endIndices.length === 0
        ? 'UNCLOSED_START_MARKER'
        : startIndices.length === 0 && endIndices.length === 1
          ? 'ORPHAN_END_MARKER'
          : startIndices.length > 1 || endIndices.length > 1
            ? 'DUPLICATE_OR_NESTED_MARKERS'
            : 'REVERSED_MARKERS';
    return { state: 'malformed', reason, startIndices, endIndices };
  }
  const start = startIndices[0];
  const end = endIndices[0];
  const blockSlice = text.slice(start, end + BLOCK_END.length);
  const blockSha256 = sha256Text(blockSlice);
  if (expectedBlockSha) {
    if (blockSha256 !== expectedBlockSha) {
      return {
        state: 'user_modified',
        reason: 'MANAGED_BLOCK_USER_MODIFIED',
        start,
        end,
        blockSha256,
        expectedBlockSha,
      };
    }
  } else if (!isProvenUnmodifiedManagedBlock(blockSlice, { sourceRoot })) {
    return {
      state: 'user_modified',
      reason: 'MANAGED_BLOCK_USER_MODIFIED',
      start,
      end,
      blockSha256,
      expectedBlockSha: null,
    };
  }
  return { state: 'valid_single', start, end, blockSha256 };
}

export function upsertManagedBlock(
  existingContent,
  innerContent,
  { expectedBlockSha = null, filePath = '', sourceRoot = BUNDLED_PLUGIN_SOURCE } = {},
) {
  const info = inspectManagedBlockState(existingContent, expectedBlockSha, { sourceRoot });
  if (info.state === 'malformed') {
    throw new Error(`MANAGED_BLOCK_MALFORMED:${filePath || 'inline'}:${info.reason}`);
  }
  if (info.state === 'user_modified') {
    throw new Error(`MANAGED_BLOCK_USER_MODIFIED:${filePath || 'inline'}`);
  }
  const eol = existingContent.includes('\r\n') ? '\r\n' : '\n';
  const normalizedInner = innerContent.trim().replace(/\r?\n/g, eol);
  const block = `${BLOCK_START}${eol}${normalizedInner}${eol}${BLOCK_END}`;
  if (info.state === 'valid_single') {
    return existingContent.slice(0, info.start) + block + existingContent.slice(info.end + BLOCK_END.length);
  }
  if (existingContent.length === 0) {
    return `${block}${eol}`;
  }
  if (/\r?\n$/.test(existingContent)) {
    return `${existingContent}${eol}${block}${eol}`;
  }
  return `${existingContent}${eol}${eol}${block}${eol}`;
}

export function removeManagedBlock(
  existingContent,
  { hadTrailingNewline = null, expectedBlockSha = null, sourceRoot = BUNDLED_PLUGIN_SOURCE } = {},
) {
  const info = inspectManagedBlockState(existingContent, expectedBlockSha, { sourceRoot });
  if (info.state === 'none') {
    return { changed: false, content: existingContent };
  }
  if (info.state === 'malformed' || info.state === 'user_modified') {
    return { changed: false, content: existingContent, conflict: info.reason };
  }
  let before = existingContent.slice(0, info.start);
  let after = stripOneLeadingNewline(existingContent.slice(info.end + BLOCK_END.length));

  if (before.length > 0 && after.length === 0) {
    if (hadTrailingNewline === false) {
      before = stripOneTrailingNewline(stripOneTrailingNewline(before));
    } else {
      before = stripOneTrailingNewline(before);
    }
    return { changed: true, content: before };
  }
  if (before.length === 0 && after.length > 0) {
    after = stripOneLeadingNewline(after);
    return { changed: true, content: after };
  }
  if (before.length > 0 && after.length > 0) {
    if (/\r?\n$/.test(before) && /^\r?\n/.test(after)) {
      after = stripOneLeadingNewline(after);
    }
    return { changed: true, content: before + after };
  }
  return { changed: true, content: '' };
}

function upsertManagedMarkdownFile(
  filePath,
  innerContent,
  manifest = null,
  relKey = null,
  sourceRoot = BUNDLED_PLUGIN_SOURCE,
) {
  ensureDir(dirname(filePath));
  if (isSymlink(filePath)) {
    throw new Error(`USER_SYMLINK_CONFLICT:${filePath}`);
  }
  if (existsSync(filePath) && lstatSync(filePath).isDirectory()) {
    throw new Error(`TARGET_FILE_IS_DIRECTORY:${filePath}`);
  }
  const existed = existsSync(filePath);
  const existing = existed ? readFileSync(filePath, 'utf8') : '';
  const prevMeta = manifest && relKey && isPlainObject(manifest.mdMeta?.[relKey]) ? manifest.mdMeta[relKey] : null;
  const nextContent = upsertManagedBlock(existing, innerContent, {
    expectedBlockSha: prevMeta?.blockSha256 || null,
    filePath,
    sourceRoot,
  });
  const nextInfo = inspectManagedBlockState(nextContent, null, { sourceRoot });
  if (manifest && relKey) {
    if (!manifest.mdMeta || typeof manifest.mdMeta !== 'object') manifest.mdMeta = {};
    const hadTrailingNewline = prevMeta
      ? Boolean(prevMeta.hadTrailingNewline)
      : existed
        ? /\r?\n$/.test(existing)
        : true;
    manifest.mdMeta[relKey] = {
      hadTrailingNewline,
      blockSha256: nextInfo.blockSha256 || null,
    };
  }
  writeFileSync(filePath, nextContent, 'utf8');
}

function inspectManagedMarkdownUninstallConflict(
  filePath,
  manifest = null,
  relKey = null,
  sourceRoot = BUNDLED_PLUGIN_SOURCE,
) {
  if (!existsSync(filePath)) return null;
  if (!isSymlink(filePath) && lstatSync(filePath).isDirectory()) return null;
  const meta = manifest && relKey && isPlainObject(manifest.mdMeta?.[relKey]) ? manifest.mdMeta[relKey] : null;
  const expectedBlockSha = meta?.blockSha256 || null;
  const info = inspectManagedBlockState(readFileSync(filePath, 'utf8'), expectedBlockSha, { sourceRoot });
  if (info.state === 'malformed' || info.state === 'user_modified') {
    return { path: filePath, key: relKey || filePath, reason: info.reason, state: info.state };
  }
  return null;
}

function cleanManagedMarkdownFile(filePath, manifest = null, relKey = null, sourceRoot = BUNDLED_PLUGIN_SOURCE) {
  if (!existsSync(filePath)) return false;
  if (!isSymlink(filePath) && lstatSync(filePath).isDirectory()) return false;
  const meta = manifest && relKey && isPlainObject(manifest.mdMeta?.[relKey]) ? manifest.mdMeta[relKey] : null;
  const hadTrailingNewline = meta && typeof meta.hadTrailingNewline === 'boolean' ? meta.hadTrailingNewline : null;
  const expectedBlockSha = meta?.blockSha256 || null;
  const res = removeManagedBlock(readFileSync(filePath, 'utf8'), { hadTrailingNewline, expectedBlockSha, sourceRoot });
  if (res.changed) {
    writeFileSync(filePath, res.content, 'utf8');
    return true;
  }
  return false;
}

function buildHostRulesContent(sourceRoot, hostName) {
  const coreRules = readFileSync(join(sourceRoot, 'rules', 'AGENTS.md'), 'utf8').trim();
  const enginePath = join(sourceRoot, 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs');
  const agentsDir = join(sourceRoot, 'agents');
  const hostHints = {
    claude:
      '当前宿主为 Claude Code：终端命令使用 Bash 工具，子智能体位于 ~/.claude/agents/pstack-*.md，技能位于 ~/.claude/skills/pstack-*。',
    codex:
      '当前宿主为 OpenAI Codex：终端命令直接执行本地 shell，技能位于 ~/.codex/skills/pstack-*，各角色规范见源码 agents 目录。',
    cursor:
      '当前宿主为 Cursor：终端命令通过 Cursor Terminal 执行，技能位于 .cursor/skills/pstack-*，子智能体位于 .cursor/agents/pstack-*.md。',
    deepseek:
      '当前宿主为 DeepSeek Harness：技能已挂载至 ~/.dsh/skills/pstack-* 及默认工作区 .agents/skills，请通过本地终端调用确定性治理引擎。',
    kimi: '当前宿主为 Kimi（Kimi Desktop / Kimi CLI）：技能已挂载至 ~/.kimi/skills/pstack-* 与 ~/.kimi-work/skills/pstack-*，请通过终端执行验证与治理引擎。',
    trae: '当前宿主为 Trae CN：技能已挂载至 ~/.trae-cn/skills/pstack-*，规则位于 ~/.trae-cn/rules/mengren-master-studio.md。',
    workbuddy:
      '当前宿主为 WorkBuddy AI / CodeBuddy：技能已挂载至 ~/.workbuddy-ai/skills/pstack-*，规则位于 ~/.workbuddy-ai/rules/mengren-master-studio.md。',
    copilot:
      '当前宿主为 GitHub Copilot：全局指令位于 ~/.copilot/copilot-instructions.md，技能已挂载至 ~/.copilot/skills/pstack-*。',
  };
  const hint = hostHints[hostName] || `当前宿主为 ${hostName}。`;
  const verTag = `v${PLUGIN_VERSION}`;
  return [
    `> **猛人大师研发工坊 ${verTag}（通用插件自动同步块，请勿手改起止标记）**`,
    `> - ${hint}`,
    `> - 确定性治理引擎路径：\`${enginePath}\``,
    `> - 内置 GUI 标准探针：\`${join(sourceRoot, 'probes', 'gui-evidence.mjs')}\`（及全局 \`tools/studio-probes.mjs\`）`,
    `> - 五岗角色定义目录：\`${agentsDir}\``,
    `> - ${verTag} 信任根架构：本地护栏 + 事后快照篡改检出 + 服务端 CI 分支保护终审；支持通用内核 + 可选领域 Profile、三层指纹隔离、Quick/Release 双轨、连败早停与合法阻塞直通车（\`studio-engine.mjs report-blocker\`），严禁打补丁式特判。`,
    `> - 六位一体实名播报与异常即红灯：总管统筹 + 架构/研发/洁癖/质检四岗实名派单回报 + 确定性引擎落盘；任何报错、强杀、超时或证据异常立即判定红灯，严禁瞒报或把未验证当通过。`,
    `> - 反假绿 4.0 确定性审计与门禁 9 视觉目检红线：质检报告经 \`studio-engine.mjs audit-qa-report\` 校验真窗像素截图与零乱码文本，签发 \`schema: 5\` 视觉防伪回执并由研发总管或 QA 通过 \`read_file\` 完成门禁 9 视觉目检。`,
    '',
    coreRules,
  ].join('\n');
}

function readJsonOrEmpty(filePath) {
  if (!existsSync(filePath)) return {};
  const raw = readFileSync(filePath, 'utf8')
    .replace(/^\uFEFF/, '')
    .trim();
  if (!raw) return {};
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`INVALID_JSON_OBJECT:${filePath}`);
  }
  return parsed;
}

function writeJsonPretty(filePath, data) {
  ensureDir(dirname(filePath));
  writeFileSync(filePath, JSON.stringify(data, null, 2) + '\n', 'utf8');
}

function buildGuardCommand(guardScript, hostName) {
  if (hostName === 'antigravity') return `node "${guardScript}"`;
  return `node "${guardScript}" --host ${hostName}`;
}

function matchesGuardMarker(cmd) {
  return typeof cmd === 'string' && GUARD_MARKERS.some((m) => cmd.includes(m));
}

function isStudioHookEntry(entry) {
  if (!entry || typeof entry !== 'object') return false;
  if (matchesGuardMarker(entry.command)) return true;
  if (Array.isArray(entry.hooks)) {
    return entry.hooks.some((h) => matchesGuardMarker(h?.command));
  }
  return false;
}

function stripStudioHooksFromEventList(list) {
  if (!Array.isArray(list)) return { list: [], changed: false };
  let changed = false;
  const next = [];
  for (const entry of list) {
    if (!entry || typeof entry !== 'object') {
      next.push(entry);
      continue;
    }
    if (Array.isArray(entry.hooks)) {
      const keptHooks = entry.hooks.filter((h) => !matchesGuardMarker(h?.command));
      if (keptHooks.length !== entry.hooks.length) {
        changed = true;
        if (keptHooks.length > 0) {
          next.push({ ...entry, hooks: keptHooks });
        }
      } else if (matchesGuardMarker(entry.command)) {
        changed = true;
      } else {
        next.push(entry);
      }
      continue;
    }
    if (matchesGuardMarker(entry.command)) {
      changed = true;
      continue;
    }
    next.push(entry);
  }
  return { list: next, changed };
}

function getAntigravityManifestPath(homeDir) {
  return join(homeDir, '.gemini', 'config', 'plugins', ANTIGRAVITY_MANIFEST_NAME);
}

function getAntigravityBackupRoot(homeDir) {
  return join(homeDir, '.gemini', 'config', 'plugins', ANTIGRAVITY_BACKUP_DIR_NAME);
}

function loadAntigravityManifest(homeDir) {
  const mp = getAntigravityManifestPath(homeDir);
  if (!existsSync(mp)) return null;
  try {
    const parsed = JSON.parse(readFileSync(mp, 'utf8').replace(/^\uFEFF/, ''));
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function saveAntigravityManifest(homeDir, manifest) {
  const mp = getAntigravityManifestPath(homeDir);
  ensureDir(dirname(mp));
  manifest.updatedAt = new Date().toISOString();
  writeFileSync(mp, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
}

function backupAntigravityConflict(backupRoot, relBackup, absPath) {
  if (!existsSync(absPath)) return null;
  const dst = join(backupRoot, relBackup);
  if (!existsSync(dst)) {
    ensureDir(dirname(dst));
    copyFileSync(absPath, dst);
  }
  return relBackup.replace(/\\/g, '/');
}

function installAntigravity({ sourceRoot, homeDir, mode }) {
  validateSourceRoot(sourceRoot);
  const targetDir = join(homeDir, '.gemini', 'config', 'plugins', 'mengren-master-studio');
  if (!isSymlink(targetDir) && samePhysicalPath(sourceRoot, targetDir)) {
    return {
      target: 'antigravity',
      ok: true,
      action: 'installed',
      mode: 'in-place',
      root: targetDir,
      skillsCount: listSourceSkills(sourceRoot).length,
      agentsCount: listSourceAgents(sourceRoot).length,
    };
  }

  const prevManifest = loadAntigravityManifest(homeDir);
  const backupRoot = getAntigravityBackupRoot(homeDir);
  const dstExists = existsSync(targetDir) || isSymlink(targetDir);
  const dstIsLink = isSymlink(targetDir);
  if (dstIsLink && !isOwnedPluginSymlink(sourceRoot, targetDir, prevManifest)) {
    throw new Error(`USER_SYMLINK_CONFLICT:${targetDir}`);
  }
  const dirExistedBefore = prevManifest ? Boolean(prevManifest.dirExistedBefore) : dstExists && !dstIsLink;

  if (mode === 'link' && (!dstExists || (dstIsLink && isOwnedPluginSymlink(sourceRoot, targetDir, prevManifest)))) {
    ensureDir(dirname(targetDir));
    if (dstIsLink) removeEntrySafely(targetDir);
    try {
      const linkType = process.platform === 'win32' ? 'junction' : 'dir';
      symlinkSync(sourceRoot, targetDir, linkType);
      saveAntigravityManifest(homeDir, {
        schema: 1,
        version: PLUGIN_VERSION,
        mode: linkType,
        isLink: true,
        dirExistedBefore: false,
        ownedFiles: {},
      });
      return {
        target: 'antigravity',
        ok: true,
        action: 'installed',
        mode: linkType,
        root: targetDir,
        skillsCount: listSourceSkills(sourceRoot).length,
        agentsCount: listSourceAgents(sourceRoot).length,
      };
    } catch {}
  }

  if (dstIsLink) removeEntrySafely(targetDir);
  ensureDir(targetDir);
  const prevOwned = isPlainObject(prevManifest?.ownedFiles) ? prevManifest.ownedFiles : {};
  const nextOwned = {};
  for (const rel of walkFilesRel(sourceRoot)) {
    const srcFile = join(sourceRoot, rel);
    const dstFile = join(targetDir, rel);
    const srcSha = sha256FileSafe(srcFile);
    const prevF = prevOwned[rel] || null;
    if (prevF && prevF.owned === false) {
      nextOwned[rel] = { ...prevF };
      continue;
    }
    let existedBefore = Boolean(prevF?.existedBefore);
    let backupRel = prevF?.backupRel || null;
    let originalSha256 = prevF?.originalSha256 || null;
    if (existsSync(dstFile) && !isSymlink(dstFile)) {
      const curSha = sha256FileSafe(dstFile);
      if (!prevF) {
        existedBefore = true;
        originalSha256 = curSha;
        backupRel = backupAntigravityConflict(backupRoot, join('owned', rel), dstFile);
      } else if (prevF.sha256 && curSha !== prevF.sha256 && curSha !== srcSha) {
        const userModifiedBackupRel = backupAntigravityConflict(backupRoot, join('user-modified', rel), dstFile);
        nextOwned[rel] = {
          ...prevF,
          owned: false,
          userModified: true,
          userModifiedBackupRel,
          sha256: curSha,
        };
        continue;
      }
    }
    ensureDir(dirname(dstFile));
    if (isSymlink(dstFile)) throw new Error(`USER_SYMLINK_CONFLICT:${dstFile}`);
    copyFileSync(srcFile, dstFile);
    nextOwned[rel] = {
      owned: true,
      sha256: srcSha,
      existedBefore,
      backupRel,
      ...(originalSha256 ? { originalSha256 } : {}),
    };
  }
  const effectiveMode = mode === 'link' ? (dstExists ? 'copy-preserve-user' : 'copy-fallback') : 'copy';
  saveAntigravityManifest(homeDir, {
    schema: 1,
    version: PLUGIN_VERSION,
    mode: effectiveMode,
    isLink: false,
    dirExistedBefore,
    ownedFiles: nextOwned,
  });
  return {
    target: 'antigravity',
    ok: true,
    action: 'installed',
    mode: effectiveMode,
    root: targetDir,
    skillsCount: listSourceSkills(sourceRoot).length,
    agentsCount: listSourceAgents(sourceRoot).length,
  };
}

function uninstallAntigravity({ sourceRoot, homeDir }) {
  const targetDir = join(homeDir, '.gemini', 'config', 'plugins', 'mengren-master-studio');
  if (!isSymlink(targetDir) && samePhysicalPath(sourceRoot, targetDir)) {
    return {
      target: 'antigravity',
      ok: true,
      action: 'skipped-source-in-place',
      note: '当前源码目录即 Antigravity 插件目录，已跳过以保护唯一源码原件',
    };
  }
  const manifestPath = getAntigravityManifestPath(homeDir);
  const backupRoot = getAntigravityBackupRoot(homeDir);
  const manifest = loadAntigravityManifest(homeDir);
  const existsNow = existsSync(targetDir) || isSymlink(targetDir);
  if (!existsNow) {
    if (existsSync(manifestPath)) removeEntrySafely(manifestPath);
    return { target: 'antigravity', ok: true, action: 'not-installed' };
  }
  if (!manifest) {
    if (isSymlink(targetDir) && samePhysicalPath(sourceRoot, targetDir)) {
      removeEntrySafely(targetDir);
      return { target: 'antigravity', ok: true, action: 'uninstalled' };
    }
    return {
      target: 'antigravity',
      ok: true,
      action: 'skipped-unowned',
      note: '未检测到 Antigravity 安装清单，已保护未知目录与用户文件',
    };
  }
  if (isSymlink(targetDir)) {
    if (manifest.isLink === true) {
      removeEntrySafely(targetDir);
      removeEntrySafely(manifestPath);
      return { target: 'antigravity', ok: true, action: 'uninstalled' };
    }
    return {
      target: 'antigravity',
      ok: true,
      action: 'skipped-unowned',
      note: '目标为非本插件创建的符号链接，已跳过以保护用户数据',
    };
  }
  const ownedFiles = isPlainObject(manifest.ownedFiles) ? manifest.ownedFiles : {};
  let touchedAny = false;
  for (const [rel, f] of Object.entries(ownedFiles)) {
    if (!f || f.owned === false) continue;
    const dstFile = join(targetDir, rel);
    const fileExists = existsSync(dstFile) || isSymlink(dstFile);
    if (fileExists && !isSymlink(dstFile) && f.sha256) {
      const curSha = sha256FileSafe(dstFile);
      if (curSha && curSha !== f.sha256) continue;
    }
    if (f.existedBefore && f.backupRel) {
      const bSrc = join(backupRoot, f.backupRel);
      if (existsSync(bSrc)) {
        ensureDir(dirname(dstFile));
        copyFileSync(bSrc, dstFile);
        touchedAny = true;
      }
      continue;
    }
    if (!fileExists) continue;
    if (removeEntrySafely(dstFile)) touchedAny = true;
  }
  pruneEmptyDirs(targetDir);
  removeEntrySafely(manifestPath);
  return {
    target: 'antigravity',
    ok: true,
    action: touchedAny || !existsSync(targetDir) ? 'uninstalled' : 'not-installed',
  };
}

function statusAntigravity({ sourceRoot, homeDir }) {
  const targetDir = join(homeDir, '.gemini', 'config', 'plugins', 'mengren-master-studio');
  const registered = existsSync(join(targetDir, 'plugin.json'));
  const { engineRunnable, missingModules } = inspectModeEngineHealth(sourceRoot, join(targetDir, 'skills'));
  let versionMatched = false;
  try {
    const srcVer = JSON.parse(readFileSync(join(sourceRoot, 'plugin.json'), 'utf8')).version;
    const dstVer = JSON.parse(readFileSync(join(targetDir, 'plugin.json'), 'utf8')).version;
    versionMatched = Boolean(srcVer && srcVer === dstVer);
  } catch {}
  const installed = registered && engineRunnable;
  return {
    target: 'antigravity',
    detected: existsSync(join(homeDir, '.gemini')),
    installed,
    registered,
    engineRunnable,
    missingModules,
    versionMatched,
    inPlace: !isSymlink(targetDir) && samePhysicalPath(sourceRoot, targetDir),
    skillsMounted: installed ? listSourceSkills(targetDir).length : 0,
    agentsMounted: installed ? listSourceAgents(targetDir).length : 0,
    root: targetDir,
  };
}

function installClaude({ sourceRoot, homeDir, mode, deliveryGateScript, probesScript }) {
  validateSourceRoot(sourceRoot);
  const claudeDir = join(homeDir, '.claude');
  const settingsPath = join(claudeDir, 'settings.json');
  const settings = readJsonOrEmpty(settingsPath);
  validateHostHooksShape('claude', settingsPath, settings);
  ensureDir(claudeDir);
  const manifest = loadHostManifest(claudeDir) || createEmptyManifest();

  const mounted = mountSkillsOwned(sourceRoot, join(claudeDir, 'skills'), mode, claudeDir, manifest);
  const agents = listSourceAgents(sourceRoot);
  for (const file of agents) {
    syncFileOwned(
      join(sourceRoot, 'agents', file),
      join(claudeDir, 'agents', file),
      `agents/${file}`,
      claudeDir,
      manifest,
      {
        preserveExistingUser: true,
      },
    );
  }
  const claudeMdPath = join(claudeDir, 'CLAUDE.md');
  backupHostFileOnce(claudeDir, 'CLAUDE.md', claudeMdPath);
  upsertManagedMarkdownFile(
    claudeMdPath,
    buildHostRulesContent(sourceRoot, 'claude'),
    manifest,
    'CLAUDE.md',
    sourceRoot,
  );

  const srcGateScript = deliveryGateScript || resolveDeliveryGateScript(homeDir);
  const hostGateScript = join(claudeDir, 'tools', 'studio-delivery-gate-hook.mjs');
  syncFileOwned(srcGateScript, hostGateScript, 'tools/studio-delivery-gate-hook.mjs', claudeDir, manifest);
  if (existsSync(BUNDLED_RESOLVE_ROOT)) {
    syncFileOwned(
      BUNDLED_RESOLVE_ROOT,
      join(claudeDir, 'tools', 'studio-resolve-root.mjs'),
      'tools/studio-resolve-root.mjs',
      claudeDir,
      manifest,
    );
  }
  const srcProbesScript = probesScript || resolveProbesScript(homeDir);
  const hostProbesScript = join(claudeDir, 'tools', 'studio-probes.mjs');
  if (existsSync(srcProbesScript)) {
    syncFileOwned(srcProbesScript, hostProbesScript, 'tools/studio-probes.mjs', claudeDir, manifest);
  }

  backupHostFileOnce(claudeDir, 'settings.json', settingsPath);
  if (!settings.hooks) settings.hooks = {};
  const filteredPre = stripStudioHooksFromEventList(settings.hooks.PreToolUse).list;
  filteredPre.push({
    matcher: 'Bash|Edit|Write|MultiEdit|NotebookEdit|Agent|Task',
    hooks: [{ type: 'command', command: `node "${hostGateScript}" --event pre-tool --host claude`, timeout: 8 }],
  });
  settings.hooks.PreToolUse = filteredPre;

  const filteredPost = stripStudioHooksFromEventList(settings.hooks.PostToolUse).list;
  filteredPost.push({
    matcher: 'Bash|Edit|Write|MultiEdit|NotebookEdit|read_file|view_file|Read|Agent|Task|SendMessage',
    hooks: [{ type: 'command', command: `node "${hostGateScript}" --event post-tool --host claude`, timeout: 8 }],
  });
  settings.hooks.PostToolUse = filteredPost;

  const filteredStop = stripStudioHooksFromEventList(settings.hooks.Stop).list;
  filteredStop.push({
    hooks: [{ type: 'command', command: `node "${hostGateScript}" --event stop --host claude`, timeout: 10 }],
  });
  settings.hooks.Stop = filteredStop;

  writeJsonPretty(settingsPath, settings);
  saveHostManifest(claudeDir, manifest);

  return {
    target: 'claude',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: claudeDir,
    skillsCount: mounted.count,
    agentsCount: agents.length,
    rulesUpdated: claudeMdPath,
    hookConfigured: true,
    hookScript: hostGateScript,
    probesScript: existsSync(hostProbesScript) ? hostProbesScript : null,
  };
}

function uninstallClaude({ sourceRoot, homeDir }) {
  const claudeDir = join(homeDir, '.claude');
  if (!existsSync(claudeDir)) return { target: 'claude', ok: true, action: 'not-installed' };
  const manifest = loadHostManifest(claudeDir);
  const mdConflict = inspectManagedMarkdownUninstallConflict(
    join(claudeDir, 'CLAUDE.md'),
    manifest,
    'CLAUDE.md',
    sourceRoot,
  );
  if (mdConflict) {
    return {
      target: 'claude',
      ok: false,
      action: 'conflict',
      conflict: mdConflict.reason,
      conflicts: [mdConflict],
      preservedUserFiles: [mdConflict.path],
      manifestPreserved: Boolean(manifest),
    };
  }
  const removedSkills = unmountSkillsOwned(join(claudeDir, 'skills'), claudeDir, manifest);
  let removedAgents = 0;
  for (const file of listSourceAgents(sourceRoot)) {
    if (removeOwnedFile(join(claudeDir, 'agents', file), `agents/${file}`, claudeDir, manifest)) removedAgents += 1;
  }
  const rulesCleaned = cleanManagedMarkdownFile(join(claudeDir, 'CLAUDE.md'), manifest, 'CLAUDE.md', sourceRoot);
  const hostGateRemoved = removeOwnedFile(
    join(claudeDir, 'tools', 'studio-delivery-gate-hook.mjs'),
    'tools/studio-delivery-gate-hook.mjs',
    claudeDir,
    manifest,
  );
  const hostProbesRemoved = removeOwnedFile(
    join(claudeDir, 'tools', 'studio-probes.mjs'),
    'tools/studio-probes.mjs',
    claudeDir,
    manifest,
  );
  removeOwnedFile(
    join(claudeDir, 'tools', 'studio-resolve-root.mjs'),
    'tools/studio-resolve-root.mjs',
    claudeDir,
    manifest,
  );
  removeDirIfEmpty(join(claudeDir, 'tools'));
  const settingsPath = join(claudeDir, 'settings.json');
  let hookCleaned = false;
  if (existsSync(settingsPath)) {
    try {
      const settings = readJsonOrEmpty(settingsPath);
      if (isPlainObject(settings.hooks)) {
        for (const ev of ['PreToolUse', 'PostToolUse', 'Stop']) {
          if (Array.isArray(settings.hooks[ev])) {
            const { list: nextList, changed } = stripStudioHooksFromEventList(settings.hooks[ev]);
            if (changed) {
              hookCleaned = true;
              if (nextList.length > 0) settings.hooks[ev] = nextList;
              else delete settings.hooks[ev];
            }
          }
        }
        if (hookCleaned) {
          if (Object.keys(settings.hooks).length === 0) {
            delete settings.hooks;
          }
          writeJsonPretty(settingsPath, settings);
        }
      }
    } catch {}
  }
  if (manifest) removeHostManifest(claudeDir);
  return {
    target: 'claude',
    ok: true,
    action: manifest || rulesCleaned || hookCleaned ? 'uninstalled' : 'not-installed',
    removedSkills,
    removedAgents,
    rulesCleaned,
    hookCleaned,
    hostGateRemoved,
    hostProbesRemoved,
  };
}

function statusClaude({ sourceRoot, homeDir }) {
  const claudeDir = join(homeDir, '.claude');
  const agents = listSourceAgents(sourceRoot);
  const health = inspectMountedSkillsHealth(sourceRoot, join(claudeDir, 'skills'));
  const agentsMounted = agents.filter((f) => existsSync(join(claudeDir, 'agents', f))).length;
  const claudeMdPath = join(claudeDir, 'CLAUDE.md');
  const rulesInjected = existsSync(claudeMdPath) && readFileSync(claudeMdPath, 'utf8').includes(BLOCK_START);
  const settingsPath = join(claudeDir, 'settings.json');
  let settings = {};
  try {
    settings = existsSync(settingsPath) ? readJsonOrEmpty(settingsPath) : {};
  } catch {}
  const hasPre =
    Array.isArray(settings?.hooks?.PreToolUse) && settings.hooks.PreToolUse.some((e) => isStudioHookEntry(e));
  const hasPost =
    Array.isArray(settings?.hooks?.PostToolUse) && settings.hooks.PostToolUse.some((e) => isStudioHookEntry(e));
  const hasStop = Array.isArray(settings?.hooks?.Stop) && settings.hooks.Stop.some((e) => isStudioHookEntry(e));
  const hostGateExists = existsSync(join(claudeDir, 'tools', 'studio-delivery-gate-hook.mjs'));
  const hostProbesExists = existsSync(join(claudeDir, 'tools', 'studio-probes.mjs'));
  const hookConfigured = hasPre && hasPost && hasStop && hostGateExists;
  const registered = health.registered && rulesInjected && hookConfigured;
  return {
    target: 'claude',
    detected: existsSync(claudeDir),
    installed: registered && health.engineRunnable,
    registered,
    engineRunnable: health.engineRunnable,
    versionMatched: health.versionMatched,
    skillsMounted: health.skillsMounted,
    agentsMounted,
    rulesInjected,
    hookConfigured,
    hostProbesExists,
    root: claudeDir,
  };
}

function installCodex({ sourceRoot, homeDir, mode }) {
  validateSourceRoot(sourceRoot);
  const codexDir = join(homeDir, '.codex');
  ensureDir(codexDir);
  const manifest = loadHostManifest(codexDir) || createEmptyManifest();
  const mounted = mountSkillsOwned(sourceRoot, join(codexDir, 'skills'), mode, codexDir, manifest);
  const agentsMdPath = join(codexDir, 'AGENTS.md');
  upsertManagedMarkdownFile(
    agentsMdPath,
    buildHostRulesContent(sourceRoot, 'codex'),
    manifest,
    'AGENTS.md',
    sourceRoot,
  );
  saveHostManifest(codexDir, manifest);
  return {
    target: 'codex',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: codexDir,
    skillsCount: mounted.count,
    rulesUpdated: agentsMdPath,
  };
}

function uninstallCodex({ sourceRoot, homeDir }) {
  const codexDir = join(homeDir, '.codex');
  if (!existsSync(codexDir)) return { target: 'codex', ok: true, action: 'not-installed' };
  const manifest = loadHostManifest(codexDir);
  const mdConflict = inspectManagedMarkdownUninstallConflict(
    join(codexDir, 'AGENTS.md'),
    manifest,
    'AGENTS.md',
    sourceRoot,
  );
  if (mdConflict) {
    return {
      target: 'codex',
      ok: false,
      action: 'conflict',
      conflict: mdConflict.reason,
      conflicts: [mdConflict],
      preservedUserFiles: [mdConflict.path],
      manifestPreserved: Boolean(manifest),
    };
  }
  const removedSkills = unmountSkillsOwned(join(codexDir, 'skills'), codexDir, manifest);
  const rulesCleaned = cleanManagedMarkdownFile(join(codexDir, 'AGENTS.md'), manifest, 'AGENTS.md', sourceRoot);
  if (manifest) removeHostManifest(codexDir);
  return {
    target: 'codex',
    ok: true,
    action: manifest || rulesCleaned ? 'uninstalled' : 'not-installed',
    removedSkills,
    rulesCleaned,
  };
}

function statusCodex({ sourceRoot, homeDir }) {
  const codexDir = join(homeDir, '.codex');
  const health = inspectMountedSkillsHealth(sourceRoot, join(codexDir, 'skills'));
  const agentsMdPath = join(codexDir, 'AGENTS.md');
  const rulesInjected = existsSync(agentsMdPath) && readFileSync(agentsMdPath, 'utf8').includes(BLOCK_START);
  const registered = health.registered && rulesInjected;
  return {
    target: 'codex',
    detected: existsSync(codexDir),
    installed: registered && health.engineRunnable,
    registered,
    engineRunnable: health.engineRunnable,
    versionMatched: health.versionMatched,
    skillsMounted: health.skillsMounted,
    rulesInjected,
    root: codexDir,
  };
}

function resolveCursorRoot(homeDir, projectDir) {
  return projectDir ? join(projectDir, '.cursor') : join(homeDir, '.cursor');
}

function buildCursorRuleMdc(sourceRoot) {
  return [
    '---',
    'description: 猛人大师研发工坊全自动总调度宪章（老板定目标、五岗大师闭环交付）',
    'alwaysApply: true',
    '---',
    '',
    buildHostRulesContent(sourceRoot, 'cursor'),
    '',
  ].join('\n');
}

function installCursor({ sourceRoot, homeDir, projectDir, mode, guardScript }) {
  validateSourceRoot(sourceRoot);
  const cursorDir = resolveCursorRoot(homeDir, projectDir);
  const hooksPath = join(cursorDir, 'hooks.json');
  const hooksDoc = readJsonOrEmpty(hooksPath);
  validateHostHooksShape('cursor', hooksPath, hooksDoc);
  ensureDir(cursorDir);
  const manifest = loadHostManifest(cursorDir) || createEmptyManifest();

  const mounted = mountSkillsOwned(sourceRoot, join(cursorDir, 'skills'), mode, cursorDir, manifest);
  const agents = listSourceAgents(sourceRoot);
  for (const file of agents) {
    syncFileOwned(
      join(sourceRoot, 'agents', file),
      join(cursorDir, 'agents', file),
      `agents/${file}`,
      cursorDir,
      manifest,
      {
        preserveExistingUser: true,
      },
    );
  }
  const rulePath = join(cursorDir, 'rules', 'mengren-master-studio.mdc');
  writeManagedTextFileOwned(
    rulePath,
    buildCursorRuleMdc(sourceRoot),
    'rules/mengren-master-studio.mdc',
    cursorDir,
    manifest,
    { preserveExistingUser: true },
  );

  const srcGuardScript = guardScript || resolveUniversalGuardScript(sourceRoot, homeDir);
  const hostGuardScript = join(cursorDir, 'tools', 'studio-universal-guard.mjs');
  syncFileOwned(srcGuardScript, hostGuardScript, 'tools/studio-universal-guard.mjs', cursorDir, manifest);
  if (existsSync(BUNDLED_RESOLVE_ROOT)) {
    syncFileOwned(
      BUNDLED_RESOLVE_ROOT,
      join(cursorDir, 'tools', 'studio-resolve-root.mjs'),
      'tools/studio-resolve-root.mjs',
      cursorDir,
      manifest,
    );
  }

  backupHostFileOnce(cursorDir, 'hooks.json', hooksPath);
  if (typeof hooksDoc.version !== 'number') hooksDoc.version = 1;
  if (!hooksDoc.hooks) hooksDoc.hooks = {};
  const nextShell = stripStudioHooksFromEventList(hooksDoc.hooks.beforeShellExecution).list;
  nextShell.push({ command: buildGuardCommand(hostGuardScript, 'cursor') });
  hooksDoc.hooks.beforeShellExecution = nextShell;
  writeJsonPretty(hooksPath, hooksDoc);
  saveHostManifest(cursorDir, manifest);

  return {
    target: 'cursor',
    scope: projectDir ? 'project' : 'global',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: cursorDir,
    skillsCount: mounted.count,
    agentsCount: agents.length,
    rulesUpdated: rulePath,
    hookConfigured: true,
    hookScript: hostGuardScript,
  };
}

function uninstallCursor({ sourceRoot, homeDir, projectDir }) {
  const cursorDir = resolveCursorRoot(homeDir, projectDir);
  if (!existsSync(cursorDir)) {
    return { target: 'cursor', scope: projectDir ? 'project' : 'global', ok: true, action: 'not-installed' };
  }
  const manifest = loadHostManifest(cursorDir);
  const removedSkills = unmountSkillsOwned(join(cursorDir, 'skills'), cursorDir, manifest);
  let removedAgents = 0;
  for (const file of listSourceAgents(sourceRoot)) {
    if (removeOwnedFile(join(cursorDir, 'agents', file), `agents/${file}`, cursorDir, manifest)) removedAgents += 1;
  }
  const rulesCleaned = removeOwnedFile(
    join(cursorDir, 'rules', 'mengren-master-studio.mdc'),
    'rules/mengren-master-studio.mdc',
    cursorDir,
    manifest,
  );
  removeDirIfEmpty(join(cursorDir, 'rules'));
  const hostGuardRemoved = removeOwnedFile(
    join(cursorDir, 'tools', 'studio-universal-guard.mjs'),
    'tools/studio-universal-guard.mjs',
    cursorDir,
    manifest,
  );
  removeOwnedFile(
    join(cursorDir, 'tools', 'studio-resolve-root.mjs'),
    'tools/studio-resolve-root.mjs',
    cursorDir,
    manifest,
  );
  removeDirIfEmpty(join(cursorDir, 'tools'));
  const hooksPath = join(cursorDir, 'hooks.json');
  let hookCleaned = false;
  if (existsSync(hooksPath)) {
    try {
      const hooksDoc = readJsonOrEmpty(hooksPath);
      if (Array.isArray(hooksDoc?.hooks?.beforeShellExecution)) {
        const { list: nextShell, changed } = stripStudioHooksFromEventList(hooksDoc.hooks.beforeShellExecution);
        if (changed) {
          hookCleaned = true;
          if (nextShell.length > 0) hooksDoc.hooks.beforeShellExecution = nextShell;
          else delete hooksDoc.hooks.beforeShellExecution;
          writeJsonPretty(hooksPath, hooksDoc);
        }
      }
    } catch {}
  }
  if (manifest) removeHostManifest(cursorDir);
  return {
    target: 'cursor',
    scope: projectDir ? 'project' : 'global',
    ok: true,
    action: manifest || hookCleaned ? 'uninstalled' : 'not-installed',
    removedSkills,
    removedAgents,
    rulesCleaned,
    hookCleaned,
    hostGuardRemoved,
  };
}

function statusCursor({ sourceRoot, homeDir, projectDir }) {
  const cursorDir = resolveCursorRoot(homeDir, projectDir);
  const agents = listSourceAgents(sourceRoot);
  const health = inspectMountedSkillsHealth(sourceRoot, join(cursorDir, 'skills'));
  const agentsMounted = agents.filter((f) => existsSync(join(cursorDir, 'agents', f))).length;
  const rulesInjected = existsSync(join(cursorDir, 'rules', 'mengren-master-studio.mdc'));
  const hooksPath = join(cursorDir, 'hooks.json');
  let hooksDoc = {};
  try {
    hooksDoc = existsSync(hooksPath) ? readJsonOrEmpty(hooksPath) : {};
  } catch {}
  const hasBeforeShell =
    Array.isArray(hooksDoc?.hooks?.beforeShellExecution) &&
    hooksDoc.hooks.beforeShellExecution.some((e) => isStudioHookEntry(e));
  const hostGuardExists = existsSync(join(cursorDir, 'tools', 'studio-universal-guard.mjs'));
  const hookConfigured = hasBeforeShell && hostGuardExists;
  const registered = health.registered && rulesInjected && hookConfigured;
  return {
    target: 'cursor',
    scope: projectDir ? 'project' : 'global',
    detected: existsSync(cursorDir),
    installed: registered && health.engineRunnable,
    registered,
    engineRunnable: health.engineRunnable,
    versionMatched: health.versionMatched,
    skillsMounted: health.skillsMounted,
    agentsMounted,
    rulesInjected,
    hookConfigured,
    root: cursorDir,
  };
}

function resolveDeepSeekDefaultWorkspace(homeDir) {
  return join(homeDir, 'Documents', 'deepseek-harness-default-workspace');
}

function installDeepSeek({ sourceRoot, homeDir, mode }) {
  validateSourceRoot(sourceRoot);
  const dshDir = join(homeDir, '.dsh');
  ensureDir(dshDir);
  const manifest = loadHostManifest(dshDir) || createEmptyManifest();
  const mounted = mountSkillsOwned(sourceRoot, join(dshDir, 'skills'), mode, dshDir, manifest);
  const dshAgentsMd = join(dshDir, 'AGENTS.md');
  const rulesContent = buildHostRulesContent(sourceRoot, 'deepseek');
  upsertManagedMarkdownFile(dshAgentsMd, rulesContent, manifest, 'AGENTS.md', sourceRoot);
  saveHostManifest(dshDir, manifest);

  const defaultWs = resolveDeepSeekDefaultWorkspace(homeDir);
  let workspaceSynced = false;
  if (existsSync(defaultWs)) {
    const wsAgentsDir = join(defaultWs, '.agents');
    ensureDir(wsAgentsDir);
    const wsManifest = loadHostManifest(wsAgentsDir) || createEmptyManifest();
    mountSkillsOwned(sourceRoot, join(wsAgentsDir, 'skills'), mode, wsAgentsDir, wsManifest);
    upsertManagedMarkdownFile(join(defaultWs, 'AGENTS.md'), rulesContent, wsManifest, 'AGENTS.md', sourceRoot);
    saveHostManifest(wsAgentsDir, wsManifest);
    workspaceSynced = true;
  }

  return {
    target: 'deepseek',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: dshDir,
    skillsCount: mounted.count,
    rulesUpdated: dshAgentsMd,
    defaultWorkspaceSynced: workspaceSynced,
  };
}

function uninstallDeepSeek({ sourceRoot, homeDir }) {
  const dshDir = join(homeDir, '.dsh');
  const defaultWs = resolveDeepSeekDefaultWorkspace(homeDir);
  if (!existsSync(dshDir) && !existsSync(defaultWs)) {
    return { target: 'deepseek', ok: true, action: 'not-installed' };
  }
  const manifest = loadHostManifest(dshDir);
  const wsAgentsDir = join(defaultWs, '.agents');
  const wsManifest = existsSync(defaultWs) ? loadHostManifest(wsAgentsDir) : null;
  const conflicts = [
    inspectManagedMarkdownUninstallConflict(join(dshDir, 'AGENTS.md'), manifest, 'AGENTS.md', sourceRoot),
    existsSync(defaultWs)
      ? inspectManagedMarkdownUninstallConflict(join(defaultWs, 'AGENTS.md'), wsManifest, 'AGENTS.md', sourceRoot)
      : null,
  ].filter(Boolean);
  if (conflicts.length) {
    return {
      target: 'deepseek',
      ok: false,
      action: 'conflict',
      conflict: conflicts[0].reason,
      conflicts,
      preservedUserFiles: conflicts.map((c) => c.path),
      manifestPreserved: Boolean(manifest || wsManifest),
    };
  }
  const removedSkills = unmountSkillsOwned(join(dshDir, 'skills'), dshDir, manifest);
  const rulesCleaned = cleanManagedMarkdownFile(join(dshDir, 'AGENTS.md'), manifest, 'AGENTS.md', sourceRoot);
  if (manifest) removeHostManifest(dshDir);
  let workspaceCleaned = false;
  if (existsSync(defaultWs)) {
    unmountSkillsOwned(join(wsAgentsDir, 'skills'), wsAgentsDir, wsManifest);
    workspaceCleaned = cleanManagedMarkdownFile(join(defaultWs, 'AGENTS.md'), wsManifest, 'AGENTS.md', sourceRoot);
    if (wsManifest) removeHostManifest(wsAgentsDir);
  }
  return {
    target: 'deepseek',
    ok: true,
    action: manifest || rulesCleaned || workspaceCleaned ? 'uninstalled' : 'not-installed',
    removedSkills,
    rulesCleaned,
    workspaceCleaned,
  };
}

function statusDeepSeek({ sourceRoot, homeDir }) {
  const dshDir = join(homeDir, '.dsh');
  const health = inspectMountedSkillsHealth(sourceRoot, join(dshDir, 'skills'));
  const rulesInjected =
    existsSync(join(dshDir, 'AGENTS.md')) && readFileSync(join(dshDir, 'AGENTS.md'), 'utf8').includes(BLOCK_START);
  const registered = health.registered && rulesInjected;
  return {
    target: 'deepseek',
    detected: existsSync(dshDir) || existsSync(resolveDeepSeekDefaultWorkspace(homeDir)),
    installed: registered && health.engineRunnable,
    registered,
    engineRunnable: health.engineRunnable,
    versionMatched: health.versionMatched,
    skillsMounted: health.skillsMounted,
    rulesInjected,
    root: dshDir,
  };
}

function installKimi({ sourceRoot, homeDir, mode }) {
  validateSourceRoot(sourceRoot);
  const kimiCliDir = join(homeDir, '.kimi');
  const kimiWorkDir = join(homeDir, '.kimi-work');
  ensureDir(kimiCliDir);
  const manifest = loadHostManifest(kimiCliDir) || createEmptyManifest();
  const rulesContent = buildHostRulesContent(sourceRoot, 'kimi');
  const mountedCli = mountSkillsOwned(sourceRoot, join(kimiCliDir, 'skills'), mode, kimiCliDir, manifest);
  const cliRulesPath = join(kimiCliDir, 'AGENTS.md');
  upsertManagedMarkdownFile(cliRulesPath, rulesContent, manifest, 'AGENTS.md', sourceRoot);
  saveHostManifest(kimiCliDir, manifest);

  let workSynced = false;
  if (existsSync(kimiWorkDir)) {
    const workManifest = loadHostManifest(kimiWorkDir) || createEmptyManifest();
    mountSkillsOwned(sourceRoot, join(kimiWorkDir, 'skills'), mode, kimiWorkDir, workManifest);
    upsertManagedMarkdownFile(join(kimiWorkDir, 'AGENTS.md'), rulesContent, workManifest, 'AGENTS.md', sourceRoot);
    saveHostManifest(kimiWorkDir, workManifest);
    workSynced = true;
  }

  return {
    target: 'kimi',
    ok: true,
    action: 'installed',
    mode: mountedCli.mode,
    root: kimiCliDir,
    skillsCount: mountedCli.count,
    rulesUpdated: cliRulesPath,
    kimiWorkSynced: workSynced,
  };
}

function uninstallKimi({ sourceRoot, homeDir }) {
  const kimiCliDir = join(homeDir, '.kimi');
  const kimiWorkDir = join(homeDir, '.kimi-work');
  if (!existsSync(kimiCliDir) && !existsSync(kimiWorkDir)) {
    return { target: 'kimi', ok: true, action: 'not-installed' };
  }
  const manifest = loadHostManifest(kimiCliDir);
  const workManifest = existsSync(kimiWorkDir) ? loadHostManifest(kimiWorkDir) : null;
  const conflicts = [
    inspectManagedMarkdownUninstallConflict(join(kimiCliDir, 'AGENTS.md'), manifest, 'AGENTS.md', sourceRoot),
    existsSync(kimiWorkDir)
      ? inspectManagedMarkdownUninstallConflict(join(kimiWorkDir, 'AGENTS.md'), workManifest, 'AGENTS.md', sourceRoot)
      : null,
  ].filter(Boolean);
  if (conflicts.length) {
    return {
      target: 'kimi',
      ok: false,
      action: 'conflict',
      conflict: conflicts[0].reason,
      conflicts,
      preservedUserFiles: conflicts.map((c) => c.path),
      manifestPreserved: Boolean(manifest || workManifest),
    };
  }
  const removedCliSkills = unmountSkillsOwned(join(kimiCliDir, 'skills'), kimiCliDir, manifest);
  const cliRulesCleaned = cleanManagedMarkdownFile(join(kimiCliDir, 'AGENTS.md'), manifest, 'AGENTS.md', sourceRoot);
  if (manifest) removeHostManifest(kimiCliDir);
  let removedWorkSkills = 0;
  let workRulesCleaned = false;
  if (existsSync(kimiWorkDir)) {
    removedWorkSkills = unmountSkillsOwned(join(kimiWorkDir, 'skills'), kimiWorkDir, workManifest);
    workRulesCleaned = cleanManagedMarkdownFile(join(kimiWorkDir, 'AGENTS.md'), workManifest, 'AGENTS.md', sourceRoot);
    if (workManifest) removeHostManifest(kimiWorkDir);
  }
  return {
    target: 'kimi',
    ok: true,
    action: manifest || cliRulesCleaned || workRulesCleaned ? 'uninstalled' : 'not-installed',
    removedSkills: removedCliSkills + removedWorkSkills,
    rulesCleaned: cliRulesCleaned || workRulesCleaned,
  };
}

function statusKimi({ sourceRoot, homeDir }) {
  const kimiCliDir = join(homeDir, '.kimi');
  const kimiWorkDir = join(homeDir, '.kimi-work');
  const health = inspectMountedSkillsHealth(sourceRoot, join(kimiCliDir, 'skills'));
  const rulesInjected =
    existsSync(join(kimiCliDir, 'AGENTS.md')) &&
    readFileSync(join(kimiCliDir, 'AGENTS.md'), 'utf8').includes(BLOCK_START);
  const registered = health.registered && rulesInjected;
  return {
    target: 'kimi',
    detected: existsSync(kimiCliDir) || existsSync(kimiWorkDir),
    installed: registered && health.engineRunnable,
    registered,
    engineRunnable: health.engineRunnable,
    versionMatched: health.versionMatched,
    skillsMounted: health.skillsMounted,
    rulesInjected,
    kimiWorkMounted: existsSync(kimiWorkDir) ? countMountedSkills(sourceRoot, join(kimiWorkDir, 'skills')) : 0,
    root: kimiCliDir,
  };
}

function resolveTraeRoot(homeDir, projectDir) {
  if (projectDir) return join(projectDir, '.trae');
  const cn = join(homeDir, '.trae-cn');
  return existsSync(cn) ? cn : join(homeDir, '.trae');
}

function installTrae({ sourceRoot, homeDir, projectDir, mode }) {
  validateSourceRoot(sourceRoot);
  const traeDir = resolveTraeRoot(homeDir, projectDir);
  ensureDir(traeDir);
  const manifest = loadHostManifest(traeDir) || createEmptyManifest();
  const mounted = mountSkillsOwned(sourceRoot, join(traeDir, 'skills'), mode, traeDir, manifest);
  const rulePath = join(traeDir, 'rules', 'mengren-master-studio.md');
  writeManagedTextFileOwned(
    rulePath,
    buildHostRulesContent(sourceRoot, 'trae') + '\n',
    'rules/mengren-master-studio.md',
    traeDir,
    manifest,
    { preserveExistingUser: true },
  );
  saveHostManifest(traeDir, manifest);
  return {
    target: 'trae',
    scope: projectDir ? 'project' : 'global',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: traeDir,
    skillsCount: mounted.count,
    rulesUpdated: rulePath,
  };
}

function uninstallTrae({ homeDir, projectDir }) {
  const traeDir = resolveTraeRoot(homeDir, projectDir);
  if (!existsSync(traeDir)) return { target: 'trae', ok: true, action: 'not-installed' };
  const manifest = loadHostManifest(traeDir);
  const removedSkills = unmountSkillsOwned(join(traeDir, 'skills'), traeDir, manifest);
  const rulesCleaned = removeOwnedFile(
    join(traeDir, 'rules', 'mengren-master-studio.md'),
    'rules/mengren-master-studio.md',
    traeDir,
    manifest,
  );
  removeDirIfEmpty(join(traeDir, 'rules'));
  if (manifest) removeHostManifest(traeDir);
  return {
    target: 'trae',
    ok: true,
    action: manifest ? 'uninstalled' : 'not-installed',
    removedSkills,
    rulesCleaned,
  };
}

function statusTrae({ sourceRoot, homeDir, projectDir }) {
  const traeDir = resolveTraeRoot(homeDir, projectDir);
  const health = inspectMountedSkillsHealth(sourceRoot, join(traeDir, 'skills'));
  const rulesInjected = existsSync(join(traeDir, 'rules', 'mengren-master-studio.md'));
  const registered = health.registered && rulesInjected;
  return {
    target: 'trae',
    scope: projectDir ? 'project' : 'global',
    detected:
      existsSync(join(homeDir, '.trae-cn')) ||
      existsSync(join(homeDir, '.trae')) ||
      Boolean(projectDir && existsSync(join(projectDir, '.trae'))),
    installed: registered && health.engineRunnable,
    registered,
    engineRunnable: health.engineRunnable,
    versionMatched: health.versionMatched,
    skillsMounted: health.skillsMounted,
    rulesInjected,
    root: traeDir,
  };
}

function installWorkBuddy({ sourceRoot, homeDir, mode }) {
  validateSourceRoot(sourceRoot);
  const wbDir = join(homeDir, '.workbuddy-ai');
  ensureDir(wbDir);
  const manifest = loadHostManifest(wbDir) || createEmptyManifest();
  const mounted = mountSkillsOwned(sourceRoot, join(wbDir, 'skills'), mode, wbDir, manifest);
  const rulePath = join(wbDir, 'rules', 'mengren-master-studio.md');
  writeManagedTextFileOwned(
    rulePath,
    buildHostRulesContent(sourceRoot, 'workbuddy') + '\n',
    'rules/mengren-master-studio.md',
    wbDir,
    manifest,
    { preserveExistingUser: true },
  );
  saveHostManifest(wbDir, manifest);
  return {
    target: 'workbuddy',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: wbDir,
    skillsCount: mounted.count,
    rulesUpdated: rulePath,
  };
}

function uninstallWorkBuddy({ homeDir }) {
  const wbDir = join(homeDir, '.workbuddy-ai');
  if (!existsSync(wbDir)) return { target: 'workbuddy', ok: true, action: 'not-installed' };
  const manifest = loadHostManifest(wbDir);
  const removedSkills = unmountSkillsOwned(join(wbDir, 'skills'), wbDir, manifest);
  const rulesCleaned = removeOwnedFile(
    join(wbDir, 'rules', 'mengren-master-studio.md'),
    'rules/mengren-master-studio.md',
    wbDir,
    manifest,
  );
  removeDirIfEmpty(join(wbDir, 'rules'));
  if (manifest) removeHostManifest(wbDir);
  return {
    target: 'workbuddy',
    ok: true,
    action: manifest ? 'uninstalled' : 'not-installed',
    removedSkills,
    rulesCleaned,
  };
}

function statusWorkBuddy({ sourceRoot, homeDir }) {
  const wbDir = join(homeDir, '.workbuddy-ai');
  const health = inspectMountedSkillsHealth(sourceRoot, join(wbDir, 'skills'));
  const rulesInjected = existsSync(join(wbDir, 'rules', 'mengren-master-studio.md'));
  const registered = health.registered && rulesInjected;
  return {
    target: 'workbuddy',
    detected: existsSync(wbDir),
    installed: registered && health.engineRunnable,
    registered,
    engineRunnable: health.engineRunnable,
    versionMatched: health.versionMatched,
    skillsMounted: health.skillsMounted,
    rulesInjected,
    root: wbDir,
  };
}

function resolveCopilotRoot(homeDir, projectDir) {
  return projectDir ? join(projectDir, '.github') : join(homeDir, '.copilot');
}

function installCopilot({ sourceRoot, homeDir, projectDir, mode }) {
  validateSourceRoot(sourceRoot);
  const copilotDir = resolveCopilotRoot(homeDir, projectDir);
  ensureDir(copilotDir);
  const manifest = loadHostManifest(copilotDir) || createEmptyManifest();
  const mounted = mountSkillsOwned(sourceRoot, join(copilotDir, 'skills'), mode, copilotDir, manifest);
  const instrPath = join(copilotDir, 'copilot-instructions.md');
  upsertManagedMarkdownFile(
    instrPath,
    buildHostRulesContent(sourceRoot, 'copilot'),
    manifest,
    'copilot-instructions.md',
    sourceRoot,
  );
  saveHostManifest(copilotDir, manifest);
  return {
    target: 'copilot',
    scope: projectDir ? 'project' : 'global',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: copilotDir,
    skillsCount: mounted.count,
    rulesUpdated: instrPath,
  };
}

function uninstallCopilot({ sourceRoot, homeDir, projectDir }) {
  const copilotDir = resolveCopilotRoot(homeDir, projectDir);
  const instrPath = join(copilotDir, 'copilot-instructions.md');
  if (!existsSync(copilotDir) && !existsSync(instrPath)) {
    return { target: 'copilot', scope: projectDir ? 'project' : 'global', ok: true, action: 'not-installed' };
  }
  const manifest = loadHostManifest(copilotDir);
  const mdConflict = inspectManagedMarkdownUninstallConflict(
    instrPath,
    manifest,
    'copilot-instructions.md',
    sourceRoot,
  );
  if (mdConflict) {
    return {
      target: 'copilot',
      scope: projectDir ? 'project' : 'global',
      ok: false,
      action: 'conflict',
      conflict: mdConflict.reason,
      conflicts: [mdConflict],
      preservedUserFiles: [mdConflict.path],
      manifestPreserved: Boolean(manifest),
    };
  }
  const removedSkills = unmountSkillsOwned(join(copilotDir, 'skills'), copilotDir, manifest);
  const rulesCleaned = cleanManagedMarkdownFile(instrPath, manifest, 'copilot-instructions.md', sourceRoot);
  if (manifest) removeHostManifest(copilotDir);
  return {
    target: 'copilot',
    scope: projectDir ? 'project' : 'global',
    ok: true,
    action: manifest || rulesCleaned ? 'uninstalled' : 'not-installed',
    removedSkills,
    rulesCleaned,
  };
}

function statusCopilot({ sourceRoot, homeDir, projectDir }) {
  const copilotDir = resolveCopilotRoot(homeDir, projectDir);
  const health = inspectMountedSkillsHealth(sourceRoot, join(copilotDir, 'skills'));
  const instrPath = join(copilotDir, 'copilot-instructions.md');
  const rulesInjected = existsSync(instrPath) && readFileSync(instrPath, 'utf8').includes(BLOCK_START);
  const registered = health.registered && rulesInjected;
  return {
    target: 'copilot',
    scope: projectDir ? 'project' : 'global',
    detected: existsSync(copilotDir),
    installed: registered && health.engineRunnable,
    registered,
    engineRunnable: health.engineRunnable,
    versionMatched: health.versionMatched,
    skillsMounted: health.skillsMounted,
    rulesInjected,
    root: copilotDir,
  };
}

function resolveAgentsStandardRoot(homeDir, projectDir) {
  return projectDir ? join(projectDir, '.agents') : join(homeDir, '.agents');
}

function installAgentsStandard({ sourceRoot, homeDir, projectDir, mode }) {
  validateSourceRoot(sourceRoot);
  const agentsRoot = resolveAgentsStandardRoot(homeDir, projectDir);
  ensureDir(agentsRoot);
  const manifest = loadHostManifest(agentsRoot) || createEmptyManifest();
  const mounted = mountSkillsOwned(sourceRoot, join(agentsRoot, 'skills'), mode, agentsRoot, manifest);
  let projectAgentsMd = null;
  if (projectDir) {
    projectAgentsMd = join(projectDir, 'AGENTS.md');
    upsertManagedMarkdownFile(
      projectAgentsMd,
      buildHostRulesContent(sourceRoot, 'agents'),
      manifest,
      'AGENTS.md',
      sourceRoot,
    );
  }
  saveHostManifest(agentsRoot, manifest);
  return {
    target: 'agents',
    scope: projectDir ? 'project' : 'global',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: agentsRoot,
    skillsCount: mounted.count,
    rulesUpdated: projectAgentsMd,
  };
}

function uninstallAgentsStandard({ sourceRoot, homeDir, projectDir }) {
  const agentsRoot = resolveAgentsStandardRoot(homeDir, projectDir);
  if (!existsSync(agentsRoot)) {
    return { target: 'agents', scope: projectDir ? 'project' : 'global', ok: true, action: 'not-installed' };
  }
  const manifest = loadHostManifest(agentsRoot);
  if (projectDir) {
    const mdConflict = inspectManagedMarkdownUninstallConflict(
      join(projectDir, 'AGENTS.md'),
      manifest,
      'AGENTS.md',
      sourceRoot,
    );
    if (mdConflict) {
      return {
        target: 'agents',
        scope: 'project',
        ok: false,
        action: 'conflict',
        conflict: mdConflict.reason,
        conflicts: [mdConflict],
        preservedUserFiles: [mdConflict.path],
        manifestPreserved: Boolean(manifest),
      };
    }
  }
  const removedSkills = unmountSkillsOwned(join(agentsRoot, 'skills'), agentsRoot, manifest);
  const rulesCleaned = projectDir
    ? cleanManagedMarkdownFile(join(projectDir, 'AGENTS.md'), manifest, 'AGENTS.md', sourceRoot)
    : false;
  if (manifest) removeHostManifest(agentsRoot);
  return {
    target: 'agents',
    scope: projectDir ? 'project' : 'global',
    ok: true,
    action: manifest || rulesCleaned ? 'uninstalled' : 'not-installed',
    removedSkills,
    rulesCleaned,
  };
}

function statusAgentsStandard({ sourceRoot, homeDir, projectDir }) {
  const agentsRoot = resolveAgentsStandardRoot(homeDir, projectDir);
  const health = inspectMountedSkillsHealth(sourceRoot, join(agentsRoot, 'skills'));
  return {
    target: 'agents',
    scope: projectDir ? 'project' : 'global',
    detected: existsSync(agentsRoot),
    installed: health.registered && health.engineRunnable,
    registered: health.registered,
    engineRunnable: health.engineRunnable,
    versionMatched: health.versionMatched,
    skillsMounted: health.skillsMounted,
    root: agentsRoot,
  };
}

export function listOwnedUniversalTargets({ homeDir = homedir(), projectDir = '' } = {}) {
  const h = resolve(homeDir);
  const owned = [];
  if (loadHostManifest(join(h, '.claude'))) owned.push('claude');
  if (loadHostManifest(join(h, '.codex'))) owned.push('codex');
  if (loadHostManifest(resolveCursorRoot(h, projectDir))) owned.push('cursor');
  if (loadHostManifest(join(h, '.dsh')) || loadHostManifest(join(resolveDeepSeekDefaultWorkspace(h), '.agents'))) {
    owned.push('deepseek');
  }
  if (loadHostManifest(join(h, '.kimi')) || loadHostManifest(join(h, '.kimi-work'))) owned.push('kimi');
  if (loadHostManifest(resolveTraeRoot(h, projectDir))) owned.push('trae');
  if (loadHostManifest(join(h, '.workbuddy-ai'))) owned.push('workbuddy');
  if (loadHostManifest(resolveCopilotRoot(h, projectDir))) owned.push('copilot');
  if (loadHostManifest(resolveAgentsStandardRoot(h, projectDir))) owned.push('agents');
  return owned;
}

function stripFrontmatter(md) {
  return md.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n*/, '').trim();
}

function buildWebPromptMarkdown({ coreRules, agents, skillSections, title, introLines, version = PLUGIN_VERSION }) {
  return [
    `# ${title}`,
    '',
    ...introLines.map((l) => `> ${l}`),
    '',
    '---',
    '',
    coreRules,
    '',
    '---',
    '',
    `## 六位一体实名播报、v${version} 信任根架构与异常即红灯铁律`,
    '',
    '- 每次跨岗执行须实名标注「总管统筹 / 架构·研发·洁癖·质检专家回报 / 确定性引擎落盘」。',
    `- 遵循 v${version} 信任根架构（本地护栏 + 事后快照篡改检出 + 服务端 CI 分支保护终审）与 Quick/Release 双轨制：通用内核零垂类词、按项目能力自适应、三层指纹隔离、连败早停与合法阻塞直通车（\`studio-engine.mjs report-blocker\`），严禁打补丁式修复。`,
    '- 任何报错、强杀、超时、探针失败或校验缺失立即判定红灯，严禁瞒报或把未验证当通过。',
    '- 质检报告优先接入内置 `studio-probes`，并强制附带反假绿自证四栏（探针活性 + 最差 Top 3 极值 + 前置命中率 + GUI 真窗像素截图/零乱码文本审计），经 `studio-engine.mjs audit-qa-report` / `audit-verify-skill` 机械拦截假绿并签发 `schema: 5` 视觉防伪回执；总管转报 PASS 前须完成门禁 9 `read_file` 视觉目检与二次独立核验，放水事故一律双单连坐硬化。',
    '',
    '## 五岗专家视角（按需在单会话中切换扮演）',
    '',
    ...agents.flatMap((section) => [section, '']),
    '---',
    '',
    '## 核心作战剧本与汇报规范',
    '',
    ...skillSections.flatMap((section) => [section, '']),
  ].join('\n');
}

export function exportWebPromptBundle({ sourceRoot = BUNDLED_PLUGIN_SOURCE, outPath, outDir, version } = {}) {
  const pkgMeta = readJsonOrEmpty(join(sourceRoot, 'plugin.json'));
  const resolvedVersion = String(version || pkgMeta.version || PLUGIN_VERSION);
  const coreRules = readFileSync(join(sourceRoot, 'rules', 'AGENTS.md'), 'utf8').trim();
  const agents = listSourceAgents(sourceRoot).map((file) =>
    stripFrontmatter(readFileSync(join(sourceRoot, 'agents', file), 'utf8')),
  );
  const keySkills = ['pstack-mode', 'pstack-clarify', 'pstack-boss-brief', 'pstack-correct', 'pstack-handoff'];
  const skillSections = keySkills
    .filter((name) => existsSync(join(sourceRoot, 'skills', name, 'SKILL.md')))
    .map((name) => stripFrontmatter(readFileSync(join(sourceRoot, 'skills', name, 'SKILL.md'), 'utf8')));

  const baseDir = outDir || (outPath ? dirname(outPath) : join(KIT_ROOT, 'exports'));
  ensureDir(baseDir);

  const universalPath = outPath || join(baseDir, 'mengren-master-studio-web-prompt.md');
  const deepseekPath = join(baseDir, 'deepseek-master-studio.md');
  const kimiPath = join(baseDir, 'kimi-master-studio.md');

  const universalContent = buildWebPromptMarkdown({
    coreRules,
    agents,
    skillSections,
    version: resolvedVersion,
    title: `${pkgMeta.displayName || '猛人大师研发工坊'} · 通用网页/桌面版系统指令`,
    introLines: [
      '适用平台：ChatGPT（Projects / Custom GPT）、Claude.ai（Projects）、DeepSeek、Kimi、豆包等网页版或桌面聊天 AI。',
      '使用方式：把本文件全文粘贴进「项目指令 / System Prompt」即可生效；由唯一插件源码自动生成，更新源码后重新导出即同步。',
      '执行约定：若当前环境不能直接操作本地终端，先给出精简设计、代码改动与可复制验证命令，由老板执行后贴回结果闭环验收。',
    ],
  });

  const deepseekContent = buildWebPromptMarkdown({
    coreRules,
    agents,
    skillSections: skillSections.slice(0, 4),
    version: resolvedVersion,
    title: '猛人大师研发工坊 · DeepSeek 专属系统指令',
    introLines: [
      '适用平台：DeepSeek 网页版 / DeepSeek App / DeepSeek Harness 对话预设。',
      '使用方式：新建对话或预设时直接粘贴全文；推理过程先直击根因、拒绝反复堆创可贴，交付坚持三行大白话简报。',
    ],
  });

  const kimiContent = buildWebPromptMarkdown({
    coreRules,
    agents,
    skillSections,
    version: resolvedVersion,
    title: '猛人大师研发工坊 · Kimi 专属系统指令',
    introLines: [
      '适用平台：Kimi 网页版 / Kimi Desktop（Kimi Work）/ Kimi+ 自定义助手。',
      '使用方式：配置为 Kimi+ 提示词或工作台项目开场指令；先盘清全仓与状态机再动手改码。',
    ],
  });

  writeFileSync(universalPath, universalContent, 'utf8');
  writeFileSync(deepseekPath, deepseekContent, 'utf8');
  writeFileSync(kimiPath, kimiContent, 'utf8');

  return {
    ok: true,
    action: 'exported-web',
    outPath: universalPath,
    exports: { universal: universalPath, deepseek: deepseekPath, kimi: kimiPath },
    bytes: Buffer.byteLength(universalContent, 'utf8'),
    agentsIncluded: agents.length,
    skillsIncluded: skillSections.length,
  };
}

export function detectInstalledTargets({ homeDir = homedir(), projectDir = '' } = {}) {
  const detected = [];
  if (existsSync(join(homeDir, '.gemini'))) detected.push('antigravity');
  if (existsSync(join(homeDir, '.claude'))) detected.push('claude');
  if (existsSync(join(homeDir, '.codex'))) detected.push('codex');
  if (existsSync(join(homeDir, '.cursor')) || (projectDir && existsSync(join(projectDir, '.cursor')))) {
    detected.push('cursor');
  }
  if (existsSync(join(homeDir, '.dsh')) || existsSync(resolveDeepSeekDefaultWorkspace(homeDir))) {
    detected.push('deepseek');
  }
  if (existsSync(join(homeDir, '.kimi')) || existsSync(join(homeDir, '.kimi-work'))) {
    detected.push('kimi');
  }
  if (existsSync(join(homeDir, '.trae-cn')) || existsSync(join(homeDir, '.trae'))) {
    detected.push('trae');
  }
  if (existsSync(join(homeDir, '.workbuddy-ai'))) {
    detected.push('workbuddy');
  }
  if (existsSync(join(homeDir, '.copilot')) || (projectDir && existsSync(join(projectDir, '.github')))) {
    detected.push('copilot');
  }
  detected.push('agents');
  return [...new Set(detected)];
}

export function resolveTargets(targetSpec, { homeDir = homedir(), projectDir = '' } = {}) {
  const raw = String(targetSpec || 'auto')
    .trim()
    .toLowerCase();
  if (raw === 'auto') {
    const detected = detectInstalledTargets({ homeDir, projectDir });
    if (projectDir && !detected.includes('cursor')) detected.push('cursor');
    return detected.length ? detected : ['antigravity', 'agents'];
  }
  if (raw === 'all') return [...SUPPORTED_TARGETS];
  const parsed = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  for (const t of parsed) {
    if (!SUPPORTED_TARGETS.includes(t)) {
      throw new Error(`UNKNOWN_TARGET:${t} (supported: auto, all, ${SUPPORTED_TARGETS.join(', ')})`);
    }
  }
  return [...new Set(parsed)];
}

const TARGET_ADAPTERS = {
  antigravity: { install: installAntigravity, uninstall: uninstallAntigravity, status: statusAntigravity },
  claude: { install: installClaude, uninstall: uninstallClaude, status: statusClaude },
  codex: { install: installCodex, uninstall: uninstallCodex, status: statusCodex },
  cursor: { install: installCursor, uninstall: uninstallCursor, status: statusCursor },
  deepseek: { install: installDeepSeek, uninstall: uninstallDeepSeek, status: statusDeepSeek },
  kimi: { install: installKimi, uninstall: uninstallKimi, status: statusKimi },
  trae: { install: installTrae, uninstall: uninstallTrae, status: statusTrae },
  workbuddy: { install: installWorkBuddy, uninstall: uninstallWorkBuddy, status: statusWorkBuddy },
  copilot: { install: installCopilot, uninstall: uninstallCopilot, status: statusCopilot },
  agents: { install: installAgentsStandard, uninstall: uninstallAgentsStandard, status: statusAgentsStandard },
};

function assertNotDirectory(filePath) {
  if (existsSync(filePath) && !isSymlink(filePath) && lstatSync(filePath).isDirectory()) {
    throw new Error(`TARGET_FILE_IS_DIRECTORY:${filePath}`);
  }
}

function assertNotRegularFile(dirPath) {
  if (existsSync(dirPath) && !isSymlink(dirPath) && !lstatSync(dirPath).isDirectory()) {
    throw new Error(`TARGET_DIR_IS_FILE:${dirPath}`);
  }
}

function assertValidManagedMarkdownTarget(filePath, manifest, relKey, sourceRoot = BUNDLED_PLUGIN_SOURCE) {
  if (isSymlink(filePath)) {
    throw new Error(`USER_SYMLINK_CONFLICT:${filePath}`);
  }
  assertNotDirectory(filePath);
  if (!existsSync(filePath)) return;
  const raw = readFileSync(filePath, 'utf8');
  const expectedBlockSha = manifest && relKey ? manifest.mdMeta?.[relKey]?.blockSha256 || null : null;
  const info = inspectManagedBlockState(raw, expectedBlockSha, { sourceRoot });
  if (info.state === 'malformed') {
    throw new Error(`MANAGED_BLOCK_MALFORMED:${filePath}:${info.reason}`);
  }
  if (info.state === 'user_modified') {
    throw new Error(`MANAGED_BLOCK_USER_MODIFIED:${filePath}`);
  }
}

function assertSafeSkillsMountTarget(sourceRoot, skillsDestDir, manifest) {
  assertNotRegularFile(skillsDestDir);
  for (const name of listSourceSkills(sourceRoot)) {
    const srcSkillDir = join(sourceRoot, 'skills', name);
    const dstSkillDir = join(skillsDestDir, name);
    const prevRec = manifest?.skills?.[name] || null;
    if (isSymlink(dstSkillDir)) {
      if (!isOwnedPluginSymlink(srcSkillDir, dstSkillDir, prevRec)) {
        throw new Error(`USER_SYMLINK_CONFLICT:${dstSkillDir}`);
      }
      continue;
    }
    assertNotRegularFile(dstSkillDir);
  }
}

function preflightInstallTarget(target, { sourceRoot, homeDir, projectDir }) {
  validateSourceRoot(sourceRoot);
  const agents = listSourceAgents(sourceRoot);
  if (target === 'antigravity') {
    const targetDir = join(homeDir, '.gemini', 'config', 'plugins', 'mengren-master-studio');
    if (!isSymlink(targetDir) && samePhysicalPath(sourceRoot, targetDir)) return;
    const prevManifest = loadAntigravityManifest(homeDir);
    if (isSymlink(targetDir)) {
      if (!isOwnedPluginSymlink(sourceRoot, targetDir, prevManifest)) {
        throw new Error(`USER_SYMLINK_CONFLICT:${targetDir}`);
      }
      return;
    }
    assertNotRegularFile(targetDir);
    return;
  }
  if (target === 'claude') {
    const claudeDir = join(homeDir, '.claude');
    assertNotRegularFile(claudeDir);
    const manifest = loadHostManifest(claudeDir);
    const settingsPath = join(claudeDir, 'settings.json');
    assertNotDirectory(settingsPath);
    const settings = readJsonOrEmpty(settingsPath);
    validateHostHooksShape('claude', settingsPath, settings);
    assertValidManagedMarkdownTarget(join(claudeDir, 'CLAUDE.md'), manifest, 'CLAUDE.md', sourceRoot);
    assertSafeSkillsMountTarget(sourceRoot, join(claudeDir, 'skills'), manifest);
    for (const f of agents) assertNotDirectory(join(claudeDir, 'agents', f));
    assertNotDirectory(join(claudeDir, 'tools', 'studio-delivery-gate-hook.mjs'));
    assertNotDirectory(join(claudeDir, 'tools', 'studio-probes.mjs'));
    assertNotDirectory(join(claudeDir, 'tools', 'studio-resolve-root.mjs'));
    return;
  }
  if (target === 'codex') {
    const codexDir = join(homeDir, '.codex');
    assertNotRegularFile(codexDir);
    const manifest = loadHostManifest(codexDir);
    assertValidManagedMarkdownTarget(join(codexDir, 'AGENTS.md'), manifest, 'AGENTS.md', sourceRoot);
    assertSafeSkillsMountTarget(sourceRoot, join(codexDir, 'skills'), manifest);
    return;
  }
  if (target === 'cursor') {
    const cursorDir = resolveCursorRoot(homeDir, projectDir);
    assertNotRegularFile(cursorDir);
    const manifest = loadHostManifest(cursorDir);
    const hooksPath = join(cursorDir, 'hooks.json');
    assertNotDirectory(hooksPath);
    const hooksDoc = readJsonOrEmpty(hooksPath);
    validateHostHooksShape('cursor', hooksPath, hooksDoc);
    assertNotDirectory(join(cursorDir, 'rules', 'mengren-master-studio.mdc'));
    assertSafeSkillsMountTarget(sourceRoot, join(cursorDir, 'skills'), manifest);
    for (const f of agents) assertNotDirectory(join(cursorDir, 'agents', f));
    assertNotDirectory(join(cursorDir, 'tools', 'studio-universal-guard.mjs'));
    assertNotDirectory(join(cursorDir, 'tools', 'studio-resolve-root.mjs'));
    return;
  }
  if (target === 'deepseek') {
    const dshDir = join(homeDir, '.dsh');
    assertNotRegularFile(dshDir);
    const manifest = loadHostManifest(dshDir);
    assertValidManagedMarkdownTarget(join(dshDir, 'AGENTS.md'), manifest, 'AGENTS.md', sourceRoot);
    assertSafeSkillsMountTarget(sourceRoot, join(dshDir, 'skills'), manifest);
    const defaultWs = resolveDeepSeekDefaultWorkspace(homeDir);
    if (existsSync(defaultWs)) {
      const wsAgentsDir = join(defaultWs, '.agents');
      assertNotRegularFile(wsAgentsDir);
      const wsManifest = loadHostManifest(wsAgentsDir);
      assertValidManagedMarkdownTarget(join(defaultWs, 'AGENTS.md'), wsManifest, 'AGENTS.md', sourceRoot);
      assertSafeSkillsMountTarget(sourceRoot, join(wsAgentsDir, 'skills'), wsManifest);
    }
    return;
  }
  if (target === 'kimi') {
    const kimiCliDir = join(homeDir, '.kimi');
    assertNotRegularFile(kimiCliDir);
    const manifest = loadHostManifest(kimiCliDir);
    assertValidManagedMarkdownTarget(join(kimiCliDir, 'AGENTS.md'), manifest, 'AGENTS.md', sourceRoot);
    assertSafeSkillsMountTarget(sourceRoot, join(kimiCliDir, 'skills'), manifest);
    const kimiWorkDir = join(homeDir, '.kimi-work');
    if (existsSync(kimiWorkDir)) {
      assertNotRegularFile(kimiWorkDir);
      const workManifest = loadHostManifest(kimiWorkDir);
      assertValidManagedMarkdownTarget(join(kimiWorkDir, 'AGENTS.md'), workManifest, 'AGENTS.md', sourceRoot);
      assertSafeSkillsMountTarget(sourceRoot, join(kimiWorkDir, 'skills'), workManifest);
    }
    return;
  }
  if (target === 'trae') {
    const traeDir = resolveTraeRoot(homeDir, projectDir);
    assertNotRegularFile(traeDir);
    const manifest = loadHostManifest(traeDir);
    assertNotDirectory(join(traeDir, 'rules', 'mengren-master-studio.md'));
    assertSafeSkillsMountTarget(sourceRoot, join(traeDir, 'skills'), manifest);
    return;
  }
  if (target === 'workbuddy') {
    const wbDir = join(homeDir, '.workbuddy-ai');
    assertNotRegularFile(wbDir);
    const manifest = loadHostManifest(wbDir);
    assertNotDirectory(join(wbDir, 'rules', 'mengren-master-studio.md'));
    assertSafeSkillsMountTarget(sourceRoot, join(wbDir, 'skills'), manifest);
    return;
  }
  if (target === 'copilot') {
    const copilotDir = resolveCopilotRoot(homeDir, projectDir);
    assertNotRegularFile(copilotDir);
    const manifest = loadHostManifest(copilotDir);
    assertValidManagedMarkdownTarget(
      join(copilotDir, 'copilot-instructions.md'),
      manifest,
      'copilot-instructions.md',
      sourceRoot,
    );
    assertSafeSkillsMountTarget(sourceRoot, join(copilotDir, 'skills'), manifest);
    return;
  }
  if (target === 'agents') {
    const agentsRoot = resolveAgentsStandardRoot(homeDir, projectDir);
    assertNotRegularFile(agentsRoot);
    const manifest = loadHostManifest(agentsRoot);
    assertSafeSkillsMountTarget(sourceRoot, join(agentsRoot, 'skills'), manifest);
    if (projectDir) {
      assertValidManagedMarkdownTarget(join(projectDir, 'AGENTS.md'), manifest, 'AGENTS.md', sourceRoot);
    }
  }
}

function capturePathEntry(absPath) {
  let st;
  try {
    st = lstatSync(absPath);
  } catch {
    return { path: absPath, kind: 'absent' };
  }
  if (st.isSymbolicLink()) {
    const linkTarget = readlinkSync(absPath);
    let linkType = process.platform === 'win32' ? 'junction' : 'dir';
    try {
      const targetStat = statSync(absPath);
      if (!targetStat.isDirectory()) linkType = 'file';
    } catch {}
    return { path: absPath, kind: 'symlink', linkTarget, linkType };
  }
  if (st.isFile()) {
    return { path: absPath, kind: 'file', data: readFileSync(absPath) };
  }
  if (st.isDirectory()) {
    const children = readdirSync(absPath)
      .sort()
      .map((name) => capturePathEntry(join(absPath, name)));
    return { path: absPath, kind: 'dir', children };
  }
  return { path: absPath, kind: 'absent' };
}

function restorePathEntry(entry) {
  if (entry.kind === 'absent') {
    if (existsSync(entry.path) || isSymlink(entry.path)) {
      removeEntrySafely(entry.path);
    }
    return;
  }
  if (entry.kind === 'symlink') {
    if (existsSync(entry.path) || isSymlink(entry.path)) {
      removeEntrySafely(entry.path);
    }
    ensureDir(dirname(entry.path));
    symlinkSync(entry.linkTarget, entry.path, entry.linkType);
    return;
  }
  if (entry.kind === 'file') {
    if (existsSync(entry.path) || isSymlink(entry.path)) {
      let curSt = null;
      try {
        curSt = lstatSync(entry.path);
      } catch {}
      if (curSt && (curSt.isDirectory() || curSt.isSymbolicLink())) {
        removeEntrySafely(entry.path);
      }
    }
    ensureDir(dirname(entry.path));
    writeFileSync(entry.path, entry.data);
    return;
  }
  if (entry.kind === 'dir') {
    let isRealDir = false;
    try {
      const st = lstatSync(entry.path);
      isRealDir = st.isDirectory() && !st.isSymbolicLink();
    } catch {}
    if (!isRealDir) {
      if (existsSync(entry.path) || isSymlink(entry.path)) removeEntrySafely(entry.path);
      ensureDir(entry.path);
    }
    const expectedNames = new Set(entry.children.map((c) => relative(entry.path, c.path)));
    for (const curName of readdirSync(entry.path)) {
      if (!expectedNames.has(curName)) {
        removeEntrySafely(join(entry.path, curName));
      }
    }
    for (const child of entry.children) {
      restorePathEntry(child);
    }
  }
}

function collectTargetTxPaths(target, { sourceRoot, homeDir, projectDir }) {
  const skills = listSourceSkills(sourceRoot);
  const agents = listSourceAgents(sourceRoot);
  const skillEntries = (dir) => skills.map((n) => join(dir, n));
  const agentEntries = (dir) => agents.map((f) => join(dir, f));

  if (target === 'antigravity') {
    const pluginsDir = join(homeDir, '.gemini', 'config', 'plugins');
    const targetDir = join(pluginsDir, 'mengren-master-studio');
    return {
      rootDirs: [join(homeDir, '.gemini'), join(homeDir, '.gemini', 'config'), pluginsDir],
      entries:
        !isSymlink(targetDir) && samePhysicalPath(sourceRoot, targetDir)
          ? []
          : [targetDir, getAntigravityManifestPath(homeDir), getAntigravityBackupRoot(homeDir)],
    };
  }
  if (target === 'claude') {
    const d = join(homeDir, '.claude');
    return {
      rootDirs: [d, join(d, 'skills'), join(d, 'agents'), join(d, 'tools')],
      entries: [
        ...skillEntries(join(d, 'skills')),
        ...agentEntries(join(d, 'agents')),
        join(d, 'CLAUDE.md'),
        join(d, 'settings.json'),
        join(d, 'tools', 'studio-delivery-gate-hook.mjs'),
        join(d, 'tools', 'studio-resolve-root.mjs'),
        join(d, 'tools', 'studio-probes.mjs'),
        join(d, UNIVERSAL_MANIFEST_NAME),
        join(d, '.studio-pre-multi-backup'),
      ],
    };
  }
  if (target === 'codex') {
    const d = join(homeDir, '.codex');
    return {
      rootDirs: [d, join(d, 'skills')],
      entries: [
        ...skillEntries(join(d, 'skills')),
        join(d, 'AGENTS.md'),
        join(d, UNIVERSAL_MANIFEST_NAME),
        join(d, '.studio-pre-multi-backup'),
      ],
    };
  }
  if (target === 'cursor') {
    const d = resolveCursorRoot(homeDir, projectDir);
    return {
      rootDirs: [d, join(d, 'skills'), join(d, 'agents'), join(d, 'rules'), join(d, 'tools')],
      entries: [
        ...skillEntries(join(d, 'skills')),
        ...agentEntries(join(d, 'agents')),
        join(d, 'rules', 'mengren-master-studio.mdc'),
        join(d, 'hooks.json'),
        join(d, 'tools', 'studio-universal-guard.mjs'),
        join(d, 'tools', 'studio-resolve-root.mjs'),
        join(d, UNIVERSAL_MANIFEST_NAME),
        join(d, '.studio-pre-multi-backup'),
      ],
    };
  }
  if (target === 'deepseek') {
    const d = join(homeDir, '.dsh');
    const rootDirs = [d, join(d, 'skills')];
    const entries = [
      ...skillEntries(join(d, 'skills')),
      join(d, 'AGENTS.md'),
      join(d, UNIVERSAL_MANIFEST_NAME),
      join(d, '.studio-pre-multi-backup'),
    ];
    const defaultWs = resolveDeepSeekDefaultWorkspace(homeDir);
    if (existsSync(defaultWs)) {
      const wsAgents = join(defaultWs, '.agents');
      rootDirs.push(wsAgents, join(wsAgents, 'skills'));
      entries.push(
        ...skillEntries(join(wsAgents, 'skills')),
        join(defaultWs, 'AGENTS.md'),
        join(wsAgents, UNIVERSAL_MANIFEST_NAME),
        join(wsAgents, '.studio-pre-multi-backup'),
      );
    }
    return { rootDirs, entries };
  }
  if (target === 'kimi') {
    const cli = join(homeDir, '.kimi');
    const work = join(homeDir, '.kimi-work');
    const rootDirs = [cli, join(cli, 'skills')];
    const entries = [
      ...skillEntries(join(cli, 'skills')),
      join(cli, 'AGENTS.md'),
      join(cli, UNIVERSAL_MANIFEST_NAME),
      join(cli, '.studio-pre-multi-backup'),
    ];
    if (existsSync(work)) {
      rootDirs.push(join(work, 'skills'));
      entries.push(
        ...skillEntries(join(work, 'skills')),
        join(work, 'AGENTS.md'),
        join(work, UNIVERSAL_MANIFEST_NAME),
        join(work, '.studio-pre-multi-backup'),
      );
    }
    return { rootDirs, entries };
  }
  if (target === 'trae') {
    const d = resolveTraeRoot(homeDir, projectDir);
    return {
      rootDirs: [d, join(d, 'skills'), join(d, 'rules')],
      entries: [
        ...skillEntries(join(d, 'skills')),
        join(d, 'rules', 'mengren-master-studio.md'),
        join(d, UNIVERSAL_MANIFEST_NAME),
        join(d, '.studio-pre-multi-backup'),
      ],
    };
  }
  if (target === 'workbuddy') {
    const d = join(homeDir, '.workbuddy-ai');
    return {
      rootDirs: [d, join(d, 'skills'), join(d, 'rules')],
      entries: [
        ...skillEntries(join(d, 'skills')),
        join(d, 'rules', 'mengren-master-studio.md'),
        join(d, UNIVERSAL_MANIFEST_NAME),
        join(d, '.studio-pre-multi-backup'),
      ],
    };
  }
  if (target === 'copilot') {
    const d = resolveCopilotRoot(homeDir, projectDir);
    return {
      rootDirs: [d, join(d, 'skills')],
      entries: [
        ...skillEntries(join(d, 'skills')),
        join(d, 'copilot-instructions.md'),
        join(d, UNIVERSAL_MANIFEST_NAME),
        join(d, '.studio-pre-multi-backup'),
      ],
    };
  }
  if (target === 'agents') {
    const d = resolveAgentsStandardRoot(homeDir, projectDir);
    return {
      rootDirs: [d, join(d, 'skills')],
      entries: [
        ...skillEntries(join(d, 'skills')),
        join(d, UNIVERSAL_MANIFEST_NAME),
        join(d, '.studio-pre-multi-backup'),
        ...(projectDir ? [join(projectDir, 'AGENTS.md')] : []),
      ],
    };
  }
  return { rootDirs: [], entries: [] };
}

function captureTargetSnapshot(target, ctx) {
  const { rootDirs, entries } = collectTargetTxPaths(target, ctx);
  return {
    target,
    entries: entries.map((p) => capturePathEntry(p)),
    absentDirsBefore: rootDirs.filter((d) => !existsSync(d) && !isSymlink(d)),
  };
}

function restoreTargetSnapshot(snap) {
  for (const entry of [...snap.entries].reverse()) {
    restorePathEntry(entry);
  }
  for (const dirPath of [...snap.absentDirsBefore].reverse()) {
    pruneEmptyDirs(dirPath);
  }
}

export function runUniversalInstaller({
  action = 'install',
  target = 'auto',
  mode = 'link',
  sourceRoot,
  homeDir = homedir(),
  projectDir = '',
  outPath = '',
  outDir = '',
} = {}) {
  const resolvedHome = resolve(homeDir);
  const defaultSourceRoot =
    action === 'export-web' && existsSync(join(BUNDLED_PLUGIN_SOURCE, 'plugin.json'))
      ? BUNDLED_PLUGIN_SOURCE
      : resolveDefaultSourceRoot(resolvedHome);
  const resolvedSource = resolve(sourceRoot || defaultSourceRoot);
  const resolvedProject = projectDir ? resolve(projectDir) : '';
  const guardScript = resolveUniversalGuardScript(resolvedSource, resolvedHome);
  const deliveryGateScript = resolveDeliveryGateScript(resolvedHome);
  const probesScript = resolveProbesScript(resolvedHome);

  if (action === 'export-web') {
    return exportWebPromptBundle({
      sourceRoot: resolvedSource,
      outPath: outPath || undefined,
      outDir: outDir || undefined,
    });
  }

  const targets =
    action === 'status' && String(target || 'auto').toLowerCase() === 'auto'
      ? [...SUPPORTED_TARGETS]
      : resolveTargets(target, { homeDir: resolvedHome, projectDir: resolvedProject });

  const ctx = {
    sourceRoot: resolvedSource,
    homeDir: resolvedHome,
    projectDir: resolvedProject,
    mode,
    guardScript,
    deliveryGateScript,
    probesScript,
  };

  for (const t of targets) {
    const adapter = TARGET_ADAPTERS[t];
    if (!adapter || !adapter[action]) {
      throw new Error(`UNSUPPORTED_ACTION:${action} for target ${t}`);
    }
  }

  if (action === 'install') {
    for (const t of targets) {
      preflightInstallTarget(t, ctx);
    }
  }

  const results = [];
  const snapshots = [];
  try {
    for (const t of targets) {
      if (action === 'install') {
        snapshots.push(captureTargetSnapshot(t, ctx));
      }
      const res = TARGET_ADAPTERS[t][action](ctx);
      results.push(res);
    }
  } catch (err) {
    if (action === 'install' && snapshots.length > 0) {
      const rollbackErrors = [];
      for (const snap of [...snapshots].reverse()) {
        try {
          restoreTargetSnapshot(snap);
        } catch (rbErr) {
          rollbackErrors.push({
            target: snap.target,
            error: rbErr instanceof Error ? rbErr.message : String(rbErr),
          });
        }
      }
      if (rollbackErrors.length > 0 && err && typeof err === 'object') {
        err.rollbackErrors = rollbackErrors;
      }
    }
    throw err;
  }

  const payload = {
    ok: results.every((r) => r.ok !== false),
    action,
    sourceRoot: resolvedSource,
    guardScript,
    homeDir: resolvedHome,
    projectDir: resolvedProject || null,
    targets,
    results,
  };

  if (action === 'install' && !resolvedProject && !outPath && !outDir && resolvedHome === resolve(homedir())) {
    payload.webExports = exportWebPromptBundle({ sourceRoot: resolvedSource }).exports;
  }

  return payload;
}

const UNIVERSAL_ALLOWED_FLAGS = [
  'action',
  'target',
  'mode',
  'source',
  'home',
  'target-home',
  'project',
  'out',
  'out-dir',
  'help',
  '-h',
];
const UNIVERSAL_VALUE_FLAGS = [
  'action',
  'target',
  'mode',
  'source',
  'home',
  'target-home',
  'project',
  'out',
  'out-dir',
];

function parseCliArgs(argv) {
  const { flags, targetHome } = parseSharedCliArgs(argv, {
    allowedFlags: UNIVERSAL_ALLOWED_FLAGS,
    valueFlags: UNIVERSAL_VALUE_FLAGS,
  });
  return {
    action: flags.action || 'install',
    target: flags.target || 'auto',
    mode: flags.mode || 'link',
    sourceRoot: flags.source || '',
    homeDir: targetHome || flags['target-home'] || homedir(),
    projectDir: flags.project || '',
    outPath: flags.out || '',
    outDir: flags['out-dir'] || '',
    help: Boolean(flags.help || flags['-h']),
  };
}

if (isMainEntry(import.meta.url)) {
  try {
    const opts = parseCliArgs(process.argv.slice(2));
    if (opts.help) {
      console.log(
        [
          `猛人大师研发工坊 · 全平台多软件一键安装器 (v${PLUGIN_VERSION})`,
          '用法: node scripts/install-universal.mjs [选项]',
          '  --action  install | status | uninstall | export-web (默认: install)',
          `  --target  auto | all | ${SUPPORTED_TARGETS.join(',')} (默认: auto 自动识别本机已装软件)`,
          '  --mode    link | copy (默认: link，Windows 下使用 Directory Junction 共享唯一源码)',
          '  --home <用户主目录>   指定隔离主目录（与 --target-home 等价）',
          '  --project <项目路径>  为指定项目同步 .cursor / .trae / .agents / .github 规则及技能',
          '  --out-dir <导出目录>  export-web 模式下输出通用/DeepSeek/Kimi 专属提示词目录',
        ].join('\n'),
      );
      process.exit(0);
    }
    const output = runUniversalInstaller(opts);
    console.log(JSON.stringify(output, null, 2));
    if (!output.ok) process.exit(1);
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
