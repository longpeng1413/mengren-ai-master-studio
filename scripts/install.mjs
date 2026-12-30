import { randomBytes } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import readline from 'node:readline/promises';
import {
  adaptInstalledPluginPaths,
  assertNoForeignSymlinkDescendants,
  assertNoForeignSymlinkInChain,
  consolidateInstalledPluginPreToolHooks,
  CORE_MICROKERNEL_MJS_RE,
  DELEGATABLE_PLUGIN_HOOK_FILES,
  EXPECTED_PLUGIN_FILE_COUNT,
  findLegacyReleaseManifest,
  hasValidGlobalDeliveryPreToolUse,
  HOOK_KEY_NAME,
  isCliArgError,
  isKnownLegacyGlobalFileSha,
  isMainEntry,
  loadLegacyReleaseManifests,
  MANAGED_HOOK_KEYS,
  mergeHooksJson,
  parseCliArgs,
  PATH_ADAPTABLE_FILES,
  PLUGIN_SHORT_ID,
  PLUGIN_VERSION,
  pruneEmptyDirs,
  resolveKitPaths,
  sha256Buf,
  sha256File,
  syncDirectoryExact,
  unadaptPluginText,
  uniqueTimestampTag,
  verifySourcePlugin,
  walkOfficialFiles,
} from './lib/kit-utils.mjs';
import { runVerification } from './verify-install.mjs';
import { restoreFromBackup } from './uninstall.mjs';
import { runUniversalInstaller } from './install-universal.mjs';
import { auditAndUpgradeProjects } from './audit-projects.mjs';

const NEXT_AUDIT_HINT = '运行 npm run audit:projects <工作区根目录> 可全盘体检项目基线与全功能检测机器人状态';

const THIS_FILE = fileURLToPath(import.meta.url);
const KIT_ROOT = resolve(dirname(THIS_FILE), '..');

const RECOMMENDED_RULES = ['model-effort-advisor.md', 'slash-command-advisor.md', 'open-artifact-location.md'];
const MANAGED_GLOBAL_FILE_KEYS = [
  'rules/studio-lifecycle-and-bootstrap.md',
  'tools/studio-resolve-root.mjs',
  'tools/studio-project-bootstrap.mjs',
  'tools/studio-session-start-hook.mjs',
  'tools/studio-delivery-gate-hook.mjs',
  'tools/studio-probes.mjs',
  'tools/studio-universal-guard.mjs',
];

function findExistingPristineBackup(paths) {
  if (existsSync(paths.installStatePath)) {
    try {
      const prev = JSON.parse(readFileSync(paths.installStatePath, 'utf8'));
      const cand = prev?.pristineBackupDir || prev?.backupDir;
      if (cand && existsSync(join(cand, 'backup-manifest.json'))) {
        const man = JSON.parse(readFileSync(join(cand, 'backup-manifest.json'), 'utf8'));
        if (man?.pristine === true || !prev?.pristineBackupDir) return cand;
      }
    } catch {}
  }
  if (!existsSync(paths.backupsBaseDir)) return null;
  try {
    const dirs = readdirSync(paths.backupsBaseDir, { withFileTypes: true })
      .filter((e) => e.isDirectory() && e.name.startsWith('studio-portable-pre-install-'))
      .map((e) => join(paths.backupsBaseDir, e.name))
      .sort();
    for (const d of dirs) {
      const mp = join(d, 'backup-manifest.json');
      if (!existsSync(mp)) continue;
      try {
        if (JSON.parse(readFileSync(mp, 'utf8'))?.pristine === true) return d;
      } catch {}
    }
  } catch {}
  return null;
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function walkRelFiles(dir, base = dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const ent of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = join(dir, ent.name);
    if (ent.isSymbolicLink()) {
      out.push(relative(base, full).replace(/\\/g, '/'));
    } else if (ent.isDirectory()) {
      walkRelFiles(full, base, out);
    } else if (ent.isFile()) {
      out.push(relative(base, full).replace(/\\/g, '/'));
    }
  }
  return out;
}

function detectUserCustomizations(paths, prevState) {
  if (!prevState) {
    if (existsSync(paths.targetPluginDir) && walkRelFiles(paths.targetPluginDir).length > 0) return true;
    if (existsSync(paths.hooksPath) || existsSync(paths.geminiMdPath)) return true;
    for (const relKey of MANAGED_GLOBAL_FILE_KEYS) {
      if (existsSync(join(paths.geminiConfigDir, ...relKey.split('/')))) return true;
    }
    return false;
  }

  const prevOwnedPlugin = isPlainObject(prevState.ownedPluginFiles) ? prevState.ownedPluginFiles : {};
  const prevPreservedPlugin = isPlainObject(prevState.preservedPluginEntries) ? prevState.preservedPluginEntries : {};
  if (Object.keys(prevPreservedPlugin).length > 0) return true;

  if (existsSync(paths.targetPluginDir)) {
    for (const rel of walkRelFiles(paths.targetPluginDir)) {
      const abs = join(paths.targetPluginDir, ...rel.split('/'));
      try {
        const st = lstatSync(abs);
        if (st.isSymbolicLink()) return true;
        const expected = prevOwnedPlugin[rel];
        if (!expected || sha256File(abs) !== expected) return true;
      } catch {
        return true;
      }
    }
  }

  const prevOwnedCfg = isPlainObject(prevState.ownedConfigFiles) ? prevState.ownedConfigFiles : {};
  for (const [relKey, rec] of Object.entries(prevOwnedCfg)) {
    if (!rec) continue;
    if (rec.owned === false || rec.userModified === true) return true;
    const abs = join(paths.geminiConfigDir, ...relKey.split('/'));
    if (existsSync(abs) && rec.sha256) {
      try {
        if (sha256File(abs) !== rec.sha256) return true;
      } catch {
        return true;
      }
    }
  }

  if (prevState.hooksPostInstallSha256 && existsSync(paths.hooksPath)) {
    try {
      if (sha256File(paths.hooksPath) !== prevState.hooksPostInstallSha256) return true;
    } catch {
      return true;
    }
  }
  return false;
}

function pruneOldNonPristineBackups(backupsBaseDir, keepRecent = 3) {
  if (!existsSync(backupsBaseDir)) return;
  try {
    const routineBackups = [];
    for (const ent of readdirSync(backupsBaseDir, { withFileTypes: true })) {
      if (!ent.isDirectory() || !ent.name.startsWith('studio-portable-pre-install-')) continue;
      const full = join(backupsBaseDir, ent.name);
      const mp = join(full, 'backup-manifest.json');
      if (!existsSync(mp)) continue;
      let man = null;
      try {
        man = JSON.parse(readFileSync(mp, 'utf8'));
      } catch {
        continue;
      }
      if (!man || man.pristine === true || man.hasUserCustomizations === true) continue;
      routineBackups.push({ name: ent.name, full });
    }
    routineBackups.sort((a, b) => b.name.localeCompare(a.name));
    for (let i = keepRecent; i < routineBackups.length; i++) {
      try {
        rmSync(routineBackups[i].full, { recursive: true, force: true });
      } catch {}
    }
  } catch {}
}

function backupCurrentEnvironment(paths, { isPristine = false, prevState = null } = {}) {
  const backupDir = join(paths.backupsBaseDir, `studio-portable-pre-install-${uniqueTimestampTag()}`);
  mkdirSync(backupDir, { recursive: true });
  const records = [];
  const hasUserCustomizations = detectUserCustomizations(paths, prevState);

  const recordFile = (relKey, absPath, kind = 'file') => {
    if (existsSync(absPath)) {
      const dst = join(backupDir, 'files', relKey);
      mkdirSync(dirname(dst), { recursive: true });
      copyFileSync(absPath, dst);
      records.push({ key: relKey, targetPath: absPath, existed: true, kind });
    } else {
      records.push({ key: relKey, targetPath: absPath, existed: false, kind });
    }
  };

  if (existsSync(paths.targetPluginDir)) {
    const dstPlugin = join(backupDir, 'plugin', 'mengren-master-studio');
    syncDirectoryExact(paths.targetPluginDir, dstPlugin);
    records.push({
      key: 'plugin/mengren-master-studio',
      targetPath: paths.targetPluginDir,
      existed: true,
      kind: 'dir',
    });
  } else {
    records.push({
      key: 'plugin/mengren-master-studio',
      targetPath: paths.targetPluginDir,
      existed: false,
      kind: 'dir',
    });
  }

  recordFile('hooks.json', paths.hooksPath);
  recordFile('GEMINI.md', paths.geminiMdPath);
  for (const relKey of MANAGED_GLOBAL_FILE_KEYS) {
    recordFile(relKey, join(paths.geminiConfigDir, ...relKey.split('/')));
  }
  for (const rf of RECOMMENDED_RULES) {
    recordFile(`rules/${rf}`, join(paths.rulesDir, rf));
  }
  recordFile('studio-portable-install.json', paths.installStatePath, 'state-file');

  const manifest = {
    schema: 3,
    pristine: Boolean(isPristine),
    hasUserCustomizations: Boolean(hasUserCustomizations),
    createdAt: new Date().toISOString(),
    homeDir: paths.homeDir,
    backupDir,
    records,
  };
  writeFileSync(join(backupDir, 'backup-manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  return manifest;
}

function matchesKnownOfficialPluginFile(absDst, rel, targetPluginDir, { srcFiles, prevState, legacyManifests }) {
  let rawBuf;
  try {
    rawBuf = readFileSync(absDst);
  } catch {
    return false;
  }
  const curSha = sha256Buf(rawBuf);
  const candidates = [];
  if (srcFiles && Object.prototype.hasOwnProperty.call(srcFiles, rel)) {
    candidates.push(srcFiles[rel]);
  }
  const specificLegacy = prevState
    ? findLegacyReleaseManifest(legacyManifests, {
        pluginTreeSha256: prevState.pluginTreeSha256,
        pluginShortId: prevState.pluginShortId || prevState.studioVersion,
      })
    : null;
  const legacyList = specificLegacy
    ? [specificLegacy]
    : Array.isArray(legacyManifests?.releases)
      ? legacyManifests.releases
      : [];
  for (const leg of legacyList) {
    if (leg?.files && Object.prototype.hasOwnProperty.call(leg.files, rel)) {
      candidates.push(leg.files[rel]);
    }
  }
  if (!candidates.length) return false;
  if (candidates.includes(curSha)) return true;
  if (Object.prototype.hasOwnProperty.call(DELEGATABLE_PLUGIN_HOOK_FILES, rel)) {
    const text = rawBuf.toString('utf8');
    if (text === DELEGATABLE_PLUGIN_HOOK_FILES[rel]) return true;
  }
  if (PATH_ADAPTABLE_FILES.has(rel)) {
    const unadapted = unadaptPluginText(rawBuf.toString('utf8'), targetPluginDir);
    const unadaptedSha = sha256Buf(Buffer.from(unadapted, 'utf8'));
    if (candidates.includes(unadaptedSha)) return true;
  }
  return false;
}

function assertPortableInstallPathsSafe(paths, srcFiles, withRecommendedRules) {
  const stopAtDir = paths.homeDir;
  assertNoForeignSymlinkInChain(paths.installStatePath, { stopAtDir });
  assertNoForeignSymlinkInChain(paths.targetPluginDir, { stopAtDir });
  assertNoForeignSymlinkInChain(paths.rulesDir, { stopAtDir });
  assertNoForeignSymlinkInChain(paths.toolsDir, { stopAtDir });
  assertNoForeignSymlinkInChain(paths.hooksPath, { stopAtDir });
  assertNoForeignSymlinkInChain(paths.geminiMdPath, { stopAtDir });
  assertNoForeignSymlinkInChain(paths.backupsBaseDir, { stopAtDir });
  for (const relKey of MANAGED_GLOBAL_FILE_KEYS) {
    assertNoForeignSymlinkInChain(join(paths.geminiConfigDir, ...relKey.split('/')), { stopAtDir });
  }
  if (withRecommendedRules) {
    for (const rf of RECOMMENDED_RULES) {
      assertNoForeignSymlinkInChain(join(paths.rulesDir, rf), { stopAtDir });
    }
  }
  if (existsSync(paths.targetPluginDir)) {
    assertNoForeignSymlinkDescendants(paths.targetPluginDir, Object.keys(srcFiles));
  }
}

function deployPluginDirPreservingCustomizations({
  paths,
  prevState,
  legacyManifests,
  srcFiles,
  preservedPluginEntries,
  preservedUserFiles,
  conflicts,
}) {
  assertNoForeignSymlinkInChain(paths.targetPluginDir, { stopAtDir: paths.homeDir });
  const targetExisted = existsSync(paths.targetPluginDir);
  if (!prevState && !targetExisted) {
    syncDirectoryExact(paths.srcPluginDir, paths.targetPluginDir);
    return new Set();
  }

  const hasOwnedPluginMap =
    isPlainObject(prevState?.ownedPluginFiles) && Object.keys(prevState.ownedPluginFiles).length > 0;
  const prevOwned = hasOwnedPluginMap ? prevState.ownedPluginFiles : {};
  const prevPreserved = isPlainObject(prevState?.preservedPluginEntries) ? prevState.preservedPluginEntries : {};
  const preservedSet = new Set();
  const nowIso = new Date().toISOString();

  if (targetExisted) {
    for (const rel of walkRelFiles(paths.targetPluginDir)) {
      const absDst = join(paths.targetPluginDir, ...rel.split('/'));
      let st;
      try {
        st = lstatSync(absDst);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) {
        preservedSet.add(rel);
        preservedUserFiles.push(`plugins/mengren-master-studio/${rel}`);
        continue;
      }
      const curSha = sha256File(absDst);
      if (!Object.prototype.hasOwnProperty.call(srcFiles, rel)) {
        const ownedByPrev = hasOwnedPluginMap && prevOwned[rel] && prevOwned[rel] === curSha && !prevPreserved[rel];
        const ownedByLegacy =
          !hasOwnedPluginMap &&
          Boolean(prevState) &&
          !prevPreserved[rel] &&
          matchesKnownOfficialPluginFile(absDst, rel, paths.targetPluginDir, {
            srcFiles: null,
            prevState,
            legacyManifests,
          });
        if (ownedByPrev || ownedByLegacy) {
          rmSync(absDst, { force: true });
        } else {
          preservedSet.add(rel);
          preservedPluginEntries[rel] = {
            sha256: curSha,
            kind: 'user_added',
            preservedAt: prevPreserved[rel]?.preservedAt || nowIso,
          };
          preservedUserFiles.push(`plugins/mengren-master-studio/${rel}`);
        }
        continue;
      }

      const wasPreserved = Boolean(prevPreserved[rel]);
      let modifiedByUser = false;
      if (wasPreserved) {
        modifiedByUser = true;
      } else if (hasOwnedPluginMap) {
        const expectedOwnedSha = prevOwned[rel];
        modifiedByUser =
          (Boolean(expectedOwnedSha) && curSha !== expectedOwnedSha && curSha !== srcFiles[rel]) ||
          (!expectedOwnedSha && curSha !== srcFiles[rel]);
      } else {
        const knownOfficial = matchesKnownOfficialPluginFile(absDst, rel, paths.targetPluginDir, {
          srcFiles,
          prevState,
          legacyManifests,
        });
        modifiedByUser = !knownOfficial;
      }

      if (modifiedByUser) {
        preservedSet.add(rel);
        preservedPluginEntries[rel] = {
          sha256: curSha,
          kind: 'user_modified',
          preservedAt: prevPreserved[rel]?.preservedAt || nowIso,
        };
        preservedUserFiles.push(`plugins/mengren-master-studio/${rel}`);
        conflicts.push({
          path: absDst,
          key: `plugins/mengren-master-studio/${rel}`,
          reason: CORE_MICROKERNEL_MJS_RE.test(rel) ? 'CORE_ENGINE_USER_MODIFIED_CONFLICT' : 'USER_MODIFIED_PRESERVED',
        });
      }
    }
  }

  mkdirSync(paths.targetPluginDir, { recursive: true });
  for (const rel of Object.keys(srcFiles)) {
    if (preservedSet.has(rel)) continue;
    const srcAbs = join(paths.srcPluginDir, ...rel.split('/'));
    const dstAbs = join(paths.targetPluginDir, ...rel.split('/'));
    mkdirSync(dirname(dstAbs), { recursive: true });
    let dstStat = null;
    try {
      dstStat = lstatSync(dstAbs);
    } catch {}
    if (dstStat) {
      if (dstStat.isSymbolicLink()) throw new Error(`USER_SYMLINK_CONFLICT:${dstAbs}`);
      if (dstStat.isDirectory()) rmSync(dstAbs, { recursive: true, force: true });
    }
    copyFileSync(srcAbs, dstAbs);
  }
  pruneEmptyDirs(paths.targetPluginDir, paths.targetPluginDir);
  return preservedSet;
}

async function promptRecommendedRules(flags) {
  if (flags['with-recommended-rules']) return true;
  if (flags['core-only']) return false;
  if (flags.yes || !process.stdin.isTTY) return false;
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    const ans = await rl.question(
      '是否一并安装「推荐中文体验规则」（模型难度建议 / 斜杠指令中文翻译 / 成品定位，绝不覆盖已有 GEMINI.md）？[Y/n] ',
    );
    const trimmed = ans.trim().toLowerCase();
    return trimmed === '' || trimmed === 'y' || trimmed === 'yes';
  } finally {
    rl.close();
  }
}

export async function runInstall(options = {}) {
  const {
    kitRoot = KIT_ROOT,
    targetHome,
    withRecommendedRules = false,
    coreOnly = false,
    syncMultiAi = false,
    dryRun = false,
    skipTests = false,
    upgradeProjectsDir = null,
  } = options;

  const paths = resolveKitPaths({ kitRoot, targetHome });
  process.stderr.write(
    `[install 1/5] 校验核心插件 ${EXPECTED_PLUGIN_FILE_COUNT} 文件与整树指纹 ${PLUGIN_SHORT_ID}...\n`,
  );
  const sourceCheck = verifySourcePlugin(paths);

  if (dryRun) {
    return {
      ok: true,
      dryRun: true,
      homeDir: paths.homeDir,
      targetPluginDir: paths.targetPluginDir,
      sourcePlugin: {
        fileCount: sourceCheck.fileCount,
        pluginTreeSha256: sourceCheck.pluginTreeSha256,
        engineSha256: sourceCheck.engineSha256,
      },
      withRecommendedRules,
      willPreserveExistingGeminiMd: existsSync(paths.geminiMdPath),
      ...(upgradeProjectsDir ? { upgradeProjectsDir: resolve(upgradeProjectsDir) } : { nextHint: NEXT_AUDIT_HINT }),
    };
  }

  assertPortableInstallPathsSafe(paths, sourceCheck.files, withRecommendedRules);

  let prevState = null;
  if (existsSync(paths.installStatePath)) {
    let parsed;
    try {
      parsed = JSON.parse(readFileSync(paths.installStatePath, 'utf8'));
    } catch (err) {
      throw new Error(
        `INSTALL_STATE_CORRUPT:${paths.installStatePath}:${err instanceof Error ? err.message : String(err)} (现状已保护，请先使用 uninstall.mjs --restore-backup 或修复台账后重试)`,
      );
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error(
        `INSTALL_STATE_CORRUPT:${paths.installStatePath}:NOT_OBJECT (现状已保护，请先使用 uninstall.mjs --restore-backup 或修复台账后重试)`,
      );
    }
    prevState = parsed;
  }
  const legacyManifests = loadLegacyReleaseManifests(paths.kitRoot);
  const hadPrevState = Boolean(prevState);
  const existingPristine = prevState
    ? prevState.pristineBackupDir && existsSync(join(prevState.pristineBackupDir, 'backup-manifest.json'))
      ? prevState.pristineBackupDir
      : findExistingPristineBackup(paths)
    : null;
  const isFirstPristine = !existingPristine;

  process.stderr.write('[install 2/5] 自动备份目标电脑既有配置与插件...\n');
  const backup = backupCurrentEnvironment(paths, { isPristine: isFirstPristine, prevState });
  const pristineBackupDir = existingPristine || backup.backupDir;
  const backupRecordByKey = new Map((backup.records || []).map((rec) => [rec.key, rec]));
  let installResult = null;
  let didRunMultiAiSync = false;
  let syncedMultiAiTargets = Array.isArray(prevState?.syncedMultiAiTargets) ? [...prevState.syncedMultiAiTargets] : [];
  let newlySyncedMultiAiTargets = [];
  const PLUGIN_CORE_GUARD_RELS = [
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

  function computeInstalledPluginCoreSha(targetPluginDir) {
    const modeRoot = join(targetPluginDir, 'skills', 'pstack-mode');
    if (!existsSync(modeRoot)) return null;
    const files = {};
    for (const rel of PLUGIN_CORE_GUARD_RELS) {
      const abs = join(modeRoot, ...rel.split('/'));
      if (existsSync(abs)) {
        const h = sha256File(abs);
        if (h) files[rel] = h;
      }
    }
    return Object.keys(files).length ? sha256Buf(Buffer.from(JSON.stringify(files), 'utf8')) : null;
  }

  const preservedPluginEntries = {};
  const preservedUserFiles = [];
  const conflicts = [];

  const prevPluginCoreSha256 = computeInstalledPluginCoreSha(paths.targetPluginDir);
  try {
    mkdirSync(paths.pluginsDir, { recursive: true });
    mkdirSync(paths.rulesDir, { recursive: true });
    mkdirSync(paths.toolsDir, { recursive: true });

    process.stderr.write('[install 3/5] 部署核心毕业插件并按本机用户目录适配路径...\n');
    const preservedPluginSet = deployPluginDirPreservingCustomizations({
      paths,
      prevState,
      legacyManifests,
      srcFiles: sourceCheck.files,
      preservedPluginEntries,
      preservedUserFiles,
      conflicts,
    });
    const adaptRes = adaptInstalledPluginPaths(paths.targetPluginDir, { skipFiles: preservedPluginSet });

    process.stderr.write('[install 4/5] 部署全局自动初始化工具、规则并安全合并 hooks.json...\n');

    const hasPrevOwnedConfig =
      isPlainObject(prevState?.ownedConfigFiles) && Object.keys(prevState.ownedConfigFiles).length > 0;
    const prevOwnedConfig = hasPrevOwnedConfig ? prevState.ownedConfigFiles : {};
    const preservedGlobalConfig = new Map();

    const copyManagedConfigPreservingUser = (relKey, srcAbs, dstAbs) => {
      assertNoForeignSymlinkInChain(dstAbs, { stopAtDir: paths.homeDir });
      let dstStat = null;
      try {
        dstStat = lstatSync(dstAbs);
      } catch {}
      if (dstStat?.isSymbolicLink()) {
        throw new Error(`USER_SYMLINK_CONFLICT:${dstAbs}`);
      }
      if (prevState && dstStat?.isFile()) {
        const prevRec = prevOwnedConfig[relKey] || null;
        const curSha = sha256File(dstAbs);
        const srcSha = sha256File(srcAbs);
        const isKnownLegacy =
          !prevRec && !hasPrevOwnedConfig && isKnownLegacyGlobalFileSha(legacyManifests, relKey, curSha, prevState);
        const isUserModified = !prevRec
          ? curSha !== srcSha && !isKnownLegacy
          : prevRec.owned === false ||
            prevRec.userModified === true ||
            (Boolean(prevRec.sha256) && curSha !== prevRec.sha256 && curSha !== srcSha);
        if (isUserModified) {
          preservedGlobalConfig.set(relKey, {
            owned: false,
            userModified: true,
            sha256: curSha,
            existedBefore: prevRec ? Boolean(prevRec.existedBefore) : true,
            backupRel: prevRec?.backupRel || null,
          });
          preservedUserFiles.push(relKey);
          conflicts.push({
            path: dstAbs,
            key: relKey,
            reason: prevRec ? 'USER_MODIFIED_PRESERVED' : 'USER_CREATED_PRESERVED',
          });
          return false;
        }
      }
      mkdirSync(dirname(dstAbs), { recursive: true });
      copyFileSync(srcAbs, dstAbs);
      return true;
    };

    for (const relKey of MANAGED_GLOBAL_FILE_KEYS) {
      const parts = relKey.split('/');
      const srcAbs = join(paths.srcGlobalDir, ...parts);
      if (relKey === 'tools/studio-universal-guard.mjs' && !existsSync(srcAbs)) continue;
      copyManagedConfigPreservingUser(relKey, srcAbs, join(paths.geminiConfigDir, ...parts));
    }

    const hookFragment = JSON.parse(readFileSync(join(paths.srcGlobalDir, 'hooks.fragment.json'), 'utf8'));
    const hooksMergeRes = mergeHooksJson(paths.hooksPath, hookFragment);

    let preToolUseConsolidation = { consolidated: false, consolidatedFiles: [] };
    if (hasValidGlobalDeliveryPreToolUse(hookFragment)) {
      preToolUseConsolidation = consolidateInstalledPluginPreToolHooks(paths.targetPluginDir, {
        skipFiles: preservedPluginSet,
      });
    }

    const sealKeyPath = join(paths.geminiConfigDir, '.studio-seal.key');
    if (!existsSync(sealKeyPath)) {
      writeFileSync(sealKeyPath, `${randomBytes(32).toString('hex')}\n`, { encoding: 'utf8', mode: 0o600 });
    }

    const installedOptionalRules = [];
    let geminiMdAction = 'untouched';
    if (withRecommendedRules) {
      for (const rf of RECOMMENDED_RULES) {
        copyManagedConfigPreservingUser(
          `rules/${rf}`,
          join(paths.srcOptionalDir, 'rules', rf),
          join(paths.rulesDir, rf),
        );
        installedOptionalRules.push(rf);
      }
      if (!existsSync(paths.geminiMdPath)) {
        copyFileSync(join(paths.srcOptionalDir, 'GEMINI.recommended.md'), paths.geminiMdPath);
        geminiMdAction = 'created_from_recommended_template';
      } else {
        geminiMdAction = 'preserved_existing_user_file';
      }
    }

    let pluginDisabledWarning = null;
    if (existsSync(paths.configJsonPath)) {
      try {
        const cfg = JSON.parse(readFileSync(paths.configJsonPath, 'utf8'));
        if (cfg?.plugins?.['mengren-master-studio']?.enabled === false) {
          pluginDisabledWarning =
            '检测到 config.json 中曾将 mengren-master-studio 设为 disabled，请在 Antigravity 插件管理中重新启用。';
        }
      } catch {}
    }

    const mergedOptionalRules = [
      ...new Set([
        ...(Array.isArray(prevState?.installedOptionalRules) ? prevState.installedOptionalRules : []),
        ...installedOptionalRules,
      ]),
    ];
    const effectiveGeminiMdAction =
      prevState?.geminiMdAction === 'created_from_recommended_template'
        ? 'created_from_recommended_template'
        : geminiMdAction;

    const allPluginFiles = walkOfficialFiles(paths.targetPluginDir, paths.targetPluginDir, {}, false);
    const ownedPluginFiles = {};
    for (const [rel, sha] of Object.entries(allPluginFiles)) {
      if (preservedPluginSet.has(rel)) continue;
      ownedPluginFiles[rel] = sha;
    }
    const ownedConfigFiles = {};

    const recordOwnedConfig = (relKey, absPath) => {
      if (preservedGlobalConfig.has(relKey)) {
        ownedConfigFiles[relKey] = preservedGlobalConfig.get(relKey);
        return;
      }
      if (!existsSync(absPath)) return;
      const prevRec = prevOwnedConfig[relKey] || null;
      const bkRec = backupRecordByKey.get(relKey) || null;
      const existedBefore = prevRec ? Boolean(prevRec.existedBefore) : Boolean(bkRec?.existed);
      const backupRel = prevRec?.backupRel || (existedBefore && bkRec?.existed ? `files/${relKey}` : null);
      ownedConfigFiles[relKey] = {
        owned: true,
        sha256: sha256File(absPath),
        existedBefore,
        backupRel,
      };
    };

    for (const relKey of MANAGED_GLOBAL_FILE_KEYS) {
      const absPath = join(paths.geminiConfigDir, ...relKey.split('/'));
      if (
        relKey === 'tools/studio-universal-guard.mjs' &&
        !existsSync(join(paths.srcGlobalDir, 'tools', 'studio-universal-guard.mjs'))
      ) {
        if (prevOwnedConfig[relKey]) ownedConfigFiles[relKey] = { ...prevOwnedConfig[relKey] };
        continue;
      }
      recordOwnedConfig(relKey, absPath);
    }

    const installedOptSet = new Set(installedOptionalRules);
    for (const rf of mergedOptionalRules) {
      const relKey = `rules/${rf}`;
      if (installedOptSet.has(rf)) {
        recordOwnedConfig(relKey, join(paths.rulesDir, rf));
      } else if (prevOwnedConfig[relKey]) {
        ownedConfigFiles[relKey] = { ...prevOwnedConfig[relKey] };
      }
    }

    if (effectiveGeminiMdAction === 'created_from_recommended_template') {
      if (geminiMdAction === 'created_from_recommended_template') {
        recordOwnedConfig('GEMINI.md', paths.geminiMdPath);
      } else if (prevOwnedConfig['GEMINI.md']) {
        ownedConfigFiles['GEMINI.md'] = { ...prevOwnedConfig['GEMINI.md'] };
      } else if (existsSync(paths.geminiMdPath)) {
        ownedConfigFiles['GEMINI.md'] = {
          sha256: sha256File(paths.geminiMdPath),
          existedBefore: false,
          backupRel: null,
        };
      }
    }

    const hooksPostInstallSha256 = existsSync(paths.hooksPath) ? sha256File(paths.hooksPath) : null;
    const curPluginCoreSha256 = computeInstalledPluginCoreSha(paths.targetPluginDir);
    const prevChain = Array.isArray(prevState?.pluginCoreGuard?.upgradeChain)
      ? prevState.pluginCoreGuard.upgradeChain
      : [];
    const upgradedAtIso = new Date().toISOString();
    const upgradeChain = [
      ...prevChain,
      ...(prevPluginCoreSha256 && curPluginCoreSha256 && prevPluginCoreSha256 !== curPluginCoreSha256
        ? [{ from: prevPluginCoreSha256, to: curPluginCoreSha256, at: upgradedAtIso }]
        : []),
    ].slice(-12);
    const pluginCoreGuard = curPluginCoreSha256
      ? {
          pluginCoreSha256: curPluginCoreSha256,
          previousPluginCoreSha256: prevPluginCoreSha256 || null,
          upgradeChain,
        }
      : null;

    const stateDoc = {
      schema: 3,
      version: PLUGIN_VERSION,
      installedAt: prevState?.installedAt || upgradedAtIso,
      updatedAt: upgradedAtIso,
      studioVersion: PLUGIN_SHORT_ID,
      pluginShortId: PLUGIN_SHORT_ID,
      pluginTreeSha256: sourceCheck.pluginTreeSha256,
      homeDir: paths.homeDir,
      targetPluginDir: paths.targetPluginDir,
      pathAdapted: adaptRes.adapted,
      adaptedFiles: adaptRes.adaptedFiles,
      backupDir: backup.backupDir,
      pristineBackupDir,
      hookKey: HOOK_KEY_NAME,
      managedHookKeys: MANAGED_HOOK_KEYS,
      coreOnly: Boolean(coreOnly),
      preToolUseConsolidated: Boolean(preToolUseConsolidation.consolidated),
      withRecommendedRules,
      installedOptionalRules: mergedOptionalRules,
      geminiMdAction: effectiveGeminiMdAction,
      syncedMultiAiTargets,
      ownedPluginFiles,
      preservedPluginEntries,
      ownedConfigFiles,
      hooksPostInstallSha256,
      ...(pluginCoreGuard ? { pluginCoreGuard } : {}),
    };
    mkdirSync(dirname(paths.installStatePath), { recursive: true });
    writeFileSync(paths.installStatePath, JSON.stringify(stateDoc, null, 2) + '\n', 'utf8');
    pruneOldNonPristineBackups(paths.backupsBaseDir, 3);

    process.stderr.write('[install 5/5] 执行安装后全量自检（指纹、安全护栏、断点钩子与官方回归）...\n');
    const verifyRes = runVerification({
      kitRoot,
      targetHome: paths.homeDir,
      skipOfficialTests: skipTests,
    });
    if (!verifyRes.ok) {
      const verifyErr = new Error(`POST_INSTALL_VERIFICATION_FAILED:${JSON.stringify(verifyRes.errors)}`);
      verifyErr.verificationErrors = verifyRes.errors;
      throw verifyErr;
    }

    let multiAiSync = null;
    if (syncMultiAi) {
      didRunMultiAiSync = true;
      multiAiSync = runUniversalInstaller({
        action: 'install',
        target: 'auto',
        mode: 'link',
        sourceRoot: paths.targetPluginDir,
        homeDir: paths.homeDir,
      });
      const newlySynced = Array.isArray(multiAiSync?.targets)
        ? multiAiSync.targets.filter((t) => t !== 'antigravity')
        : [];
      const prevSyncedSet = new Set(syncedMultiAiTargets);
      newlySyncedMultiAiTargets = newlySynced.filter((t) => !prevSyncedSet.has(t));
      syncedMultiAiTargets = [...new Set([...syncedMultiAiTargets, ...newlySynced])];
      stateDoc.syncedMultiAiTargets = syncedMultiAiTargets;
      writeFileSync(paths.installStatePath, JSON.stringify(stateDoc, null, 2) + '\n', 'utf8');
    }

    installResult = {
      ok: true,
      homeDir: paths.homeDir,
      targetPluginDir: paths.targetPluginDir,
      backupDir: backup.backupDir,
      pathAdapted: adaptRes.adapted,
      adaptedFiles: adaptRes.adaptedFiles,
      hooksMerge: hooksMergeRes,
      coreOnly: Boolean(coreOnly),
      preToolUseConsolidated: Boolean(preToolUseConsolidation.consolidated),
      preToolUseConsolidatedFiles: preToolUseConsolidation.consolidatedFiles,
      withRecommendedRules,
      installedOptionalRules,
      geminiMdAction,
      pluginDisabledWarning,
      preservedUserFiles,
      conflicts,
      multiAiSync,
      verification: verifyRes,
    };
  } catch (err) {
    let rollbackResult = null;
    try {
      rollbackResult = restoreFromBackup({
        backupDir: backup.backupDir,
        targetHome: paths.homeDir,
        kitRoot,
        rollbackMultiAi: didRunMultiAiSync,
        multiAiTargets: didRunMultiAiSync ? newlySyncedMultiAiTargets : [],
        isFailedInstallRollback: true,
        hadPrevState,
      });
    } catch (rbErr) {
      rollbackResult = { ok: false, error: rbErr instanceof Error ? rbErr.message : String(rbErr) };
    }
    const wrapped = new Error(
      `INSTALL_FAILED_AND_ROLLED_BACK: ${err instanceof Error ? err.message : String(err)} | rollback=${JSON.stringify(rollbackResult)}`,
    );
    wrapped.rollbackResult = rollbackResult;
    if (Array.isArray(err?.verificationErrors)) {
      wrapped.verificationErrors = err.verificationErrors;
    }
    throw wrapped;
  }

  let projectUpgrade = null;
  if (upgradeProjectsDir) {
    process.stderr.write(`[install+] 正在同步无损升级工作区项目: ${resolve(upgradeProjectsDir)}...\n`);
    try {
      projectUpgrade = await auditAndUpgradeProjects({
        scanRoots: [upgradeProjectsDir],
        upgrade: true,
        targetHome: paths.homeDir,
        kitRoot,
      });
    } catch (err) {
      projectUpgrade = {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
        scanRoots: [resolve(upgradeProjectsDir)],
        projects: [],
      };
    }
  }

  return {
    ...installResult,
    ok: !projectUpgrade || Boolean(projectUpgrade.ok),
    ...(projectUpgrade ? { projectUpgrade } : { nextHint: NEXT_AUDIT_HINT }),
  };
}

const INSTALL_CLI_CONFIG = {
  allowedFlags: [
    'target-home',
    'home',
    'with-recommended-rules',
    'core-only',
    'yes',
    'sync-multi-ai',
    'dry-run',
    'skip-tests',
    'upgrade-projects',
  ],
  valueFlags: ['target-home', 'home', 'upgrade-projects'],
};

async function main() {
  const { flags, targetHome } = parseCliArgs(process.argv.slice(2), INSTALL_CLI_CONFIG);
  const withRecommendedRules = await promptRecommendedRules(flags);
  const res = await runInstall({
    kitRoot: KIT_ROOT,
    targetHome: targetHome || flags['target-home'],
    withRecommendedRules,
    coreOnly: Boolean(flags['core-only']),
    syncMultiAi: Boolean(flags['sync-multi-ai']),
    dryRun: Boolean(flags['dry-run']),
    skipTests: Boolean(flags['skip-tests']),
    upgradeProjectsDir: flags['upgrade-projects'] || null,
  });
  console.log(JSON.stringify(res, null, 2));
  if (!res.ok) process.exit(1);
}

if (isMainEntry(import.meta.url)) {
  main().catch((err) => {
    const code = isCliArgError(err) ? err.code : undefined;
    console.error(
      JSON.stringify(
        {
          ok: false,
          ...(code ? { code } : {}),
          error: err instanceof Error ? err.message : String(err),
          ...(Array.isArray(err?.verificationErrors) ? { verificationErrors: err.verificationErrors } : {}),
        },
        null,
        2,
      ),
    );
    process.exit(isCliArgError(err) ? 2 : 1);
  });
}
