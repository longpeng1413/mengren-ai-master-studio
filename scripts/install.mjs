import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import readline from 'node:readline/promises';
import {
  adaptInstalledPluginPaths,
  consolidateInstalledPluginPreToolHooks,
  EXPECTED_PLUGIN_FILE_COUNT,
  hasValidGlobalDeliveryPreToolUse,
  HOOK_KEY_NAME,
  isCliArgError,
  isMainEntry,
  MANAGED_HOOK_KEYS,
  mergeHooksJson,
  parseCliArgs,
  PLUGIN_SHORT_ID,
  PLUGIN_VERSION,
  resolveKitPaths,
  syncDirectoryExact,
  timestampTag,
  verifySourcePlugin,
} from './lib/kit-utils.mjs';
import { runVerification } from './verify-install.mjs';
import { restoreFromBackup } from './uninstall.mjs';
import { runUniversalInstaller } from './install-universal.mjs';
import { auditAndUpgradeProjects } from './audit-projects.mjs';

const NEXT_AUDIT_HINT = '运行 npm run audit:projects <工作区根目录> 可全盘体检项目基线与全功能检测机器人状态';

const THIS_FILE = fileURLToPath(import.meta.url);
const KIT_ROOT = resolve(dirname(THIS_FILE), '..');

const RECOMMENDED_RULES = ['model-effort-advisor.md', 'slash-command-advisor.md', 'open-artifact-location.md'];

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

function pruneOldNonPristineBackups(backupsBaseDir, keepRecent = 3) {
  if (!existsSync(backupsBaseDir)) return;
  try {
    const nonPristine = [];
    for (const ent of readdirSync(backupsBaseDir, { withFileTypes: true })) {
      if (!ent.isDirectory() || !ent.name.startsWith('studio-portable-pre-install-')) continue;
      const full = join(backupsBaseDir, ent.name);
      const mp = join(full, 'backup-manifest.json');
      let isPristine = false;
      if (existsSync(mp)) {
        try {
          isPristine = JSON.parse(readFileSync(mp, 'utf8'))?.pristine === true;
        } catch {}
      }
      if (!isPristine) nonPristine.push({ name: ent.name, full });
    }
    nonPristine.sort((a, b) => b.name.localeCompare(a.name));
    for (let i = keepRecent; i < nonPristine.length; i++) {
      try {
        rmSync(nonPristine[i].full, { recursive: true, force: true });
      } catch {}
    }
  } catch {}
}

function backupCurrentEnvironment(paths, { isPristine = false } = {}) {
  const backupDir = join(paths.backupsBaseDir, `studio-portable-pre-install-${timestampTag()}`);
  mkdirSync(backupDir, { recursive: true });
  const records = [];

  const recordFile = (relKey, absPath) => {
    if (existsSync(absPath)) {
      const dst = join(backupDir, 'files', relKey);
      mkdirSync(dirname(dst), { recursive: true });
      copyFileSync(absPath, dst);
      records.push({ key: relKey, targetPath: absPath, existed: true, kind: 'file' });
    } else {
      records.push({ key: relKey, targetPath: absPath, existed: false, kind: 'file' });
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
  recordFile('rules/studio-lifecycle-and-bootstrap.md', join(paths.rulesDir, 'studio-lifecycle-and-bootstrap.md'));
  recordFile('tools/studio-resolve-root.mjs', join(paths.toolsDir, 'studio-resolve-root.mjs'));
  recordFile('tools/studio-project-bootstrap.mjs', join(paths.toolsDir, 'studio-project-bootstrap.mjs'));
  recordFile('tools/studio-session-start-hook.mjs', join(paths.toolsDir, 'studio-session-start-hook.mjs'));
  recordFile('tools/studio-delivery-gate-hook.mjs', join(paths.toolsDir, 'studio-delivery-gate-hook.mjs'));
  recordFile('tools/studio-probes.mjs', join(paths.toolsDir, 'studio-probes.mjs'));
  recordFile('tools/studio-universal-guard.mjs', join(paths.toolsDir, 'studio-universal-guard.mjs'));
  for (const rf of RECOMMENDED_RULES) {
    recordFile(`rules/${rf}`, join(paths.rulesDir, rf));
  }

  const manifest = {
    schema: 2,
    pristine: Boolean(isPristine),
    createdAt: new Date().toISOString(),
    homeDir: paths.homeDir,
    backupDir,
    records,
  };
  writeFileSync(join(backupDir, 'backup-manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  return manifest;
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

  let prevState = null;
  if (existsSync(paths.installStatePath)) {
    try {
      prevState = JSON.parse(readFileSync(paths.installStatePath, 'utf8'));
    } catch {}
  }
  const existingPristine = prevState
    ? prevState.pristineBackupDir && existsSync(join(prevState.pristineBackupDir, 'backup-manifest.json'))
      ? prevState.pristineBackupDir
      : findExistingPristineBackup(paths)
    : null;
  const isFirstPristine = !existingPristine;

  process.stderr.write('[install 2/5] 自动备份目标电脑既有配置与插件...\n');
  const backup = backupCurrentEnvironment(paths, { isPristine: isFirstPristine });
  const pristineBackupDir = existingPristine || backup.backupDir;
  let installResult = null;
  let didRunMultiAiSync = false;
  let syncedMultiAiTargets = Array.isArray(prevState?.syncedMultiAiTargets) ? [...prevState.syncedMultiAiTargets] : [];

  try {
    mkdirSync(paths.pluginsDir, { recursive: true });
    mkdirSync(paths.rulesDir, { recursive: true });
    mkdirSync(paths.toolsDir, { recursive: true });

    process.stderr.write('[install 3/5] 部署核心毕业插件并按本机用户目录适配路径...\n');
    syncDirectoryExact(paths.srcPluginDir, paths.targetPluginDir);
    const adaptRes = adaptInstalledPluginPaths(paths.targetPluginDir);

    process.stderr.write('[install 4/5] 部署全局自动初始化工具、规则并安全合并 hooks.json...\n');

    copyFileSync(
      join(paths.srcGlobalDir, 'rules', 'studio-lifecycle-and-bootstrap.md'),
      join(paths.rulesDir, 'studio-lifecycle-and-bootstrap.md'),
    );
    copyFileSync(
      join(paths.srcGlobalDir, 'tools', 'studio-resolve-root.mjs'),
      join(paths.toolsDir, 'studio-resolve-root.mjs'),
    );
    copyFileSync(
      join(paths.srcGlobalDir, 'tools', 'studio-project-bootstrap.mjs'),
      join(paths.toolsDir, 'studio-project-bootstrap.mjs'),
    );
    copyFileSync(
      join(paths.srcGlobalDir, 'tools', 'studio-session-start-hook.mjs'),
      join(paths.toolsDir, 'studio-session-start-hook.mjs'),
    );
    copyFileSync(
      join(paths.srcGlobalDir, 'tools', 'studio-delivery-gate-hook.mjs'),
      join(paths.toolsDir, 'studio-delivery-gate-hook.mjs'),
    );
    copyFileSync(join(paths.srcGlobalDir, 'tools', 'studio-probes.mjs'), join(paths.toolsDir, 'studio-probes.mjs'));
    if (existsSync(join(paths.srcGlobalDir, 'tools', 'studio-universal-guard.mjs'))) {
      copyFileSync(
        join(paths.srcGlobalDir, 'tools', 'studio-universal-guard.mjs'),
        join(paths.toolsDir, 'studio-universal-guard.mjs'),
      );
    }

    const hookFragment = JSON.parse(readFileSync(join(paths.srcGlobalDir, 'hooks.fragment.json'), 'utf8'));
    const hooksMergeRes = mergeHooksJson(paths.hooksPath, hookFragment);

    let preToolUseConsolidation = { consolidated: false, consolidatedFiles: [] };
    if (hasValidGlobalDeliveryPreToolUse(hookFragment)) {
      preToolUseConsolidation = consolidateInstalledPluginPreToolHooks(paths.targetPluginDir);
    }

    const sealKeyPath = join(paths.geminiConfigDir, '.studio-seal.key');
    if (!existsSync(sealKeyPath)) {
      const { randomBytes } = await import('node:crypto');
      writeFileSync(sealKeyPath, `${randomBytes(32).toString('hex')}\n`, { encoding: 'utf8', mode: 0o600 });
    }

    const installedOptionalRules = [];
    let geminiMdAction = 'untouched';
    if (withRecommendedRules) {
      for (const rf of RECOMMENDED_RULES) {
        copyFileSync(join(paths.srcOptionalDir, 'rules', rf), join(paths.rulesDir, rf));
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

    const stateDoc = {
      schema: 2,
      version: PLUGIN_VERSION,
      installedAt: prevState?.installedAt || new Date().toISOString(),
      updatedAt: new Date().toISOString(),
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
      multiAiSync,
      verification: verifyRes,
    };
  } catch (err) {
    let rollbackResult = null;
    try {
      rollbackResult = restoreFromBackup({
        backupDir: backup.backupDir,
        targetHome: paths.homeDir,
        rollbackMultiAi: didRunMultiAiSync,
        multiAiTargets: didRunMultiAiSync ? syncedMultiAiTargets : [],
      });
      if (existsSync(paths.installStatePath)) rmSync(paths.installStatePath, { force: true });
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
