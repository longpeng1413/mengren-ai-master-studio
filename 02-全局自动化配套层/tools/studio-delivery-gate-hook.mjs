import { existsSync, readFileSync } from 'node:fs';

const FAST_READ_TOOLS = new Set(['read_file', 'view_file', 'read']);
const FAST_PRE_SAFE_TOOLS = new Set([
  'read_file',
  'view_file',
  'read',
  'grep_search',
  'find_by_name',
  'list_dir',
  'glob',
  'grep',
  'ls',
]);
const FAST_EXEC_TOOLS = new Set(['run_command', 'bash', 'shell', 'execute_command']);
const FAST_IMG_RE = /\.(?:png|jpe?g|webp|gif|bmp|ico|avif|heic|heif)$/i;
const FAST_UNSAFE_CMD_RE = /[;|&><`$(){}\r\n"'\\]|(?:^|\/)\.\.(?:\/|$)/;
const FAST_RO_GIT_RE = /^git\s+(?:status|diff|log|show|rev-parse|ls-files)(?:\s+--?[A-Za-z0-9._=-]+)*$/;
const FAST_PLAIN_TEST_RE =
  /^(?:(?:npm|pnpm|yarn)\s+(?:test|run\s+(?:test|lint|typecheck|check|format:check))|cargo\s+(?:test|check|clippy)|pytest|npx\s+(?:vitest\s+run|tsc\s+--noEmit))$/;

if (
  process.argv[1] &&
  /(?:^|[\\/])studio-delivery-gate-hook\.mjs$/i.test(process.argv[1]) &&
  process.env.STUDIO_HOOK_SIMULATE_FAILURE !== '1'
) {
  const argv0 = process.argv.slice(2);
  let evt0 = '';
  let isRunVer = false;
  for (let i = 0; i < argv0.length; i++) {
    if (argv0[i] === '--run-verified') {
      isRunVer = true;
      break;
    }
    if (argv0[i] === '--event' && argv0[i + 1]) evt0 = argv0[i + 1];
    else if (argv0[i].startsWith('--event=')) evt0 = argv0[i].slice(8);
  }
  if ((evt0 === 'post-tool' || evt0 === 'pre-tool') && !isRunVer) {
    let raw0 = '';
    try {
      raw0 = readFileSync(0, 'utf8');
    } catch {}
    const trimmed0 = raw0.replace(/^\uFEFF/, '').trim();
    if (trimmed0) {
      try {
        const p0 = JSON.parse(trimmed0);
        const name0 = String(p0?.toolCall?.name || p0?.tool_name || p0?.toolName || '').toLowerCase();
        const args0 = p0?.toolCall?.args || p0?.tool_input || p0?.toolInput || {};
        if (evt0 === 'post-tool' && FAST_READ_TOOLS.has(name0)) {
          const rawPath0 = String(
            args0?.Path ?? args0?.path ?? args0?.file_path ?? args0?.AbsolutePath ?? args0?.filePath ?? '',
          ).trim();
          if (!rawPath0 || !FAST_IMG_RE.test(rawPath0)) {
            process.stdout.write('{}\n');
            process.exit(0);
          }
        } else if (evt0 === 'pre-tool' && FAST_PRE_SAFE_TOOLS.has(name0)) {
          const rawPath0 = String(
            args0?.Path ?? args0?.path ?? args0?.file_path ?? args0?.AbsolutePath ?? args0?.filePath ?? '',
          ).trim();
          const sealEnv = String(process.env.STUDIO_GATE_SEAL_KEY_FILE || '').trim();
          const sealBase = sealEnv ? sealEnv.split(/[\\/]/).pop().toLowerCase() : '';
          const sensitiveRead =
            /\.studio-seal\.key|studio-gate-states|snap-[0-9a-f]+\.json/i.test(rawPath0) ||
            (sealBase && rawPath0.toLowerCase().includes(sealBase));
          if (!sensitiveRead) {
            process.stdout.write('{}\n');
            process.exit(0);
          }
        } else if (evt0 === 'pre-tool' && FAST_EXEC_TOOLS.has(name0)) {
          const cmd0 = String(args0?.CommandLine ?? args0?.command ?? args0?.cmd ?? '').trim();
          const ws0 = String(p0?.cwd || (Array.isArray(p0?.workspacePaths) ? p0.workspacePaths[0] : '') || '').trim();
          if (cmd0 && cmd0.length <= 120 && ws0 && !FAST_UNSAFE_CMD_RE.test(cmd0)) {
            const isRoGit = FAST_RO_GIT_RE.test(cmd0);
            const isPlainTest = !isRoGit && FAST_PLAIN_TEST_RE.test(cmd0);
            if ((isRoGit || isPlainTest) && !existsSync(`${ws0}/.audit/gate-circuit-breaker.json`)) {
              let fastAllow = isRoGit;
              if (isPlainTest) {
                const sd0 =
                  process.env.STUDIO_GATE_STATE_DIR ||
                  `${process.env.STUDIO_GEMINI_DIR || `${process.env.USERPROFILE || process.env.HOME || ''}/.gemini`}/antigravity/scratch/studio-gate-states`;
                if (!existsSync(sd0)) {
                  fastAllow = true;
                } else {
                  const [{ createHash }, { resolve: resP }] = await Promise.all([
                    import('node:crypto'),
                    import('node:path'),
                  ]);
                  const absW = resP(ws0);
                  const wKey = process.platform === 'win32' ? absW.toLowerCase() : absW;
                  const sFile = `${sd0}/studio-gate-state-${createHash('sha256').update(wKey).digest('hex').slice(0, 16)}.json`;
                  if (!existsSync(sFile)) {
                    fastAllow = true;
                  } else {
                    const st0 = JSON.parse(readFileSync(sFile, 'utf8'));
                    fastAllow = Boolean(
                      st0 &&
                      typeof st0 === 'object' &&
                      !st0.circuitBreaker?.tripped &&
                      !st0.snapshotTamperDetected &&
                      !st0.stateTamperDetected &&
                      Object.keys(st0.consecutiveFailures || {}).length === 0,
                    );
                  }
                }
              }
              if (fastAllow) {
                process.stdout.write('{"decision":"allow"}\n');
                process.exit(0);
              }
            }
          }
        }
      } catch {}
    }
    process.env._STUDIO_CACHED_STDIN = raw0;
  }
}

const { basename, dirname, join, resolve } = await import('node:path');
const { fileURLToPath, pathToFileURL } = await import('node:url');
const { realpathSafe, resolveModeRoot: resolveModeRootShared } = await import('./studio-resolve-root.mjs');

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const NORM_THIS = THIS_DIR.replace(/\\/g, '/').toLowerCase();
if (NORM_THIS.endsWith('/.gemini/config/tools')) {
  if (!process.env.STUDIO_GEMINI_DIR) process.env.STUDIO_GEMINI_DIR = resolve(THIS_DIR, '..', '..');
  if (!process.env.STUDIO_GEMINI_CONFIG_DIR) process.env.STUDIO_GEMINI_CONFIG_DIR = resolve(THIS_DIR, '..');
}

function isMainEntry(metaUrl) {
  if (!process.argv[1]) return false;
  const norm = (p) => {
    const r = realpathSafe(p);
    return process.platform === 'win32' ? r.toLowerCase() : r;
  };
  return norm(process.argv[1]) === norm(fileURLToPath(metaUrl));
}

function isPostToolArgv(argv) {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--run-verified') return false;
    if (argv[i] === '--event' && argv[i + 1] === 'post-tool') return true;
    if (argv[i] === '--event=post-tool') return true;
  }
  return false;
}

const IS_MAIN = isMainEntry(import.meta.url);
if (IS_MAIN) {
  if (process.env.STUDIO_HOOK_SIMULATE_FAILURE === '1') process.exit(2);
  const argv = process.argv.slice(2);
  if (isPostToolArgv(argv)) {
    const raw =
      process.env._STUDIO_CACHED_STDIN !== undefined
        ? process.env._STUDIO_CACHED_STDIN
        : (() => {
            try {
              return readFileSync(0, 'utf8');
            } catch {
              return '';
            }
          })();
    delete process.env._STUDIO_CACHED_STDIN;
    const trimmed = raw.replace(/^\uFEFF/, '').trim();
    const modeRoot = resolveModeRoot(THIS_DIR);
    const { evaluatePostToolGate } = await import(pathToFileURL(join(modeRoot, 'hooks', 'post-tool.mjs')).href);
    let payload = {};
    if (trimmed) {
      try {
        payload = JSON.parse(trimmed);
      } catch {}
    }
    try {
      evaluatePostToolGate(payload);
    } catch (err) {
      try {
        const { recordHookErrorAlertLight } = await import(
          pathToFileURL(join(modeRoot, 'hooks', 'cli-dispatch.mjs')).href
        );
        const ws = payload?.cwd || (Array.isArray(payload?.workspacePaths) ? payload.workspacePaths[0] : '') || '';
        recordHookErrorAlertLight(ws, {
          event: 'post-tool-exception',
          error: err instanceof Error ? err.message : String(err),
        });
      } catch {}
    }
    process.stdout.write('{}\n');
    process.exit(0);
  }
  const modeRoot = resolveModeRoot(THIS_DIR);
  const { runGateCliAsync } = await import(pathToFileURL(join(modeRoot, 'hooks', 'cli-dispatch.mjs')).href);
  await runGateCliAsync(argv);
}

export function resolveModeRoot(thisDir = THIS_DIR) {
  return resolveModeRootShared(thisDir, join('hooks', 'gate-entry.mjs'));
}

const entry = IS_MAIN
  ? {}
  : await import(pathToFileURL(join(resolveModeRoot(THIS_DIR), 'hooks', 'gate-entry.mjs')).href);

export const {
  BUILT_IN_PRIVATE_DIR_NAMES,
  COLLAB_LOG_HEADER,
  DECISIONS_TSV_HEADER,
  ROBOT_EXCLUDED_FILE_RE,
  ROBOT_SCAN_SAFE_DIRS,
  ROLE_DISPLAY_MAP,
  SCRIPTS_ROBOT_FILE_RE,
  SHELL_EXPLICIT_WRITE_RE,
  SUBAGENT_CAPABLE_HOSTS,
  appendCollabLog,
  appendDecisionTsv,
  canWriteAuditLedgers,
  captureLayeredGitFingerprint,
  captureWorkspaceGitFingerprint,
  checkEarlyStopBeforeRun,
  checkRecentEvidenceFailure,
  checkVisualInspectionSatisfied,
  classifyBuildOrReleaseCommand,
  classifyChangeTier,
  classifyFileLayer,
  classifyVerifyCommand,
  computeRequiredPlatforms,
  detectEvidenceFilePlatforms,
  detectProjectGuiPlatformsLite,
  detectProjectRealPlatforms,
  detectShellProtectedWriteTamper,
  discoverFullAcceptSuites,
  discoverFullAcceptSuitesByPlatform,
  ensureWorkspaceBaseline,
  evaluateCircuitBreakerServerBypass,
  evaluateNonIdleStop,
  evaluatePostToolGate,
  evaluatePreToolGate,
  evaluateSeparationOfPowers,
  evaluateSeparationOfPowersCore,
  evaluateStopGate,
  evaluateStructuredBlockerPassThrough,
  extractEarlyStopIdentity,
  extractExplicitOutputPathsFromCommand,
  formatCollabBody,
  formatCollabMessageBlock,
  formatHostOutput,
  formatRoleDisplay,
  getFullAcceptCheckTargets,
  getRequiredFreshSince,
  inspectValidRuntimeProofOnDisk,
  isBuildGeneratedPath,
  isDesktopDeliveryCommand,
  isExcludedOrPrivatePath,
  isLiveInstallOrDeployCommand,
  isParentSessionFromTranscript,
  isSubagentFromTranscript,
  isZeroDiffVerifiedReleaseEligible,
  loadGateState,
  normalizeSubagentRole,
  parseGateArgs,
  readCircuitBreakerStatus,
  reconcileCircuitBreaker,
  reconcileCrossSessionState,
  resolveDeliveryTrack,
  resolveFormalReleaseTargetPlatforms,
  resolveProjectRobotReadiness,
  resolveStudioEngineScriptPath,
  resolveTranscriptPath,
  resolveWorkspaceStatePath,
  runGateCli,
  runVerifiedRuntimeCommand,
  sanitizeTsvCell,
  saveGateState,
  scanRobotScriptsInDir,
  scrubCollabText,
  sha256File,
  stripAuditedQaReportJsonFromStdout,
  stripQuotedText,
  syncSubagentsFromTranscript,
  unwrapSubshellCommands,
  validateRobotSuiteEntry,
  verifyReceiptSignature,
} = entry;
