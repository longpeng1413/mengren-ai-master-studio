import { existsSync, readdirSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const NORM_THIS = THIS_DIR.replace(/\\/g, '/').toLowerCase();
if (NORM_THIS.endsWith('/.gemini/config/tools')) {
  if (!process.env.STUDIO_GEMINI_DIR) process.env.STUDIO_GEMINI_DIR = resolve(THIS_DIR, '..', '..');
  if (!process.env.STUDIO_GEMINI_CONFIG_DIR) process.env.STUDIO_GEMINI_CONFIG_DIR = resolve(THIS_DIR, '..');
}

function realpathSafe(p) {
  try { return realpathSync.native ? realpathSync.native(p) : realpathSync(p); } catch { return resolve(p); }
}

function isValidModeRoot(dir) {
  return Boolean(dir && existsSync(join(dir, 'hooks', 'gate-entry.mjs')));
}

function scanKitAncestors(startDir) {
  let cur = resolve(startDir);
  for (let d = 0; d < 6; d++) {
    try {
      const ents = readdirSync(cur, { withFileTypes: true })
        .filter((e) => e.isDirectory() && /^01-核心毕业插件-/i.test(e.name))
        .sort((a, b) => b.name.localeCompare(a.name));
      for (const e of ents) {
        const cand = join(cur, e.name, 'mengren-master-studio', 'skills', 'pstack-mode');
        if (isValidModeRoot(cand)) return cand;
      }
    } catch {}
    const parent = dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return null;
}

export function resolveModeRoot(thisDir = THIS_DIR) {
  const fromEnv = String(process.env.STUDIO_MODE_ROOT || '').trim();
  if (fromEnv && isValidModeRoot(resolve(fromEnv))) return resolve(fromEnv);

  const roots = [...new Set([resolve(thisDir), realpathSafe(thisDir)])];
  for (const base of roots) {
    for (const rel of [
      join('..', 'plugins', 'mengren-master-studio', 'skills', 'pstack-mode'),
      join('..', 'skills', 'pstack-mode'),
    ]) {
      const cand = resolve(base, rel);
      if (isValidModeRoot(cand)) return cand;
    }
  }
  for (const base of roots) {
    const found = scanKitAncestors(base);
    if (found) return found;
  }
  const home = homedir();
  for (const fb of [
    join(home, '.gemini', 'config', 'plugins', 'mengren-master-studio', 'skills', 'pstack-mode'),
    join(home, '.claude', 'skills', 'pstack-mode'),
  ]) {
    if (isValidModeRoot(fb)) return fb;
  }
  throw new Error(`STUDIO_MODE_ROOT_NOT_FOUND: unable to resolve skills/pstack-mode from ${thisDir}`);
}

const MODE_ROOT = resolveModeRoot(THIS_DIR);
const entry = await import(pathToFileURL(join(MODE_ROOT, 'hooks', 'gate-entry.mjs')).href);

export const {
  BUILT_IN_PRIVATE_DIR_NAMES, COLLAB_LOG_HEADER, DECISIONS_TSV_HEADER, ROBOT_EXCLUDED_FILE_RE, ROBOT_SCAN_SAFE_DIRS,
  ROLE_DISPLAY_MAP, SCRIPTS_ROBOT_FILE_RE, SHELL_EXPLICIT_WRITE_RE, SUBAGENT_CAPABLE_HOSTS,
  appendCollabLog, appendDecisionTsv, canWriteAuditLedgers, captureLayeredGitFingerprint, captureWorkspaceGitFingerprint,
  checkEarlyStopBeforeRun, checkRecentEvidenceFailure, checkVisualInspectionSatisfied, classifyBuildOrReleaseCommand,
  classifyChangeTier, classifyFileLayer, classifyVerifyCommand, computeRequiredPlatforms, detectEvidenceFilePlatforms,
  detectProjectGuiPlatformsLite, detectProjectRealPlatforms, detectShellProtectedWriteTamper, discoverFullAcceptSuites,
  discoverFullAcceptSuitesByPlatform, ensureWorkspaceBaseline, evaluateCircuitBreakerServerBypass, evaluateNonIdleStop,
  evaluatePostToolGate, evaluatePreToolGate, evaluateSeparationOfPowers, evaluateSeparationOfPowersCore,
  evaluateStopGate, evaluateStructuredBlockerPassThrough, extractEarlyStopIdentity,
  extractExplicitOutputPathsFromCommand, formatCollabBody, formatCollabMessageBlock, formatHostOutput, formatRoleDisplay,
  getFullAcceptCheckTargets, getRequiredFreshSince, hasShellFileWriteOp, inspectValidRuntimeProofOnDisk,
  isBuildGeneratedPath, isDesktopDeliveryCommand, isExcludedOrPrivatePath, isLiveInstallOrDeployCommand,
  isParentSessionFromTranscript, isSubagentFromTranscript, isZeroDiffVerifiedReleaseEligible, loadGateState,
  normalizeSubagentRole, parseGateArgs, readCircuitBreakerStatus, reconcileCircuitBreaker, reconcileCrossSessionState,
  resolveDeliveryTrack, resolveFormalReleaseTargetPlatforms, resolveProjectRobotReadiness, resolveStudioEngineScriptPath,
  resolveTranscriptPath, resolveWorkspaceStatePath, runGateCli, runVerifiedRuntimeCommand, sanitizeTsvCell, saveGateState,
  scanRobotScriptsInDir, scrubCollabText, sha256File, signReceiptPayload, stripAuditedQaReportJsonFromStdout,
  stripQuotedText, syncSubagentsFromTranscript, unwrapSubshellCommands, validateRobotSuiteEntry, verifyReceiptSignature,
} = entry;

function isMainEntry(metaUrl) {
  if (!process.argv[1]) return false;
  const norm = (p) => {
    const r = realpathSafe(p);
    return process.platform === 'win32' ? r.toLowerCase() : r;
  };
  return norm(process.argv[1]) === norm(fileURLToPath(metaUrl));
}

if (isMainEntry(import.meta.url)) {
  runGateCli(process.argv.slice(2));
}
