import { readFileSync } from 'node:fs';
import {
  BUILT_IN_PRIVATE_DIR_NAMES, sha256File,
} from '../core/fs-safety.mjs';
import {
  COLLAB_LOG_HEADER, DECISIONS_TSV_HEADER, ROLE_DISPLAY_MAP, appendCollabLog, appendDecisionTsv,
  canWriteAuditLedgers, formatCollabBody, formatCollabMessageBlock, formatRoleDisplay, sanitizeTsvCell, scrubCollabText,
} from '../core/collab-ledger.mjs';
import {
  SHELL_EXPLICIT_WRITE_RE, detectShellProtectedWriteTamper, extractEarlyStopIdentity, hasShellFileWriteOp,
  stripQuotedText, unwrapSubshellCommands,
} from '../core/shell-parse.mjs';
import {
  captureLayeredGitFingerprint, captureWorkspaceGitFingerprint, classifyFileLayer, isBuildGeneratedPath,
} from '../core/fingerprint.mjs';
import { detectProjectGuiPlatformsLite, detectProjectRealPlatforms } from '../core/surface.mjs';
import {
  ROBOT_EXCLUDED_FILE_RE, ROBOT_SCAN_SAFE_DIRS, SCRIPTS_ROBOT_FILE_RE, classifyBuildOrReleaseCommand,
  classifyVerifyCommand, discoverFullAcceptSuites, discoverFullAcceptSuitesByPlatform, getFullAcceptCheckTargets,
  isDesktopDeliveryCommand, isExcludedOrPrivatePath, isLiveInstallOrDeployCommand, resolveProjectRobotReadiness,
  scanRobotScriptsInDir, validateRobotSuiteEntry,
} from '../core/robot-registry.mjs';
import {
  checkRecentEvidenceFailure, detectEvidenceFilePlatforms, inspectValidRuntimeProofOnDisk, readCircuitBreakerStatus,
  signReceiptPayload, verifyReceiptSignature,
} from '../core/receipt.mjs';
import {
  checkEarlyStopBeforeRun, checkVisualInspectionSatisfied, classifyChangeTier, evaluateCircuitBreakerServerBypass,
  evaluateSeparationOfPowersCore, evaluateStructuredBlockerPassThrough, loadGateState, reconcileCircuitBreaker,
  reconcileCrossSessionState, resolveDeliveryTrack, saveGateState,
} from '../core/blocker-circuit.mjs';
import {
  evaluatePostToolGate, extractExplicitOutputPathsFromCommand, getRequiredFreshSince, isParentSessionFromTranscript,
  isSubagentFromTranscript, logGateEvent, normalizeSubagentRole, resolveTranscriptPath, resolveWorkspaceStatePath,
} from './post-tool.mjs';
import {
  computeRequiredPlatforms, ensureWorkspaceBaseline, evaluatePreToolGate, isZeroDiffVerifiedReleaseEligible,
  resolveFormalReleaseTargetPlatforms,
} from './pre-tool.mjs';
import {
  SUBAGENT_CAPABLE_HOSTS, evaluateNonIdleStop, evaluateSeparationOfPowers, evaluateStopGate, syncSubagentsFromTranscript,
} from './stop.mjs';
import {
  resolveStudioEngineScriptPath, runVerifiedRuntimeCommand, stripAuditedQaReportJsonFromStdout,
} from './run-verified.mjs';

export {
  BUILT_IN_PRIVATE_DIR_NAMES, COLLAB_LOG_HEADER, DECISIONS_TSV_HEADER, ROBOT_EXCLUDED_FILE_RE, ROBOT_SCAN_SAFE_DIRS,
  ROLE_DISPLAY_MAP, SCRIPTS_ROBOT_FILE_RE, SHELL_EXPLICIT_WRITE_RE, SUBAGENT_CAPABLE_HOSTS,
  appendCollabLog, appendDecisionTsv, canWriteAuditLedgers, captureLayeredGitFingerprint, captureWorkspaceGitFingerprint,
  checkEarlyStopBeforeRun, checkRecentEvidenceFailure, checkVisualInspectionSatisfied, classifyBuildOrReleaseCommand,
  classifyChangeTier, classifyFileLayer, classifyVerifyCommand, computeRequiredPlatforms, detectEvidenceFilePlatforms,
  detectProjectGuiPlatformsLite, detectProjectRealPlatforms, detectShellProtectedWriteTamper, discoverFullAcceptSuites,
  discoverFullAcceptSuitesByPlatform, ensureWorkspaceBaseline, evaluateCircuitBreakerServerBypass, evaluateNonIdleStop,
  evaluatePostToolGate, evaluatePreToolGate, evaluateSeparationOfPowers, evaluateSeparationOfPowersCore,
  evaluateStopGate, evaluateStructuredBlockerPassThrough, extractEarlyStopIdentity,
  extractExplicitOutputPathsFromCommand, formatCollabBody, formatCollabMessageBlock, formatRoleDisplay,
  getFullAcceptCheckTargets, getRequiredFreshSince, hasShellFileWriteOp, inspectValidRuntimeProofOnDisk,
  isBuildGeneratedPath, isDesktopDeliveryCommand, isExcludedOrPrivatePath, isLiveInstallOrDeployCommand,
  isParentSessionFromTranscript, isSubagentFromTranscript, isZeroDiffVerifiedReleaseEligible, loadGateState,
  normalizeSubagentRole, readCircuitBreakerStatus, reconcileCircuitBreaker, reconcileCrossSessionState,
  resolveDeliveryTrack, resolveFormalReleaseTargetPlatforms, resolveProjectRobotReadiness, resolveStudioEngineScriptPath,
  resolveTranscriptPath, resolveWorkspaceStatePath, runVerifiedRuntimeCommand, sanitizeTsvCell, saveGateState,
  scanRobotScriptsInDir, scrubCollabText, sha256File, signReceiptPayload, stripAuditedQaReportJsonFromStdout,
  stripQuotedText, syncSubagentsFromTranscript, unwrapSubshellCommands, validateRobotSuiteEntry, verifyReceiptSignature,
};

export function formatHostOutput(event, result, host = 'antigravity') {
  const h = String(host || 'antigravity').toLowerCase();
  if (h === 'claude') {
    if (event === 'pre-tool') {
      return result.decision === 'deny'
        ? { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: result.reason } }
        : {};
    }
    return event === 'stop' && result.decision === 'continue' ? { decision: 'block', reason: result.reason } : {};
  }
  if (h === 'cursor') {
    if (event === 'pre-tool') {
      return result.decision === 'deny'
        ? { permission: 'deny', userMessage: result.reason, agentMessage: result.reason }
        : { permission: 'allow' };
    }
    return {};
  }
  if (event === 'pre-tool') return result.decision === 'deny' ? { decision: 'deny', reason: result.reason } : { decision: 'allow' };
  if (event === 'stop') return result.decision === 'continue' ? { decision: 'continue', reason: result.reason } : {};
  return {};
}

export function parseGateArgs(argv) {
  const out = {
    event: 'stop', host: 'antigravity', runVerified: false, platform: 'desktop', platformExplicit: false,
    scope: 'platform', project: '', artifact: '', scenarios: '', reports: [], commandArgs: [],
  };
  const sepIdx = argv.indexOf('--');
  const own = sepIdx === -1 ? argv : argv.slice(0, sepIdx);
  if (sepIdx !== -1) out.commandArgs = argv.slice(sepIdx + 1);
  for (let i = 0; i < own.length; i++) {
    const a = own[i];
    if (a === '--run-verified') out.runVerified = true;
    else if (a === '--event' && own[i + 1]) out.event = own[++i];
    else if (a.startsWith('--event=')) out.event = a.slice(8);
    else if (a === '--host' && own[i + 1]) out.host = own[++i];
    else if (a.startsWith('--host=')) out.host = a.slice(7);
    else if (a === '--platform' && own[i + 1]) { out.platform = own[++i]; out.platformExplicit = true; }
    else if (a.startsWith('--platform=')) { out.platform = a.slice(11); out.platformExplicit = true; }
    else if (a === '--scope' && own[i + 1]) out.scope = own[++i];
    else if (a.startsWith('--scope=')) out.scope = a.slice(8);
    else if (a === '--project' && own[i + 1]) out.project = own[++i];
    else if (a.startsWith('--project=')) out.project = a.slice(10);
    else if (a === '--artifact' && own[i + 1]) out.artifact = own[++i];
    else if (a.startsWith('--artifact=')) out.artifact = a.slice(11);
    else if (a === '--scenarios' && own[i + 1]) out.scenarios = own[++i];
    else if (a.startsWith('--scenarios=')) out.scenarios = a.slice(12);
    else if (a === '--report' && own[i + 1]) out.reports.push(own[++i]);
    else if (a.startsWith('--report=')) out.reports.push(a.slice(9));
  }
  return out;
}

export function runGateCli(argv = process.argv.slice(2)) {
  if (process.env.STUDIO_HOOK_SIMULATE_FAILURE === '1') process.exit(2);
  const opts = parseGateArgs(argv);
  if (opts.runVerified) {
    const res = runVerifiedRuntimeCommand({
      projectDir: opts.project || process.cwd(), platform: opts.platform, platformExplicit: opts.platformExplicit,
      scope: opts.scope, artifactPath: opts.artifact, scenarios: opts.scenarios, reportPaths: opts.reports, commandArgs: opts.commandArgs,
    });
    process.stdout.write(JSON.stringify(res, null, 2) + '\n');
    process.exit(res.ok ? 0 : (Number(res.exitCode) || 1));
  }
  let raw = ''; try { raw = readFileSync(0, 'utf8'); } catch {}
  let payload = {}; try { const t = raw.replace(/^\uFEFF/, '').trim(); payload = t ? JSON.parse(t) : {}; } catch {}
  let result = {};
  try {
    if (opts.event === 'pre-tool') result = evaluatePreToolGate(payload);
    else if (opts.event === 'post-tool') result = evaluatePostToolGate(payload);
    else if (opts.event === 'stop') result = evaluateStopGate(payload, { host: opts.host });
  } catch (err) {
    logGateEvent({ event: `${opts.event}-exception`, error: err instanceof Error ? err.message : String(err) });
    result = opts.event === 'pre-tool' ? { decision: 'allow' } : {};
  }
  process.stdout.write(JSON.stringify(formatHostOutput(opts.event, result, opts.host)) + '\n');
  process.exit(0);
}
