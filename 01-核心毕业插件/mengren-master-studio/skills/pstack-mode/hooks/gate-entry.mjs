import {
  formatHostOutput, parseGateArgs, runGateCliAsync,
} from './cli-dispatch.mjs';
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
  verifyReceiptSignature,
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
  scanRobotScriptsInDir, scrubCollabText, sha256File, stripAuditedQaReportJsonFromStdout,
  stripQuotedText, syncSubagentsFromTranscript, unwrapSubshellCommands, validateRobotSuiteEntry, verifyReceiptSignature,
};

export { formatHostOutput, parseGateArgs, runGateCliAsync };

export function runGateCli(argv = process.argv.slice(2)) {
  return runGateCliAsync(argv);
}
