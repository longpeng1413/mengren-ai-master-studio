import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runAuditGarbageCollection } from '../core/audit-snapshot.mjs';
import {
  recoverCorruptStudioState,
  sweepOrphanProcesses,
  writeStructuredBlockerReport,
} from '../core/blocker-circuit.mjs';
import {
  acquireStudioLease,
  amendOnePageContract,
  deferContractRequirements,
  generateOnePageContract,
  recordTaskInteractionEvent,
  releaseStudioLease,
  resumeStudioCheckpoint,
  saveStudioCheckpoint,
} from '../core/contract.mjs';
import {
  auditOrBootstrapVerifySkill,
  backfillStudioLesson,
  evaluateTaskDelivery,
  verifyDeliveryBundleIntegrity,
} from '../core/delivery.mjs';
import { formatLessonsForSessionStart, readRecentLessons } from '../core/lessons.mjs';
import { auditQaReport } from '../core/qa-auditor.mjs';
import { freezeAndVerifyCandidate, syncProjectRegressionGate } from '../core/test-runners.mjs';

export { sweepOrphanProcesses, writeStructuredBlockerReport };
export {
  acquireStudioLease,
  amendOnePageContract,
  analyzeRequirementClauseSemantics,
  assertStudioFencing,
  deferContractRequirements,
  detectImpactedPlatforms,
  extractVerifiableRequirements,
  generateOnePageContract,
  inspectStudioCheckpoint,
  recordTaskInteractionEvent,
  releaseStudioLease,
  resumeStudioCheckpoint,
  saveStudioCheckpoint,
  selectPlaybookRoute,
  splitClausesRespectingBrackets,
} from '../core/contract.mjs';
export {
  auditOrBootstrapVerifySkill,
  backfillStudioLesson,
  evaluateTaskDelivery,
  inspectProjectFullAcceptRobot,
  loadAndVerifyRequirementBindingManifest,
  runAutonomousTaskCycle,
  verifyDeliveryBundleIntegrity,
} from '../core/delivery.mjs';
export { evaluatePathExclusionPolicy } from '../core/fs-safety.mjs';
export { formatLessonsForSessionStart, readRecentLessons, recordAutoLessonOnRecovery } from '../core/lessons.mjs';
export { detectTextCorruption } from '../core/mojibake-audit.mjs';
export {
  auditQaReport,
  classifyAcceptanceCommand,
  CLI_SKIP_FILTER_RE,
  discoverProjectQaReports,
} from '../core/qa-auditor.mjs';
export { scanVerifyScriptsForFakeGreen, stripJsCommentsPreserveLines } from '../core/script-lint.mjs';
export { spawnCommandCrossPlatform } from '../core/shell-parse.mjs';
export {
  classifyQaReportSurface,
  detectProjectGuiCapabilities,
  detectProjectGuiPlatformsLite,
  detectProjectRealPlatforms,
  detectReportGuiSignals,
  discoverCargoWorkspaceMembers,
} from '../core/surface.mjs';
export {
  checkCommentHygiene,
  collectProjectSourceHashes,
  extractReferencedTestRelPaths,
  freezeAndVerifyCandidate,
  loadAllowedIgnoredTestRules,
  matchesAllowedIgnoredTest,
  normalizeReadOnlyNodeVerifyArgs,
  parseTestRunnerOutput,
  resolveNodePermissionFlag,
  resolveNodeTestIsolationNoneFlag,
  scanTestFileSourceMarkers,
  syncProjectRegressionGate,
  verifyFrozenCandidateUnchanged,
} from '../core/test-runners.mjs';
export { inspectImageFileSync } from '../core/visual-audit.mjs';

const CLI_COMMANDS = [
  'intake',
  'defer',
  'acquire-lease',
  'release-lease',
  'freeze-and-verify',
  'checkpoint',
  'resume',
  'backfill-lesson',
  'sync-regressions',
  'audit-verify-skill',
  'audit-qa-report',
  'record-interaction',
  'verify-delivery',
  'verify-bundle',
  'report-blocker',
  'sweep-zombies',
  'lessons',
  'recover-state',
  'gc',
];

const BOOL_FLAGS = new Set([
  'amend',
  'read-only',
  'writable',
  'partial-debug',
  'allow-partial-debug',
  'bootstrap',
  'update-map',
  'scan-fake-green',
  'audit-qa-reports',
  'clean-replay',
  'auto-entrypoint-probe',
  'pure-lf',
  'can-write',
  'can-exec',
  'help',
  'require-robot',
  'require-full-accept-robot',
  'allow-headless-ci',
  'dry-run',
  'include-rework',
]);

const CMD_USAGE = {
  'audit-qa-report':
    'audit-qa-report [--project <dir>] [--report <path> ...] [--profile <id> ...] [--platform <plat>] [--allow-headless-ci] [--min-passing-screenshots 1] [--min-screenshot-width 200] [--min-screenshot-height 200] [--max-unresolved-ratio 0.10] [--min-progress-ratio 0.50] [--max-consecutive-stalls 3] [--min-items-baseline 50] [--max-left-blank-ratio 0.15] [--min-filled-ratio 0.90]',
  'report-blocker':
    'report-blocker --project <dir> --category <cat> --summary <txt> --evidence <txt> --option "A:..." --option "B:..."',
  'sweep-zombies': 'sweep-zombies --project <dir> [--dry-run] [--threshold-ms <n>]',
  lessons: 'lessons --project <dir> [--limit <n>] [--format session]',
  'recover-state': 'recover-state --project <dir> --confirm-owner "<原因>" --cmd <verifyCmd> [--arg <arg>]',
  gc: 'gc --project <dir> [--retention-days 7] [--keep-recent-tasks 2] [--max-log-bytes 98304] [--max-total-bytes 524288] [--include-rework] [--dry-run]',
};

const parseBool = (v, def = false) => {
  if (v === undefined || v === null) return def;
  if (typeof v === 'boolean') return v;
  const s = String(v).trim().toLowerCase();
  if (['true', '1', 'yes', 'on'].includes(s)) return true;
  if (['false', '0', 'no', 'off'].includes(s)) return false;
  throw new Error(`INVALID_BOOLEAN_FLAG:${v}`);
};

const parseNum = (flags, name) => {
  if (flags[name] === undefined) return undefined;
  const n = Number(flags[name]);
  if (!Number.isFinite(n)) throw new Error(`INVALID_NUMERIC_FLAG:${name}=${flags[name]}`);
  return n;
};

const strFlag = (flags, k, def = '') => (typeof flags[k] === 'string' ? flags[k] : def);
const csvFlag = (flags, k) =>
  typeof flags[k] === 'string'
    ? flags[k]
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    : [];

function formatHelp(targetCmd = '') {
  return [
    'Studio Deterministic Governance Engine CLI (studio-engine.mjs)',
    'Usage: node studio-engine.mjs <command> [options]',
    ...(targetCmd
      ? [
          '',
          `Command [${targetCmd}]:`,
          `  node studio-engine.mjs ${CMD_USAGE[targetCmd] || `${targetCmd} --project <dir> [options]`}`,
        ]
      : []),
    '',
    'Options: --project/--project-dir <dir> | --contract <path> | --help/-h',
    '6 条最常用一行命令速查:',
    '  1. intake: node studio-engine.mjs intake --project <dir> "<需求>"',
    '  2. amend:  node studio-engine.mjs intake --amend <dir> "<补充>" --contract <path>',
    '  3. verify: node studio-engine.mjs freeze-and-verify --project <dir> --contract <path> --cmd node --arg --test',
    '  4. deliver:node studio-engine.mjs verify-delivery --project <dir> --contract <path>',
    '  5. ckpt:   node studio-engine.mjs checkpoint --project <dir> --contract <path> --coord-dir <d> --resource <r> --token <t> --generation <n> --phase in_progress --next "<step>"',
    '  6. resume: node studio-engine.mjs resume --project <dir> --coord-dir <d> --resource <r> --owner <w> --can-write --can-exec',
    '',
    `Available Commands (${CLI_COMMANDS.length}): ${CLI_COMMANDS.join(', ')}`,
  ].join('\n');
}

function inferProjectFromContract(p) {
  if (typeof p !== 'string' || !p.trim()) return '';
  const abs = resolve(p.trim());
  const parent = dirname(abs);
  return /^contract-.+\.json$/i.test(basename(abs)) && basename(parent) === '.audit' ? dirname(parent) : '';
}

function resolveProjectDir(flags, positional = [], { allowPositional = true } = {}) {
  const exp =
    (typeof flags['project-dir'] === 'string' && flags['project-dir'].trim()) ||
    (typeof flags.project === 'string' && flags.project.trim()) ||
    '';
  if (exp) return exp;
  if (allowPositional && typeof positional[0] === 'string' && positional[0].trim()) return positional[0].trim();
  return typeof flags.contract === 'string' && flags.contract.trim() ? inferProjectFromContract(flags.contract) : '';
}

function resolveTaskId(projectDir, flags) {
  const expId = typeof flags['task-id'] === 'string' ? flags['task-id'].trim() : '';
  if (flags.contract === undefined || flags.contract === null || flags.contract === false) return expId;
  if (typeof flags.contract !== 'string' || !flags.contract.trim()) throw new Error('CLI_INVALID_CONTRACT_FILE');
  const raw = flags.contract.trim();
  const abs = isAbsolute(raw)
    ? raw
    : projectDir && existsSync(resolve(projectDir, raw))
      ? resolve(projectDir, raw)
      : resolve(raw);
  if (!existsSync(abs)) throw new Error(`CLI_INVALID_CONTRACT_FILE:${raw}`);
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(abs, 'utf8'));
  } catch {
    throw new Error(`CLI_INVALID_CONTRACT_FILE:${raw}`);
  }
  const cId = typeof parsed?.taskId === 'string' ? parsed.taskId.trim() : '';
  if (!cId) throw new Error(`CLI_INVALID_CONTRACT_FILE:${raw}`);
  if (expId && expId !== cId) throw new Error(`CLI_TASK_ID_CONTRACT_MISMATCH:${expId}!=${cId}`);
  return cId;
}

function parseCliFlags(argv) {
  const positional = [];
  const flags = {};
  const multi = {};
  const push = (k, v) => {
    flags[k] = v;
    (multi[k] ||= []).push(v);
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (a === '-h') {
      flags.help = true;
      continue;
    }
    if (!a.startsWith('--')) {
      positional.push(a);
      continue;
    }
    const eq = a.indexOf('=');
    if (eq > 2) {
      push(a.slice(2, eq), a.slice(eq + 1));
      continue;
    }
    const k = a.slice(2);
    const nx = argv[i + 1];
    if (k === 'arg' || k === 'verify-arg') {
      if (nx !== undefined) {
        push(k, nx);
        i++;
      }
      continue;
    }
    if (BOOL_FLAGS.has(k)) {
      if (nx !== undefined && /^(?:true|false|1|0|yes|no|on|off)$/i.test(nx)) {
        push(k, nx);
        i++;
      } else flags[k] = true;
      continue;
    }
    if (nx !== undefined && !nx.startsWith('--') && nx !== '-h') {
      push(k, nx);
      i++;
    }
  }
  return { positional, flags, multi };
}

function runCli(argv) {
  const cmd = argv[0];
  const { positional, flags, multi } = parseCliFlags(argv.slice(1));
  if (!cmd) {
    console.error(JSON.stringify({ ok: false, error: 'MISSING_COMMAND', commands: CLI_COMMANDS }));
    process.exit(2);
  }
  if (cmd === '--help' || cmd === '-h' || cmd === 'help') {
    if (cmd === 'help' && positional[0] && !CLI_COMMANDS.includes(positional[0])) {
      console.error(JSON.stringify({ ok: false, error: `UNKNOWN_COMMAND:${positional[0]}` }));
      process.exit(2);
    }
    console.log(formatHelp(cmd === 'help' ? positional[0] || '' : ''));
    process.exit(0);
  }
  const emit = (res, fail = false) => {
    console.log(JSON.stringify(res, null, 2));
    if (fail) process.exit(1);
  };
  try {
    if (parseBool(flags.help, false)) {
      if (!CLI_COMMANDS.includes(cmd)) {
        console.error(JSON.stringify({ ok: false, error: `UNKNOWN_COMMAND:${cmd}` }));
        process.exit(2);
      }
      console.log(formatHelp(cmd));
      process.exit(0);
    }
    if (cmd === 'defer' || (cmd === 'intake' && strFlag(flags, 'defer').trim())) {
      const projectDir = resolveProjectDir(flags, positional);
      const taskId = resolveTaskId(projectDir, flags);
      const reqStr = strFlag(flags, 'defer') || strFlag(flags, 'req-ids') || positional[1] || '';
      if (!projectDir || !taskId) throw new Error('CLI_DEFER_REQUIRES_PROJECT_AND_TASK');
      return emit(
        deferContractRequirements({
          projectDir,
          taskId,
          reqIds: reqStr
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          reason: strFlag(flags, 'reason'),
          phase: strFlag(flags, 'phase', 'phase-2'),
        }),
      );
    }
    if (cmd === 'intake') {
      const hasExp = Boolean(strFlag(flags, 'project-dir').trim() || strFlag(flags, 'project').trim());
      const inferOnly =
        !hasExp &&
        strFlag(flags, 'contract').trim() &&
        !flags.request &&
        positional.length === 1 &&
        Boolean(inferProjectFromContract(flags.contract));
      const projectDir = resolveProjectDir(flags, positional, { allowPositional: !inferOnly });
      const plainRequest = strFlag(flags, 'request') || (hasExp || inferOnly ? positional[0] : positional[1]);
      if (!projectDir || !plainRequest) throw new Error('CLI_INTAKE_REQUIRES_PROJECT_AND_REQUEST');
      const platforms = typeof flags.platforms === 'string' ? csvFlag(flags, 'platforms') : undefined;
      const common = {
        projectDir,
        platforms,
        positiveCases: multi.positive || [],
        negativeCases: multi.negative || [],
        eventId: strFlag(flags, 'event-id'),
      };
      if (parseBool(flags.amend, false)) {
        const taskId = resolveTaskId(projectDir, flags);
        if (!taskId) throw new Error('CLI_AMEND_REQUIRES_TASK_ID');
        return emit(
          amendOnePageContract({
            ...common,
            taskId,
            additionalRequest: plainRequest,
            writable: parseBool(flags.writable, false),
          }),
        );
      }
      return emit({
        ok: true,
        ...generateOnePageContract({ ...common, taskId: strFlag(flags, 'task-id') || undefined, plainRequest }),
      });
    }
    if (cmd === 'acquire-lease') {
      const coordDir = flags['coord-dir'] || positional[0];
      if (!coordDir || !flags.resource || !flags.owner) throw new Error('CLI_ACQUIRE_LEASE_MISSING_ARGS');
      const r = acquireStudioLease({
        coordDir,
        resource: flags.resource,
        owner: flags.owner,
        ttlMs: flags['ttl-ms'] ? Number(flags['ttl-ms']) : 120_000,
        now: flags.now ? Number(flags.now) : Date.now(),
      });
      return emit(r, !r.acquired);
    }
    if (cmd === 'release-lease') {
      const coordDir = flags['coord-dir'] || positional[0];
      if (!coordDir || !flags.resource || !flags.token || !flags.generation)
        throw new Error('CLI_RELEASE_LEASE_MISSING_ARGS');
      return emit(
        releaseStudioLease({
          coordDir,
          resource: flags.resource,
          token: flags.token,
          generation: Number(flags.generation),
          reason: strFlag(flags, 'reason', 'handover'),
          nextOwner: strFlag(flags, 'next-owner') || null,
          now: flags.now ? Number(flags.now) : Date.now(),
        }),
      );
    }
    if (cmd === 'freeze-and-verify') {
      const projectDir = resolveProjectDir(flags, positional);
      const taskId = resolveTaskId(projectDir, flags);
      if (!projectDir || !taskId || !flags.cmd) throw new Error('CLI_FREEZE_VERIFY_MISSING_ARGS');
      const r = freezeAndVerifyCandidate({
        projectDir,
        taskId,
        verifyCmd: flags.cmd,
        verifyArgs: multi.arg || [],
        failureKey: strFlag(flags, 'failure-key', 'default-check'),
        premiseResetNote: strFlag(flags, 'premise-note'),
        premiseEvidenceRelPath: strFlag(flags, 'premise-evidence'),
        readOnly: parseBool(flags['read-only'], false),
        allowPartialDebug: parseBool(flags['partial-debug'] ?? flags['allow-partial-debug'], false),
      });
      return emit(r, !r.ok);
    }
    if (cmd === 'checkpoint') {
      const projectDir = resolveProjectDir(flags, positional);
      const taskId = resolveTaskId(projectDir, flags);
      if (
        !projectDir ||
        !flags['coord-dir'] ||
        !flags.resource ||
        !flags.token ||
        !flags.generation ||
        !taskId ||
        !flags.phase ||
        !flags.next
      )
        throw new Error('CLI_CHECKPOINT_MISSING_ARGS');
      return emit({
        ok: true,
        ...saveStudioCheckpoint({
          projectDir,
          coordDir: flags['coord-dir'],
          resource: flags.resource,
          lease: {
            token: flags.token,
            generation: Number(flags.generation),
            owner: strFlag(flags, 'owner', 'cli-owner'),
          },
          taskId,
          phase: flags.phase,
          verified: csvFlag(flags, 'verified'),
          unverified: csvFlag(flags, 'unverified'),
          pendingEffects: typeof flags['pending-effects'] === 'string' ? JSON.parse(flags['pending-effects']) : [],
          nextStep: flags.next,
          now: flags.now ? Number(flags.now) : Date.now(),
        }),
      });
    }
    if (cmd === 'resume') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir || !flags['coord-dir'] || !flags.resource || !flags.owner)
        throw new Error('CLI_RESUME_MISSING_ARGS');
      const r = resumeStudioCheckpoint({
        projectDir,
        coordDir: flags['coord-dir'],
        resource: flags.resource,
        newOwner: flags.owner,
        capabilities: { canWrite: parseBool(flags['can-write'], false), canExec: parseBool(flags['can-exec'], false) },
        additionalRequest: strFlag(flags, 'additional-request'),
        eventId: strFlag(flags, 'event-id'),
        now: flags.now ? Number(flags.now) : Date.now(),
      });
      return emit(r, !r.ok);
    }
    if (cmd === 'backfill-lesson') {
      const projectDir = resolveProjectDir(flags, positional);
      const taskId = resolveTaskId(projectDir, flags);
      if (
        !projectDir ||
        !flags['defect-id'] ||
        !flags.symptom ||
        !flags['root-cause'] ||
        !flags['regression-test'] ||
        !flags['first-failure'] ||
        !flags['fix-pass']
      )
        throw new Error('CLI_BACKFILL_LESSON_MISSING_ARGS');
      return emit(
        backfillStudioLesson({
          projectDir,
          taskId: taskId || undefined,
          defectId: flags['defect-id'],
          symptom: flags.symptom,
          rootCause: flags['root-cause'],
          regressionTestRelPath: flags['regression-test'],
          firstFailureEvidenceRelPath: flags['first-failure'],
          fixPassEvidenceRelPath: flags['fix-pass'],
          regressionVerifyCmd: strFlag(flags, 'verify-cmd') || undefined,
          regressionVerifyArgs: multi['verify-arg'] || undefined,
        }),
      );
    }
    if (cmd === 'sync-regressions') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir || !flags['defect-id'] || !flags['regression-test'])
        throw new Error('CLI_SYNC_REGRESSIONS_MISSING_ARGS');
      return emit(
        syncProjectRegressionGate({
          projectDir,
          defectId: flags['defect-id'],
          symptom: strFlag(flags, 'symptom'),
          regressionTestRelPath: flags['regression-test'],
          requiredCases: multi.case || [],
          verifyCmd: strFlag(flags, 'verify-cmd') || undefined,
          verifyArgs: multi['verify-arg'] || undefined,
          supersedeDefectId: strFlag(flags, 'supersede-id'),
          supersedeReason: strFlag(flags, 'supersede-reason'),
        }),
      );
    }
    if (cmd === 'audit-verify-skill') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir) throw new Error('CLI_AUDIT_VERIFY_SKILL_MISSING_PROJECT');
      const r = auditOrBootstrapVerifySkill({
        projectDir,
        appName: strFlag(flags, 'app-name'),
        entryRelPath: strFlag(flags, 'entry'),
        expectedSubcommand: strFlag(flags, 'subcommand'),
        bootstrapIfMissing: parseBool(flags.bootstrap, false),
        updateOnDrift: parseBool(flags['update-map'], false),
        scanFakeGreenScripts: parseBool(flags['scan-fake-green'], true),
        scriptPaths: multi.script || [],
        requireRobot: parseBool(flags['require-robot'], false),
      });
      return emit(r, !r.ok);
    }
    if (cmd === 'audit-qa-report') {
      let projectDir = strFlag(flags, 'project-dir').trim() || strFlag(flags, 'project').trim();
      const reportPaths = [...(multi.report || [])];
      for (const pos of positional) {
        const t = String(pos || '').trim();
        if (!t) continue;
        if (!projectDir && !/\.json$/i.test(t) && existsSync(t) && statSync(t).isDirectory()) projectDir = t;
        else reportPaths.push(t);
      }
      if (!projectDir && !reportPaths.length) throw new Error('CLI_AUDIT_QA_REPORT_MISSING_TARGET');
      const r = auditQaReport({
        projectDir,
        reportPaths,
        options: {
          ...(multi.profile?.length ? { profiles: multi.profile } : {}),
          maxUnresolvedRatio: parseNum(flags, 'max-unresolved-ratio'),
          minProgressRatio: parseNum(flags, 'min-progress-ratio'),
          maxConsecutiveStalls: parseNum(flags, 'max-consecutive-stalls'),
          tailDeadWindow: parseNum(flags, 'tail-dead-window'),
          minItemsBaseline: parseNum(flags, 'min-items-baseline'),
          maxLeftBlankRatio: parseNum(flags, 'max-left-blank-ratio'),
          minFilledRatio: parseNum(flags, 'min-filled-ratio'),
          targetPlatform: strFlag(flags, 'platform').trim(),
          allowHeadlessCi: parseBool(flags['allow-headless-ci'], false),
          minPassingScreenshots: parseNum(flags, 'min-passing-screenshots'),
          minScreenshotWidth: parseNum(flags, 'min-screenshot-width'),
          minScreenshotHeight: parseNum(flags, 'min-screenshot-height'),
        },
      });
      return emit(r, !r.ok);
    }
    if (cmd === 'record-interaction') {
      const projectDir = resolveProjectDir(flags, positional);
      const taskId = resolveTaskId(projectDir, flags);
      if (!projectDir || !taskId || !flags.kind) throw new Error('CLI_RECORD_INTERACTION_MISSING_ARGS');
      return emit(
        recordTaskInteractionEvent({
          projectDir,
          taskId,
          kind: flags.kind,
          detail: strFlag(flags, 'detail'),
          eventId: strFlag(flags, 'event-id'),
        }),
      );
    }
    if (cmd === 'verify-delivery') {
      const projectDir = resolveProjectDir(flags, positional);
      const taskId = resolveTaskId(projectDir, flags);
      if (!projectDir || !taskId) throw new Error('CLI_VERIFY_DELIVERY_MISSING_ARGS');
      const r = evaluateTaskDelivery({
        projectDir,
        taskId,
        cleanReplayVerified: parseBool(flags['clean-replay'], false),
        allowAutoEntrypointProbe: parseBool(flags['auto-entrypoint-probe'], true),
        unverifiedItems: multi.unverified || [],
        pendingDecisions: multi.decision || [],
        qaReports: [...(multi['qa-report'] || []), ...(multi.report || [])],
        auditQaReports: parseBool(flags['audit-qa-reports'], true),
        bindingManifestPath: strFlag(flags, 'bindings'),
        requireFullAcceptRobot:
          flags['require-full-accept-robot'] !== undefined
            ? parseBool(flags['require-full-accept-robot'], false)
            : undefined,
      });
      return emit(r, !r.ok);
    }
    if (cmd === 'verify-bundle') {
      const bundleDir = flags['bundle-dir'] || positional[0];
      const manifestPath = flags.manifest || positional[1];
      if (!bundleDir || !manifestPath) throw new Error('CLI_VERIFY_BUNDLE_MISSING_ARGS');
      let minFileCount = 1;
      if (flags['min-files'] !== undefined) {
        if (!/^\d+$/.test(String(flags['min-files']).trim()))
          throw new Error(`INVALID_MIN_FILES_FLAG:${flags['min-files']}`);
        minFileCount = Number.parseInt(String(flags['min-files']).trim(), 10);
      }
      const r = verifyDeliveryBundleIntegrity({
        bundleDir,
        manifestPath,
        requirePureLf: parseBool(flags['pure-lf'], false),
        minFileCount,
      });
      return emit(r, !r.ok);
    }
    if (cmd === 'report-blocker') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir || !flags.category) throw new Error('CLI_REPORT_BLOCKER_MISSING_ARGS');
      return emit(
        writeStructuredBlockerReport(projectDir, {
          category: flags.category,
          summary: strFlag(flags, 'summary'),
          evidence: strFlag(flags, 'evidence'),
          options: multi.option || [],
        }),
      );
    }
    if (cmd === 'sweep-zombies') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir) throw new Error('CLI_SWEEP_ZOMBIES_MISSING_PROJECT_DIR');
      const thresholdMs = parseNum(flags, 'threshold-ms');
      const r = sweepOrphanProcesses({
        workspaceDir: projectDir,
        dryRun: parseBool(flags['dry-run'], false),
        ...(thresholdMs !== undefined ? { thresholdMs } : {}),
      });
      return emit(r, !r.ok);
    }
    if (cmd === 'lessons') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir) throw new Error('CLI_LESSONS_MISSING_PROJECT_DIR');
      const limit = parseNum(flags, 'limit') ?? 10;
      if (strFlag(flags, 'format').trim().toLowerCase() === 'session') {
        console.log(formatLessonsForSessionStart(projectDir, limit));
        return;
      }
      return emit(readRecentLessons(projectDir, limit));
    }
    if (cmd === 'recover-state') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir) throw new Error('CLI_RECOVER_STATE_MISSING_PROJECT_DIR');
      const r = recoverCorruptStudioState({
        workspaceDir: projectDir,
        confirmOwner: strFlag(flags, 'confirm-owner'),
        verifyCmd: strFlag(flags, 'cmd'),
        verifyArgs: multi.arg || [],
      });
      return emit(r, !r.ok);
    }
    if (cmd === 'gc') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir) throw new Error('CLI_GC_MISSING_PROJECT_DIR');
      const r = runAuditGarbageCollection({
        workspaceDir: projectDir,
        retentionDays: parseNum(flags, 'retention-days') ?? 7,
        keepRecentTasks: parseNum(flags, 'keep-recent-tasks') ?? 2,
        maxLogBytes: parseNum(flags, 'max-log-bytes') ?? 96 * 1024,
        maxTotalBytes: parseNum(flags, 'max-total-bytes') ?? 512 * 1024,
        includeRework: parseBool(flags['include-rework'], false),
        dryRun: parseBool(flags['dry-run'], false),
      });
      return emit(r, !r.ok);
    }
    console.error(JSON.stringify({ ok: false, error: `UNKNOWN_COMMAND:${cmd}` }));
    process.exit(2);
  } catch (err) {
    console.error(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
    process.exit(1);
  }
}

const normEntry = (p) => {
  let r = resolve(p);
  try {
    r = realpathSync(r);
  } catch {}
  return process.platform === 'win32' ? r.toLowerCase() : r;
};
if (Boolean(process.argv[1]) && normEntry(process.argv[1]) === normEntry(fileURLToPath(import.meta.url)))
  runCli(process.argv.slice(2));
