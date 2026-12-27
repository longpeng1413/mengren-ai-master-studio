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
  analyzeRequirementClauseSemantics,
  assertStudioFencing,
  deferContractRequirements,
  detectImpactedPlatforms,
  detectReadOnlyConstraint,
  extractDeclaredEntrypoints,
  extractDeclaredOutputTargets,
  extractVerifiableRequirements,
  generateOnePageContract,
  inspectStudioCheckpoint,
  readTaskInteractionMetrics,
  recordTaskInteractionEvent,
  releaseStudioLease,
  resumeStudioCheckpoint,
  saveStudioCheckpoint,
  selectPlaybookRoute,
  splitClausesRespectingBrackets,
} from '../core/contract.mjs';
import {
  auditOrBootstrapVerifySkill,
  backfillStudioLesson,
  buildBossDeliveryReport,
  evaluateTaskDelivery,
  inspectProjectFullAcceptRobot,
  loadAndVerifyRequirementBindingManifest,
  runAutonomousTaskCycle,
  verifyDeclaredEntrypoints,
  verifyDeliveryBundleIntegrity,
} from '../core/delivery.mjs';
import {
  evaluatePathExclusionPolicy,
  loadProjectProfile,
  sanitizeForExternalReport,
  scrubText,
  sha256File,
  sha256Text,
} from '../core/fs-safety.mjs';
import {
  appendManualLessonCard,
  formatLessonsForSessionStart,
  readRecentLessons,
  recordAutoLessonOnRecovery,
} from '../core/lessons.mjs';
import { detectTextCorruption } from '../core/mojibake-audit.mjs';
import {
  auditQaReport,
  classifyAcceptanceCommand,
  CLI_SKIP_FILTER_RE,
  discoverProjectQaReports,
  hasRealAndroidDeviceEvidence,
  RUNTIME_PROBE_CMD_RE,
  STATIC_OR_UNIT_CMD_RE,
} from '../core/qa-auditor.mjs';
import { resolveProjectRobotReadiness } from '../core/robot-registry.mjs';
import { scanVerifyScriptsForFakeGreen, stripJsCommentsPreserveLines } from '../core/script-lint.mjs';
import { spawnCommandCrossPlatform } from '../core/shell-parse.mjs';
import {
  classifyQaReportSurface,
  detectPlatformsFromPath,
  detectProjectGuiCapabilities,
  detectProjectGuiPlatformsLite,
  detectProjectRealPlatforms,
  detectReportGuiSignals,
  discoverCargoWorkspaceMembers,
} from '../core/surface.mjs';
import {
  checkCommentHygiene,
  collectProjectSourceHashes,
  extractReferencedTestRelPaths,
  freezeAndVerifyCandidate,
  loadAllowedIgnoredTestRules,
  matchesAllowedIgnoredTest,
  parseTestRunnerOutput,
  scanTestFileSourceMarkers,
  selectSandboxCopyFileSet,
  syncProjectRegressionGate,
  verifyFrozenCandidateUnchanged,
} from '../core/test-runners.mjs';
import { inspectImageFileSync, isImageFilePath } from '../core/visual-audit.mjs';

export {
  acquireStudioLease,
  amendOnePageContract,
  analyzeRequirementClauseSemantics,
  appendManualLessonCard,
  assertStudioFencing,
  auditOrBootstrapVerifySkill,
  auditQaReport,
  backfillStudioLesson,
  buildBossDeliveryReport,
  checkCommentHygiene,
  classifyAcceptanceCommand,
  classifyQaReportSurface,
  CLI_SKIP_FILTER_RE,
  collectProjectSourceHashes,
  deferContractRequirements,
  detectImpactedPlatforms,
  detectPlatformsFromPath,
  detectProjectGuiCapabilities,
  detectProjectGuiPlatformsLite,
  detectProjectRealPlatforms,
  detectReadOnlyConstraint,
  detectReportGuiSignals,
  detectTextCorruption,
  discoverCargoWorkspaceMembers,
  discoverProjectQaReports,
  evaluatePathExclusionPolicy,
  evaluateTaskDelivery,
  extractDeclaredEntrypoints,
  extractDeclaredOutputTargets,
  extractReferencedTestRelPaths,
  extractVerifiableRequirements,
  formatLessonsForSessionStart,
  freezeAndVerifyCandidate,
  generateOnePageContract,
  hasRealAndroidDeviceEvidence,
  inspectImageFileSync,
  inspectProjectFullAcceptRobot,
  inspectStudioCheckpoint,
  isImageFilePath,
  loadAllowedIgnoredTestRules,
  loadAndVerifyRequirementBindingManifest,
  loadProjectProfile,
  matchesAllowedIgnoredTest,
  parseTestRunnerOutput,
  readRecentLessons,
  readTaskInteractionMetrics,
  recordAutoLessonOnRecovery,
  recordTaskInteractionEvent,
  recoverCorruptStudioState,
  releaseStudioLease,
  resolveProjectRobotReadiness,
  resumeStudioCheckpoint,
  runAuditGarbageCollection,
  runAutonomousTaskCycle,
  RUNTIME_PROBE_CMD_RE,
  sanitizeForExternalReport,
  saveStudioCheckpoint,
  scanTestFileSourceMarkers,
  scanVerifyScriptsForFakeGreen,
  scrubText,
  selectPlaybookRoute,
  selectSandboxCopyFileSet,
  sha256File,
  sha256Text,
  spawnCommandCrossPlatform,
  splitClausesRespectingBrackets,
  STATIC_OR_UNIT_CMD_RE,
  stripJsCommentsPreserveLines,
  sweepOrphanProcesses,
  syncProjectRegressionGate,
  verifyDeclaredEntrypoints,
  verifyDeliveryBundleIntegrity,
  verifyFrozenCandidateUnchanged,
  writeStructuredBlockerReport,
};

const CLI_COMMANDS = [
  'intake',
  'amend-intake',
  'defer',
  'acquire-lease',
  'release-lease',
  'freeze-and-verify',
  'verify-frozen',
  'checkpoint',
  'resume',
  'backfill-lesson',
  'sync-regressions',
  'audit-verify-skill',
  'audit-qa-report',
  'record-interaction',
  'verify-delivery',
  'verify-bundle',
  'auto-cycle',
  'check-comments',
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
    'audit-qa-report [--project <dir>] [--report <path> ...] [--platform <plat>] [--allow-headless-ci] [--min-passing-screenshots 1] [--min-screenshot-width 200] [--min-screenshot-height 200] [--max-unresolved-ratio 0.10] [--min-progress-ratio 0.50] [--max-consecutive-stalls 3] [--min-bars-baseline 50] [--max-left-blank-ratio 0.15] [--min-filled-ratio 0.90]',
  'report-blocker':
    'report-blocker --project <dir> --category <cat> --summary <txt> --evidence <txt> --option "A:..." --option "B:..."',
  'sweep-zombies': 'sweep-zombies --project <dir> [--dry-run] [--threshold-ms <n>]',
  lessons: 'lessons --project <dir> [--limit <n>] [--format session]',
  'recover-state': 'recover-state --project <dir> --confirm-owner "<原因>" --cmd <verifyCmd> [--arg <arg>]',
  gc: 'gc --project <dir> [--retention-days 7] [--keep-recent-tasks 8] [--max-log-bytes 262144] [--include-rework] [--dry-run]',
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
    'Common Options:',
    '  --project <dir>, --project-dir <dir>  指定项目根目录（也可作为第 1 个位置参数传入）',
    '  --contract <path>                     从合同 JSON 解析 taskId 并可自动推断项目目录',
    '  --help, -h                            查看帮助信息与 6 条最常用一行命令速查',
    '',
    '6 条最常用一行命令速查:',
    '  1. 开工立合同 (intake): node studio-engine.mjs intake --project <dir> "需求描述"',
    '  2. 中途追加限制 (intake --amend): node studio-engine.mjs intake --amend <dir> "补充要求" --contract <path>',
    '  3. 冻结源码并跑真实验证 (freeze-and-verify): node studio-engine.mjs freeze-and-verify --project <dir> --contract <path> --cmd node --arg --test',
    '  4. 交付总验收与三行简报 (verify-delivery): node studio-engine.mjs verify-delivery --project <dir> --contract <path>',
    '  5. 保存带租约检查点 (checkpoint): node studio-engine.mjs checkpoint --project <dir> --contract <path> --coord-dir <dir> --resource <res> --token <tok> --generation <n> --phase in_progress --next "下一步"',
    '  6. 断线/换窗安全续跑 (resume): node studio-engine.mjs resume --project <dir> --coord-dir <dir> --resource <res> --owner <win> --can-write --can-exec',
    '',
    `Available Commands (${CLI_COMMANDS.length}):`,
    `  ${CLI_COMMANDS.join(', ')}`,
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
    if (
      cmd === 'defer' ||
      ((cmd === 'intake' || cmd === 'amend-intake') && typeof flags.defer === 'string' && flags.defer.trim())
    ) {
      const projectDir = resolveProjectDir(flags, positional);
      const taskId = resolveTaskId(projectDir, flags);
      const reqStr =
        typeof flags.defer === 'string'
          ? flags.defer
          : typeof flags['req-ids'] === 'string'
            ? flags['req-ids']
            : positional[1] || '';
      if (!projectDir || !taskId) throw new Error('CLI_DEFER_REQUIRES_PROJECT_AND_TASK');
      return emit(
        deferContractRequirements({
          projectDir,
          taskId,
          reqIds: reqStr
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          reason: typeof flags.reason === 'string' ? flags.reason : '',
          phase: typeof flags.phase === 'string' ? flags.phase : 'phase-2',
        }),
      );
    }
    if (cmd === 'intake' || cmd === 'amend-intake') {
      const hasExp = Boolean(
        (typeof flags['project-dir'] === 'string' && flags['project-dir'].trim()) ||
        (typeof flags.project === 'string' && flags.project.trim()),
      );
      const inferOnly =
        !hasExp &&
        typeof flags.contract === 'string' &&
        flags.contract.trim() &&
        !flags.request &&
        positional.length === 1 &&
        Boolean(inferProjectFromContract(flags.contract));
      const projectDir = resolveProjectDir(flags, positional, { allowPositional: !inferOnly });
      const plainRequest =
        (typeof flags.request === 'string' && flags.request) || (hasExp || inferOnly ? positional[0] : positional[1]);
      if (!projectDir || !plainRequest) throw new Error('CLI_INTAKE_REQUIRES_PROJECT_AND_REQUEST');
      const platforms =
        typeof flags.platforms === 'string'
          ? flags.platforms
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean)
          : undefined;
      if (cmd === 'amend-intake' || parseBool(flags.amend, false)) {
        const taskId = resolveTaskId(projectDir, flags);
        if (!taskId) throw new Error('CLI_AMEND_REQUIRES_TASK_ID');
        return emit(
          amendOnePageContract({
            projectDir,
            taskId,
            additionalRequest: plainRequest,
            platforms,
            positiveCases: multi.positive || [],
            negativeCases: multi.negative || [],
            eventId: typeof flags['event-id'] === 'string' ? flags['event-id'] : '',
            writable: parseBool(flags.writable, false),
          }),
        );
      }
      return emit({
        ok: true,
        ...generateOnePageContract({
          projectDir,
          taskId: typeof flags['task-id'] === 'string' ? flags['task-id'] : undefined,
          plainRequest,
          platforms,
          positiveCases: multi.positive || [],
          negativeCases: multi.negative || [],
          eventId: typeof flags['event-id'] === 'string' ? flags['event-id'] : '',
        }),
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
          reason: typeof flags.reason === 'string' ? flags.reason : 'handover',
          nextOwner: typeof flags['next-owner'] === 'string' ? flags['next-owner'] : null,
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
        failureKey: typeof flags['failure-key'] === 'string' ? flags['failure-key'] : 'default-check',
        premiseResetNote: typeof flags['premise-note'] === 'string' ? flags['premise-note'] : '',
        premiseEvidenceRelPath: typeof flags['premise-evidence'] === 'string' ? flags['premise-evidence'] : '',
        readOnly: parseBool(flags['read-only'], false),
        allowPartialDebug: parseBool(flags['partial-debug'] ?? flags['allow-partial-debug'], false),
      });
      return emit(r, !r.ok);
    }
    if (cmd === 'verify-frozen' || cmd === 'check-comments') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir)
        throw new Error(
          cmd === 'verify-frozen' ? 'CLI_VERIFY_FROZEN_MISSING_PROJECT_DIR' : 'CLI_CHECK_COMMENTS_MISSING_PROJECT_DIR',
        );
      const r = cmd === 'verify-frozen' ? verifyFrozenCandidateUnchanged(projectDir) : checkCommentHygiene(projectDir);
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
            owner: typeof flags.owner === 'string' ? flags.owner : 'cli-owner',
          },
          taskId,
          phase: flags.phase,
          verified:
            typeof flags.verified === 'string'
              ? flags.verified
                  .split(',')
                  .map((s) => s.trim())
                  .filter(Boolean)
              : [],
          unverified:
            typeof flags.unverified === 'string'
              ? flags.unverified
                  .split(',')
                  .map((s) => s.trim())
                  .filter(Boolean)
              : [],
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
        additionalRequest: typeof flags['additional-request'] === 'string' ? flags['additional-request'] : '',
        eventId: typeof flags['event-id'] === 'string' ? flags['event-id'] : '',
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
          regressionVerifyCmd: typeof flags['verify-cmd'] === 'string' ? flags['verify-cmd'] : undefined,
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
          symptom: typeof flags.symptom === 'string' ? flags.symptom : '',
          regressionTestRelPath: flags['regression-test'],
          requiredCases: multi.case || [],
          verifyCmd: typeof flags['verify-cmd'] === 'string' ? flags['verify-cmd'] : undefined,
          verifyArgs: multi['verify-arg'] || undefined,
          supersedeDefectId: typeof flags['supersede-id'] === 'string' ? flags['supersede-id'] : '',
          supersedeReason: typeof flags['supersede-reason'] === 'string' ? flags['supersede-reason'] : '',
        }),
      );
    }
    if (cmd === 'audit-verify-skill') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir) throw new Error('CLI_AUDIT_VERIFY_SKILL_MISSING_PROJECT');
      const r = auditOrBootstrapVerifySkill({
        projectDir,
        appName: typeof flags['app-name'] === 'string' ? flags['app-name'] : '',
        entryRelPath: typeof flags.entry === 'string' ? flags.entry : '',
        expectedSubcommand: typeof flags.subcommand === 'string' ? flags.subcommand : '',
        bootstrapIfMissing: parseBool(flags.bootstrap, false),
        updateOnDrift: parseBool(flags['update-map'], false),
        scanFakeGreenScripts: parseBool(flags['scan-fake-green'], true),
        scriptPaths: multi.script || [],
        requireRobot: parseBool(flags['require-robot'], false),
      });
      return emit(r, !r.ok);
    }
    if (cmd === 'audit-qa-report') {
      let projectDir =
        (typeof flags['project-dir'] === 'string' && flags['project-dir'].trim()) ||
        (typeof flags.project === 'string' && flags.project.trim()) ||
        '';
      const reportPaths = [...(multi.report || [])];
      for (const pos of positional) {
        const t = String(pos || '').trim();
        if (!t) continue;
        if (!projectDir && !/\.json$/i.test(t) && existsSync(t) && statSync(t).isDirectory()) {
          projectDir = t;
          continue;
        }
        reportPaths.push(t);
      }
      if (!projectDir && !reportPaths.length) throw new Error('CLI_AUDIT_QA_REPORT_MISSING_TARGET');
      const r = auditQaReport({
        projectDir,
        reportPaths,
        options: {
          maxUnresolvedRatio: parseNum(flags, 'max-unresolved-ratio'),
          minProgressRatio: parseNum(flags, 'min-progress-ratio'),
          maxConsecutiveStalls: parseNum(flags, 'max-consecutive-stalls'),
          tailDeadWindow: parseNum(flags, 'tail-dead-window'),
          minBarsBaseline: parseNum(flags, 'min-bars-baseline'),
          maxLeftBlankRatio: parseNum(flags, 'max-left-blank-ratio'),
          minFilledRatio: parseNum(flags, 'min-filled-ratio'),
          targetPlatform: typeof flags.platform === 'string' ? flags.platform.trim() : '',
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
          detail: typeof flags.detail === 'string' ? flags.detail : '',
          eventId: typeof flags['event-id'] === 'string' ? flags['event-id'] : '',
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
        bindingManifestPath: typeof flags.bindings === 'string' ? flags.bindings : '',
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
    if (cmd === 'auto-cycle') {
      const projectDir = resolveProjectDir(flags, positional);
      const taskId = resolveTaskId(projectDir, flags);
      if (!projectDir || !taskId || !flags.request || !flags.cmd) throw new Error('CLI_AUTO_CYCLE_MISSING_ARGS');
      const r = runAutonomousTaskCycle({
        projectDir,
        taskId,
        plainRequest: flags.request,
        verifyCmd: flags.cmd,
        verifyArgs: multi.arg || [],
        budget: { maxIterations: flags['max-iterations'] ? Number(flags['max-iterations']) : 3 },
        requiredPermissions: multi['require-perm'] || [],
        grantedPermissions: multi['grant-perm'] || [],
      });
      return emit(r, !r.ok);
    }
    if (cmd === 'report-blocker') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir || !flags.category) throw new Error('CLI_REPORT_BLOCKER_MISSING_ARGS');
      return emit(
        writeStructuredBlockerReport(projectDir, {
          category: flags.category,
          summary: typeof flags.summary === 'string' ? flags.summary : '',
          evidence: typeof flags.evidence === 'string' ? flags.evidence : '',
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
      if (
        String(flags.format || '')
          .trim()
          .toLowerCase() === 'session'
      ) {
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
        confirmOwner: typeof flags['confirm-owner'] === 'string' ? flags['confirm-owner'] : '',
        verifyCmd: typeof flags.cmd === 'string' ? flags.cmd : '',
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
        keepRecentTasks: parseNum(flags, 'keep-recent-tasks') ?? 8,
        maxLogBytes: parseNum(flags, 'max-log-bytes') ?? 256 * 1024,
        maxTotalBytes: parseNum(flags, 'max-total-bytes') ?? 1024 * 1024,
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
