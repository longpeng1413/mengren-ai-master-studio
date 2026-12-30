import { existsSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { normRealKey } from '../core/fs-safety.mjs';
import { auditQaReport } from '../core/qa-auditor.mjs';
import { runAuditGarbageCollection } from '../core/audit-snapshot.mjs';
import { freezeAndVerifyCandidate, syncProjectRegressionGate } from '../core/test-runners.mjs';
import { formatLessonsForSessionStart, readRecentLessons } from '../core/lessons.mjs';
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
import {
  CLI_BOOL_FLAGS,
  CLI_KNOWN_FLAGS,
  CLI_QA_NUM_FLAGS,
  cliBool,
  cliCsv,
  cliHelp,
  cliNum,
  cliStr,
  inferProj,
  resolveCliTaskId,
} from '../hooks/stop.mjs';

function parseCliFlags(argv) {
  const [pos, f, m] = [[], {}, {}];
  const push = (k, v) => ((f[k] = v), (m[k] ||= []).push(v));
  const chk = (k) => {
    if (!CLI_KNOWN_FLAGS.has(k)) throw new Error(`UNKNOWN_CLI_FLAG:--${k}`);
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      pos.push(...argv.slice(i + 1));
      break;
    }
    if (a === '-h') {
      f.help = true;
      continue;
    }
    if (!a.startsWith('--')) {
      pos.push(a);
      continue;
    }
    const eq = a.indexOf('=');
    const k = eq > 2 ? a.slice(2, eq) : a.slice(2);
    chk(k);
    if (eq > 2) {
      push(k, a.slice(eq + 1));
      continue;
    }
    const nx = argv[i + 1];
    if (k === 'arg' || k === 'verify-arg' || k === 'target-arg') {
      if (nx !== undefined) (push(k, nx), i++);
    } else if (CLI_BOOL_FLAGS.has(k)) {
      if (nx !== undefined && /^(?:true|false|1|0|yes|no|on|off)$/i.test(nx)) (push(k, nx), i++);
      else f[k] = true;
    } else if (nx !== undefined && !nx.startsWith('--') && nx !== '-h') (push(k, nx), i++);
  }
  return { pos, f, m };
}

export function runStudioEngineCli(argv, cmds = []) {
  const cmd = argv[0];
  const die = (error, code = 2) => {
    console.error(JSON.stringify({ ok: false, error }));
    process.exit(code);
  };
  if (!cmd) {
    console.error(JSON.stringify({ ok: false, error: 'MISSING_COMMAND', commands: cmds }));
    process.exit(2);
  }
  let parsed;
  try {
    parsed = parseCliFlags(argv.slice(1));
  } catch (err) {
    die(err instanceof Error ? err.message : String(err), 2);
  }
  const { pos, f, m } = parsed;
  if (cmd === '--help' || cmd === '-h' || cmd === 'help') {
    if (cmd === 'help' && pos[0] && !cmds.includes(pos[0])) die(`UNKNOWN_COMMAND:${pos[0]}`);
    console.log(cliHelp(cmds, cmd === 'help' ? pos[0] || '' : ''));
    process.exit(0);
  }
  const emit = (r, fail = false) => {
    console.log(JSON.stringify(r, null, 2));
    if (fail) process.exit(1);
  };
  const need = (c, e) => {
    if (!c) throw new Error(e);
  };
  const s = (k, d = '') => cliStr(f, k, d);
  const b = (k, d = false) => cliBool(f[k], d);
  const n = (k) => cliNum(f, k);
  const proj = (allowPos = true) =>
    s('project-dir').trim() ||
    s('project').trim() ||
    (allowPos && typeof pos[0] === 'string' ? pos[0].trim() : '') ||
    inferProj(f.contract);
  const needP = (e) => {
    const p = proj();
    need(p, e);
    return p;
  };
  const pt = () => {
    const p = proj();
    return [p, resolveCliTaskId(p, f)];
  };
  const nowArg = () => (f.now ? Number(f.now) : Date.now());
  try {
    if (b('help')) {
      if (!cmds.includes(cmd)) die(`UNKNOWN_COMMAND:${cmd}`);
      console.log(cliHelp(cmds, cmd));
      process.exit(0);
    }
    const eff = cmd === 'intake' && s('defer').trim() ? 'defer' : cmd;
    const H = {
      defer() {
        const [projectDir, taskId] = pt();
        need(projectDir && taskId, 'CLI_DEFER_REQUIRES_PROJECT_AND_TASK');
        return emit(
          deferContractRequirements({
            projectDir,
            taskId,
            reqIds: (s('defer') || s('req-ids') || pos[1] || '')
              .split(',')
              .map((x) => x.trim())
              .filter(Boolean),
            reason: s('reason'),
            phase: s('phase', 'phase-2'),
          }),
        );
      },
      intake() {
        const hasExp = Boolean(s('project-dir').trim() || s('project').trim());
        const infOnly =
          !hasExp && s('contract').trim() && !f.request && pos.length === 1 && Boolean(inferProj(f.contract));
        const projectDir = proj(!infOnly);
        const plainRequest = s('request') || (hasExp || infOnly ? pos[0] : pos[1]);
        need(projectDir && plainRequest, 'CLI_INTAKE_REQUIRES_PROJECT_AND_REQUEST');
        const common = {
          projectDir,
          platforms: typeof f.platforms === 'string' ? cliCsv(f, 'platforms') : undefined,
          positiveCases: m.positive || [],
          negativeCases: m.negative || [],
          eventId: s('event-id'),
        };
        if (b('amend')) {
          const taskId = resolveCliTaskId(projectDir, f);
          need(taskId, 'CLI_AMEND_REQUIRES_TASK_ID');
          return emit(
            amendOnePageContract({
              ...common,
              taskId,
              additionalRequest: plainRequest,
              readOnly: b('read-only'),
              writable: b('writable'),
            }),
          );
        }
        return emit({
          ok: true,
          ...generateOnePageContract({
            ...common,
            taskId: s('task-id') || undefined,
            readOnly: b('read-only'),
            writable: b('writable'),
            plainRequest,
          }),
        });
      },
      'acquire-lease'() {
        const coordDir = f['coord-dir'] || pos[0];
        need(coordDir && f.resource && f.owner, 'CLI_ACQUIRE_LEASE_MISSING_ARGS');
        const r = acquireStudioLease({
          coordDir,
          resource: f.resource,
          owner: f.owner,
          ttlMs: f['ttl-ms'] ? Number(f['ttl-ms']) : 120_000,
          now: nowArg(),
        });
        return emit(r, !r.acquired);
      },
      'release-lease'() {
        const coordDir = f['coord-dir'] || pos[0];
        need(coordDir && f.resource && f.token && f.generation, 'CLI_RELEASE_LEASE_MISSING_ARGS');
        return emit(
          releaseStudioLease({
            coordDir,
            resource: f.resource,
            token: f.token,
            generation: Number(f.generation),
            reason: s('reason', 'handover'),
            nextOwner: s('next-owner') || null,
            now: nowArg(),
          }),
        );
      },
      'freeze-and-verify'() {
        const [projectDir, taskId] = pt();
        need(projectDir && taskId && f.cmd, 'CLI_FREEZE_VERIFY_MISSING_ARGS');
        const r = freezeAndVerifyCandidate({
          projectDir,
          taskId,
          verifyCmd: f.cmd,
          verifyArgs: m.arg || [],
          failureKey: s('failure-key', 'default-check'),
          premiseResetNote: s('premise-note'),
          premiseEvidenceRelPath: s('premise-evidence'),
          readOnly: b('read-only'),
          allowPartialDebug: cliBool(f['partial-debug'] ?? f['allow-partial-debug'], false),
        });
        return emit(r, !r.ok);
      },
      checkpoint() {
        const [projectDir, taskId] = pt();
        need(
          projectDir && f['coord-dir'] && f.resource && f.token && f.generation && taskId && f.phase && f.next,
          'CLI_CHECKPOINT_MISSING_ARGS',
        );
        return emit({
          ok: true,
          ...saveStudioCheckpoint({
            projectDir,
            coordDir: f['coord-dir'],
            resource: f.resource,
            lease: { token: f.token, generation: Number(f.generation), owner: s('owner', 'cli-owner') },
            taskId,
            phase: f.phase,
            verified: cliCsv(f, 'verified'),
            unverified: cliCsv(f, 'unverified'),
            pendingEffects: typeof f['pending-effects'] === 'string' ? JSON.parse(f['pending-effects']) : [],
            nextStep: f.next,
            now: nowArg(),
          }),
        });
      },
      resume() {
        const projectDir = proj();
        need(projectDir && f['coord-dir'] && f.resource && f.owner, 'CLI_RESUME_MISSING_ARGS');
        const r = resumeStudioCheckpoint({
          projectDir,
          coordDir: f['coord-dir'],
          resource: f.resource,
          newOwner: f.owner,
          capabilities: { canWrite: b('can-write'), canExec: b('can-exec') },
          additionalRequest: s('additional-request'),
          eventId: s('event-id'),
          now: nowArg(),
        });
        return emit(r, !r.ok);
      },
      'backfill-lesson'() {
        const projectDir = proj();
        need(
          projectDir &&
            f['defect-id'] &&
            f.symptom &&
            f['root-cause'] &&
            f['regression-test'] &&
            f['first-failure'] &&
            f['fix-pass'],
          'CLI_BACKFILL_LESSON_MISSING_ARGS',
        );
        return emit(
          backfillStudioLesson({
            projectDir,
            taskId: resolveCliTaskId(projectDir, f) || undefined,
            defectId: f['defect-id'],
            symptom: f.symptom,
            rootCause: f['root-cause'],
            regressionTestRelPath: f['regression-test'],
            firstFailureEvidenceRelPath: f['first-failure'],
            fixPassEvidenceRelPath: f['fix-pass'],
            regressionVerifyCmd: s('verify-cmd') || undefined,
            regressionVerifyArgs: m['verify-arg'] || undefined,
          }),
        );
      },
      'sync-regressions'() {
        const projectDir = proj();
        need(projectDir && f['defect-id'] && f['regression-test'], 'CLI_SYNC_REGRESSIONS_MISSING_ARGS');
        return emit(
          syncProjectRegressionGate({
            projectDir,
            defectId: f['defect-id'],
            symptom: s('symptom'),
            regressionTestRelPath: f['regression-test'],
            requiredCases: m.case || [],
            verifyCmd: s('verify-cmd') || undefined,
            verifyArgs: m['verify-arg'] || undefined,
            supersedeDefectId: s('supersede-id'),
            supersedeReason: s('supersede-reason'),
          }),
        );
      },
      'audit-verify-skill'() {
        const r = auditOrBootstrapVerifySkill({
          projectDir: needP('CLI_AUDIT_VERIFY_SKILL_MISSING_PROJECT'),
          appName: s('app-name'),
          entryRelPath: s('entry'),
          expectedSubcommand: s('subcommand'),
          bootstrapIfMissing: b('bootstrap'),
          updateOnDrift: b('update-map'),
          scanFakeGreenScripts: b('scan-fake-green', true),
          scriptPaths: m.script || [],
          requireRobot: b('require-robot'),
        });
        return emit(r, !r.ok);
      },
      'audit-qa-report'() {
        let projectDir = s('project-dir').trim() || s('project').trim();
        const reportPaths = [...(m.report || [])];
        for (const p of pos) {
          const t = String(p || '').trim();
          if (!t) continue;
          if (!projectDir && !/\.json$/i.test(t) && existsSync(t) && statSync(t).isDirectory()) projectDir = t;
          else reportPaths.push(t);
        }
        need(projectDir || reportPaths.length, 'CLI_AUDIT_QA_REPORT_MISSING_TARGET');
        const numOpts = Object.fromEntries(
          CLI_QA_NUM_FLAGS.map((fk) => [fk.replace(/-([a-z])/g, (_, c) => c.toUpperCase()), n(fk)]),
        );
        const r = auditQaReport({
          projectDir,
          reportPaths,
          options: {
            ...(m.profile?.length && { profiles: m.profile }),
            ...numOpts,
            targetPlatform: s('platform').trim(),
            allowHeadlessCi: b('allow-headless-ci'),
          },
        });
        return emit(r, !r.ok);
      },
      'record-interaction'() {
        const [projectDir, taskId] = pt();
        need(projectDir && taskId && f.kind, 'CLI_RECORD_INTERACTION_MISSING_ARGS');
        return emit(
          recordTaskInteractionEvent({ projectDir, taskId, kind: f.kind, detail: s('detail'), eventId: s('event-id') }),
        );
      },
      'verify-delivery'() {
        const [projectDir, taskId] = pt();
        need(projectDir && taskId, 'CLI_VERIFY_DELIVERY_MISSING_ARGS');
        const r = evaluateTaskDelivery({
          projectDir,
          taskId,
          cleanReplayVerified: b('clean-replay'),
          allowAutoEntrypointProbe: b('auto-entrypoint-probe', true),
          unverifiedItems: m.unverified || [],
          pendingDecisions: m.decision || [],
          qaReports: [...(m['qa-report'] || []), ...(m.report || [])],
          auditQaReports: b('audit-qa-reports', true),
          bindingManifestPath: s('bindings'),
          requireFullAcceptRobot:
            f['require-full-accept-robot'] !== undefined ? b('require-full-accept-robot') : undefined,
        });
        return emit(r, !r.ok);
      },
      'verify-bundle'() {
        const [bundleDir, manifestPath] = [f['bundle-dir'] || pos[0], f.manifest || pos[1]];
        need(bundleDir && manifestPath, 'CLI_VERIFY_BUNDLE_MISSING_ARGS');
        let minFileCount = 1;
        if (f['min-files'] !== undefined) {
          need(/^\d+$/.test(String(f['min-files']).trim()), `INVALID_MIN_FILES_FLAG:${f['min-files']}`);
          minFileCount = +String(f['min-files']).trim();
        }
        const r = verifyDeliveryBundleIntegrity({ bundleDir, manifestPath, requirePureLf: b('pure-lf'), minFileCount });
        return emit(r, !r.ok);
      },
      'report-blocker'() {
        const projectDir = needP('CLI_REPORT_BLOCKER_MISSING_ARGS');
        need(f.category, 'CLI_REPORT_BLOCKER_MISSING_ARGS');
        return emit(
          writeStructuredBlockerReport(projectDir, {
            category: f.category,
            summary: s('summary'),
            evidence: s('evidence'),
            options: m.option || [],
          }),
        );
      },
      'sweep-zombies'() {
        const thresholdMs = n('threshold-ms');
        const r = sweepOrphanProcesses({
          workspaceDir: needP('CLI_SWEEP_ZOMBIES_MISSING_PROJECT_DIR'),
          dryRun: b('dry-run'),
          ...(thresholdMs !== undefined && { thresholdMs }),
        });
        return emit(r, !r.ok);
      },
      lessons() {
        const [p, lim] = [needP('CLI_LESSONS_MISSING_PROJECT_DIR'), n('limit') ?? 10];
        return s('format').trim().toLowerCase() === 'session'
          ? console.log(formatLessonsForSessionStart(p, lim))
          : emit(readRecentLessons(p, lim));
      },
      'recover-state'() {
        const timeoutMs = n('timeout-ms');
        const r = recoverCorruptStudioState({
          workspaceDir: needP('CLI_RECOVER_STATE_MISSING_PROJECT_DIR'),
          confirmOwner: s('confirm-owner'),
          verifyCmd: s('cmd'),
          verifyArgs: m.arg || [],
          targetCmd: s('target-cmd'),
          targetArgs: m['target-arg'] || [],
          ...(timeoutMs !== undefined && { timeoutMs }),
          platform: s('platform'),
          syncPluginUpgrade: b('sync-plugin-upgrade'),
        });
        return emit(r, !r.ok);
      },
      gc() {
        const r = runAuditGarbageCollection({
          workspaceDir: needP('CLI_GC_MISSING_PROJECT_DIR'),
          retentionDays: n('retention-days') ?? 7,
          keepRecentTasks: n('keep-recent-tasks') ?? 2,
          maxLogBytes: n('max-log-bytes') ?? 96 * 1024,
          maxTotalBytes: n('max-total-bytes') ?? 512 * 1024,
          includeRework: b('include-rework'),
          dryRun: b('dry-run'),
        });
        return emit(r, !r.ok);
      },
    };
    const fn = H[eff];
    if (!fn) die(`UNKNOWN_COMMAND:${cmd}`);
    fn();
  } catch (err) {
    die(err instanceof Error ? err.message : String(err), 1);
  }
}

export function runStudioEngineCliIfMain(argv = process.argv, entryUrl = '', cmds = []) {
  if (argv[1] && entryUrl && normRealKey(argv[1]) === normRealKey(fileURLToPath(entryUrl)))
    runStudioEngineCli(argv.slice(2), cmds);
}

const CLI_COMMANDS =
  'intake defer acquire-lease release-lease freeze-and-verify checkpoint resume backfill-lesson sync-regressions audit-verify-skill audit-qa-report record-interaction verify-delivery verify-bundle report-blocker sweep-zombies lessons recover-state gc'.split(
    ' ',
  );

runStudioEngineCliIfMain(process.argv, import.meta.url, CLI_COMMANDS);

export { collectProjectSourceHashes, evaluatePathExclusionPolicy } from '../core/fs-safety.mjs';
export { spawnCommandCrossPlatform } from '../core/shell-parse.mjs';
export {
  classifyQaReportSurface,
  detectProjectGuiCapabilities,
  detectProjectGuiPlatformsLite,
  detectProjectRealPlatforms,
  detectReportGuiSignals,
  discoverCargoWorkspaceMembers,
} from '../core/surface.mjs';
export { inspectImageFileSync } from '../core/visual-audit.mjs';
export { detectTextCorruption } from '../core/mojibake-audit.mjs';
export {
  CLI_SKIP_FILTER_RE,
  auditQaReport,
  classifyAcceptanceCommand,
  discoverProjectQaReports,
} from '../core/qa-auditor.mjs';
export { scanVerifyScriptsForFakeGreen, stripJsCommentsPreserveLines } from '../core/script-lint.mjs';
export { inspectProjectFullAcceptRobot } from '../core/robot-registry.mjs';
export { runWitnessedTargetProcess } from '../core/receipt.mjs';
export {
  checkCommentHygiene,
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
export { formatLessonsForSessionStart, readRecentLessons, recordAutoLessonOnRecovery } from '../core/lessons.mjs';
export { sweepOrphanProcesses, writeStructuredBlockerReport } from '../core/blocker-circuit.mjs';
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
  loadAndVerifyRequirementBindingManifest,
  runAutonomousTaskCycle,
  verifyDeliveryBundleIntegrity,
} from '../core/delivery.mjs';
