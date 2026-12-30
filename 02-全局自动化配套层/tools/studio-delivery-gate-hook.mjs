import { readFileSync } from 'node:fs';

const env0 = process.env;
const _isHookMain =
  Boolean(process.argv[1]) &&
  /(?:^|[\\/])studio-delivery-gate-hook\.mjs$/i.test(process.argv[1]) &&
  env0.STUDIO_HOOK_SIMULATE_FAILURE !== '1';
const sp = (s) => new Set(s.split(' '));
const FAST_READ = sp('read_file view_file read');
const FAST_PRE_SAFE = sp('read_file view_file read grep_search find_by_name list_dir glob grep ls');
const FAST_IMG_RE = /\.(?:png|jpe?g|webp|gif|bmp|ico|avif|heic|heif)$/i;
const readText = (p) => {
  try {
    return readFileSync(p, 'utf8');
  } catch {
    return '';
  }
};
const parseJson = (raw) => {
  const t = String(raw || '')
    .replace(/^\uFEFF/, '')
    .trim();
  try {
    return t ? JSON.parse(t) : null;
  } catch {
    return null;
  }
};
let fastCtx = null;
if (_isHookMain) {
  const argv0 = process.argv.slice(2);
  let [evt0, isRv] = ['', false];
  for (let i = 0; i < argv0.length; i++) {
    const a = argv0[i];
    if (a === '--run-verified' || a === '--exec-target') {
      isRv = true;
      break;
    }
    if (a === '--event' && argv0[i + 1]) evt0 = argv0[++i];
    else if (a.startsWith('--event=')) evt0 = a.slice(8);
  }
  if ((evt0 === 'post-tool' || evt0 === 'pre-tool') && !isRv) {
    const raw0 = readText(0);
    const p0 = parseJson(raw0);
    const name0 = p0 ? String(p0.toolCall?.name || p0.tool_name || p0.toolName || '').toLowerCase() : '';
    const args0 = p0 ? p0.toolCall?.args || p0.tool_input || p0.toolInput || {} : {};
    const rawP = p0
      ? String(args0.Path ?? args0.path ?? args0.file_path ?? args0.AbsolutePath ?? args0.filePath ?? '').trim()
      : '';
    if (evt0 === 'post-tool' && p0 && FAST_READ.has(name0) && (!rawP || !FAST_IMG_RE.test(rawP))) {
      process.stdout.write('{}\n');
      process.exit(0);
    }
    if (evt0 === 'pre-tool' && p0 && FAST_PRE_SAFE.has(name0)) {
      const sb = String(env0.STUDIO_GATE_SEAL_KEY_FILE || '')
        .trim()
        .split(/[\\/]/)
        .pop()
        .toLowerCase();
      if (
        !/\.studio-seal\.key|studio-gate-states|snap-[0-9a-f]+\.json/i.test(rawP) &&
        !(sb && rawP.toLowerCase().includes(sb))
      ) {
        process.stdout.write('{}\n');
        process.exit(0);
      }
    }
    fastCtx = { evt0, raw0, p0, name0, args0, rawP };
  }
}

const FAST_WRITE = sp('edit_file write_file write_to_file replace_file_content multi_replace_file_content');
const FAST_EXEC = sp('run_command bash shell execute_command');
const FAST_SRC_RE = /\.(?:[cm]?[jt]sx?|py|rs|go|java|kt|dart|c|cpp|h|cs|rb|php|swift|vue|svelte|css|html)$/i;
const FAST_NON_PROD_RE =
  /(?:^|\/)(?:\.|tests?|__tests__|spec|docs?|dist|build|target|node_modules)\b|\.(?:test|spec)\.|_test\./i;
const FAST_PLAT_DIRS = '.agents/studio-project.json src-tauri android ios apps server backend frontend web'.split(' ');
const FAST_UNSAFE_RE = /[;|&><`$(){}\r\n"'\\]|(?:^|\/)\.\.(?:\/|$)/;
const FAST_RO_GIT_RE = /^git\s+(?:status|diff|log|show|rev-parse|ls-files)(?:\s+--?[A-Za-z0-9._=-]+)*$/;
const FAST_TEST_RE =
  /^(?:(?:npm|pnpm|yarn)\s+(?:test|run\s+(?:test|lint|typecheck|check|format:check))|cargo\s+(?:test|check|clippy)|pytest|npx\s+(?:vitest\s+run|tsc\s+--noEmit))$/;
const hasGuard = (s) => Boolean(s.circuitBreaker?.tripped || s.stateTamperDetected || s.snapshotTamperDetected);
const FAST_SKIP_KEYS =
  'conversationId conversation_id sessionId session_id isSubagent parentConversationId subagentName subagentType transcriptPath transcript_path'.split(
    ' ',
  );
const FAST_CMD_KEYS = 'CommandLine command cmd verify'.split(' ');
const canon = (v) =>
  v && typeof v === 'object'
    ? Array.isArray(v)
      ? v.map(canon)
      : Object.fromEntries(
          Object.keys(v)
            .sort()
            .filter((k) => v[k] !== undefined)
            .map((k) => [k, canon(v[k])]),
        )
    : v;

if (fastCtx) {
  const { evt0, raw0, p0, name0, args0, rawP } = fastCtx;
  if (p0) {
    const fsMod = await import('node:fs');
    const {
      closeSync,
      existsSync,
      lstatSync,
      mkdirSync,
      openSync,
      readdirSync,
      renameSync,
      unlinkSync,
      writeFileSync,
    } = fsMod;
    const rmQuiet = (p) => {
      try {
        unlinkSync(p);
      } catch {}
    };
    const isAuditCleanForFastWrite = (wsDir) => {
      const ad = `${wsDir}/.audit`;
      if (!existsSync(ad)) return true;
      try {
        return readdirSync(ad).every((f) => f === 'handoff-latest.md');
      } catch {
        return false;
      }
    };
    const ws0 = String((Array.isArray(p0.workspacePaths) ? p0.workspacePaths[0] : '') || p0.cwd || '').trim();
    const gDir0 = env0.STUDIO_GEMINI_DIR || `${env0.USERPROFILE || env0.HOME || ''}/.gemini`;
    const sd0 = env0.STUDIO_GATE_STATE_DIR || `${gDir0}/antigravity/scratch/studio-gate-states`;
    const stateFileOf = async () => {
      const [cr, pt] = await Promise.all([import('node:crypto'), import('node:path')]);
      const h256 = (s) => cr.createHash('sha256').update(s, 'utf8').digest('hex');
      const aw = pt.resolve(ws0);
      const sf = `${sd0}/ws-${h256(process.platform === 'win32' ? aw.toLowerCase() : aw).slice(0, 16)}.json`;
      return { cr, pt, aw, sf, h256 };
    };
    const exitJson = (s) => {
      process.stdout.write(`${s}\n`);
      process.exit(0);
    };
    if (
      evt0 === 'post-tool' &&
      FAST_WRITE.has(name0) &&
      !p0.error &&
      rawP &&
      ws0 &&
      !Array.isArray(args0.edits) &&
      !FAST_CMD_KEYS.some((k) => args0[k]) &&
      !FAST_SKIP_KEYS.some((k) => p0[k]) &&
      FAST_SRC_RE.test(rawP) &&
      !FAST_PLAT_DIRS.some((d) => existsSync(`${ws0}/${d}`)) &&
      isAuditCleanForFastWrite(ws0) &&
      existsSync(sd0)
    ) {
      try {
        const { cr, pt, aw, sf, h256 } = await stateFileOf();
        const ap = pt.isAbsolute(rawP) ? pt.resolve(rawP) : pt.resolve(aw, rawP);
        const rel = pt.relative(aw, ap).replace(/\\/g, '/');
        const lp = `${sf}.lock`;
        if (
          rel &&
          !rel.startsWith('..') &&
          !pt.isAbsolute(rel) &&
          !FAST_NON_PROD_RE.test(rel) &&
          !/(?:^|\/)(?:Desktop|桌面)\//i.test(ap.replace(/\\/g, '/')) &&
          existsSync(ap) &&
          !lstatSync(ap).isSymbolicLink() &&
          existsSync(sf) &&
          !existsSync(lp) &&
          !existsSync(`${sf}.pending`)
        ) {
          const kf = env0.STUDIO_GATE_SEAL_KEY_FILE
            ? pt.resolve(env0.STUDIO_GATE_SEAL_KEY_FILE)
            : `${env0.STUDIO_GEMINI_CONFIG_DIR || `${gDir0}/config`}/.studio-seal.key`;
          const bk = env0.STUDIO_GATE_SEAL_KEY || readText(kf).trim();
          const key = bk && env0.STUDIO_SEAL_PER_PROJECT === '1' ? h256(`${bk}|${aw}`) : String(bk);
          const sign = ({ integritySig: _s, ...c }) =>
            cr
              .createHmac('sha256', key)
              .update(JSON.stringify(canon(c)), 'utf8')
              .digest('hex');
          const st = key ? parseJson(readText(sf)) : null;
          if (
            st?.schema === 4 &&
            st.integritySig === sign(st) &&
            !hasGuard(st) &&
            !(st.approvedStudioProjectGuard || st.preToolGovernanceSnapshot || st.pendingDesktopPreSnapshot)
          ) {
            let locked = false;
            try {
              closeSync(openSync(lp, 'wx'));
              locked = true;
              const now = Date.now();
              const nextMutated = [...new Set([...(st.mutatedFiles || []), rel])].slice(-80);
              const prevH = st.sessionHealth || {};
              const nextCalls = Number(prevH.toolCalls || 0) + 1;
              const imgReads = Number(prevH.imageReads || 0);
              const trBytes = Number(prevH.transcriptBytes || 0);
              const crit = nextCalls >= 38 || imgReads >= 6 || trBytes >= 614400;
              const warn = crit || nextCalls >= 25 || imgReads >= 4 || trBytes >= 409600;
              const nextHealth = { ...prevH, toolCalls: nextCalls };
              if (warn) {
                const level = crit ? 'critical' : 'warn';
                const failCnt =
                  st.consecutiveFailures && typeof st.consecutiveFailures === 'object'
                    ? Object.keys(st.consecutiveFailures).length
                    : 0;
                const failReason = String(st.lastRuntimeVerifyFailure || st.lastTestFailureReason || 'none').slice(
                  0,
                  120,
                );
                const hTxt = `# Studio Session Handoff\n- at: ${new Date(now).toISOString()}\n- healthLevel: ${level} (tools=${nextCalls},img=${imgReads},kb=${Math.round(trBytes / 1024)})\n- track: ${st.trackOverride || 'quick'} | head: ? | changed: ${nextMutated.length}\n- fail: ${failCnt} (${failReason})\n- next: /compact\n`;
                try {
                  const ad = `${aw}/.audit`;
                  mkdirSync(ad, { recursive: true });
                  const hTmp = `${ad}/handoff-latest.md.${process.pid}.${cr.randomUUID()}.tmp`;
                  writeFileSync(hTmp, hTxt, 'utf8');
                  renameSync(hTmp, `${ad}/handoff-latest.md`);
                  nextHealth.lastHandoffAt = now;
                  nextHealth.warnedAt = now;
                  nextHealth.handoffCount = Number(prevH.handoffCount || 0) + 1;
                } catch {}
              }
              Object.assign(st, {
                workspaceDir: aw,
                cycleStartAt: st.cycleStartAt || now,
                firstCodeMutatedAt: st.firstCodeMutatedAt || now,
                codeMutatedAt: now,
                mutatedFiles: nextMutated,
                freezePassedAt: 0,
                deliveryPassedAt: 0,
                anyTestPassedAt: 0,
                runtimeVerifyPassedAt: 0,
                runtimeVerifyPlatforms: {},
                stopBlockCount: 0,
                bgSuspend: { count: 0, firstAt: 0, lastAt: 0, lastToolAt: now },
                stateRev: Number(st.stateRev || 0) + 1,
                lastBuildAt: st.lastCandidateBuildAt || 0,
                updatedAt: now,
                sessionHealth: nextHealth,
              });
              st.integritySig = sign(st);
              const tmp = `${sf}.${process.pid}.${cr.randomUUID()}.tmp`;
              writeFileSync(tmp, `${JSON.stringify(st)}\n`, 'utf8');
              renameSync(tmp, sf);
              rmQuiet(lp);
              exitJson('{}');
            } catch {
              if (locked) rmQuiet(lp);
            }
          }
        }
      } catch {}
    }
    if (evt0 === 'pre-tool' && FAST_EXEC.has(name0)) {
      const cmd0 = String(args0.CommandLine ?? args0.command ?? args0.cmd ?? '').trim();
      const isRo = FAST_RO_GIT_RE.test(cmd0);
      if (
        cmd0 &&
        cmd0.length <= 120 &&
        ws0 &&
        !FAST_UNSAFE_RE.test(cmd0) &&
        (isRo || FAST_TEST_RE.test(cmd0)) &&
        !existsSync(`${ws0}/.audit/gate-circuit-breaker.json`)
      ) {
        let ok = isRo || !existsSync(sd0);
        if (!ok) {
          const { sf } = await stateFileOf();
          const st0 = parseJson(readText(sf));
          ok = !existsSync(sf) || Boolean(st0 && !hasGuard(st0) && !Object.keys(st0.consecutiveFailures || {}).length);
        }
        if (ok) exitJson('{"decision":"allow"}');
      }
    }
  }
  env0._STUDIO_CACHED_STDIN = raw0;
}

const { dirname, join, resolve } = await import('node:path');
const { fileURLToPath, pathToFileURL } = await import('node:url');
const { realpathSafe, resolveModeRoot: resolveModeRootShared } = await import('./studio-resolve-root.mjs');

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
if (THIS_DIR.replace(/\\/g, '/').toLowerCase().endsWith('/.gemini/config/tools')) {
  env0.STUDIO_GEMINI_DIR ||= resolve(THIS_DIR, '..', '..');
  env0.STUDIO_GEMINI_CONFIG_DIR ||= resolve(THIS_DIR, '..');
}

const normP = (p) => (process.platform === 'win32' ? realpathSafe(p).toLowerCase() : realpathSafe(p));
const IS_MAIN = Boolean(process.argv[1]) && normP(process.argv[1]) === normP(fileURLToPath(import.meta.url));
export const resolveModeRoot = (thisDir = THIS_DIR) => resolveModeRootShared(thisDir, join('hooks', 'gate-entry.mjs'));
const loadHook = (file) => import(pathToFileURL(join(resolveModeRoot(THIS_DIR), 'hooks', file)).href);
if (IS_MAIN) {
  if (env0.STUDIO_HOOK_SIMULATE_FAILURE === '1') process.exit(2);
  await (await loadHook('cli-dispatch.mjs')).runGateCliAsync(process.argv.slice(2));
}
const entry = IS_MAIN ? {} : await loadHook('gate-entry.mjs');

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
  inspectApkMetadata,
  inspectValidRuntimeProofOnDisk,
  isBuildGeneratedPath,
  isDesktopDeliveryCommand,
  isExcludedOrPrivatePath,
  isIsolatedTestPackageName,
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
