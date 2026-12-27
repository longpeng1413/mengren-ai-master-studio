import { appendFileSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { resolveStudioVersionLabel } from './studio-resolve-root.mjs';
import {
  BUILT_IN_PRIVATE_DIR_NAMES,
  detectProjectRealPlatforms,
  discoverFullAcceptSuites,
  ensureWorkspaceBaseline,
  readCircuitBreakerStatus,
  resolveModeRoot,
  resolveProjectRobotReadiness,
} from './studio-delivery-gate-hook.mjs';
import { resolveCurrentStudioBaselineId, upgradeProject } from './studio-project-bootstrap.mjs';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
let lessonsApi = null;
let remoteTrustApi = null;
try {
  const modeRoot = resolveModeRoot(THIS_DIR);
  const lessonsPath = join(modeRoot, 'core', 'lessons.mjs');
  if (existsSync(lessonsPath)) lessonsApi = await import(pathToFileURL(lessonsPath).href);
  const trustPath = join(modeRoot, 'core', 'remote-trust.mjs');
  if (existsSync(trustPath)) remoteTrustApi = await import(pathToFileURL(trustPath).href);
} catch {}

const BOOTSTRAP_SCRIPT = join(THIS_DIR, 'studio-project-bootstrap.mjs');
const NORMALIZED_THIS_DIR = THIS_DIR.replace(/\\/g, '/').toLowerCase();
const IS_GEMINI_TOOLS_DIR = NORMALIZED_THIS_DIR.endsWith('/.gemini/config/tools');
const GEMINI_DIR = IS_GEMINI_TOOLS_DIR ? resolve(THIS_DIR, '..', '..') : join(homedir(), '.gemini');
const GEMINI_CONFIG_DIR = IS_GEMINI_TOOLS_DIR ? resolve(THIS_DIR, '..') : join(GEMINI_DIR, 'config');
const DIAG_LOG = join(GEMINI_DIR, 'antigravity', 'scratch', 'studio-session-hook.log');

const FORBIDDEN_PATH_RE = /(?:^|[\\/])(?:private|private-signing|secrets|\.ssh|\.gnupg)(?:$|[\\/])/i;
const SECRET_FRAGMENT_RE =
  /([?&]?(?:api[_-]?key|secret|passphrase|leaseToken|token|password|signature|private[_-]?key)["']?\s*[=:]\s*["']?)[^\s&,'")\}]+/gi;
const CHECKPOINT_DONE_PHASE_RE = /^(?:completed|done|delivered|closed|finished)$/i;
const CHECKPOINT_EMPTY_NEXT_RE = /^(?:none|null|n\/a|无|已完成|无需续跑|done|completed)$/i;

const CODE_PROJECT_MARKERS = [
  '.git',
  'package.json',
  'Cargo.toml',
  'pyproject.toml',
  'requirements.txt',
  'pubspec.yaml',
  'go.mod',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'src-tauri',
  'manifest.json',
];

function scrubSummary(text, maxLen = 140) {
  return String(text || '')
    .replace(SECRET_FRAGMENT_RE, '$1***')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer ***')
    .replace(/-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----/g, '[REDACTED_PEM]')
    .replace(/[\r\n]+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function resolveStudioLabel() {
  try {
    const pkgPath = join(GEMINI_CONFIG_DIR, 'plugins', 'mengren-master-studio', 'plugin.json');
    if (existsSync(pkgPath)) {
      const doc = JSON.parse(readFileSync(pkgPath, 'utf8'));
      if (doc?.version) return `v${doc.version}`;
    }
  } catch {}
  return resolveStudioVersionLabel(THIS_DIR);
}

function isCodeProject(dir) {
  if (!dir || FORBIDDEN_PATH_RE.test(dir) || !existsSync(dir)) return false;
  return CODE_PROJECT_MARKERS.some((m) => existsSync(join(dir, m)));
}

function realpathSafe(p) {
  try {
    return realpathSync.native ? realpathSync.native(p) : realpathSync(p);
  } catch {
    return resolve(p);
  }
}

function normLower(p) {
  return String(p || '')
    .replace(/\\/g, '/')
    .toLowerCase();
}

function validateSafeSubpath(root, relPath) {
  const rootAbs = resolve(root);
  const rootReal = realpathSafe(rootAbs);
  const normRel = String(relPath || '')
    .replace(/\\/g, '/')
    .replace(/^\/+|\/+$/g, '');
  if (!normRel || normRel.includes('..') || isAbsolute(relPath)) {
    return { allowed: false, reason: 'INVALID_OR_OUTSIDE_PATH', exists: false, abs: null };
  }
  const abs = join(rootAbs, normRel);
  if (FORBIDDEN_PATH_RE.test(abs)) {
    return { allowed: false, reason: 'BUILT_IN_PRIVATE_PATH', exists: false, abs };
  }
  const segs = normRel.split('/').filter(Boolean);
  let leafExists = false;
  let leafStat = null;
  for (let i = 0; i < segs.length; i++) {
    const curRel = segs.slice(0, i + 1).join('/');
    const curAbs = join(rootAbs, curRel);
    if (BUILT_IN_PRIVATE_DIR_NAMES.has(segs[i].toLowerCase()) || FORBIDDEN_PATH_RE.test(curAbs)) {
      return { allowed: false, reason: 'BUILT_IN_PRIVATE_DIR', blockedSegment: curRel, exists: false, abs };
    }
    let lst;
    try {
      lst = lstatSync(curAbs);
    } catch (err) {
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        leafExists = false;
        leafStat = null;
        break;
      }
      return { allowed: false, reason: 'STAT_FAILED', blockedSegment: curRel, exists: false, abs };
    }
    if (lst.isSymbolicLink()) {
      return { allowed: false, reason: 'SYMLINK_OR_JUNCTION_IN_PATH', blockedSegment: curRel, exists: false, abs };
    }
    const realCur = realpathSafe(curAbs);
    const realCurNorm = normLower(realCur);
    if (FORBIDDEN_PATH_RE.test(realCurNorm) || realCurNorm.split('/').some((s) => BUILT_IN_PRIVATE_DIR_NAMES.has(s))) {
      return {
        allowed: false,
        reason: 'REALPATH_TARGETS_EXCLUDED_PRIVATE_PATH',
        blockedSegment: curRel,
        exists: false,
        abs,
      };
    }
    const expectedReal = resolve(rootReal, curRel);
    const realRelFromRoot = relative(rootReal, realCur).replace(/\\/g, '/');
    if (
      !realRelFromRoot ||
      realRelFromRoot.startsWith('..') ||
      isAbsolute(realRelFromRoot) ||
      realCurNorm !== normLower(expectedReal)
    ) {
      return { allowed: false, reason: 'REPARSE_OR_LINK_REDIRECT_BLOCKED', blockedSegment: curRel, exists: false, abs };
    }
    if (i === segs.length - 1) {
      leafExists = true;
      leafStat = lst;
    }
  }
  return { allowed: true, reason: null, exists: leafExists, lst: leafStat, abs };
}

export function inspectLatestCheckpoint(root) {
  const latestCheck = validateSafeSubpath(root, '.audit/checkpoints/latest.json');
  if (!latestCheck.allowed) {
    return {
      state: 'corrupt',
      blockedByPathPolicy: true,
      summary: `[Checkpoint Corrupt] .audit/checkpoints/latest.json 路径受安全策略阻断 (${latestCheck.reason})，禁止借链接/Junction 绕入敏感区，开工前请先核对`,
    };
  }
  const historyCheck = validateSafeSubpath(root, '.audit/checkpoints/history.jsonl');
  if (!historyCheck.allowed) {
    return {
      state: 'corrupt',
      blockedByPathPolicy: true,
      summary: `[Checkpoint Corrupt] .audit/checkpoints/history.jsonl 路径受安全策略阻断 (${historyCheck.reason})，开工前请先核对`,
    };
  }
  if (!latestCheck.exists) {
    const auditCheck = validateSafeSubpath(root, '.audit');
    if (auditCheck.allowed && auditCheck.exists && auditCheck.lst?.isDirectory()) {
      try {
        const legacy = readdirSync(auditCheck.abs)
          .filter((f) => f.startsWith('checkpoint-') && f.endsWith('.json'))
          .sort();
        if (legacy.length > 0) {
          return {
            state: 'legacy_mismatch',
            summary: `[Checkpoint Legacy] 发现旧格式断点 ${legacy.join(', ')}，但当前契约路径 .audit/checkpoints/latest.json 缺失，请先核对后再继续`,
          };
        }
      } catch {}
    }
    return { state: 'none', summary: '无' };
  }
  try {
    if (!latestCheck.lst?.isFile()) {
      return {
        state: 'corrupt',
        summary: '[Checkpoint Corrupt] .audit/checkpoints/latest.json 非普通文件，开工前请先核对',
      };
    }
    const raw = readFileSync(latestCheck.abs, 'utf8');
    const cp = JSON.parse(raw);
    if (
      !cp ||
      typeof cp !== 'object' ||
      Array.isArray(cp) ||
      typeof cp.taskId !== 'string' ||
      !cp.taskId.trim() ||
      typeof cp.phase !== 'string' ||
      !cp.phase.trim()
    ) {
      return {
        state: 'corrupt',
        summary:
          '[Checkpoint Corrupt] .audit/checkpoints/latest.json 缺少关键字段(taskId/phase)，开工前请先核对后再继续',
      };
    }
    const taskId = scrubSummary(cp.taskId, 60);
    const phase = scrubSummary(cp.phase, 40);
    const unverifiedCount = Array.isArray(cp.unverified) ? cp.unverified.length : 0;
    const unresolvedEffectsCount = Array.isArray(cp.pendingEffects)
      ? cp.pendingEffects.filter((e) => e && (e.state === 'UNKNOWN' || e.state === 'IN_FLIGHT')).length
      : 0;
    const nextStep = scrubSummary(cp.nextStep || '', 120);
    const isCompleted =
      CHECKPOINT_DONE_PHASE_RE.test(phase) &&
      unverifiedCount === 0 &&
      unresolvedEffectsCount === 0 &&
      (!nextStep || CHECKPOINT_EMPTY_NEXT_RE.test(nextStep));
    if (isCompleted) {
      return {
        state: 'completed',
        taskId,
        phase,
        summary: `最近任务 ${taskId} 已完结（无需续跑）`,
      };
    }
    const gen = Number.isInteger(cp.generation) ? cp.generation : '?';
    return {
      state: 'in_progress',
      taskId,
      phase,
      generation: gen,
      unverifiedCount,
      unresolvedEffectsCount,
      nextStep,
      summary: `未完结断点 taskId=${taskId}, phase=${phase}, generation=${gen}, 待验证=${unverifiedCount}, 待核验外部结果=${unresolvedEffectsCount}, 下一步="${nextStep || '请读取 .audit/checkpoints/latest.json 确认'}"（接手前须经 studio-engine.mjs resume 校验代次锁并先核验外部结果，不继承旧窗口权限、令牌或敏感内容）`,
    };
  } catch {
    return {
      state: 'corrupt',
      summary: '[Checkpoint Corrupt] .audit/checkpoints/latest.json JSON 损坏，开工前请先核对后再继续',
    };
  }
}

function logSessionDiag(entry) {
  if (process.env.STUDIO_HOOK_DISABLE_LOG === '1') return;
  try {
    mkdirSync(dirname(DIAG_LOG), { recursive: true });
    appendFileSync(DIAG_LOG, JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n', 'utf8');
  } catch {}
}

function readPendingCircuitBreakerSummary(root, baseInfo, realPlatforms = []) {
  const cbCheck = validateSafeSubpath(root, '.audit/gate-circuit-breaker.json');
  if (!cbCheck.allowed) {
    logSessionDiag({
      event: 'circuit-breaker-unsafe-path',
      workspaceDir: root,
      reason: cbCheck.reason,
    });
    return '⚠ 上轮门禁触发防死循环熔断，仍有未闭环红灯（熔断文件路径受安全策略阻断，严禁跳过交付，请先排查并补齐验收！）\n';
  }
  const cbStatus = readCircuitBreakerStatus(root, baseInfo?.state || null);
  if (!cbStatus.tripped) return '';
  if (cbStatus.corrupt) {
    logSessionDiag({
      event: 'circuit-breaker-corrupt-json',
      workspaceDir: root,
      error: cbStatus.corruptReason || 'CORRUPT',
    });
    return '⚠ 上轮门禁触发防死循环熔断，仍有未闭环红灯（熔断文件损坏或签名异常，严禁跳过交付，请先排查并补齐验收！）\n';
  }
  if (cbStatus.reasonKinds?.length === 1 && cbStatus.reasonKinds[0] === 'VISUAL_INSPECTION_ONLY') {
    return '⚠ 上轮门禁触发防死循环熔断，仅缺门禁 9 视觉目检（已绿验收机器人无需重跑，调用 read_file 目检通过态截图后即当场自动解锁熔断！）\n';
  }
  if (cbStatus.schema === 2) {
    const parts = [];
    if (cbStatus.failedPlatforms.length > 0) parts.push(`失败端: ${cbStatus.failedPlatforms.join(', ')}`);
    if (cbStatus.pendingPlatforms.length > 0) parts.push(`待验端: ${cbStatus.pendingPlatforms.join(', ')}`);
    if (cbStatus.passedPlatforms.length > 0) parts.push(`已绿端: ${cbStatus.passedPlatforms.join(', ')}`);
    const blockedPlats = [...new Set([...cbStatus.failedPlatforms, ...cbStatus.pendingPlatforms])];
    const hasClientBlocked = blockedPlats.some((p) => p === 'desktop' || p === 'android' || p === 'web');
    const serverFailed = cbStatus.failedPlatforms.includes('server');
    const projectHasServer =
      realPlatforms.includes('server') ||
      cbStatus.requiredPlatforms.includes('server') ||
      cbStatus.passedPlatforms.includes('server') ||
      cbStatus.pendingPlatforms.includes('server');
    const layeredHint =
      hasClientBlocked && !serverFailed && projectHasServer
        ? '；若客户端依赖新后端接口，可先单端重验 server 并执行纯 server 部署分层解死锁，再补齐客户端验收通过 Stop 终审解除熔断'
        : '';
    const detail = parts.length > 0 ? `${parts.join('；')}；` : '';
    return `⚠ 上轮门禁触发防死循环熔断，仍有未闭环红灯（${detail}严禁跳过交付，请先逐项补齐验收${layeredHint}！）\n`;
  }
  return '⚠ 上轮门禁触发防死循环熔断，仍有未闭环红灯（严禁跳过交付，请先逐项补齐验收！）\n';
}

export function summarizeWorkspace(ws, opts = {}) {
  const root = resolve(ws);
  const convId = String(opts?.conversationId || '').trim();
  if (FORBIDDEN_PATH_RE.test(root) || !existsSync(root)) return null;
  const profileCheck = validateSafeSubpath(root, '.agents/studio-project.json');
  if (profileCheck.allowed && profileCheck.exists && profileCheck.lst?.isFile()) {
    try {
      let p = JSON.parse(readFileSync(profileCheck.abs, 'utf8'));
      const currentBaseline = resolveCurrentStudioBaselineId();
      if (process.env.STUDIO_AUTO_UPGRADE_ON_SESSION === '1' && p.studioVersion !== currentBaseline) {
        try {
          const upgraded = upgradeProject(root);
          if (upgraded?.profile) p = upgraded.profile;
        } catch (err) {
          logSessionDiag({
            event: 'auto-upgrade-error',
            workspaceDir: root,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }
      const lessonsCheck = validateSafeSubpath(root, '.audit/lessons-regression-index.json');
      let lessonsCount = 0;
      if (lessonsCheck.allowed && lessonsCheck.exists && lessonsCheck.lst?.isFile()) {
        try {
          const arr = JSON.parse(readFileSync(lessonsCheck.abs, 'utf8'));
          if (Array.isArray(arr)) lessonsCount = arr.length;
        } catch {}
      }
      let lessonsSuffix = '';
      if (lessonsApi) {
        try {
          const recent = lessonsApi.readRecentLessons(root, 10);
          if (Number(recent?.totalCount || 0) > lessonsCount) lessonsCount = Number(recent.totalCount);
          const formatted = lessonsApi.formatLessonsForSessionStart(root, 10);
          if (formatted) lessonsSuffix = `\n${formatted}`;
        } catch {}
      }
      let handoffSuffix = '';
      const handoffCheck = validateSafeSubpath(root, '.audit/handoff-latest.md');
      if (handoffCheck.allowed && handoffCheck.exists && handoffCheck.lst?.isFile()) {
        handoffSuffix = '\n[Session Handoff] 检测到 .audit/handoff-latest.md，接手前请先读取以承接上轮上下文进度。';
      }
      const cp = inspectLatestCheckpoint(root);
      const cpTag = cp.state === 'corrupt' || cp.state === 'legacy_mismatch' ? ' ⚠' : '';
      const studioLabel = resolveStudioLabel();
      let gateNote = '';
      let cbPrefix = '';
      let baselinePrefix = '';
      if (!p.studioVersion || p.studioVersion !== currentBaseline) {
        baselinePrefix = `⚠ [Studio Baseline Outdated] 项目基线 (${scrubSummary(p.studioVersion || 'unknown', 32)}) 落后于全局最新版 (${currentBaseline})，请先执行：node "${BOOTSTRAP_SCRIPT}" --upgrade "${root}"\n`;
      }
      try {
        const baseInfo = ensureWorkspaceBaseline(root, convId);
        const realPlatforms = detectProjectRealPlatforms(root, p);
        cbPrefix = readPendingCircuitBreakerSummary(root, baseInfo, realPlatforms);
        const readiness = resolveProjectRobotReadiness(root, p, [], realPlatforms);
        let suiteText = '';
        if (readiness.status === 'READY' && readiness.validEntries.length > 0) {
          suiteText = `；全功能测试机器人(必跑): ${readiness.validEntries.join(' / ')}`;
        } else if (readiness.status === 'MISSING_ROBOT') {
          suiteText = `；🚫 缺少全功能检测机器人：打包/发版/装机/投桌面已由门禁护栏拦截（缺失端: ${readiness.missingPlatforms.join(', ')}）`;
        } else {
          const fullSuites = discoverFullAcceptSuites(root, p);
          if (fullSuites.length > 0) suiteText = `；全功能测试机器人(必跑): ${fullSuites.join(' / ')}`;
        }
        const pendingAlert = baseInfo?.state?.lastRuntimeVerifyFailed
          ? `；⚠ 上轮真机探针失败(${scrubSummary(baseInfo.state.lastRuntimeVerifyFailure || '', 60)})，未修通前禁止交付`
          : '';
        let hookErrAlert = '';
        try {
          const errLogPath = join(root, '.audit', 'gate-hook-errors.jsonl');
          if (existsSync(errLogPath)) {
            const recentLines = readFileSync(errLogPath, 'utf8')
              .split(/\r?\n/)
              .filter(Boolean)
              .slice(-10)
              .map((l) => {
                try {
                  return JSON.parse(l);
                } catch {
                  return null;
                }
              })
              .filter((e) => e && Date.now() - Date.parse(e.at || 0) <= 24 * 60 * 60 * 1000);
            if (recentLines.length > 0) {
              hookErrAlert = `；⚠ 最近 24 小时门禁钩子记录 ${recentLines.length} 次内部异常（详见 .audit/gate-hook-errors.jsonl）`;
            }
          }
        } catch {}
        let trustNote = '';
        if (remoteTrustApi) {
          try {
            const rt = remoteTrustApi.detectRemoteTrustProfile(root, p);
            if (!rt.hasRemote) {
              trustNote = '；[本地护栏模式] 未检测到远端仓库，已启用本地护栏 + 事后快照比对（无服务端 CI 锁）';
            } else {
              const perm = remoteTrustApi.inspectRemoteTokenPermissions(root, rt);
              if (!perm.ok && perm.warning) {
                trustNote = `\n${perm.warning}`;
              }
            }
          } catch {}
        }
        gateNote = `${suiteText}${pendingAlert}${hookErrAlert}${trustNote}`;
      } catch (err) {
        logSessionDiag({
          event: 'gate-summary-error',
          workspaceDir: root,
          error: err instanceof Error ? err.message : String(err),
        });
      }
      return `${cbPrefix}${baselinePrefix}[Studio Context Loaded] 项目「${scrubSummary(p.projectName || 'unknown', 60)}」(${root}) 已接入研发体系 ${studioLabel}。技术栈: ${(p.techStack || []).join('/') || '通用'}；验证技能: ${p.verifySkill?.skillMdRel || '见 .agents/'}；历史经验数: ${lessonsCount}；检查点${cpTag}: ${cp.summary}${gateNote}。开工请直接读项目 AGENTS.md/CLAUDE.md 与 .agents/studio-project.json，无需让老板复述背景。${handoffSuffix}${lessonsSuffix}`;
    } catch {
      return `[Studio Context Warning] 项目 (${root}) 的 .agents/studio-project.json 无法解析，开工请先检查配置文件。`;
    }
  }
  if (isCodeProject(root)) {
    let cbPrefix = '';
    try {
      const baseInfo = ensureWorkspaceBaseline(root, convId);
      cbPrefix = readPendingCircuitBreakerSummary(root, baseInfo, detectProjectRealPlatforms(root, null));
    } catch (err) {
      logSessionDiag({
        event: 'uninit-gate-summary-error',
        workspaceDir: root,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return `${cbPrefix}[Studio Auto-Init Required] 检测到未初始化的代码项目（${root}）。若本次为研发/修复任务，开工第 1 步请立即执行：node "${BOOTSTRAP_SCRIPT}" --init "${root}" 完成无侵入基础环境初始化（绝不改业务代码、跳过私密敏感目录），随后走 studio-engine.mjs 完整闭环。`;
  }
  return null;
}

function main() {
  let raw = '';
  try {
    raw = readFileSync(0, 'utf8');
  } catch {}
  let payload = {};
  try {
    payload = raw.trim() ? JSON.parse(raw) : {};
  } catch {}

  const candidates = [];
  if (Array.isArray(payload.workspacePaths)) {
    for (const w of payload.workspacePaths) if (w) candidates.push(String(w));
  }
  if (candidates.length === 0 && payload.cwd) candidates.push(String(payload.cwd));

  const notes = [];
  for (const dir of candidates) {
    const note = summarizeWorkspace(dir, { conversationId: payload.conversationId || '' });
    if (note) notes.push(note);
  }

  logSessionDiag({
    conversationId: payload.conversationId || null,
    workspacePaths: candidates,
    injectedCount: notes.length,
  });

  if (notes.length > 0) {
    process.stdout.write(
      JSON.stringify({
        injectSteps: [
          {
            systemMessage: {
              systemMessage: notes.join('\n'),
            },
          },
        ],
      }) + '\n',
    );
  } else {
    process.stdout.write('{}\n');
  }
}

function isMainEntry(metaUrl) {
  if (!process.argv[1]) return false;
  const norm = (p) => {
    const r = realpathSafe(p);
    return process.platform === 'win32' ? r.toLowerCase() : r;
  };
  return norm(process.argv[1]) === norm(fileURLToPath(metaUrl));
}

if (isMainEntry(import.meta.url)) {
  main();
}
