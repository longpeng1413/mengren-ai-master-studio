import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const BOOTSTRAP_SCRIPT = join(THIS_DIR, 'studio-project-bootstrap.mjs');
const GEMINI_DIR = resolve(THIS_DIR, '..', '..');
const DIAG_LOG = join(GEMINI_DIR, 'antigravity', 'scratch', 'studio-session-hook.log');

const SENSITIVE_DIR_RE = /(?:^|[\\/])(?:private|private-signing|secrets|\.ssh)(?:$|[\\/])/i;
const SECRET_FRAGMENT_RE =
  /(?:api[_-]?key|secret|passphrase|leaseToken|token|password|private[_-]?key)\s*[=:]\s*[^\s,;]+/gi;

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
  'manifest.json',
];

function scrubSummary(text, maxLen = 120) {
  return String(text || '')
    .replace(SECRET_FRAGMENT_RE, '[REDACTED]')
    .replace(/[\r\n]+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function isCodeProject(dir) {
  if (!dir || SENSITIVE_DIR_RE.test(dir) || !existsSync(dir)) return false;
  return CODE_PROJECT_MARKERS.some((m) => existsSync(join(dir, m)));
}

function inspectLatestCheckpoint(root) {
  const latestPath = join(root, '.audit', 'checkpoints', 'latest.json');
  if (!existsSync(latestPath)) {
    return { state: 'none', summary: '无' };
  }
  try {
    const cp = JSON.parse(readFileSync(latestPath, 'utf8'));
    if (!cp || typeof cp !== 'object' || !cp.taskId) {
      return {
        state: 'corrupt',
        summary: '[Checkpoint Corrupt] .audit/checkpoints/latest.json 缺少关键字段，开工请先核对',
      };
    }
    const phase = scrubSummary(cp.phase || 'unknown', 40);
    const unverifiedCount = Array.isArray(cp.unverified) ? cp.unverified.length : 0;
    const pendingEffectsCount = Array.isArray(cp.pendingEffects) ? cp.pendingEffects.length : 0;
    const nextStep = scrubSummary(cp.nextStep || '', 100);
    const isCompleted =
      /^(?:completed|done|delivered|closed|finished)$/i.test(phase) &&
      unverifiedCount === 0 &&
      pendingEffectsCount === 0 &&
      !nextStep;
    if (isCompleted) {
      return {
        state: 'completed',
        summary: `最近任务 ${scrubSummary(cp.taskId, 48)} 已完结（无需续跑）`,
      };
    }
    const gen = Number.isFinite(cp.generation) ? cp.generation : '?';
    return {
      state: 'in_progress',
      summary: `未完结断点 taskId=${scrubSummary(cp.taskId, 48)}, phase=${phase}, generation=${gen}, 待验证=${unverifiedCount}, 下一步="${nextStep || '请读取 latest.json 确认'}"（接手时请先经 studio-engine.mjs resume 接管租约，不继承旧窗口资金/发布权限）`,
    };
  } catch {
    return {
      state: 'corrupt',
      summary: '[Checkpoint Corrupt] .audit/checkpoints/latest.json JSON 损坏，开工前请先核对后再继续',
    };
  }
}

export function summarizeWorkspace(ws) {
  const root = resolve(ws);
  if (SENSITIVE_DIR_RE.test(root) || !existsSync(root)) return null;
  const profilePath = join(root, '.agents', 'studio-project.json');
  if (existsSync(profilePath)) {
    try {
      const p = JSON.parse(readFileSync(profilePath, 'utf8'));
      const lessonsPath = join(root, '.audit', 'lessons-regression-index.json');
      let lessonsCount = 0;
      if (existsSync(lessonsPath)) {
        const arr = JSON.parse(readFileSync(lessonsPath, 'utf8'));
        if (Array.isArray(arr)) lessonsCount = arr.length;
      }
      const cp = inspectLatestCheckpoint(root);
      const cpTag = cp.state === 'corrupt' ? ' ⚠' : '';
      return `[Studio Context Loaded] 项目「${scrubSummary(p.projectName || 'unknown', 60)}」(${root}) 已接入毕业版研发体系 225899b6e283。技术栈: ${(p.techStack || []).join('/') || '通用'}；验证技能: ${p.verifySkill?.skillMdRel || '见 .agents/'}；历史经验数: ${lessonsCount}；检查点${cpTag}: ${cp.summary}。开工请直接读项目 AGENTS.md/CLAUDE.md 与 .agents/studio-project.json，无需让老板复述背景。`;
    } catch {
      return `[Studio Context Warning] 项目 (${root}) 的 .agents/studio-project.json 无法解析，开工请先检查配置文件。`;
    }
  }
  if (isCodeProject(root)) {
    return `[Studio Auto-Init Required] 检测到未初始化的代码项目（${root}）。若本次为研发/修复任务，开工第 1 步请立即执行：node "${BOOTSTRAP_SCRIPT}" --init "${root}" 完成无侵入基础环境初始化（绝不改业务代码、跳过私密敏感目录），随后走 studio-engine.mjs 完整闭环。`;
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
    const note = summarizeWorkspace(dir);
    if (note) notes.push(note);
  }

  if (process.env.STUDIO_HOOK_DISABLE_LOG !== '1') {
    try {
      mkdirSync(dirname(DIAG_LOG), { recursive: true });
      appendFileSync(
        DIAG_LOG,
        JSON.stringify({
          at: new Date().toISOString(),
          conversationId: payload.conversationId || null,
          workspacePaths: candidates,
          injectedCount: notes.length,
        }) + '\n',
        'utf8',
      );
    } catch {}
  }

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

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  main();
}
