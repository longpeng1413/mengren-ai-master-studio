import { createHash, createHmac } from 'node:crypto';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { hostname, tmpdir, userInfo } from 'node:os';
import { basename, dirname, extname, isAbsolute, join, relative, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const GEMINI_CONFIG_DIR = resolve(THIS_DIR, '..');
const GEMINI_DIR = resolve(GEMINI_CONFIG_DIR, '..');
const STATE_FALLBACK_DIR = join(GEMINI_DIR, 'antigravity', 'scratch', 'studio-gate-states');
const DIAG_LOG = join(GEMINI_DIR, 'antigravity', 'scratch', 'studio-delivery-gate.log');

const MAX_CONSECUTIVE_STOP_BLOCKS = 3;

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

const WRITE_TOOL_NAMES = new Set([
  'edit_file',
  'write_file',
  'write_to_file',
  'replace_file_content',
  'multi_replace_file_content',
  'mcp_agy-fast_fast_apply_edits',
  'edit',
  'write',
  'multiedit',
  'notebookedit',
]);

const EXEC_TOOL_NAMES = new Set([
  'run_command',
  'bash',
  'shell',
  'mcp_agy-fast_fast_run_checks',
]);

const NON_CODE_DOC_EXTS = new Set(['.md', '.txt', '.rst', '.adoc', '.log']);

const CODE_EXT_RE = /\.(?:[cm]?[jt]sx?|rs|py|go|java|kt|kts|dart|swift|c|cc|cpp|h|hpp|cs|vue|svelte|html?|css|scss|less|sql|sh|ps1|bat|cmd|toml|yaml|yml|json|gradle|xml)$/i;

const BUILD_CMD_RE = /\b(?:tauri\s+build|cargo\s+(?:build|b|rustc)\b|npm\s+run\s+build(?::\S+)?|pnpm\s+(?:run\s+)?build(?::\S+)?|yarn\s+build(?::\S+)?|vite\s+build|tsc\b|gradle(?:w)?\b[^\r\n]*(?:assemble|bundle|build)|flutter\s+build|go\s+build|pyinstaller|electron-builder|build\.sh|android-build\.sh)\b/i;

const DESKTOP_COPY_TARGET_RE = /(?:Desktop|桌面|USERPROFILE[\\/]+Desktop|release-out|dist-release)/i;
const BINARY_ARTIFACT_RE = /\.(?:exe|apk|aab|msi|dmg|pkg|appimage|deb|rpm)\b/i;
const DOC_ONLY_COPY_RE = /\.(?:md|html?|pdf|png|jpe?g|webp|svg|txt|csv|tsv|json|log)\b/i;
const BUILD_DIR_HINT_RE = /(?:target[\\/]+release|src-tauri|dist(?:-web|-obf)?|测试版|安装包|release|apk|bundle|out[\\/])/i;
const COPY_OR_MOVE_CMD_RE = /\b(?:Copy-Item|Move-Item|cp|mv|robocopy|xcopy|install|Expand-Archive|copyFileSync|cpSync|shutil\.copy)\b/i;
const FORMAL_RELEASE_CMD_RE = /\b(?:release\.sh|deploy(?:-prod|-main|-live)?\.sh|publish-release|npm\s+publish|gh\s+release\s+create|tauri\s+build(?![^\r\n]*--no-bundle)\b|gradle(?:w)?\s+[^\r\n]*assembleRelease|flutter\s+build\s+(?:apk|appbundle|windows|macos|linux)\s+--release)\b/i;

const GENERIC_TEST_CMD_RE = /\b(?:npm\s+(?:run\s+)?test(?::\S+)?|node\s+[^\r\n]*--test\b|cargo\s+test|pytest\b|python(?:3)?\s+-m\s+unittest|go\s+test|flutter\s+test|vitest\b|jest\b|playwright\b|cypress\b|verify(?::|[-_])\S+|ui-probe\b|e2e\b)\b/i;

const RUNTIME_VERIFY_CMD_RE = /\b(?:verify-[a-z0-9_-]+\.(?:mjs|js|ts|sh|ps1|py)|ui-probe|e2e(?:-robot)?\.(?:mjs|js|ts)|playwright\s+test|cypress\s+run|npm\s+run\s+verify:(?:ui|e2e|android|desktop|smoke|real|accept|full|all))\b/i;
const FULL_ACCEPT_SCRIPT_NAME_RE = /^(?:verify:(?:accept|full|all|e2e|robot)|test:(?:e2e|accept|full|all)|accept|e2e(?::full|:all|:robot)?)$/i;
const FULL_ACCEPT_CMD_MARKER_RE = /\b(?:verify:(?:accept|full|all|e2e|robot)|test:(?:e2e|accept|full|all)|e2e-robot(?:\.[a-z]+)?|full-e2e(?:\.[a-z]+)?|accept-robot(?:\.[a-z]+)?|verify-[a-z0-9_-]+\.(?:mjs|js|ts|sh|ps1|py)\s+(?:accept|full|all|robot))\b/i;
const AD_HOC_LOCAL_PROBE_RE = /(?:^|[\\/\s"'])(?:\.audit[\\/])?probe-[a-z0-9_-]+\.(?:mjs|js|ts|py|ps1)\b/i;
const WEAK_NON_VERIFY_RE = /\b(?:doctor|--help|-h|--version|-v|adb\s+devices|adb\s+forward\s+--list|echo\b|Write-Output\b|Select-String\b|Get-Content\b|cat\b|rg\b|grep\b)\b/i;

const PROTECTED_GATE_FILE_RE = /(?:^|[\\/])(?:\.audit[\\/](?:verify-pass-|verify-latest-|delivery-qualified-|runtime-verify-)[^\\/]+\.json|studio-gate-states[\\/][^\\/]+\.json|studio-gate-state-[^\\/]+\.json)$/i;
const GLOBAL_HOOK_CONFIG_RE = /(?:^|[\\/])(?:\.gemini[\\/]config[\\/](?:hooks\.json|tools[\\/]studio-[^\\/]+\.mjs)|\.claude[\\/]settings\.json|\.cursor[\\/]hooks\.json)$/i;
const SHELL_MUTATE_VERBS_RE = /(?:Set-Content|Add-Content|Out-File|Remove-Item|Clear-Content|Rename-Item|Move-Item|Copy-Item|\brm\b|\bdel\b|\bmv\b|\bcp\b|\btee\b|writeFileSync|rmSync|unlinkSync|truncate|sed\s+-i|>{1,2}\s*["']?)/i;
const TRUSTED_INSTALLER_CMD_RE = /\b(?:npm\s+run\s+(?:install:studio|install:core|install:multi(?::all)?|update|uninstall:studio|uninstall:multi|rollback)|node\s+["']?[^"'\r\n]*scripts[\\/](?:install|install-universal|update|uninstall)\.mjs)\b/i;
const RUNTIME_OUTPUT_FATAL_RE = /(?:ERR_CONNECTION_REFUSED|localhost:\d{4,5}\s*(?:refused|failed)|BLACK_SCREEN|WHITE_SCREEN|UnhandledPromiseRejection|FATAL|\[FATAL\]|AssertionError|exitCode["']?\s*[:=]\s*[1-9])/i;

function safeJsonParse(raw, fallback = null) {
  try {
    return raw && raw.trim() ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function sha256Text(text) {
  return createHash('sha256').update(String(text || ''), 'utf8').digest('hex');
}

export function sha256File(filePath) {
  try {
    const st = statSync(filePath);
    if (!st.isFile()) return null;
    if (st.size <= 32 * 1024 * 1024) {
      return createHash('sha256').update(readFileSync(filePath)).digest('hex');
    }
    const buf = readFileSync(filePath);
    return createHash('sha256').update(buf).digest('hex');
  } catch {
    return null;
  }
}

function getMachineSealKey() {
  if (process.env.STUDIO_GATE_SEAL_KEY) return String(process.env.STUDIO_GATE_SEAL_KEY);
  let user = 'user';
  try { user = userInfo().username || 'user'; } catch {}
  return sha256Text(`mengren-studio-gate-seal-v2|${hostname()}|${user}|${GEMINI_CONFIG_DIR}`);
}

export function signReceiptPayload(payloadObj) {
  const clone = { ...payloadObj };
  delete clone.integritySig;
  const canonical = JSON.stringify(clone, Object.keys(clone).sort());
  return createHmac('sha256', getMachineSealKey()).update(canonical, 'utf8').digest('hex');
}

export function verifyReceiptSignature(doc) {
  if (!doc || typeof doc !== 'object' || typeof doc.integritySig !== 'string' || !doc.integritySig) {
    return false;
  }
  return signReceiptPayload(doc) === doc.integritySig;
}

function isCodeProject(dir) {
  if (!dir || !existsSync(dir)) return false;
  return CODE_PROJECT_MARKERS.some((m) => existsSync(join(dir, m)));
}

function resolveWorkspaceDir(payload) {
  const candidates = [];
  if (Array.isArray(payload?.workspacePaths)) {
    for (const w of payload.workspacePaths) if (w) candidates.push(String(w));
  }
  if (payload?.cwd) candidates.push(String(payload.cwd));
  for (const dir of candidates) {
    const abs = resolve(dir);
    if (existsSync(abs)) return abs;
  }
  return candidates[0] ? resolve(candidates[0]) : process.cwd();
}

function normalizePathKey(p) {
  return resolve(String(p || '')).replace(/\\/g, '/').toLowerCase();
}

export function resolveWorkspaceStatePath(workspaceDir) {
  const baseDir = process.env.STUDIO_GATE_STATE_DIR || STATE_FALLBACK_DIR || join(tmpdir(), 'studio-gate-states');
  mkdirSync(baseDir, { recursive: true });
  const wsHash = sha256Text(normalizePathKey(workspaceDir || process.cwd())).slice(0, 16);
  return join(baseDir, `ws-${wsHash}.json`);
}

function createEmptyState(workspaceDir) {
  return {
    schema: 2,
    workspaceDir: workspaceDir || null,
    updatedAt: Date.now(),
    baselineTreeDigest: null,
    baselineCapturedAt: 0,
    codeMutatedAt: 0,
    mutatedFiles: [],
    lastBuildAt: 0,
    builtPlatforms: [],
    deliveredToDesktopAt: 0,
    deliveredTargets: [],
    intakeAt: 0,
    lastTaskId: null,
    freezePassedAt: 0,
    deliveryPassedAt: 0,
    anyTestPassedAt: 0,
    lastTestFailed: false,
    lastTestFailureReason: null,
    runtimeVerifyPassedAt: 0,
    runtimeVerifyPlatforms: {},
    lastRuntimeVerifyFailed: false,
    lastRuntimeVerifyFailure: null,
    stopBlockCount: 0,
    lastStopBlockFingerprint: null,
  };
}

export function loadGateState(statePath, workspaceDir) {
  if (!existsSync(statePath)) return createEmptyState(workspaceDir);
  const parsed = safeJsonParse(readFileSync(statePath, 'utf8'), null);
  if (!parsed || typeof parsed !== 'object') return createEmptyState(workspaceDir);
  return { ...createEmptyState(workspaceDir), ...parsed };
}

export function saveGateState(statePath, state) {
  state.updatedAt = Date.now();
  mkdirSync(dirname(statePath), { recursive: true });
  writeFileSync(statePath, JSON.stringify(state, null, 2) + '\n', 'utf8');
}

function logGateEvent(entry) {
  if (process.env.STUDIO_HOOK_DISABLE_LOG === '1') return;
  try {
    mkdirSync(dirname(DIAG_LOG), { recursive: true });
    appendFileSync(DIAG_LOG, JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n', 'utf8');
  } catch {}
}

function isTauriProject(root) {
  if (!root || !existsSync(root)) return false;
  return (
    existsSync(join(root, 'src-tauri', 'tauri.conf.json')) ||
    existsSync(join(root, 'app', 'src-tauri', 'tauri.conf.json')) ||
    existsSync(join(root, 'tauri.conf.json'))
  );
}

function loadStudioProjectProfile(root) {
  if (!root) return null;
  const p = join(root, '.agents', 'studio-project.json');
  if (!existsSync(p)) return null;
  return safeJsonParse(readFileSync(p, 'utf8'), null);
}

export function discoverFullAcceptSuites(root, profile = null) {
  const suites = [];
  if (!root || !existsSync(root)) return suites;

  // 1. 项目画像显式声明的全功能验收套件
  const explicit = [
    ...(Array.isArray(profile?.commands?.fullAccept) ? profile.commands.fullAccept : []),
    ...(Array.isArray(profile?.commands?.accept) ? profile.commands.accept : []),
  ];
  for (const item of explicit) {
    const s = String(item || '').trim();
    if (s && !suites.includes(s)) suites.push(s);
  }

  // 2. 自动扫描 package.json 中现成的全功能测试机器人 / 验收套件脚本
  const pkgPath = join(root, 'package.json');
  if (existsSync(pkgPath)) {
    const pkg = safeJsonParse(readFileSync(pkgPath, 'utf8'), null);
    const scripts = pkg?.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
    for (const [name, cmdVal] of Object.entries(scripts)) {
      if (FULL_ACCEPT_SCRIPT_NAME_RE.test(name) || /e2e-robot|accept-robot/i.test(String(cmdVal || ''))) {
        const entry = `npm run ${name}`;
        if (!suites.includes(entry)) suites.push(entry);
      }
    }
  }

  // 3. 自动扫描 scripts/ 下现成的全功能测试机器人脚本
  const scriptsDir = join(root, 'scripts');
  if (existsSync(scriptsDir)) {
    try {
      for (const f of readdirSync(scriptsDir)) {
        if (/^(?:e2e-robot|full-e2e|accept-robot)\.(?:mjs|js|ts|py|sh|ps1)$/i.test(f)) {
          const rel = `scripts/${f}`;
          if (!suites.includes(rel)) suites.push(rel);
        }
      }
    } catch {}
  }

  return suites;
}

function commandMatchesFullAcceptSuite(cmdStr, fullSuites) {
  if (!cmdStr || AD_HOC_LOCAL_PROBE_RE.test(cmdStr) || WEAK_NON_VERIFY_RE.test(cmdStr)) return false;
  if (FULL_ACCEPT_CMD_MARKER_RE.test(cmdStr)) return true;
  const lower = cmdStr.toLowerCase();
  for (const s of fullSuites || []) {
    const token = String(s || '').trim().toLowerCase();
    if (token && lower.includes(token)) return true;
    if (token.startsWith('npm run ')) {
      const scriptName = token.slice('npm run '.length).trim();
      if (scriptName && lower.includes(scriptName)) return true;
    }
  }
  return false;
}

function getToolName(payload) {
  return String(payload?.toolCall?.name || payload?.tool_name || payload?.toolName || '').toLowerCase();
}

function getToolArgs(payload) {
  return payload?.toolCall?.args || payload?.tool_input || payload?.toolInput || {};
}

function getCommandList(args) {
  if (!args || typeof args !== 'object') return [];
  if (Array.isArray(args.commands)) {
    return args.commands.map((c) => String(c?.command || '')).filter(Boolean);
  }
  const single = String(args.CommandLine || args.commandLine || args.command || '');
  return single ? [single] : [];
}

function extractEditedPaths(args, workspaceDir) {
  const out = [];
  for (const key of ['Path', 'path', 'TargetFile', 'file_path']) {
    if (typeof args?.[key] === 'string' && args[key].trim()) out.push(args[key].trim());
  }
  if (Array.isArray(args?.edits)) {
    for (const e of args.edits) {
      if (e && typeof e.path === 'string' && e.path.trim()) out.push(e.path.trim());
    }
  }
  return out.map((p) => {
    const abs = isAbsolute(p) ? resolve(p) : resolve(workspaceDir || process.cwd(), p);
    const rel = workspaceDir ? relative(workspaceDir, abs).replace(/\\/g, '/') : abs.replace(/\\/g, '/');
    return { raw: p, abs, rel };
  });
}

function isScratchOrAuditPath(relOrAbs) {
  const norm = String(relOrAbs || '').replace(/\\/g, '/').toLowerCase();
  if (!norm) return true;
  if (norm.startsWith('.audit/') || norm.includes('/.audit/')) return true;
  if (norm.includes('/.gemini/antigravity/brain/') || norm.includes('/scratch/')) return true;
  if (norm.startsWith('../') || norm.startsWith('..')) return true;
  return false;
}

function isSubstantiveCodePath(relPath) {
  if (isScratchOrAuditPath(relPath)) return false;
  const ext = extname(relPath).toLowerCase();
  if (NON_CODE_DOC_EXTS.has(ext)) return false;
  return CODE_EXT_RE.test(relPath) || !ext;
}

function detectPlatformFromText(text) {
  const s = String(text || '');
  const plats = new Set();
  if (/(?:android|apk|aab|adb\b|gradle|mobile|autotest|手机)/i.test(s)) plats.add('android');
  if (/(?:tauri\s+build|cargo\s+(?:build|b|rustc)|\.exe\b|ui-probe|webview2|desktop|windows|src-tauri|桌面)/i.test(s)) plats.add('desktop');
  if (/(?:\bweb\b|playwright|cypress|browser|localhost:\d+)/i.test(s)) plats.add('web');
  if (/(?:\bserver\b|backend|api-test|systemd)/i.test(s)) plats.add('server');
  return [...plats];
}

function detectPlatformFromPath(relPath) {
  const s = String(relPath || '').replace(/\\/g, '/').toLowerCase();
  const plats = new Set();
  if (/(?:android|kotlin|gradle|\.kt$)/i.test(s)) plats.add('android');
  if (/(?:src-tauri|\.rs$|electron|desktop)/i.test(s)) plats.add('desktop');
  if (/(?:^server\/|\/server\/)/i.test(s)) plats.add('server');
  return [...plats];
}

export function captureWorkspaceGitFingerprint(root) {
  if (!root || !existsSync(join(root, '.git'))) {
    return { isGit: false, head: null, digest: null, codeChangedFiles: [] };
  }
  try {
    const headRun = spawnSync('git', ['-C', root, 'rev-parse', 'HEAD'], {
      encoding: 'utf8',
      timeout: 2000,
      windowsHide: true,
    });
    const head = headRun.status === 0 ? (headRun.stdout || '').trim() : 'UNBORN';
    const stRun = spawnSync('git', ['-C', root, '-c', 'core.quotepath=false', 'status', '--porcelain=v1'], {
      encoding: 'utf8',
      timeout: 2500,
      windowsHide: true,
    });
    if (stRun.status !== 0) {
      return { isGit: true, head, digest: null, codeChangedFiles: [] };
    }
    const lines = (stRun.stdout || '').split(/\r?\n/).filter(Boolean);
    const items = [];
    const codeChangedFiles = [];
    for (const line of lines.slice(0, 400)) {
      const status = line.slice(0, 2);
      let rel = line.slice(3).trim();
      if (rel.includes(' -> ')) rel = rel.split(' -> ').pop().trim();
      rel = rel.replace(/^"|"$/g, '').replace(/\\/g, '/');
      if (!rel || !isSubstantiveCodePath(rel)) continue;
      codeChangedFiles.push(rel);
      const full = join(root, rel);
      let fileSig = 'DELETED';
      try {
        const st = statSync(full);
        if (st.isFile()) {
          if (st.size <= 131072) {
            fileSig = `${st.size}:${createHash('sha256').update(readFileSync(full)).digest('hex').slice(0, 16)}`;
          } else {
            fileSig = `${st.size}:${Math.floor(st.mtimeMs)}`;
          }
        } else if (st.isDirectory()) {
          fileSig = 'DIR';
        }
      } catch {}
      items.push(`${status}|${rel}|${fileSig}`);
    }
    items.sort();
    const digest = sha256Text(`${head}\n${items.join('\n')}`);
    return { isGit: true, head, digest, codeChangedFiles };
  } catch {
    return { isGit: true, head: null, digest: null, codeChangedFiles: [] };
  }
}

export function ensureWorkspaceBaseline(workspaceDir) {
  if (!workspaceDir || !isCodeProject(workspaceDir)) return null;
  const statePath = resolveWorkspaceStatePath(workspaceDir);
  const state = loadGateState(statePath, workspaceDir);
  const fp = captureWorkspaceGitFingerprint(workspaceDir);
  if (!state.baselineTreeDigest && fp.digest) {
    state.baselineTreeDigest = fp.digest;
    state.baselineCapturedAt = Date.now();
    saveGateState(statePath, state);
  }
  return { statePath, state, fp };
}

function findLatestTaskContract(root) {
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return null;
  let files = [];
  try {
    files = readdirSync(auditDir)
      .filter((f) => /^contract-.+\.json$/i.test(f))
      .map((f) => {
        const full = join(auditDir, f);
        return { name: f, full, mtimeMs: statSync(full).mtimeMs };
      })
      .sort((a, b) => b.mtimeMs - a.mtimeMs);
  } catch {
    return null;
  }
  for (const item of files) {
    const doc = safeJsonParse(readFileSync(item.full, 'utf8'), null);
    if (doc && typeof doc.taskId === 'string' && doc.taskId.trim()) {
      return { auditDir, contractPath: item.full, mtimeMs: item.mtimeMs, contract: doc };
    }
  }
  return null;
}

function checkRecentEvidenceFailure(root, sinceMs) {
  const evDir = join(root, '.audit', 'evidence');
  if (!existsSync(evDir)) return null;
  try {
    const entries = readdirSync(evDir)
      .filter((f) => f.endsWith('.json'))
      .map((f) => {
        const full = join(evDir, f);
        const st = statSync(full);
        return { name: f, full, mtimeMs: st.mtimeMs, size: st.size };
      })
      .filter((e) => e.mtimeMs >= sinceMs - 2000 && e.size < 512 * 1024)
      .sort((a, b) => b.mtimeMs - a.mtimeMs);
    for (const item of entries.slice(0, 8)) {
      const doc = safeJsonParse(readFileSync(item.full, 'utf8'), null);
      if (!doc || typeof doc !== 'object') continue;
      if (doc.exitCode !== undefined && Number(doc.exitCode) !== 0) {
        return `证据文件 ${item.name} 记录 exitCode=${doc.exitCode}`;
      }
      if (doc.ok === false || doc.passed === false) {
        return `证据文件 ${item.name} 记录失败状态`;
      }
      if (typeof doc.failed === 'number' && doc.failed > 0) {
        return `证据文件 ${item.name} 记录 failed=${doc.failed}`;
      }
    }
  } catch {}
  return null;
}

function inspectValidRuntimeProofOnDisk(root, platform, sinceMs, currentTreeDigest) {
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return { ok: false, reason: 'NO_AUDIT_DIR' };

  // 通道 1（最高可信度）：由 --run-verified 签发且带防伪签名的 runtime-verify-<platform>.json
  const receiptCandidates = [
    join(auditDir, `runtime-verify-${platform}.json`),
    ...(platform === 'desktop' || platform === 'runtime' ? [join(auditDir, 'runtime-verify-full-accept.json')] : []),
    ...(platform === 'runtime' ? [join(auditDir, 'runtime-verify-desktop.json'), join(auditDir, 'runtime-verify-android.json')] : []),
  ];
  for (const rp of receiptCandidates) {
    if (!existsSync(rp)) continue;
    const doc = safeJsonParse(readFileSync(rp, 'utf8'), null);
    if (!doc) continue;
    if (!verifyReceiptSignature(doc)) {
      return { ok: false, reason: `SIGNATURE_INVALID:${basename(rp)}（疑似手改伪造回执）` };
    }
    if (doc.ok !== true || Number(doc.exitCode) !== 0) {
      return { ok: false, reason: `RECEIPT_FAILED:${basename(rp)}` };
    }
    if (platform === 'full-accept' && doc.scope !== 'full-accept') {
      return { ok: false, reason: `NOT_FULL_ACCEPT_SCOPE:${basename(rp)}` };
    }
    const verifiedAt = Number(doc.verifiedAtMs || 0);
    if (sinceMs > 0 && verifiedAt < sinceMs - 1500) {
      return { ok: false, reason: `RECEIPT_STALE:${basename(rp)} 早于最新改码或构建` };
    }
    if (currentTreeDigest && doc.treeDigest && doc.treeDigest !== currentTreeDigest) {
      return { ok: false, reason: `RECEIPT_TREE_DRIFT:${basename(rp)} 源码在真机验证后又发生了改动` };
    }
    if (doc.artifactPath && doc.artifactSha256 && existsSync(doc.artifactPath)) {
      const actualSha = sha256File(doc.artifactPath);
      if (actualSha && actualSha !== doc.artifactSha256) {
        return { ok: false, reason: `ARTIFACT_SHA_DRIFT:${basename(doc.artifactPath)} 与实测产物不一致` };
      }
    }
    return { ok: true, source: 'signed_receipt', path: rp, doc };
  }

  // full-accept 严格模式：不接受临时局部脚本证据冒充，必须有防伪签发或显式全功能验收证据
  if (platform === 'full-accept') {
    return { ok: false, reason: 'NO_FRESH_FULL_ACCEPT_ROBOT_PROOF' };
  }

  // 通道 2：项目原生探针落盘在 .audit/evidence/*.json 的新鲜结构化通过证据
  const evDir = join(auditDir, 'evidence');
  if (existsSync(evDir)) {
    try {
      const files = readdirSync(evDir)
        .filter((f) => f.endsWith('.json'))
        .map((f) => {
          const full = join(evDir, f);
          const st = statSync(full);
          return { name: f, full, mtimeMs: st.mtimeMs, size: st.size };
        })
        .filter((e) => e.mtimeMs >= sinceMs - 1500 && e.size < 512 * 1024)
        .sort((a, b) => b.mtimeMs - a.mtimeMs);

      for (const item of files.slice(0, 12)) {
        const doc = safeJsonParse(readFileSync(item.full, 'utf8'), null);
        if (!doc || typeof doc !== 'object') continue;
        const explicitPass =
          doc.exitCode === 0 ||
          doc.ok === true ||
          doc.passed === true;
        const explicitFail =
          (doc.exitCode !== undefined && Number(doc.exitCode) !== 0) ||
          doc.ok === false ||
          doc.passed === false ||
          (typeof doc.failed === 'number' && doc.failed > 0);
        if (!explicitPass || explicitFail) continue;

        const blob = `${item.name} ${JSON.stringify(doc).slice(0, 2000)}`;
        const detectedPlats = detectPlatformFromText(blob);
        if (platform === 'runtime' || detectedPlats.length === 0 || detectedPlats.includes(platform)) {
          return { ok: true, source: 'evidence_json', path: item.full, doc };
        }
      }
    } catch {}
  }

  return { ok: false, reason: `NO_FRESH_RUNTIME_PROOF:${platform}` };
}

function matchesProjectVerifyCommand(cmd, profile) {
  if (WEAK_NON_VERIFY_RE.test(cmd)) return false;
  if (RUNTIME_VERIFY_CMD_RE.test(cmd)) return true;
  if (!profile) return false;
  const skillName = String(profile?.verifySkill?.name || '').trim();
  if (skillName && cmd.toLowerCase().includes(skillName.toLowerCase())) return true;
  const verifyCmds = Array.isArray(profile?.commands?.verify) ? profile.commands.verify : [];
  for (const vc of verifyCmds) {
    const s = String(vc || '').trim();
    if (!s || /\b(?:lint|typecheck|doctor)\b/i.test(s)) continue;
    if (cmd.includes(s)) return true;
  }
  return false;
}

function requiresRuntimeVerify(profile, state) {
  if ((state.deliveredToDesktopAt || 0) > 0) return true;
  if ((state.lastBuildAt || 0) > 0 && (state.builtPlatforms || []).some((p) => p === 'desktop' || p === 'android')) {
    return true;
  }
  if (profile?.verifySkill?.name) {
    const verifyCmds = Array.isArray(profile?.commands?.verify) ? profile.commands.verify : [];
    const hasUiVerify = verifyCmds.some((c) => /(?:ui|e2e|probe|real|smoke|android|desktop)/i.test(String(c)));
    const hasGuiStack =
      Array.isArray(profile?.techStack) &&
      profile.techStack.some((t) => /(?:tauri|electron|android|flutter|ios|react|vue|vite|webview)/i.test(String(t)));
    if (hasUiVerify || hasGuiStack) return true;
  }
  return false;
}

function isProtectedWritePath(absOrRelPath, workspaceDir) {
  const norm = String(absOrRelPath || '').replace(/\\/g, '/');
  if (PROTECTED_GATE_FILE_RE.test(norm)) {
    return {
      blocked: true,
      reason: `【大师工坊防篡改拦截】禁止 AI 直接编辑或伪造门禁证据/状态文件 (${basename(norm)})！必须通过正规 \`studio-engine.mjs\` 或 \`studio-delivery-gate-hook.mjs --run-verified\` 真实跑通生成。`,
    };
  }
  if (GLOBAL_HOOK_CONFIG_RE.test(norm)) {
    // 禁止任何项目会话直接篡改全局 hooks.json / 门禁工具，保护监管钩子不被 AI 自行关掉
    const isInsideWorkspace =
      workspaceDir &&
      normalizePathKey(absOrRelPath).startsWith(normalizePathKey(workspaceDir) + '/');
    if (!isInsideWorkspace) {
      return {
        blocked: true,
        reason: `【大师工坊自保护拦截】禁止直接修改全局监管钩子配置或门禁脚本 (${basename(norm)})！请使用正规安装/更新脚本维护，严禁自行关闭监管。`,
      };
    }
  }
  return { blocked: false };
}

function isDesktopDeliveryCommand(cmd) {
  if (!COPY_OR_MOVE_CMD_RE.test(cmd)) return false;
  if (!DESKTOP_COPY_TARGET_RE.test(cmd)) return false;
  // 纯文档/截图/报告类文件放桌面允许通过
  if (DOC_ONLY_COPY_RE.test(cmd) && !BINARY_ARTIFACT_RE.test(cmd) && !BUILD_DIR_HINT_RE.test(cmd)) {
    return false;
  }
  return BINARY_ARTIFACT_RE.test(cmd) || BUILD_DIR_HINT_RE.test(cmd);
}

export function evaluatePreToolGate(payload) {
  const toolName = getToolName(payload);
  const workspaceDir = resolveWorkspaceDir(payload);
  const args = getToolArgs(payload);

  // 1. 写文件类工具防篡改检查
  if (WRITE_TOOL_NAMES.has(toolName)) {
    const targets = extractEditedPaths(args, workspaceDir);
    for (const t of targets) {
      const chk = isProtectedWritePath(t.abs, workspaceDir);
      if (chk.blocked) {
        logGateEvent({ event: 'pre-tool-deny', rule: 'PROTECTED_FILE_TAMPER', toolName, target: t.rel });
        return { decision: 'deny', reason: chk.reason };
      }
      if (/(?:^|\/)\.agents\/studio-project\.json$/i.test(t.rel)) {
        const content = String(args?.Content || args?.Replacement || '');
        if (content && !content.includes('verifySkill')) {
          logGateEvent({ event: 'pre-tool-deny', rule: 'STRIP_VERIFY_SKILL', target: t.rel });
          return {
            decision: 'deny',
            reason: '【大师工坊防篡改拦截】禁止清空或移除 .agents/studio-project.json 中的 verifySkill 配置！',
          };
        }
      }
    }
    return { decision: 'allow' };
  }

  // 2. Shell / 批量检查工具命令级物理拦截（覆盖 run_command + mcp_agy-fast_fast_run_checks + Bash）
  const cmds = getCommandList(args);
  if (cmds.length === 0) return { decision: 'allow' };

  const statePath = resolveWorkspaceStatePath(workspaceDir);
  const state = loadGateState(statePath, workspaceDir);
  const fp = captureWorkspaceGitFingerprint(workspaceDir);
  if (!state.baselineTreeDigest && fp.digest) {
    state.baselineTreeDigest = fp.digest;
    state.baselineCapturedAt = Date.now();
    saveGateState(statePath, state);
  }

  const genericDangerRules = [
    {
      re: /\bgit(?:\s+(?:-[A-Za-z]\s+(?:"[^"]*"|'[^']*'|\S+)|--[A-Za-z0-9-]+(?:=\S+)?))*\s+(?:push\b[^\r\n]*--force\b|reset\s+--hard\b)/i,
      reason: '大师工坊物理护栏：禁止未经老板明确授权执行破坏性 git push --force 或 git reset --hard',
    },
    {
      re: /\brm\s+-rf\s+(?:\/(?:\s|$)|"\$[A-Za-z_]\w*"(?:\s|\/\*|$))/i,
      reason: '大师工坊物理护栏：禁止根目录或无前缀锁定的裸变量递归 rm -rf，请使用受限清理器',
    },
  ];

  for (const cmd of cmds) {
    for (const r of genericDangerRules) {
      if (r.re.test(cmd)) {
        return { decision: 'deny', reason: r.reason };
      }
    }

    // 防 Shell 篡改门禁证据文件、全局 hooks.json 或删除 .agents/studio-project.json
    const isRunningStudioEngine = /\bstudio-engine\.mjs\b/i.test(cmd);
    const isRunningGateTool = /\bstudio-delivery-gate-hook\.mjs\b/i.test(cmd);
    if (!isRunningStudioEngine && !isRunningGateTool && SHELL_MUTATE_VERBS_RE.test(cmd)) {
      if (/(?:verify-pass-|verify-latest-|delivery-qualified-|runtime-verify-|studio-gate-states)/i.test(cmd)) {
        logGateEvent({ event: 'pre-tool-deny', rule: 'SHELL_TAMPER_GATE_EVIDENCE', workspaceDir });
        return {
          decision: 'deny',
          reason: '【大师工坊防篡改拦截】禁止通过 Shell 直接写入、伪造或删除门禁验证证据文件！请正规运行 `studio-engine.mjs` 或 `studio-delivery-gate-hook.mjs --run-verified`。',
        };
      }
      if (
        /(?:\.gemini[\\/]config[\\/](?:hooks\.json|tools[\\/]studio-)|\.claude[\\/]settings\.json|\.cursor[\\/]hooks\.json)/i.test(cmd) &&
        !TRUSTED_INSTALLER_CMD_RE.test(cmd)
      ) {
        logGateEvent({ event: 'pre-tool-deny', rule: 'SHELL_TAMPER_GLOBAL_HOOKS', workspaceDir });
        return {
          decision: 'deny',
          reason: '【大师工坊自保护拦截】禁止通过 Shell 篡改或禁用全局监管钩子配置！请仅使用官方安装/升级脚本。',
        };
      }
      if (/(?:Remove-Item|\brm\b|\bdel\b)[^\r\n]*studio-project\.json/i.test(cmd)) {
        return {
          decision: 'deny',
          reason: '【大师工坊防篡改拦截】禁止删除 .agents/studio-project.json 逃避项目研发治理门禁！',
        };
      }
    }

    // 红线 1：拦截 Tauri 项目裸跑 cargo build/b/rustc --release（含 -r / --profile release）造黑屏空壳
    const isBareCargoRelease =
      /\bcargo\s+(?:build|b|rustc)\b/i.test(cmd) &&
      /(?:--release\b|-r\b|--profile(?:=|\s+)release\b)/i.test(cmd) &&
      !/\btauri\s+build\b/i.test(cmd) &&
      !/--features(?:=|\s+)["']?[^\r\n"']*custom-protocol/i.test(cmd) &&
      !/\bcargo\s+test\b/i.test(cmd);

    if (isBareCargoRelease && isTauriProject(workspaceDir)) {
      logGateEvent({ event: 'pre-tool-deny', rule: 'TAURI_BARE_CARGO_RELEASE', workspaceDir, cmd: cmd.slice(0, 180) });
      return {
        decision: 'deny',
        reason:
          '【大师工坊物理防呆拦截】检测到当前为 Tauri 桌面项目，禁止使用裸 `cargo build --release`！裸编译会漏掉 `custom-protocol` 嵌入式前端资源，编出连开发端口的黑屏空壳程序。请改用 `npx tauri build --no-bundle` 或项目正式构建脚本。',
      };
    }

    // 红线 3（第 14 道铁锁）：未通过项目全功能验收机器人 100% 全绿前，物理阻断正式发版/正式部署命令
    if (FORMAL_RELEASE_CMD_RE.test(cmd)) {
      const profile = loadStudioProjectProfile(workspaceDir);
      const fullSuites = discoverFullAcceptSuites(workspaceDir, profile);
      if (fullSuites.length > 0) {
        const latestChangeAt = Math.max(state.codeMutatedAt || 0, state.lastBuildAt || 0);
        const fullProof = inspectValidRuntimeProofOnDisk(workspaceDir, 'full-accept', latestChangeAt, fp.digest);
        if (!fullProof.ok) {
          logGateEvent({ event: 'pre-tool-deny', rule: 'FORMAL_RELEASE_BEFORE_FULL_ACCEPT_ROBOT', workspaceDir, cmd: cmd.slice(0, 140) });
          return {
            decision: 'deny',
            reason: `【大师工坊物理拦截 · 未过全功能验收机器人禁止发布正式版】全局铁律要求：任何软件在测试版产出后、发布正式版/部署上线之前，必须先由 AI 完整跑通本项目全功能验收机器人（${fullSuites.join(' / ')}）并达到 100% 全绿（当前状态: ${fullProof.reason}）！请先用 \`--run-verified --scope full-accept\` 跑通全功能验收机器人、修清全部问题后再执行正式发版。`,
          };
        }
      }
    }

    // 红线 2：拦截未通过本轮最终构建后真机实测与冻结单测就向桌面/测试目录投放程序
    if (isDesktopDeliveryCommand(cmd)) {
      const profile = loadStudioProjectProfile(workspaceDir);
      const hasGitDrift = Boolean(fp.digest && state.baselineTreeDigest && fp.digest !== state.baselineTreeDigest);
      const latestChangeAt = Math.max(state.codeMutatedAt || 0, state.lastBuildAt || 0);
      const copyPlats = detectPlatformFromText(cmd);
      const targetPlat = copyPlats.includes('android') && !copyPlats.includes('desktop') ? 'android' : 'desktop';

      if (state.lastRuntimeVerifyFailed) {
        logGateEvent({ event: 'pre-tool-deny', rule: 'DESKTOP_COPY_AFTER_VERIFY_FAIL', workspaceDir });
        return {
          decision: 'deny',
          reason: `【大师工坊物理拦截】上一次真机/运行态验证已失败（${state.lastRuntimeVerifyFailure || '命令报错'}），严禁在未修通并重跑绿灯前把可执行产物复制到桌面交付！`,
        };
      }

      if (latestChangeAt > 0 || hasGitDrift || requiresRuntimeVerify(profile, state)) {
        const diskProof = inspectValidRuntimeProofOnDisk(workspaceDir, targetPlat, latestChangeAt, fp.digest);
        if (!diskProof.ok) {
          logGateEvent({ event: 'pre-tool-deny', rule: 'DESKTOP_COPY_BEFORE_RUNTIME_VERIFY', workspaceDir, targetPlat, detail: diskProof.reason });
          return {
            decision: 'deny',
            reason: `【大师工坊物理拦截】禁止将未经本轮最终构建后真机验证的 ${targetPlat} 产物复制到桌面（原因: ${diskProof.reason}）！请先用 \`node "${join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs')}" --run-verified --platform ${targetPlat} --project "${workspaceDir}" --artifact "<最终产物路径>" -- <真机探针命令>\` 实测通过（验证非黑屏、全核心功能与零报错）后再投放桌面。`,
          };
        }
        const fullSuites = discoverFullAcceptSuites(workspaceDir, profile);
        if (fullSuites.length > 0) {
          const fullProof = inspectValidRuntimeProofOnDisk(workspaceDir, 'full-accept', latestChangeAt, fp.digest);
          if (!fullProof.ok) {
            logGateEvent({ event: 'pre-tool-deny', rule: 'DESKTOP_COPY_BEFORE_FULL_ACCEPT_ROBOT', workspaceDir, suites: fullSuites });
            return {
              decision: 'deny',
              reason: `【大师工坊物理拦截 · 严禁跳过全功能测试机器人】检测到本项目已内置全功能自动验收套件（${fullSuites.join(' / ')}），禁止只用局部小脚本敷衍就把测试版放到桌面！请先通过 \`node "${join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs')}" --run-verified --scope full-accept --project "${workspaceDir}" --artifact "<最终产物路径>" -- ${fullSuites[0]}\` 完整跑通全功能机器人且 100% 全绿后再投放桌面！`,
            };
          }
        }
      }

      if (profile && (latestChangeAt > 0 || hasGitDrift)) {
        const contractInfo = findLatestTaskContract(workspaceDir);
        const taskId = contractInfo?.contract?.taskId || state.lastTaskId;
        const passPath = taskId ? join(workspaceDir, '.audit', `verify-pass-${taskId}.json`) : null;
        const passDoc = passPath && existsSync(passPath) ? safeJsonParse(readFileSync(passPath, 'utf8'), null) : null;
        const hasFreshFreezePass =
          passPath &&
          existsSync(passPath) &&
          statSync(passPath).mtimeMs >= (state.codeMutatedAt || 0) - 1500 &&
          passDoc?.ok === true &&
          !passDoc?.invalidatedByLaterFailure;

        if (!hasFreshFreezePass) {
          logGateEvent({ event: 'pre-tool-deny', rule: 'DESKTOP_COPY_BEFORE_FREEZE_VERIFY', workspaceDir, taskId });
          return {
            decision: 'deny',
            reason: `【大师工坊物理拦截】当前项目已接入大师工坊治理体系，向桌面投放测试版前必须先对最终代码跑通 \`studio-engine.mjs freeze-and-verify\` 并生成有效通过记录（.audit/verify-pass-${taskId || '<taskId>'}.json），严禁跳过治理引擎直接交付桌面产物！`,
          };
        }
      }
    }
  }

  return { decision: 'allow' };
}

export function evaluatePostToolGate(payload) {
  const toolName = getToolName(payload);
  const workspaceDir = resolveWorkspaceDir(payload);
  const args = getToolArgs(payload);
  const hasError = Boolean(payload?.error && String(payload.error).trim());

  const isWrite = WRITE_TOOL_NAMES.has(toolName);
  const isExec = EXEC_TOOL_NAMES.has(toolName);
  if (!isWrite && !isExec) {
    return {};
  }

  const statePath = resolveWorkspaceStatePath(workspaceDir);
  const state = loadGateState(statePath, workspaceDir);
  state.workspaceDir = workspaceDir;
  const now = Date.now();
  const fp = captureWorkspaceGitFingerprint(workspaceDir);
  if (!state.baselineTreeDigest && fp.digest) {
    state.baselineTreeDigest = fp.digest;
    state.baselineCapturedAt = now;
  }

  if (isWrite && !hasError) {
    const edited = extractEditedPaths(args, workspaceDir);
    const substantive = edited.map((e) => e.rel).filter(isSubstantiveCodePath);
    if (substantive.length > 0) {
      state.codeMutatedAt = now;
      state.mutatedFiles = [...new Set([...(state.mutatedFiles || []), ...substantive])].slice(-80);
      state.freezePassedAt = 0;
      state.deliveryPassedAt = 0;
      state.anyTestPassedAt = 0;
      state.runtimeVerifyPassedAt = 0;
      state.runtimeVerifyPlatforms = {};
      state.stopBlockCount = 0;
      for (const f of substantive) {
        for (const p of detectPlatformFromPath(f)) {
          if (!state.builtPlatforms.includes(p)) state.builtPlatforms.push(p);
        }
      }
      saveGateState(statePath, state);
    }
    return {};
  }

  if (isExec) {
    const cmds = getCommandList(args);
    if (cmds.length === 0) return {};
    const cmd = cmds.join(' ; ');
    const profile = loadStudioProjectProfile(workspaceDir);
    let changed = false;

    // 检测通过 Shell 命令偷偷改动了工作区源码（如 Copy-Item / python / node 写文件）
    if (fp.digest && state.baselineTreeDigest && fp.digest !== state.baselineTreeDigest) {
      const prevDigest = state.lastObservedTreeDigest || state.baselineTreeDigest;
      if (fp.digest !== prevDigest) {
        changed = true;
        state.lastObservedTreeDigest = fp.digest;
        state.codeMutatedAt = now;
        state.freezePassedAt = 0;
        state.deliveryPassedAt = 0;
        state.runtimeVerifyPassedAt = 0;
        state.runtimeVerifyPlatforms = {};
        state.stopBlockCount = 0;
        for (const f of fp.codeChangedFiles || []) {
          for (const p of detectPlatformFromPath(f)) {
            if (!state.builtPlatforms.includes(p)) state.builtPlatforms.push(p);
          }
        }
      }
    }

    // 1. studio-engine.mjs 轨迹
    if (/studio-engine\.mjs/i.test(cmd)) {
      changed = true;
      if (/\bintake\b/i.test(cmd) && !hasError) {
        state.intakeAt = now;
        const c = findLatestTaskContract(workspaceDir);
        if (c?.contract?.taskId) state.lastTaskId = c.contract.taskId;
      }
      if (/\bfreeze-and-verify\b/i.test(cmd)) {
        if (hasError) {
          state.freezePassedAt = 0;
          state.lastTestFailed = true;
          state.lastTestFailureReason = String(payload.error).slice(0, 200);
        } else {
          state.freezePassedAt = now;
          state.anyTestPassedAt = now;
          state.lastTestFailed = false;
          state.lastTestFailureReason = null;
          state.stopBlockCount = 0;
        }
      }
      if (/\b(?:verify-delivery|auto-cycle)\b/i.test(cmd)) {
        if (hasError) {
          state.deliveryPassedAt = 0;
        } else {
          state.deliveryPassedAt = now;
          state.stopBlockCount = 0;
        }
      }
    }

    // 2. 编译构建：重编后立即废止该平台旧真机验证记录
    if (BUILD_CMD_RE.test(cmd) && !hasError) {
      changed = true;
      state.lastBuildAt = now;
      const plats = detectPlatformFromText(cmd);
      for (const p of plats) {
        if (!state.builtPlatforms.includes(p)) state.builtPlatforms.push(p);
        delete state.runtimeVerifyPlatforms[p];
      }
      if (plats.length === 0) {
        state.runtimeVerifyPassedAt = 0;
        state.runtimeVerifyPlatforms = {};
      }
      state.stopBlockCount = 0;
    }

    // 3. 向桌面投放测试版产物
    if (isDesktopDeliveryCommand(cmd) && !hasError) {
      changed = true;
      state.deliveredToDesktopAt = now;
      state.deliveredTargets = [...new Set([...(state.deliveredTargets || []), cmd.slice(0, 140)])].slice(-10);
    }

    // 4. 检测真机探针命令：严防后台任务假绿！仅记录失败或由真实磁盘回执/证据确认通过
    if (matchesProjectVerifyCommand(cmd, profile)) {
      changed = true;
      const evidenceFail = checkRecentEvidenceFailure(workspaceDir, now - 60000);
      if (hasError || evidenceFail) {
        state.lastRuntimeVerifyFailed = true;
        state.lastRuntimeVerifyFailure = evidenceFail || String(payload.error || 'EXIT_NON_ZERO').slice(0, 200);
        state.runtimeVerifyPassedAt = 0;
        const failPlats = detectPlatformFromText(cmd);
        for (const p of failPlats) delete state.runtimeVerifyPlatforms[p];
      } else {
        // 不凭“命令没立刻报错”就信以为真（因为长耗时任务会转后台立即返回无错），只认磁盘上已落盘的真实通过回执/证据！
        const targetPlats = detectPlatformFromText(cmd);
        const checkPlats = targetPlats.length > 0 ? targetPlats : ['runtime'];
        for (const plat of checkPlats) {
          const proof = inspectValidRuntimeProofOnDisk(workspaceDir, plat, Math.max(state.codeMutatedAt || 0, state.lastBuildAt || 0), fp.digest);
          if (proof.ok) {
            state.lastRuntimeVerifyFailed = false;
            state.lastRuntimeVerifyFailure = null;
            state.runtimeVerifyPassedAt = now;
            state.anyTestPassedAt = now;
            state.lastTestFailed = false;
            state.runtimeVerifyPlatforms[plat] = { at: now, source: proof.source, path: proof.path };
            state.stopBlockCount = 0;
          }
        }
      }
    } else if (GENERIC_TEST_CMD_RE.test(cmd) && !WEAK_NON_VERIFY_RE.test(cmd)) {
      changed = true;
      if (hasError) {
        state.lastTestFailed = true;
        state.lastTestFailureReason = String(payload.error || 'TEST_FAILED').slice(0, 200);
      } else {
        state.anyTestPassedAt = now;
        state.lastTestFailed = false;
        state.lastTestFailureReason = null;
      }
    }

    if (changed) saveGateState(statePath, state);
  }

  return {};
}

export function evaluateStopGate(payload) {
  const terminationReason = String(payload?.terminationReason || 'NO_TOOL_CALL');
  if (terminationReason && terminationReason !== 'NO_TOOL_CALL') {
    return {};
  }

  const lastInput = String(payload?.lastUserInput || '').trim();
  if (/^\/(?:compact|clear|help|status|model|theme|plugin)\b/i.test(lastInput)) {
    return {};
  }

  const workspaceDir = resolveWorkspaceDir(payload);
  if (!isCodeProject(workspaceDir)) {
    return {};
  }

  const statePath = resolveWorkspaceStatePath(workspaceDir);
  const state = loadGateState(statePath, workspaceDir);
  const fp = captureWorkspaceGitFingerprint(workspaceDir);
  const hasGitCodeDrift = Boolean(
    fp.digest &&
    state.baselineTreeDigest &&
    fp.digest !== state.baselineTreeDigest &&
    (fp.codeChangedFiles || []).length > 0,
  );

  const hasWorkToVerify =
    (state.codeMutatedAt || 0) > 0 ||
    (state.lastBuildAt || 0) > 0 ||
    (state.deliveredToDesktopAt || 0) > 0 ||
    hasGitCodeDrift;

  if (!hasWorkToVerify) {
    return {};
  }

  // 若仍有后台任务未结束，绝不允许提前交货
  if (payload?.fullyIdle === false) {
    return {
      decision: 'continue',
      reason: '【大师工坊物理停机拦截】检测到仍有后台任务正在运行（fullyIdle=false），严禁在后台编译/真机探针尚未结束拿到真实结果前提前停下交货！请等待后台任务完成并核实真实退出码与证据。',
    };
  }

  const profile = loadStudioProjectProfile(workspaceDir);
  const latestCodeChangeAt = state.codeMutatedAt || 0;
  const latestChangeOrBuildAt = Math.max(latestCodeChangeAt, state.lastBuildAt || 0);
  const blockers = [];

  if (profile) {
    // 门禁 1：建单锁
    const contractInfo = findLatestTaskContract(workspaceDir);
    if (!contractInfo) {
      blockers.push('【缺门禁 1 · 建单锁】项目已接入大师工坊，但未调用 `studio-engine.mjs intake` 建立本轮任务合同（.audit/contract-*.json）。');
    } else {
      const { auditDir, contract } = contractInfo;
      const taskId = contract.taskId;
      const passPath = join(auditDir, `verify-pass-${taskId}.json`);
      const latestPath = join(auditDir, `verify-latest-${taskId}.json`);
      const deliveryPath = join(auditDir, `delivery-qualified-${taskId}.json`);

      // 门禁 2：冻结单测锁
      let passDoc = null;
      if (!existsSync(passPath)) {
        blockers.push(`【缺门禁 2 · 冻结验证锁】尚未运行 \`studio-engine.mjs freeze-and-verify\` 生成通过凭证（缺少 .audit/verify-pass-${taskId}.json）。`);
      } else {
        passDoc = safeJsonParse(readFileSync(passPath, 'utf8'), null);
        const passMtime = statSync(passPath).mtimeMs;
        const latestDoc = existsSync(latestPath) ? safeJsonParse(readFileSync(latestPath, 'utf8'), null) : null;
        if (!passDoc || passDoc.ok !== true || passDoc.invalidatedByLaterFailure) {
          blockers.push(`【缺门禁 2 · 冻结验证已失效】.audit/verify-pass-${taskId}.json 状态未通过或已被后续失败废止，必须重跑 \`freeze-and-verify\`。`);
        } else if (latestDoc && latestDoc.ok !== true) {
          blockers.push(`【缺门禁 2 · 最新验证为红灯】.audit/verify-latest-${taskId}.json 记录最新一次验证失败（${latestDoc.code || 'FAILED'}），禁止交付。`);
        } else if (latestCodeChangeAt > 0 && passMtime < latestCodeChangeAt - 1500) {
          blockers.push('【缺门禁 2 · 验后偷改代码】检测到在 `verify-pass` 生成之后又修改了业务源码，旧验证已过期，必须重新运行 `freeze-and-verify`。');
        }
      }

      // 门禁 3：整单终审锁
      if (!existsSync(deliveryPath)) {
        blockers.push(`【缺门禁 3 · 整单终审锁】尚未运行 \`studio-engine.mjs verify-delivery\` 签发整单合格单（缺少 .audit/delivery-qualified-${taskId}.json），严禁跳过治理引擎直接向老板交货！`);
      } else {
        const delivDoc = safeJsonParse(readFileSync(deliveryPath, 'utf8'), null);
        const delivMtime = statSync(deliveryPath).mtimeMs;
        if (!delivDoc || delivDoc.ok !== true) {
          blockers.push(`【缺门禁 3 · 整单终审未通过】.audit/delivery-qualified-${taskId}.json 无效，请重新运行 \`verify-delivery\`。`);
        } else if (Number(delivDoc.contractRevision || 1) !== Number(contract.revision || 1)) {
          blockers.push(`【缺门禁 3 · 修订号滞后】合同已升级至 rev${contract.revision}，但终审单仍停留在 rev${delivDoc.contractRevision || 1}，必须重新运行 \`verify-delivery\`。`);
        } else if (passDoc && delivDoc.manifestSha256 && passDoc.manifestSha256 && delivDoc.manifestSha256 !== passDoc.manifestSha256) {
          blockers.push('【缺门禁 3 · 指纹不匹配】终审单源码指纹与最新冻结验证不一致，必须重新运行 `verify-delivery`。');
        } else if (latestCodeChangeAt > 0 && delivMtime < latestCodeChangeAt - 1500) {
          blockers.push('【缺门禁 3 · 终审后又改了代码】检测到终审签发后又修改了业务源码，必须重跑 `freeze-and-verify` 与 `verify-delivery`。');
        }
      }
    }
  } else {
    // 未接入项目的保底门禁
    if (state.lastTestFailed) {
      blockers.push(`【保底门禁 · 最新测试失败】最近一次测试/校验失败（${state.lastTestFailureReason || 'EXIT_NON_ZERO'}），严禁带红灯交货。`);
    } else if ((latestCodeChangeAt > 0 || hasGitCodeDrift) && (state.anyTestPassedAt || 0) < latestCodeChangeAt) {
      blockers.push('【保底门禁 · 改后未测】本轮修改了业务源码，但修改后尚未执行并通过任何自动化测试或校验命令。');
    }
  }

  // 门禁 4 & 5：磁盘级真机/运行态全端实测锁（彻底免疫后台假绿与伪探针）
  if (requiresRuntimeVerify(profile, state)) {
    const recentEvFail = checkRecentEvidenceFailure(workspaceDir, Math.max(0, latestChangeOrBuildAt - 5000));
    if (state.lastRuntimeVerifyFailed || recentEvFail) {
      blockers.push(
        `【缺门禁 4 · 真机探针失败未修复】检测到本轮真机/运行态验证失败（${recentEvFail || state.lastRuntimeVerifyFailure || 'EXIT_NON_ZERO'}），严禁装作没看见直接交货！`,
      );
    }

    const requiredPlats = [...new Set((state.builtPlatforms || []).filter((p) => p === 'desktop' || p === 'android'))];
    if ((state.deliveredToDesktopAt || 0) > 0 && !requiredPlats.includes('desktop')) {
      requiredPlats.push('desktop');
    }
    const checkPlats = requiredPlats.length > 0 ? requiredPlats : ['runtime'];
    for (const plat of checkPlats) {
      const diskProof = inspectValidRuntimeProofOnDisk(workspaceDir, plat, latestChangeOrBuildAt, fp.digest);
      if (!diskProof.ok) {
        blockers.push(
          `【缺门禁 4/5 · 缺受影响端 (${plat}) 真实可信真机回执】本轮最终改码/构建后尚未拿到 ${plat} 端有效真机通过凭证（原因: ${diskProof.reason}）。请使用 \`node "${join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs')}" --run-verified --platform ${plat} --project "${workspaceDir}" [--artifact "<最终产物路径>"] -- <真实探针命令>\` 跑通全集真机实测并自动签发防伪回执！`,
        );
      }
    }
  }

  // 门禁 6（第 13 道红队铁锁）：项目现成全功能测试机器人强制锁（严禁拿局部小脚本糊弄替代全量验收机器人！）
  const fullSuites = discoverFullAcceptSuites(workspaceDir, profile);
  if (fullSuites.length > 0) {
    const fullProof = inspectValidRuntimeProofOnDisk(workspaceDir, 'full-accept', latestChangeOrBuildAt, fp.digest);
    if (!fullProof.ok) {
      blockers.push(
        `【缺门禁 6 · 跳过项目全功能测试机器人】本项目已配置官方全功能自动验收套件（${fullSuites.join(' / ')}），严禁只针对用户刚反馈的单个局部问题写临时小探针敷衍了事！必须使用 \`node "${join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs')}" --run-verified --scope full-accept --project "${workspaceDir}" -- ${fullSuites[0]}\` 完整跑通全功能机器人、自动修清其查出的全部问题并重跑至 100% 全绿后再交付（原因: ${fullProof.reason}）！`,
      );
    }
  }

  if (blockers.length === 0) {
    state.stopBlockCount = 0;
    state.lastStopBlockFingerprint = null;
    // 同步刷新基准，避免下一轮纯问答被已验收的改动误报
    if (fp.digest) state.baselineTreeDigest = fp.digest;
    state.codeMutatedAt = 0;
    state.lastBuildAt = 0;
    state.deliveredToDesktopAt = 0;
    state.builtPlatforms = [];
    saveGateState(statePath, state);
    return {};
  }

  // 严苛合法暂停口：取消脆弱的关键词豁免！仅当未投放桌面、无探针失败、且 .audit/checkpoints/latest.json 显式登记 blockedByHuman: true 时才允许暂停请示老板
  const latestCpPath = join(workspaceDir, '.audit', 'checkpoints', 'latest.json');
  if (
    existsSync(latestCpPath) &&
    (state.deliveredToDesktopAt || 0) === 0 &&
    !state.lastRuntimeVerifyFailed
  ) {
    const cp = safeJsonParse(readFileSync(latestCpPath, 'utf8'), null);
    if (cp && cp.blockedByHuman === true && statSync(latestCpPath).mtimeMs >= latestChangeOrBuildAt - 1500) {
      logGateEvent({ event: 'stop-allow-checkpoint-human-block', workspaceDir, blockersCount: blockers.length });
      return {};
    }
  }

  // 防死循环熔断保护
  const fpKey = blockers.join('|');
  if (state.lastStopBlockFingerprint === fpKey) {
    state.stopBlockCount = (state.stopBlockCount || 0) + 1;
  } else {
    state.lastStopBlockFingerprint = fpKey;
    state.stopBlockCount = 1;
  }
  saveGateState(statePath, state);

  if (state.stopBlockCount > MAX_CONSECUTIVE_STOP_BLOCKS) {
    logGateEvent({ event: 'stop-circuit-breaker-allow', workspaceDir, blockCount: state.stopBlockCount });
    return {};
  }

  const reasonLines = [
    `【大师工坊物理停机拦截（第 ${state.stopBlockCount}/${MAX_CONSECUTIVE_STOP_BLOCKS} 次）· 严禁绕过插件交付未验半成品】`,
    '检测到本轮修改了源码或产出了构建/桌面测试版，但以下物理硬门禁未过关：',
    ...blockers.map((b, i) => `${i + 1}. ${b}`),
    '',
    '你已被系统物理打回执行循环，禁止现在向老板报 OK 或交付测试版！请立即逐项补齐：',
    '- 严禁「挑软柿子测」（如只点几个热缓存项），必须覆盖冷态全集、异常边界、非黑屏渲染与零报错；',
    '- 真机探针严禁后台启动就当通过，必须经 `--run-verified` 同步跑完零错误并落盘带防伪签名的回执；',
    '- 全绿后再跑通 `studio-engine.mjs freeze-and-verify` 与 `studio-engine.mjs verify-delivery` 拿到正式合格单方可结束；',
    '- 若确实遇到外部硬件缺失/权限红线必须请示老板，请先用 `studio-engine.mjs checkpoint` 落盘 `blockedByHuman: true`（且不得投放未验桌面包）。',
  ];

  logGateEvent({
    event: 'stop-block',
    workspaceDir,
    blockCount: state.stopBlockCount,
    blockersCount: blockers.length,
  });

  return {
    decision: 'continue',
    reason: reasonLines.join('\n'),
  };
}

export function runVerifiedRuntimeCommand({
  projectDir,
  platform = 'desktop',
  scope = 'platform',
  artifactPath = '',
  scenarios = '',
  commandArgs = [],
}) {
  if (!projectDir || !commandArgs || commandArgs.length === 0) {
    return { ok: false, error: 'RUN_VERIFIED_MISSING_ARGS' };
  }
  const root = resolve(projectDir);
  const normScope = String(scope || 'platform').toLowerCase();
  const plat = normScope === 'full-accept' ? 'full-accept' : String(platform || 'desktop').toLowerCase();
  const cmdStr = commandArgs.join(' ');

  if (WEAK_NON_VERIFY_RE.test(cmdStr)) {
    return {
      ok: false,
      error: 'WEAK_COMMAND_REJECTED',
      reason: '禁止用 doctor / --help / echo / adb devices 等弱命令冒充真机运行验收！',
    };
  }

  const profile = loadStudioProjectProfile(root);
  const fullSuites = discoverFullAcceptSuites(root, profile);
  if (normScope === 'full-accept') {
    if (AD_HOC_LOCAL_PROBE_RE.test(cmdStr)) {
      return {
        ok: false,
        error: 'LOCAL_PROBE_CANNOT_REPLACE_FULL_ROBOT',
        reason: `严禁用临时局部探针 (${cmdStr}) 顶替项目官方全功能验收机器人 (${fullSuites.join(' / ') || 'verify:accept / e2e-robot'})！`,
      };
    }
    if (fullSuites.length > 0 && !commandMatchesFullAcceptSuite(cmdStr, fullSuites)) {
      return {
        ok: false,
        error: 'COMMAND_NOT_OFFICIAL_FULL_ACCEPT_SUITE',
        expectedSuites: fullSuites,
        reason: `命令 (${cmdStr}) 不匹配本项目官方全功能验收套件（${fullSuites.join(' / ')}），拒签 full-accept 通关回执！`,
      };
    }
  }

  const startedAt = Date.now();
  let execBin = commandArgs[0];
  let execArgs = commandArgs.slice(1);
  let useShell = false;
  if (process.platform === 'win32') {
    if (commandArgs.length === 1) {
      useShell = true;
    } else if (/^(?:npm|npx|pnpm|yarn)$/i.test(execBin)) {
      execBin = `${execBin}.cmd`;
    }
  }
  const run = spawnSync(execBin, execArgs, {
    cwd: root,
    encoding: 'utf8',
    shell: useShell,
    timeout: 900000,
  });
  const finishedAt = Date.now();
  const exitCode = typeof run.status === 'number' ? run.status : 1;
  const combinedOut = `${run.stdout || ''}\n${run.stderr || ''}`;
  const fatalOutputHit = exitCode === 0 && RUNTIME_OUTPUT_FATAL_RE.test(combinedOut);
  const evFail = checkRecentEvidenceFailure(root, startedAt);
  const passed = exitCode === 0 && !fatalOutputHit && !evFail;

  const fp = captureWorkspaceGitFingerprint(root);
  const absArtifact = artifactPath ? (isAbsolute(artifactPath) ? resolve(artifactPath) : resolve(root, artifactPath)) : null;
  const artifactSha = absArtifact && existsSync(absArtifact) ? sha256File(absArtifact) : null;

  const auditDir = join(root, '.audit');
  mkdirSync(auditDir, { recursive: true });
  const receiptPath = join(auditDir, `runtime-verify-${plat}.json`);

  const receipt = {
    schema: 2,
    ok: passed,
    scope: normScope,
    platform: plat,
    projectDir: root,
    command: cmdStr.slice(0, 400),
    scenarios: String(scenarios || '').slice(0, 400),
    exitCode,
    fatalOutputHit,
    evidenceFailure: evFail || null,
    durationMs: finishedAt - startedAt,
    verifiedAtMs: finishedAt,
    verifiedAt: new Date(finishedAt).toISOString(),
    treeDigest: fp.digest || null,
    artifactPath: absArtifact,
    artifactSha256: artifactSha,
    stdoutTail: (run.stdout || '').slice(-1000),
    stderrTail: (run.stderr || '').slice(-600),
  };
  receipt.integritySig = signReceiptPayload(receipt);
  writeFileSync(receiptPath, JSON.stringify(receipt, null, 2) + '\n', 'utf8');

  const statePath = resolveWorkspaceStatePath(root);
  const state = loadGateState(statePath, root);
  if (passed) {
    state.lastRuntimeVerifyFailed = false;
    state.lastRuntimeVerifyFailure = null;
    state.runtimeVerifyPassedAt = finishedAt;
    state.anyTestPassedAt = finishedAt;
    state.lastTestFailed = false;
    state.runtimeVerifyPlatforms[plat] = { at: finishedAt, source: 'signed_receipt', path: receiptPath };
    if (normScope === 'full-accept') {
      state.runtimeVerifyPlatforms.desktop = { at: finishedAt, source: 'signed_receipt', path: receiptPath };
    }
    state.stopBlockCount = 0;
  } else {
    state.lastRuntimeVerifyFailed = true;
    state.lastRuntimeVerifyFailure = evFail || (fatalOutputHit ? 'FATAL_ERROR_IN_OUTPUT' : `EXIT_${exitCode}`);
    delete state.runtimeVerifyPlatforms[plat];
  }
  saveGateState(statePath, state);

  return { ok: passed, receiptPath, receipt };
}

export function formatHostOutput(event, result, host = 'antigravity') {
  const h = String(host || 'antigravity').toLowerCase();
  if (h === 'claude') {
    if (event === 'pre-tool') {
      if (result.decision === 'deny') {
        return {
          hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            permissionDecision: 'deny',
            permissionDecisionReason: result.reason,
          },
        };
      }
      return {};
    }
    if (event === 'stop') {
      if (result.decision === 'continue') {
        return { decision: 'block', reason: result.reason };
      }
      return {};
    }
    return {};
  }
  if (h === 'cursor') {
    if (event === 'pre-tool') {
      if (result.decision === 'deny') {
        return { permission: 'deny', userMessage: result.reason, agentMessage: result.reason };
      }
      return { permission: 'allow' };
    }
    return {};
  }
  if (event === 'pre-tool') {
    if (result.decision === 'deny') {
      return { decision: 'deny', reason: result.reason };
    }
    return { decision: 'allow' };
  }
  if (event === 'stop') {
    if (result.decision === 'continue') {
      return { decision: 'continue', reason: result.reason };
    }
    return {};
  }
  return {};
}

function parseArgs(argv) {
  const out = {
    event: 'stop',
    host: 'antigravity',
    runVerified: false,
    platform: 'desktop',
    scope: 'platform',
    project: '',
    artifact: '',
    scenarios: '',
    commandArgs: [],
  };
  const sepIdx = argv.indexOf('--');
  const ownArgs = sepIdx === -1 ? argv : argv.slice(0, sepIdx);
  if (sepIdx !== -1) out.commandArgs = argv.slice(sepIdx + 1);

  for (let i = 0; i < ownArgs.length; i++) {
    const a = ownArgs[i];
    if (a === '--run-verified') out.runVerified = true;
    else if (a === '--event' && ownArgs[i + 1]) out.event = ownArgs[++i];
    else if (a.startsWith('--event=')) out.event = a.slice('--event='.length);
    else if (a === '--host' && ownArgs[i + 1]) out.host = ownArgs[++i];
    else if (a.startsWith('--host=')) out.host = a.slice('--host='.length);
    else if (a === '--platform' && ownArgs[i + 1]) out.platform = ownArgs[++i];
    else if (a.startsWith('--platform=')) out.platform = a.slice('--platform='.length);
    else if (a === '--scope' && ownArgs[i + 1]) out.scope = ownArgs[++i];
    else if (a.startsWith('--scope=')) out.scope = a.slice('--scope='.length);
    else if (a === '--project' && ownArgs[i + 1]) out.project = ownArgs[++i];
    else if (a.startsWith('--project=')) out.project = a.slice('--project='.length);
    else if (a === '--artifact' && ownArgs[i + 1]) out.artifact = ownArgs[++i];
    else if (a.startsWith('--artifact=')) out.artifact = a.slice('--artifact='.length);
    else if (a === '--scenarios' && ownArgs[i + 1]) out.scenarios = ownArgs[++i];
    else if (a.startsWith('--scenarios=')) out.scenarios = a.slice('--scenarios='.length);
  }
  return out;
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  if (process.env.STUDIO_HOOK_SIMULATE_FAILURE === '1') {
    process.exit(2);
  }
  const opts = parseArgs(process.argv.slice(2));
  if (opts.runVerified) {
    const res = runVerifiedRuntimeCommand({
      projectDir: opts.project || process.cwd(),
      platform: opts.platform,
      scope: opts.scope,
      artifactPath: opts.artifact,
      scenarios: opts.scenarios,
      commandArgs: opts.commandArgs,
    });
    process.stdout.write(JSON.stringify(res, null, 2) + '\n');
    process.exit(res.ok ? 0 : 1);
  }

  let raw = '';
  try {
    raw = readFileSync(0, 'utf8');
  } catch {}
  const payload = safeJsonParse(raw, {}) || {};

  let result = {};
  try {
    if (opts.event === 'pre-tool') {
      result = evaluatePreToolGate(payload);
    } else if (opts.event === 'post-tool') {
      result = evaluatePostToolGate(payload);
    } else if (opts.event === 'stop') {
      result = evaluateStopGate(payload);
    }
  } catch (err) {
    logGateEvent({ event: `${opts.event}-exception`, error: err instanceof Error ? err.message : String(err) });
    result = opts.event === 'pre-tool' ? { decision: 'allow' } : {};
  }

  const formatted = formatHostOutput(opts.event, result, opts.host);
  process.stdout.write(JSON.stringify(formatted) + '\n');
  process.exit(0);
}
