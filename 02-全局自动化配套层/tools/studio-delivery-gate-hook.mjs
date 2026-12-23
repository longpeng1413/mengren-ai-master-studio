import { createHash, createHmac } from 'node:crypto';
import {
  appendFileSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { homedir, hostname, tmpdir, userInfo } from 'node:os';
import { basename, dirname, extname, isAbsolute, join, relative, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const NORMALIZED_THIS_DIR = THIS_DIR.replace(/\\/g, '/').toLowerCase();
const IS_GEMINI_TOOLS_DIR = NORMALIZED_THIS_DIR.endsWith('/.gemini/config/tools');
const GEMINI_DIR = IS_GEMINI_TOOLS_DIR ? resolve(THIS_DIR, '..', '..') : join(homedir(), '.gemini');
const GEMINI_CONFIG_DIR = IS_GEMINI_TOOLS_DIR ? resolve(THIS_DIR, '..') : join(GEMINI_DIR, 'config');
const STATE_FALLBACK_DIR = join(GEMINI_DIR, 'antigravity', 'scratch', 'studio-gate-states');
const DIAG_LOG = join(GEMINI_DIR, 'antigravity', 'scratch', 'studio-delivery-gate.log');

const MAX_CONSECUTIVE_STOP_BLOCKS = 3;
const MAX_BG_SUSPEND_COUNT = 3;
const MAX_BG_SUSPEND_IDLE_MS = 15 * 60 * 1000;
const PENDING_SUBAGENT_TTL_MS = 30 * 60 * 1000;
const TRANSCRIPT_SNIFF_BYTES = 65536;
const TRANSCRIPT_SNIFF_LINES = 16;

export const SUBAGENT_CAPABLE_HOSTS = new Set(['antigravity', 'claude']);

const CANONICAL_SUBAGENT_ROLES = new Set([
  'pstack-architect',
  'pstack-builder',
  'pstack-comment-sicko',
  'pstack-qa-monkey',
]);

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

const SUBAGENT_TOOL_NAMES = new Set(['invoke_subagent', 'agent', 'task']);
const MANAGE_TASK_TOOL_NAMES = new Set(['manage_task']);

const NON_CODE_DOC_EXTS = new Set(['.md', '.txt', '.rst', '.adoc', '.log']);

const CODE_EXT_RE = /\.(?:[cm]?[jt]sx?|rs|py|go|java|kt|kts|dart|swift|c|cc|cpp|h|hpp|cs|vue|svelte|html?|css|scss|less|sql|sh|ps1|bat|cmd|toml|yaml|yml|json|gradle|xml)$/i;

const CORE_GOVERNANCE_PATH_RE = /(?:studio-engine\.mjs|studio-delivery-gate-hook\.mjs|studio-session-start-hook\.mjs|studio-pre-tool-guard\.mjs|studio-universal-guard\.mjs|hooks\.fragment\.json|hooks\.json|(?:^|[\\/])schema[./_-])/i;

const SHARED_FRONTEND_PATH_RE = /^(?:app\/src|src|frontend|client|ui|components|pages|views|web\/src)\//i;

const HARD_FORMAL_RELEASE_RE = /\b(?:release\.sh|deploy(?:-[a-z0-9_-]+)?\.sh|publish-release|npm\s+publish|gh\s+release\s+create|build-release(?:[-_.a-z0-9]*)?|(?:npm|pnpm|yarn)\s+(?:run\s+)?build:release|tauri\s+build(?![^\r\n]*(?:--no-bundle|--debug))\b|gradle(?:w)?\b[^\r\n]*\b(?:assembleRelease|bundleRelease)\b|flutter\s+build\s+(?:apk|appbundle|windows|macos|linux)\b[^\r\n]*--release\b)/i;

const GRAY_BUILD_SCRIPT_RE = /\b(?:android-build\.sh|build\.sh)\b/i;
const CANDIDATE_FLAG_RE = /(?:--test\b|--debug\b|--candidate\b|--no-release\b|--no-bundle\b|\bSTUDIO_TEST_BUILD=1\b)/i;
const RELEASE_FLAG_RE = /(?:--release\b|--prod\b|--publish\b)/i;

const CANDIDATE_BUILD_RE = /\b(?:tauri\s+build\b[^\r\n]*(?:--no-bundle|--debug)|cargo\s+(?:build|b|rustc)\b|(?:npm|pnpm|yarn)\s+(?:run\s+)?build(?::(?!release\b)\S+)?\b|vite\s+build|tsc\b|gradle(?:w)?\b[^\r\n]*(?:assembleDebug|assemble|bundle|build)\b|flutter\s+build\b|go\s+build\b|pyinstaller\b|electron-builder\b)/i;

const NON_BUILD_FIRST_WORDS = new Set([
  'echo',
  'printf',
  'write-output',
  'rg',
  'grep',
  'select-string',
  'cat',
  'get-content',
  'head',
  'tail',
  'ls',
  'dir',
  'pwd',
]);

const NON_BUILD_GIT_SUBCMDS = new Set([
  'commit',
  'tag',
  'log',
  'status',
  'diff',
  'show',
  'add',
  'branch',
  'notes',
  'grep',
  'rev-parse',
  'ls-files',
]);

const DESKTOP_COPY_TARGET_RE = /(?:Desktop|桌面|USERPROFILE[\\/]+Desktop|release-out|dist-release)/i;
const BINARY_ARTIFACT_RE = /\.(?:exe|apk|aab|msi|dmg|pkg|appimage|deb|rpm)\b/i;
const DOC_ONLY_COPY_RE = /\.(?:md|html?|pdf|png|jpe?g|webp|svg|txt|csv|tsv|json|log)\b/i;
const BUILD_DIR_HINT_RE = /(?:^|[\s"'\\/])(?:target[\\/]release|src-tauri|dist(?:-web|-obf)?|out|bundle|release-out)[\\/]/i;
const SHELL_COPY_FIRST_WORDS = new Set([
  'copy-item',
  'move-item',
  'cp',
  'mv',
  'robocopy',
  'xcopy',
  'expand-archive',
  'copy',
  'move',
]);
const SUBSHELL_COPY_VERB_RE = /(?:^|[\s;|&(])(?:Copy-Item|Move-Item|robocopy|xcopy|Expand-Archive|cp|mv)\s+/i;
const SCRIPT_COPY_CALL_RE = /\b(?:copyFileSync|cpSync|renameSync|shutil\.copy(?:2|file|tree)?|shutil\.move)\b/i;

const GENERIC_TEST_CMD_RE = /\b(?:npm\s+(?:run\s+)?test(?::\S+)?|node\s+[^\r\n]*--test\b|cargo\s+test|pytest\b|python(?:3)?\s+-m\s+unittest|go\s+test|flutter\s+test|vitest\b|jest\b|playwright\b|cypress\b|verify(?::|[-_])\S+|ui-probe\b|e2e\b)\b/i;

const RUNTIME_VERIFY_CMD_RE = /\b(?:verify-[a-z0-9_-]+\.(?:mjs|js|ts|sh|ps1|py)|robot-[a-z0-9_-]+\.(?:ps1|py|sh|mjs|js|ts)|full-accept(?:-[a-z0-9_-]+)?\.(?:ps1|py|sh|mjs|js|ts)|ui-probe|e2e(?:-robot)?(?:-[a-z0-9_-]+)?\.(?:mjs|js|ts|py|sh|ps1)|playwright\s+test|cypress\s+run|npm\s+run\s+(?:verify:(?:ui|e2e|android|desktop|smoke|real|accept|full|all)(?::\S+)?|robot:\S+)|adb\s+shell\s+(?:am\s+instrument|monkey|dumpsys\s+gfxinfo)|pytest\b[^\r\n]*(?:e2e|robot|accept|real)|cargo\s+test\b[^\r\n]*(?:--workspace\b|e2e|accept|real|robot)|go\s+test\b[^\r\n]*(?:e2e|accept|robot))\b/i;
const FULL_ACCEPT_SCRIPT_NAME_RE = /^(?:verify:(?:accept|full|all|e2e|robot)(?::(?:desktop|android|mobile|web|server))?|robot:(?:desktop|android|mobile|web|server|all|full)|test:(?:e2e|accept|full|all)(?::(?:desktop|android|mobile|web|server))?|accept(?::(?:desktop|android|mobile|web|server))?|e2e(?::full|:all|:robot|:desktop|:android|:web|:server)?)$/i;
const FULL_ACCEPT_CMD_MARKER_RE = /\b(?:verify:(?:accept|full|all|e2e|robot)(?::\S+)?|robot:(?:desktop|android|mobile|web|server|all|full)|test:(?:e2e|accept|full|all)(?::\S+)?|e2e-robot(?:-[a-z0-9_-]+)?(?:\.[a-z0-9]+)?|full-e2e(?:-[a-z0-9_-]+)?(?:\.[a-z0-9]+)?|accept-robot(?:-[a-z0-9_-]+)?(?:\.[a-z0-9]+)?|robot-[a-z0-9_-]+(?:\.(?:ps1|py|sh|mjs|js|ts))?|full-accept(?:-[a-z0-9_-]+)?(?:\.(?:ps1|py|sh|mjs|js|ts))?|verify-(?:accept|full|all|robot|desktop|android|windows|server)[a-z0-9_-]*\.(?:ps1|py|sh|mjs|js|ts)|verify-[a-z0-9_-]+\.(?:mjs|js|ts|sh|ps1|py)\s+(?:accept|full|all|robot))\b/i;
const SCRIPTS_ROBOT_FILE_RE = /^(?:(?:e2e-robot|full-e2e|accept-robot)(?:-(?:desktop|android|mobile|web|server|windows))?|verify-(?:accept|full|all|robot|desktop|android|windows|server)[a-z0-9_-]*|robot-[a-z0-9_-]+)\.(?:mjs|js|ts|py|sh|ps1)$/i;
const EXPLICIT_OUT_FLAG_RE = /^(?:--out|--report|--output|--json-out|-o)$/;
const EXPLICIT_OUT_EQ_RE = /^(?:--out|--report|--output|--json-out|-o)=(.+)$/;
const AD_HOC_LOCAL_PROBE_RE = /(?:^|[\\/\s"'])(?:\.audit[\\/])?probe-[a-z0-9_-]+(?:\.(?:mjs|js|ts|py|ps1|json))?\b/i;
const WEAK_NON_VERIFY_RE = /\b(?:doctor|--help|-h|--version|-v|adb\s+devices|adb\s+forward\s+--list|echo\b|Write-Output\b|Select-String\b|Get-Content\b|cat\b|rg\b|grep\b)\b/i;

const PROTECTED_GATE_FILE_RE = /(?:^|[\\/])(?:\.audit[\\/](?:verify-pass-|verify-latest-|delivery-qualified-|runtime-verify-)[^\\/]+\.json|\.audit[\\/]gate-circuit-breaker\.json|studio-gate-states[\\/][^\\/]+\.json|studio-gate-state-[^\\/]+\.json)$/i;
const GLOBAL_HOOK_CONFIG_RE = /(?:^|[\\/])(?:\.gemini[\\/]config[\\/](?:hooks\.json|tools[\\/]studio-[^\\/]+\.mjs)|\.claude[\\/](?:settings\.json|tools[\\/]studio-[^\\/]+\.mjs)|\.cursor[\\/](?:hooks\.json|tools[\\/]studio-[^\\/]+\.mjs))$/i;
const SHELL_EXPLICIT_WRITE_RE = /(?:Set-Content|Add-Content|Out-File|Remove-Item|Clear-Content|Rename-Item|Move-Item|Copy-Item|\brm\b|\bdel\b|\berase\b|\bmv\b|\bcp\b|\btee\b|writeFileSync|appendFileSync|rmSync|unlinkSync|\bfs(?:\.promises)?\.(?:writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\b|\b(?:writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\s*\(|truncate|sed\s+-i|open\s*\([^)]*['"][wax+][bt+]*['"]|\.write_(?:text|bytes)\s*\(|os\.(?:remove|unlink)\s*\(|shutil\.rmtree\s*\(|\[(?:System\.)?IO\.File\]::(?:WriteAllText|WriteAllBytes|AppendAllText|Delete)\b)/i;
const SHELL_REDIRECT_RE = /(?<![=\-!<>])(?:>{1,2}|>\|)(?!=|\s*&)\s*["']?[^\s&|;]+/;
const UNQUOTED_SHELL_META_RE = /[|&;`]|\$\(/;
const RUNTIME_OUTPUT_FATAL_RE = /(?:ERR_CONNECTION_REFUSED|localhost:\d{4,5}\s*(?:refused|failed)|BLACK_SCREEN|WHITE_SCREEN|UnhandledPromiseRejection|FATAL|\[FATAL\]|AssertionError|exitCode["']?\s*[:=]\s*[1-9])/i;

const GENERIC_DANGER_RULES = [
  {
    kind: 'git',
    re: /\bgit(?:\s+(?:-[A-Za-z]\s+(?:"[^"]*"|'[^']*'|\S+)|--[A-Za-z0-9-]+(?:=\S+)?))*\s+(?:push\b[^\r\n]*--force\b|reset\s+--hard\b)/i,
    reason: '大师工坊物理护栏：禁止未经老板明确授权执行破坏性 git push --force 或 git reset --hard',
  },
  {
    kind: 'rm',
    re: /\brm\s+-rf\s+(?:\/(?:\s|$)|"\$[A-Za-z_]\w*"(?:\s|\/\*|$))/i,
    reason: '大师工坊物理护栏：禁止根目录或无前缀锁定的裸变量递归 rm -rf，请使用受限清理器',
  },
];

const KILL_CMD_RE = /\b(?:taskkill|Stop-Process|kill\s+-9|kill\s+-SIGKILL|pkill|killall)\b/i;
const TEST_RUNNER_KILL_TARGET_RE = /\b(?:playwright|vitest|jest|pytest|verify-[a-z0-9_-]*|e2e-robot|accept-robot|cargo\s+test|flutter\s+test)\b/i;

const PREMATURE_DELIVERY_CLAIM_RE = /(?:正式交付|交付验收|交付给你|已完成全部|全部完成|已放到桌面|测试版已就绪|桌面测试版已|全部通过[^。！？\n]{0,20}直接体验|可以直接体验|验收全部通过|可以放心使用)/i;
const WAIT_BG_DECLARE_RE = /(?:后台[^。！？\n]{0,16}(?:运行|执行|编译|测试|验证|跑)|等待[^。！？\n]{0,16}(?:完成|结束|回调|结果)|完成后[^。！？\n]{0,16}(?:通知|继续|核验|汇报)|挂起等待|仍在运行)/i;

const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const SINGLE_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TRANSCRIPT_MSG_RE = /\[Message\]\s+timestamp=([^\s]+)\s+sender=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=\s|\\n|$)/i;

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
    return createHash('sha256').update(readFileSync(filePath)).digest('hex');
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

export function stripQuotedText(cmd) {
  let text = String(cmd || '');
  text = text.replace(/<<-?\s*['"]?([A-Za-z_]\w*)['"]?[\r\n]+[\s\S]*?(?:^|[\r\n])\1(?=$|[\r\n])/g, ' <<EOF ');
  let out = '';
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (quote === '"' && (ch === '\\' || ch === '`') && i + 1 < text.length) {
        i++;
        continue;
      }
      if (ch === quote) {
        quote = null;
        out += '""';
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    out += ch;
  }
  if (quote) out += '""';
  return out;
}

function stripInlineShellComment(seg) {
  const text = String(seg || '');
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (quote === '"' && (ch === '\\' || ch === '`') && i + 1 < text.length) {
        i++;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '#' && (i === 0 || /\s/.test(text[i - 1]))) {
      return text.slice(0, i).trim();
    }
  }
  return text.trim();
}

function splitShellSegments(cmd) {
  const text = String(cmd || '');
  const segments = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      cur += ch;
      if (quote === '"' && (ch === '\\' || ch === '`') && i + 1 < text.length) {
        cur += text[++i];
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    const two = text.slice(i, i + 2);
    if (two === '&&' || two === '||' || two === '|&') {
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      i++;
      continue;
    }
    if ((ch === '|' && text[i - 1] !== '>' && text[i + 1] !== '|') || ch === ';' || ch === '\n' || ch === '\r') {
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) segments.push(cur.trim());
  return segments;
}

function extractSegmentHead(seg) {
  let rest = String(seg || '').trim();
  const envPrefixTokens = [];
  while (/^[A-Za-z_]\w*=\S+\s+/.test(rest)) {
    const m = rest.match(/^([A-Za-z_]\w*=\S+)\s+/);
    envPrefixTokens.push(m[1]);
    rest = rest.slice(m[0].length);
  }
  const envPart = envPrefixTokens.join(' ');
  const headMatch = rest.match(/^["']?([^\s"']+)["']?(?:\s+(.*))?$/s);
  if (!headMatch) return { envPart, rawHead: '', firstWord: '', argsRest: '', rest };
  const rawHead = headMatch[1];
  const firstWord = basename(rawHead).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, '');
  return { envPart, rawHead, firstWord, argsRest: headMatch[2] || '', rest };
}

const POSIX_SUBSHELL_PREFIX_RE =
  /^(?:(?:env|sudo|command|exec)\s+)*(?:["']?[^\s"']*[\\/])?(?:bash|sh|zsh)(?:\.exe)?["']?\s+(?:(?:--[A-Za-z0-9-]+|-(?!-[A-Za-z0-9])[A-Za-z0-9]+(?:\s+(?!-[A-Za-z]*c\b)[A-Za-z0-9_.][A-Za-z0-9_.-]*)?)\s+)*-[A-Za-z]*c\s+/i;
const WIN_SUBSHELL_PREFIX_RE =
  /^(?:(?:env|sudo|command|exec)\s+)*(?:["']?[^\s"']*[\\/])?(?:pwsh|powershell|cmd)(?:\.exe)?["']?\s+(?:(?:-[A-Za-z0-9]+(?:\s+(?!-Command\b|-c\b|\/c\b)[A-Za-z0-9_.][A-Za-z0-9_.-]*)?|\/[A-Za-z]+(?::\S+)?)\s+)*(?:-Command|-c|\/c)\s+/i;

function extractQuotedArgument(text, startIdx) {
  let idx = startIdx;
  while (idx < text.length && /\s/.test(text[idx])) idx++;
  const quote = text[idx];
  if (quote !== '"' && quote !== "'") return null;
  let inner = '';
  for (let i = idx + 1; i < text.length; i++) {
    const ch = text[i];
    if (quote === '"') {
      if (ch === '\\' && i + 1 < text.length) {
        const next = text[i + 1];
        if (next === '"' || next === '\\' || next === '$') {
          inner += next;
          i++;
          continue;
        }
      }
      if (ch === '`' && i + 1 < text.length && text[i + 1] === '"') {
        inner += '"';
        i++;
        continue;
      }
    }
    if (ch === quote) {
      return { inner, endIdx: i + 1 };
    }
    inner += ch;
  }
  return null;
}

export function unwrapSubshellCommands(cmd, depth = 0) {
  const out = [];
  for (const rawSeg of splitShellSegments(cmd)) {
    const seg = stripInlineShellComment(rawSeg);
    if (!seg) continue;
    out.push(seg);
    if (depth >= 3) continue;
    const { rest } = extractSegmentHead(seg);
    const posixMatch = rest.match(POSIX_SUBSHELL_PREFIX_RE);
    if (posixMatch) {
      const quoted = extractQuotedArgument(rest, posixMatch[0].length);
      if (quoted && quoted.inner.trim()) {
        out.push(...unwrapSubshellCommands(quoted.inner, depth + 1));
      }
      continue;
    }
    const winMatch = rest.match(WIN_SUBSHELL_PREFIX_RE);
    if (winMatch) {
      const quoted = extractQuotedArgument(rest, winMatch[0].length);
      if (quoted && quoted.inner.trim()) {
        out.push(...unwrapSubshellCommands(quoted.inner, depth + 1));
      } else {
        const bare = rest.slice(winMatch[0].length).trim();
        if (bare) out.push(...unwrapSubshellCommands(bare, depth + 1));
      }
    }
  }
  return out;
}

function isTrustedNodeToolSegment(head, unquotedSeg) {
  if (head.firstWord !== 'node' || SHELL_REDIRECT_RE.test(unquotedSeg) || UNQUOTED_SHELL_META_RE.test(unquotedSeg)) {
    return false;
  }
  const tokens = head.argsRest.trim().match(/"[^"]*"|'[^']*'|\S+/g) || [];
  for (const rawTok of tokens) {
    const tok = rawTok.replace(/^["']|["']$/g, '');
    if (tok === '-e' || tok === '--eval' || tok === '-p' || tok === '--print') return false;
    if (tok.startsWith('-')) continue;
    return /(?:^|[\\/])(?:studio-engine|studio-delivery-gate-hook)\.mjs$/i.test(tok);
  }
  return false;
}

function isTrustedInstallerSegment(head, unquotedSeg) {
  if (SHELL_REDIRECT_RE.test(unquotedSeg) || UNQUOTED_SHELL_META_RE.test(unquotedSeg)) return false;
  if (head.firstWord === 'npm' || head.firstWord === 'pnpm' || head.firstWord === 'yarn') {
    return /^(?:run\s+)?(?:install:studio|install:core|install:multi(?::all)?|update|uninstall:studio|uninstall:multi|rollback)(?:\s|$)/i.test(
      head.argsRest.trim(),
    );
  }
  if (head.firstWord === 'node') {
    const tokens = head.argsRest.trim().match(/"[^"]*"|'[^']*'|\S+/g) || [];
    for (const rawTok of tokens) {
      const tok = rawTok.replace(/^["']|["']$/g, '');
      if (tok === '-e' || tok === '--eval' || tok === '-p' || tok === '--print') return false;
      if (tok.startsWith('-')) continue;
      return /(?:^|[\\/])scripts[\\/](?:install|install-universal|update|uninstall)\.mjs$/i.test(tok);
    }
  }
  return false;
}

export function hasShellFileWriteOp(cmd) {
  const raw = String(cmd || '');
  if (!raw.trim()) return false;
  for (const seg of unwrapSubshellCommands(raw)) {
    if (SHELL_EXPLICIT_WRITE_RE.test(seg)) return true;
    if (SHELL_REDIRECT_RE.test(stripQuotedText(seg))) return true;
  }
  return false;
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

function createEmptySubagentEntry() {
  return { lastOkAt: 0, count: 0, mutatedFilesAtAudit: [], lastTreeDigest: null, lastErrorAt: 0 };
}

function createEmptySubagents() {
  return {
    'pstack-architect': createEmptySubagentEntry(),
    'pstack-builder': createEmptySubagentEntry(),
    'pstack-comment-sicko': createEmptySubagentEntry(),
    'pstack-qa-monkey': createEmptySubagentEntry(),
  };
}

function createEmptyState(workspaceDir) {
  return {
    schema: 3,
    workspaceDir: workspaceDir || null,
    updatedAt: Date.now(),
    baselineTreeDigest: null,
    baselineCapturedAt: 0,
    cycleStartAt: 0,
    firstCodeMutatedAt: 0,
    codeMutatedAt: 0,
    mutatedFiles: [],
    lastBuildAt: 0,
    lastCandidateBuildAt: 0,
    lastFormalReleaseAt: 0,
    formalReleaseTreeDigest: null,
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
    invalidatedAt: 0,
    activeVerifyRun: null,
    subagents: createEmptySubagents(),
    bgSuspend: { count: 0, firstAt: 0, lastAt: 0, lastToolAt: 0 },
    circuitBreaker: { tripped: false, trippedAt: 0, totalTrips: 0, unresolvedBlockers: [], treeDigest: null },
    parentConversationId: null,
    knownSubagentConversationIds: [],
    writerConversationIds: [],
    pendingSubagentCalls: [],
    lastGreenClearedAt: 0,
    stopBlockCount: 0,
    lastStopBlockFingerprint: null,
  };
}

export function loadGateState(statePath, workspaceDir) {
  const base = createEmptyState(workspaceDir);
  if (!existsSync(statePath)) return base;
  const parsed = safeJsonParse(readFileSync(statePath, 'utf8'), null);
  if (!parsed || typeof parsed !== 'object') return base;

  const merged = { ...base, ...parsed, schema: 3 };
  const rawSubs = parsed.subagents && typeof parsed.subagents === 'object' ? parsed.subagents : {};
  merged.subagents = createEmptySubagents();
  for (const role of CANONICAL_SUBAGENT_ROLES) {
    if (rawSubs[role] && typeof rawSubs[role] === 'object') {
      merged.subagents[role] = {
        ...createEmptySubagentEntry(),
        ...rawSubs[role],
        mutatedFilesAtAudit: Array.isArray(rawSubs[role].mutatedFilesAtAudit) ? [...rawSubs[role].mutatedFilesAtAudit] : [],
      };
    }
  }
  merged.bgSuspend = { ...base.bgSuspend, ...(parsed.bgSuspend && typeof parsed.bgSuspend === 'object' ? parsed.bgSuspend : {}) };
  merged.circuitBreaker = {
    ...base.circuitBreaker,
    ...(parsed.circuitBreaker && typeof parsed.circuitBreaker === 'object' ? parsed.circuitBreaker : {}),
    unresolvedBlockers: Array.isArray(parsed.circuitBreaker?.unresolvedBlockers) ? [...parsed.circuitBreaker.unresolvedBlockers] : [],
  };
  merged.mutatedFiles = Array.isArray(parsed.mutatedFiles) ? [...parsed.mutatedFiles] : [];
  merged.builtPlatforms = Array.isArray(parsed.builtPlatforms) ? [...parsed.builtPlatforms] : [];
  merged.deliveredTargets = Array.isArray(parsed.deliveredTargets) ? [...parsed.deliveredTargets] : [];
  merged.knownSubagentConversationIds = Array.isArray(parsed.knownSubagentConversationIds) ? [...parsed.knownSubagentConversationIds] : [];
  merged.writerConversationIds = Array.isArray(parsed.writerConversationIds) ? [...parsed.writerConversationIds] : [];
  merged.pendingSubagentCalls = Array.isArray(parsed.pendingSubagentCalls)
    ? parsed.pendingSubagentCalls.filter((x) => x && typeof x === 'object' && Number(x.startedAt || 0) > 0)
    : [];
  merged.lastGreenClearedAt = Number(parsed.lastGreenClearedAt || 0);
  merged.runtimeVerifyPlatforms = parsed.runtimeVerifyPlatforms && typeof parsed.runtimeVerifyPlatforms === 'object' ? { ...parsed.runtimeVerifyPlatforms } : {};

  if (merged.deliveredTargets.length > 0) {
    const validTargets = merged.deliveredTargets.filter((t) => isDesktopDeliveryCommand(t));
    merged.deliveredTargets = validTargets;
    if (validTargets.length === 0) merged.deliveredToDesktopAt = 0;
  }
  if (workspaceDir && merged.builtPlatforms.length > 0) {
    const realPlats = new Set(detectProjectRealPlatforms(workspaceDir, loadStudioProjectProfile(workspaceDir)));
    if (realPlats.size > 0) {
      merged.builtPlatforms = merged.builtPlatforms.filter((p) => realPlats.has(p));
    } else {
      merged.builtPlatforms = [];
      merged.lastCandidateBuildAt = 0;
      merged.lastBuildAt = 0;
    }
  }

  if (!merged.lastCandidateBuildAt && merged.lastBuildAt > 0) {
    merged.lastCandidateBuildAt = merged.lastBuildAt;
  }
  merged.lastBuildAt = merged.lastCandidateBuildAt || 0;
  if (!merged.firstCodeMutatedAt && merged.codeMutatedAt > 0) {
    merged.firstCodeMutatedAt = merged.codeMutatedAt;
  }
  if (!merged.cycleStartAt) {
    const candidates = [merged.intakeAt, merged.firstCodeMutatedAt, merged.lastCandidateBuildAt].filter((t) => t > 0);
    if (candidates.length > 0) merged.cycleStartAt = Math.min(...candidates);
  }
  return merged;
}

export function saveGateState(statePath, state) {
  state.schema = 3;
  state.lastBuildAt = state.lastCandidateBuildAt || 0;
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

function getRequiredFreshSince(state) {
  return Math.max(
    state?.codeMutatedAt || 0,
    state?.lastCandidateBuildAt || state?.lastBuildAt || 0,
    state?.invalidatedAt || 0,
  );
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

function detectPlatformsFromCargoWorkspace(root) {
  const plats = new Set();
  const cargoPath = join(root, 'Cargo.toml');
  if (!existsSync(cargoPath)) return plats;
  let raw = '';
  try {
    raw = readFileSync(cargoPath, 'utf8');
  } catch {
    return plats;
  }
  const stripped = raw
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*$/, ''))
    .join('\n');
  const wsMatch = stripped.match(/\[workspace\]([\s\S]*?)(?=\n\s*\[|$)/i);
  if (!wsMatch) return plats;
  const membersMatch = wsMatch[1].match(/\bmembers\s*=\s*\[([\s\S]*?)\]/i);
  if (!membersMatch) return plats;
  const memberMatches = membersMatch[1].matchAll(/["']([^"']+)["']/g);
  for (const m of memberMatches) {
    const member = String(m[1] || '').trim();
    if (!member) continue;
    const norm = member.replace(/\\/g, '/').toLowerCase();
    const memberDir = join(root, member);
    if (
      /(?:^|[/_-])(?:android|mobile)(?:$|[/_-])/.test(norm) ||
      existsSync(join(memberDir, 'build.gradle')) ||
      existsSync(join(memberDir, 'build.gradle.kts')) ||
      existsSync(join(memberDir, 'AndroidManifest.xml'))
    ) {
      plats.add('android');
    }
    if (
      /(?:^|[/_-])(?:desktop|windows|win32|tauri|electron)(?:$|[/_-])/.test(norm) ||
      existsSync(join(memberDir, 'tauri.conf.json'))
    ) {
      plats.add('desktop');
    }
    if (/(?:^|[/_-])(?:server|backend)(?:$|[/_-])/.test(norm)) {
      plats.add('server');
    }
    if (/(?:^|\/)apps\/web(?:$|\/)/.test(norm)) {
      plats.add('web');
    }
  }
  return plats;
}

export function detectProjectRealPlatforms(root, profile = null) {
  const plats = new Set();
  if (!root || !existsSync(root)) return [];

  const profilePlats = Array.isArray(profile?.platforms)
    ? profile.platforms.map((p) => String(p || '').toLowerCase())
    : [];
  const profileStack = Array.isArray(profile?.techStack)
    ? profile.techStack.map((t) => String(t || '').toLowerCase())
    : [];

  for (const wsPlat of detectPlatformsFromCargoWorkspace(root)) {
    plats.add(wsPlat);
  }

  const hasAndroidFs =
    existsSync(join(root, 'android')) ||
    existsSync(join(root, 'app', 'android')) ||
    existsSync(join(root, 'apps', 'android')) ||
    existsSync(join(root, 'app', 'src-tauri', 'gen', 'android')) ||
    existsSync(join(root, 'src-tauri', 'gen', 'android')) ||
    existsSync(join(root, 'build.gradle')) ||
    existsSync(join(root, 'build.gradle.kts')) ||
    existsSync(join(root, 'app', 'build.gradle')) ||
    existsSync(join(root, 'app', 'build.gradle.kts')) ||
    existsSync(join(root, 'AndroidManifest.xml')) ||
    existsSync(join(root, 'app', 'src', 'main', 'AndroidManifest.xml'));
  const hasAndroidProfile =
    profilePlats.some((p) => p.includes('android') || p.includes('mobile')) ||
    profileStack.some((t) => t.includes('android') || t.includes('kotlin'));
  if (hasAndroidFs || hasAndroidProfile) plats.add('android');

  let pkg = null;
  const pkgPath = join(root, 'package.json');
  if (existsSync(pkgPath)) pkg = safeJsonParse(readFileSync(pkgPath, 'utf8'), null);
  const allDeps = { ...(pkg?.dependencies || {}), ...(pkg?.devDependencies || {}) };
  const depKeys = Object.keys(allDeps).map((k) => k.toLowerCase());
  const hasElectronOrTauriDep = depKeys.some((k) => k === 'electron' || k.startsWith('@tauri-apps/'));
  let hasCsproj = false;
  try {
    hasCsproj = readdirSync(root).some((f) => /\.csproj$/i.test(f));
  } catch {}

  const hasDesktopFs =
    existsSync(join(root, 'src-tauri')) ||
    existsSync(join(root, 'app', 'src-tauri')) ||
    existsSync(join(root, 'apps', 'windows')) ||
    existsSync(join(root, 'tauri.conf.json')) ||
    existsSync(join(root, 'pubspec.yaml')) ||
    existsSync(join(root, 'app', 'pubspec.yaml')) ||
    hasElectronOrTauriDep ||
    hasCsproj;
  const hasDesktopProfile =
    profilePlats.some((p) => p.includes('desktop')) ||
    profileStack.some((t) => /(?:tauri|electron|flutter|webview|wpf|winforms|qt)/i.test(t));
  if (hasDesktopFs || hasDesktopProfile) plats.add('desktop');

  const hasWebExplicit =
    profilePlats.some((p) => p === 'web' || p.includes('browser')) ||
    profileStack.some((t) => /(?:browser|web\b|next\.js|nuxt)/i.test(t)) ||
    Boolean(profile?.commands?.fullAcceptByPlatform?.web?.length);
  const hasWebFs =
    !plats.has('desktop') &&
    (existsSync(join(root, 'index.html')) ||
      existsSync(join(root, 'vite.config.ts')) ||
      existsSync(join(root, 'vite.config.js')) ||
      existsSync(join(root, 'next.config.js')) ||
      existsSync(join(root, 'next.config.mjs')) ||
      depKeys.some((k) => ['react', 'vue', 'svelte', 'next', 'nuxt', 'vite', '@angular/core'].includes(k)));
  if (hasWebExplicit || hasWebFs) plats.add('web');

  const hasServerFs =
    existsSync(join(root, 'server')) ||
    existsSync(join(root, 'Dockerfile')) ||
    existsSync(join(root, 'docker-compose.yml'));
  const hasServerProfile =
    profilePlats.some((p) => p.includes('server') || p.includes('backend')) ||
    profileStack.some((t) => /(?:express|fastify|nestjs|fastapi|django|flask|spring)/i.test(t));
  if (hasServerFs || hasServerProfile) plats.add('server');

  return [...plats];
}

function classifySuiteTargetPlatforms(entryText) {
  const s = String(entryText || '').toLowerCase();
  const matched = [];
  if (/(?:android|mobile|apk|adb)/.test(s)) matched.push('android');
  if (/(?:desktop|windows|tauri|electron|win32)/.test(s)) matched.push('desktop');
  if (/(?:\bweb\b|browser)/.test(s)) matched.push('web');
  if (/(?:\bserver\b|backend)/.test(s)) matched.push('server');
  return matched;
}

function collectRobotConfigEntries(profile) {
  const robotCfg = profile?.commands?.robot;
  const entries = [];
  if (!robotCfg) return entries;
  const pushVal = (val, explicitPlat = null) => {
    if (typeof val === 'string' && val.trim()) {
      entries.push({ cmd: val.trim(), platform: explicitPlat });
    } else if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === 'string' && item.trim()) {
          entries.push({ cmd: item.trim(), platform: explicitPlat });
        }
      }
    }
  };
  if (typeof robotCfg === 'string' || Array.isArray(robotCfg)) {
    pushVal(robotCfg, null);
    return entries;
  }
  if (typeof robotCfg === 'object') {
    const platAlias = {
      all: null,
      general: null,
      desktop: 'desktop',
      windows: 'desktop',
      android: 'android',
      mobile: 'android',
      web: 'web',
      server: 'server',
    };
    for (const [k, v] of Object.entries(robotCfg)) {
      const lk = String(k || '').toLowerCase();
      if (Object.prototype.hasOwnProperty.call(platAlias, lk)) {
        pushVal(v, platAlias[lk]);
      }
    }
  }
  return entries;
}

export function discoverFullAcceptSuitesByPlatform(root, profile = null) {
  const result = {
    all: [],
    general: [],
    byPlatform: { desktop: [], android: [], web: [], server: [] },
  };
  if (!root || !existsSync(root)) return result;

  const pushUnique = (arr, item) => {
    const s = String(item || '').trim();
    if (s && !arr.includes(s)) arr.push(s);
  };

  const registerEntry = (entry, explicitPlat = null) => {
    const s = String(entry || '').trim();
    if (!s) return;
    pushUnique(result.all, s);
    if (explicitPlat && result.byPlatform[explicitPlat]) {
      pushUnique(result.byPlatform[explicitPlat], s);
      return;
    }
    const inferred = classifySuiteTargetPlatforms(s);
    if (inferred.length === 1 && result.byPlatform[inferred[0]]) {
      pushUnique(result.byPlatform[inferred[0]], s);
    } else {
      pushUnique(result.general, s);
    }
  };

  const byPlatCfg = profile?.commands?.fullAcceptByPlatform;
  if (byPlatCfg && typeof byPlatCfg === 'object') {
    for (const plat of ['desktop', 'android', 'web', 'server']) {
      for (const item of Array.isArray(byPlatCfg[plat]) ? byPlatCfg[plat] : []) {
        registerEntry(item, plat);
      }
    }
  }

  for (const item of collectRobotConfigEntries(profile)) {
    registerEntry(item.cmd, item.platform);
  }

  const explicit = [
    ...(Array.isArray(profile?.commands?.fullAccept) ? profile.commands.fullAccept : []),
    ...(Array.isArray(profile?.commands?.accept) ? profile.commands.accept : []),
  ];
  for (const item of explicit) registerEntry(item);

  const pkgPath = join(root, 'package.json');
  if (existsSync(pkgPath)) {
    const pkg = safeJsonParse(readFileSync(pkgPath, 'utf8'), null);
    const scripts = pkg?.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
    for (const [name, cmdVal] of Object.entries(scripts)) {
      if (FULL_ACCEPT_SCRIPT_NAME_RE.test(name) || /e2e-robot|accept-robot/i.test(String(cmdVal || ''))) {
        const inferred = classifySuiteTargetPlatforms(`${name} ${cmdVal}`);
        registerEntry(`npm run ${name}`, inferred.length === 1 ? inferred[0] : null);
      }
    }
  }

  const scriptsDir = join(root, 'scripts');
  if (existsSync(scriptsDir)) {
    try {
      for (const f of readdirSync(scriptsDir)) {
        if (SCRIPTS_ROBOT_FILE_RE.test(f)) {
          registerEntry(`scripts/${f}`);
        }
      }
    } catch {}
  }

  return result;
}

export function discoverFullAcceptSuites(root, profile = null) {
  return discoverFullAcceptSuitesByPlatform(root, profile).all;
}

function escapeRegExp(str) {
  return String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function commandMatchesSuiteList(cmdStr, suites) {
  const lower = String(cmdStr || '').replace(/\\/g, '/').toLowerCase();
  if (!lower) return false;
  for (const s of suites || []) {
    const token = String(s || '').trim().replace(/\\/g, '/').toLowerCase();
    if (!token) continue;
    const tokenRe = new RegExp(`(?:^|[\\s"'=])${escapeRegExp(token)}(?:$|[\\s"'])`, 'i');
    if (tokenRe.test(lower)) return true;
    if (token.startsWith('npm run ')) {
      const scriptName = token.slice('npm run '.length).trim();
      if (scriptName && new RegExp(`(?:^|[\\s"'=])${escapeRegExp(scriptName)}(?:$|[\\s"'])`, 'i').test(lower)) {
        return true;
      }
    }
  }
  return false;
}

function commandMatchesFullAcceptSuite(cmdStr, fullSuites) {
  if (!cmdStr || AD_HOC_LOCAL_PROBE_RE.test(cmdStr) || WEAK_NON_VERIFY_RE.test(cmdStr)) return false;
  if (FULL_ACCEPT_CMD_MARKER_RE.test(cmdStr)) return true;
  return commandMatchesSuiteList(cmdStr, fullSuites);
}

function hasOfficialVerifyOrProbe(root, profile, fullSuites) {
  if ((fullSuites || []).length > 0) return true;
  const verifyCmds = Array.isArray(profile?.commands?.verify) ? profile.commands.verify : [];
  if (verifyCmds.some((c) => c && !/\b(?:lint|typecheck|doctor)\b/i.test(String(c)))) return true;
  const scriptsDir = join(root, 'scripts');
  if (existsSync(scriptsDir)) {
    try {
      if (readdirSync(scriptsDir).some((f) => /^(?:verify-[a-z0-9_-]+|ui-probe[a-z0-9_-]*)\.(?:mjs|js|ts|py|sh|ps1)$/i.test(f))) {
        return true;
      }
    } catch {}
  }
  return false;
}

function getToolName(payload) {
  return String(payload?.toolCall?.name || payload?.tool_name || payload?.toolName || '').toLowerCase();
}

function getToolArgs(payload) {
  return payload?.toolCall?.args || payload?.tool_input || payload?.toolInput || {};
}

function getConversationId(payload) {
  return String(payload?.conversationId || payload?.session_id || '');
}

function prunePendingSubagents(state, now = Date.now()) {
  if (!Array.isArray(state.pendingSubagentCalls)) {
    state.pendingSubagentCalls = [];
    return;
  }
  state.pendingSubagentCalls = state.pendingSubagentCalls.filter(
    (item) => item && Number(item.startedAt || 0) > 0 && now - Number(item.startedAt || 0) <= PENDING_SUBAGENT_TTL_MS,
  );
}

function hasActivePendingSubagent(state, now = Date.now()) {
  prunePendingSubagents(state, now);
  return state.pendingSubagentCalls.length > 0;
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
  if (/(?:src-tauri|\.rs$|electron|desktop|(?:^|\/)apps\/windows(?:\/|$))/i.test(s)) plats.add('desktop');
  if (/(?:^server\/|\/server\/)/i.test(s)) plats.add('server');
  return [...plats];
}

export function classifyBuildOrReleaseCommand(cmd, profile = null) {
  const raw = String(cmd || '').trim();
  if (!raw) return { kind: 'none', strictNoOverride: false, platforms: [] };

  const releaseCfg = Array.isArray(profile?.commands?.release) ? profile.commands.release.map((c) => String(c || '').trim().toLowerCase()).filter(Boolean) : [];
  const candidateCfg = Array.isArray(profile?.commands?.candidateBuild) ? profile.commands.candidateBuild.map((c) => String(c || '').trim().toLowerCase()).filter(Boolean) : [];

  let best = { kind: 'none', strictNoOverride: false, platforms: [] };
  const allPlats = new Set();

  for (const seg of unwrapSubshellCommands(raw)) {
    const { envPart, firstWord, argsRest, rest } = extractSegmentHead(seg);
    if (!firstWord) continue;

    if (NON_BUILD_FIRST_WORDS.has(firstWord)) continue;
    if (firstWord === 'git') {
      const gitSub = stripQuotedText(argsRest).trim().split(/\s+/).find((tok) => tok && !tok.startsWith('-'));
      if (!gitSub || NON_BUILD_GIT_SUBCMDS.has(gitSub.toLowerCase())) continue;
    }
    if (firstWord === 'node') {
      const unquotedNode = stripQuotedText(argsRest);
      if (/(?:^|\s)(?:--test|-e|--eval|-p|--print)(?:\s|$)/.test(unquotedNode)) continue;
    }

    const unquotedInterpreterScript = rest.replace(
      /^((?:bash|sh|zsh|pwsh|powershell|node|python3?)\s+)["']([^"'\r\n]+)["']/i,
      '$1$2',
    );
    const inspectText = `${envPart} ${stripQuotedText(unquotedInterpreterScript)}`.trim();
    const inspectLower = inspectText.toLowerCase();

    const segPlats = detectPlatformFromText(inspectText);
    const matchesCfgRelease = releaseCfg.some((rc) => inspectLower.includes(rc));
    const matchesCfgCandidate = candidateCfg.some((cc) => inspectLower.includes(cc));

    let segKind = 'none';
    let strictNoOverride = false;

    if (matchesCfgRelease || HARD_FORMAL_RELEASE_RE.test(inspectText)) {
      segKind = 'formal_release';
      strictNoOverride = true;
    } else if (GRAY_BUILD_SCRIPT_RE.test(inspectText)) {
      if (matchesCfgCandidate || (CANDIDATE_FLAG_RE.test(inspectText) && !RELEASE_FLAG_RE.test(inspectText))) {
        segKind = 'candidate_build';
      } else {
        segKind = 'formal_release';
        strictNoOverride = false;
      }
    } else if (matchesCfgCandidate || CANDIDATE_BUILD_RE.test(inspectText)) {
      segKind = 'candidate_build';
    }

    if (segKind !== 'none') {
      for (const p of segPlats) allPlats.add(p);
      if (
        (segKind === 'formal_release' && best.kind !== 'formal_release') ||
        (segKind === 'formal_release' && strictNoOverride && !best.strictNoOverride) ||
        (segKind === 'candidate_build' && best.kind === 'none')
      ) {
        best = { kind: segKind, strictNoOverride, platforms: [...allPlats] };
      }
    }
  }

  best.platforms = [...allPlats];
  return best;
}

function unquoteJsonScalar(raw) {
  if (typeof raw !== 'string') return raw;
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    const parsed = safeJsonParse(trimmed, null);
    if (typeof parsed === 'string') return parsed;
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

export function normalizeSubagentRole(raw) {
  const s = String(unquoteJsonScalar(raw) || '').trim().toLowerCase().replace(/^@/, '');
  if (CANONICAL_SUBAGENT_ROLES.has(s)) return s;
  const m = s.match(/\b(pstack-(?:architect|builder|comment-sicko|qa-monkey))\b/);
  if (m && CANONICAL_SUBAGENT_ROLES.has(m[1])) return m[1];
  return null;
}

function extractSubagentRoleFromArgs(args) {
  if (!args || typeof args !== 'object') return null;
  for (const key of ['TypeName', 'subagent_type', 'subagentType', 'agent', 'role', 'Role', 'name']) {
    const role = normalizeSubagentRole(args[key]);
    if (role) return role;
  }
  return null;
}

export function resolveTranscriptPath(payload) {
  const explicit = payload?.transcriptPath || payload?.transcript_path;
  if (typeof explicit === 'string' && explicit.trim() && existsSync(explicit.trim())) {
    return explicit.trim();
  }
  if (process.env.STUDIO_GATE_STATE_DIR) return null;
  const convId = getConversationId(payload);
  if (!convId || !SINGLE_UUID_RE.test(convId)) return null;
  const fallback = join(GEMINI_DIR, 'antigravity', 'brain', convId, '.system_generated', 'logs', 'transcript.jsonl');
  return existsSync(fallback) ? fallback : null;
}

function inspectTranscriptIdentity(payload) {
  const tp = resolveTranscriptPath(payload);
  if (!tp) return { hasTranscript: false, hasUserInput: false, hasParentMessage: false };
  let chunk = '';
  let fd = -1;
  try {
    fd = openSync(tp, 'r');
    const buf = Buffer.alloc(TRANSCRIPT_SNIFF_BYTES);
    const bytesRead = readSync(fd, buf, 0, TRANSCRIPT_SNIFF_BYTES, 0);
    chunk = buf.subarray(0, bytesRead).toString('utf8');
  } catch {
    return { hasTranscript: false, hasUserInput: false, hasParentMessage: false };
  } finally {
    if (fd !== -1) {
      try { closeSync(fd); } catch {}
    }
  }
  const lines = chunk.split(/\r?\n/).filter((l) => l.trim()).slice(0, TRANSCRIPT_SNIFF_LINES);
  let hasUserInput = false;
  let hasParentMessage = false;
  for (const line of lines) {
    const step = safeJsonParse(line, null);
    if (step && typeof step === 'object') {
      if (step.source === 'USER_EXPLICIT' || step.type === 'USER_INPUT') {
        hasUserInput = true;
      }
      if (
        step.source === 'SYSTEM' &&
        step.type === 'SYSTEM_MESSAGE' &&
        typeof step.content === 'string' &&
        TRANSCRIPT_MSG_RE.test(step.content)
      ) {
        hasParentMessage = true;
      }
    } else {
      const head = line.slice(0, 1200);
      if (/"source"\s*:\s*"USER_EXPLICIT"|"type"\s*:\s*"USER_INPUT"/.test(head)) {
        hasUserInput = true;
      }
      if (
        /"source"\s*:\s*"SYSTEM"/.test(head) &&
        /"type"\s*:\s*"SYSTEM_MESSAGE"/.test(head) &&
        TRANSCRIPT_MSG_RE.test(head)
      ) {
        hasParentMessage = true;
      }
    }
  }
  return { hasTranscript: true, hasUserInput, hasParentMessage };
}

export function isSubagentFromTranscript(payload) {
  const info = inspectTranscriptIdentity(payload);
  return info.hasTranscript && !info.hasUserInput && info.hasParentMessage;
}

export function isParentSessionFromTranscript(payload) {
  const info = inspectTranscriptIdentity(payload);
  return info.hasTranscript && info.hasUserInput;
}

export function syncSubagentsFromTranscript(state, payload, fp) {
  const tp = resolveTranscriptPath(payload);
  if (!tp) return false;
  let raw = '';
  try {
    raw = readFileSync(tp, 'utf8');
  } catch {
    return false;
  }

  const pendingDispatches = [];
  const childRoleMap = new Map();
  const discoveredChildIds = new Set();
  const roleReplies = new Map();
  const minValidTs = Number(state.lastGreenClearedAt || 0);

  for (const line of raw.split(/\r?\n/)) {
    if (
      !line ||
      (!line.includes('PLANNER_RESPONSE') &&
        !line.includes('Created the following subagent:') &&
        !line.includes('[Message]'))
    ) {
      continue;
    }
    const step = safeJsonParse(line, null);
    if (!step || typeof step !== 'object') continue;

    if (step.type === 'PLANNER_RESPONSE' && Array.isArray(step.tool_calls)) {
      const dispatchedAt = Date.parse(step.created_at || '') || 0;
      for (const tc of step.tool_calls) {
        const tcName = String(tc?.name || '').toLowerCase();
        if (!SUBAGENT_TOOL_NAMES.has(tcName)) continue;
        const role = extractSubagentRoleFromArgs(tc?.args);
        pendingDispatches.push({ role, dispatchedAt });
      }
      continue;
    }

    if (
      step.type === 'GENERIC' &&
      typeof step.content === 'string' &&
      step.content.includes('Created the following subagent:')
    ) {
      const idMatch = step.content.match(/"conversationId"\s*:\s*"([0-9a-f-]{8,})"/i);
      if (idMatch) {
        const childId = idMatch[1];
        discoveredChildIds.add(childId);
        const disp = pendingDispatches.shift();
        if (disp?.role) {
          childRoleMap.set(childId, disp);
        }
      }
      continue;
    }

    if (step.source === 'SYSTEM' && step.type === 'SYSTEM_MESSAGE' && typeof step.content === 'string') {
      const msgMatch = step.content.match(TRANSCRIPT_MSG_RE);
      if (!msgMatch) continue;
      const senderId = msgMatch[2];
      const disp = childRoleMap.get(senderId);
      if (!disp?.role) continue;
      const replyAt = Date.parse(msgMatch[1]) || Date.parse(step.created_at || '') || disp.dispatchedAt || 0;
      if (replyAt <= 0 || replyAt <= minValidTs) continue;
      const cur = roleReplies.get(disp.role) || {
        maxReplyAt: 0,
        minDispatchedAt: Infinity,
        senders: new Set(),
      };
      cur.maxReplyAt = Math.max(cur.maxReplyAt, replyAt);
      if (disp.dispatchedAt > 0) {
        cur.minDispatchedAt = Math.min(cur.minDispatchedAt, disp.dispatchedAt);
      }
      cur.senders.add(senderId);
      roleReplies.set(disp.role, cur);
    }
  }

  let mutated = false;
  if (discoveredChildIds.size > 0) {
    const mergedIds = [...new Set([...(state.knownSubagentConversationIds || []), ...discoveredChildIds])].slice(-60);
    if (mergedIds.length !== (state.knownSubagentConversationIds || []).length) {
      state.knownSubagentConversationIds = mergedIds;
      mutated = true;
    }
  }

  const curSubstantive = [...new Set([...(state.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])]
    .map((f) => String(f || '').replace(/\\/g, '/'))
    .filter(isSubstantiveCodePath)
    .sort();

  for (const [role, stats] of roleReplies.entries()) {
    const entry = state.subagents[role] || createEmptySubagentEntry();
    const prevOkAt = Number(entry.lastOkAt || 0);
    if (stats.maxReplyAt > prevOkAt) {
      entry.lastOkAt = stats.maxReplyAt;
      entry.count = Math.max(Number(entry.count || 0), stats.senders.size);
      entry.lastTreeDigest = fp?.digest || entry.lastTreeDigest || null;
      if (
        role === 'pstack-comment-sicko' &&
        stats.maxReplyAt >= Number(state.firstCodeMutatedAt || 0)
      ) {
        entry.mutatedFilesAtAudit = curSubstantive;
      }
      if (
        role === 'pstack-architect' &&
        Number.isFinite(stats.minDispatchedAt) &&
        stats.minDispatchedAt > 0 &&
        (!state.cycleStartAt || stats.minDispatchedAt < state.cycleStartAt)
      ) {
        state.cycleStartAt = stats.minDispatchedAt;
      }
      state.subagents[role] = entry;
      mutated = true;
    }
  }

  return mutated;
}

function collectIdsFromValue(val, outSet, depth = 0) {
  if (depth > 4 || val === null || val === undefined) return;
  if (typeof val === 'string') {
    const parsed = safeJsonParse(val, null);
    if (parsed && typeof parsed === 'object') {
      collectIdsFromValue(parsed, outSet, depth + 1);
    }
    const kvMatches = val.matchAll(/(?:conversation[_-]?id|subagentConversationId|agent[_-]?id)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{6,})/gi);
    for (const m of kvMatches) outSet.add(m[1]);
    const uuids = val.match(UUID_RE) || [];
    for (const u of uuids) outSet.add(u);
    return;
  }
  if (Array.isArray(val)) {
    for (const item of val.slice(0, 20)) collectIdsFromValue(item, outSet, depth + 1);
    return;
  }
  if (typeof val === 'object') {
    for (const key of ['conversationId', 'conversation_id', 'subagentConversationId', 'agentId', 'agent_id', 'childConversationId']) {
      if (typeof val[key] === 'string' && val[key].trim()) outSet.add(val[key].trim());
    }
    for (const nested of ['data', 'result', 'output', 'content', 'response', 'metadata']) {
      if (val[nested] !== undefined) collectIdsFromValue(val[nested], outSet, depth + 1);
    }
  }
}

function extractSubagentConversationIds(payload) {
  const ids = new Set();
  const parentId = getConversationId(payload);
  for (const src of [
    payload?.toolResponse,
    payload?.tool_response,
    payload?.toolResult,
    payload?.result,
    payload?.output,
    payload?.toolCall?.result,
    payload?.toolCall?.output,
  ]) {
    collectIdsFromValue(src, ids);
  }
  if (parentId) ids.delete(parentId);
  return [...ids];
}

function hasSubagentResultError(payload) {
  if (payload?.error && String(payload.error).trim()) return true;
  for (const src of [
    payload?.toolResponse,
    payload?.tool_response,
    payload?.toolResult,
    payload?.result,
    payload?.toolCall?.result,
  ]) {
    if (src && typeof src === 'object' && (src.ok === false || src.isError === true)) return true;
  }
  return false;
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

function estimateChangedLines(root, substantiveFiles, fp) {
  if (!root || substantiveFiles.length === 0) return 0;
  const countedFiles = new Set();
  let total = 0;

  if (fp?.isGit && existsSync(join(root, '.git'))) {
    const diffArgs = fp.head && fp.head !== 'UNBORN'
      ? ['-C', root, 'diff', '--numstat', 'HEAD']
      : ['-C', root, 'diff', '--numstat'];
    const diffRun = spawnSync('git', diffArgs, { encoding: 'utf8', timeout: 2500, windowsHide: true });
    if (diffRun.status === 0 && diffRun.stdout) {
      for (const line of diffRun.stdout.split(/\r?\n/)) {
        const m = line.match(/^(\d+|-)\t(\d+|-)\t(.+)$/);
        if (!m) continue;
        const rel = m[3].trim().replace(/^"|"$/g, '').replace(/\\/g, '/');
        if (!isSubstantiveCodePath(rel)) continue;
        countedFiles.add(rel);
        const add = m[1] === '-' ? 10 : Number(m[1]);
        const del = m[2] === '-' ? 10 : Number(m[2]);
        total += add + del;
      }
    }
  }

  for (const rel of substantiveFiles) {
    if (countedFiles.has(rel)) continue;
    const full = join(root, rel);
    try {
      const st = statSync(full);
      if (!st.isFile()) continue;
      if (st.size <= 256 * 1024) {
        const lines = readFileSync(full, 'utf8').split(/\r?\n/).filter((l) => l.length > 0).length;
        total += lines;
      } else {
        total += Math.ceil(st.size / 40);
      }
    } catch {}
  }

  return total;
}

function extractModuleKey(relPath) {
  const segs = String(relPath || '').replace(/\\/g, '/').split('/').filter(Boolean);
  if (segs.length <= 1) return '(root)';
  if ((segs[0] === 'app' || segs[0] === 'packages') && segs.length >= 3) {
    return `${segs[0]}/${segs[1]}`;
  }
  return segs[0];
}

export function computeRequiredPlatforms(root, profile, state, fp, contract = null) {
  const realPlatforms = detectProjectRealPlatforms(root, profile);
  const required = new Set();

  for (const p of state?.builtPlatforms || []) {
    if (realPlatforms.length > 0) {
      if (realPlatforms.includes(p)) required.add(p);
    } else if ((state?.deliveredToDesktopAt || 0) > 0 && p === 'desktop') {
      required.add(p);
    }
  }

  if ((state?.deliveredToDesktopAt || 0) > 0) {
    const targetsBlob = (state.deliveredTargets || []).join(' ');
    const targetPlats = detectPlatformFromText(targetsBlob);
    if (targetPlats.includes('android') && !targetPlats.includes('desktop')) {
      required.add('android');
    } else {
      required.add('desktop');
    }
  }

  const changedFiles = [...new Set([...(state?.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])]
    .map((f) => String(f || '').replace(/\\/g, '/'))
    .filter(isSubstantiveCodePath);

  const clientPlatforms = realPlatforms.filter((p) => p === 'desktop' || p === 'android' || p === 'web');

  for (const f of changedFiles) {
    const pathPlats = detectPlatformFromPath(f);
    for (const p of pathPlats) {
      if (realPlatforms.includes(p)) required.add(p);
    }
    if (SHARED_FRONTEND_PATH_RE.test(f) && pathPlats.length === 0 && clientPlatforms.length >= 2) {
      for (const cp of clientPlatforms) required.add(cp);
    }
  }

  const contractPlats = [
    ...(Array.isArray(contract?.affectedPlatforms) ? contract.affectedPlatforms : []),
    ...(Array.isArray(contract?.platforms) ? contract.platforms : []),
  ];
  for (const rawP of contractPlats) {
    for (const p of detectPlatformFromText(rawP)) {
      if (realPlatforms.includes(p)) required.add(p);
    }
  }

  return [...required];
}

export function classifyChangeTier(root, state, fp, profile = null) {
  const substantiveFiles = [...new Set([...(state?.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])]
    .map((f) => String(f || '').replace(/\\/g, '/'))
    .filter(isSubstantiveCodePath)
    .sort();

  const hasBuild = (state?.lastCandidateBuildAt || state?.lastBuildAt || 0) > 0 || (state?.lastFormalReleaseAt || 0) > 0;
  const hasDelivery = (state?.deliveredToDesktopAt || 0) > 0;

  if (substantiveFiles.length === 0 && !hasBuild && !hasDelivery) {
    return {
      tier: 'L0_DOC_OR_READONLY',
      requiredRoles: [],
      substantiveFiles,
      changedLines: 0,
      distinctModules: [],
      touchedPlatforms: [],
      touchesCoreGovernance: false,
    };
  }

  const changedLines = estimateChangedLines(root, substantiveFiles, fp);
  const distinctModules = [...new Set(substantiveFiles.map(extractModuleKey))];
  const touchedPlatforms = computeRequiredPlatforms(root, profile, state, fp);
  const touchesCoreGovernance = substantiveFiles.some((f) => CORE_GOVERNANCE_PATH_RE.test(f));

  if (
    distinctModules.length >= 2 ||
    touchedPlatforms.length >= 2 ||
    substantiveFiles.length >= 5 ||
    touchesCoreGovernance
  ) {
    return {
      tier: 'L4_CROSS_MODULE',
      requiredRoles: ['pstack-architect', 'pstack-comment-sicko', 'pstack-qa-monkey'],
      substantiveFiles,
      changedLines,
      distinctModules,
      touchedPlatforms,
      touchesCoreGovernance,
    };
  }

  if (substantiveFiles.length >= 2) {
    return {
      tier: 'L3_MULTI_FILE',
      requiredRoles: ['pstack-comment-sicko', 'pstack-qa-monkey'],
      substantiveFiles,
      changedLines,
      distinctModules,
      touchedPlatforms,
      touchesCoreGovernance,
    };
  }

  if (changedLines > 15 || hasBuild || hasDelivery) {
    return {
      tier: 'L2_SUBSTANTIVE_SINGLE',
      requiredRoles: ['pstack-qa-monkey'],
      substantiveFiles,
      changedLines,
      distinctModules,
      touchedPlatforms,
      touchesCoreGovernance,
    };
  }

  return {
    tier: 'L1_TINY_SINGLE',
    requiredRoles: [],
    substantiveFiles,
    changedLines,
    distinctModules,
    touchedPlatforms,
    touchesCoreGovernance,
  };
}

export function evaluateSeparationOfPowers(root, state, fp, profile = null, opts = {}) {
  const host = String(opts?.host || 'antigravity').toLowerCase();
  const enforced = SUBAGENT_CAPABLE_HOSTS.has(host);
  const tierInfo = classifyChangeTier(root, state, fp, profile);

  if (tierInfo.requiredRoles.length === 0) {
    return { ok: true, enforced, host, ...tierInfo, missingRoles: [], staleRoles: [], blockers: [], advisoryBlockers: [] };
  }

  const requiredFreshSince = getRequiredFreshSince(state);
  const invalidatedAt = state?.invalidatedAt || 0;
  const missingRoles = [];
  const staleRoles = [];
  const advisoryBlockers = [];

  for (const role of tierInfo.requiredRoles) {
    const entry = state?.subagents?.[role] || createEmptySubagentEntry();
    const lastOk = Number(entry.lastOkAt || 0);
    const lastErr = Number(entry.lastErrorAt || 0);

    if (lastOk <= 0 || lastErr > lastOk) {
      missingRoles.push(role);
      advisoryBlockers.push(
        `【缺门禁 7 · 五岗物理分权 (${tierInfo.tier})】本轮改动等级为 ${tierInfo.tier}（实质文件 ${tierInfo.substantiveFiles.length} 个 / ${tierInfo.changedLines} 行），但尚未实名派单并通过 \`${role}\`！禁止总管身兼多岗自审自验，必须先调用子智能体 \`${role}\` 完成独立审查/质检。`,
      );
      continue;
    }

    if (role === 'pstack-architect') {
      const cycleStart = Math.max(1, state?.cycleStartAt || 0);
      if (lastOk < cycleStart - 1500) {
        staleRoles.push(role);
        advisoryBlockers.push(
          `【缺门禁 7 · 架构评审已过期 (${tierInfo.tier})】\`pstack-architect\` 最近通过时间早于本轮周期起点，请先派单 \`pstack-architect\` 完成本轮跨边界方案评审。`,
        );
      }
    } else if (role === 'pstack-comment-sicko') {
      const firstMut = Math.max(1, state?.firstCodeMutatedAt || 0);
      const auditedSet = new Set(Array.isArray(entry.mutatedFilesAtAudit) ? entry.mutatedFilesAtAudit : []);
      const unauditedFiles = tierInfo.substantiveFiles.filter((f) => !auditedSet.has(f));
      if (lastOk < firstMut - 1500) {
        staleRoles.push(role);
        advisoryBlockers.push(
          `【缺门禁 7 · 注释与除草审计已过期 (${tierInfo.tier})】\`pstack-comment-sicko\` 必须在改码之后实名执行代码卫生审计。`,
        );
      } else if (unauditedFiles.length > 0) {
        staleRoles.push(role);
        advisoryBlockers.push(
          `【缺门禁 7 · 新增未审文件 (${tierInfo.tier})】\`pstack-comment-sicko\` 审计后又新增修改了未审代码文件（${unauditedFiles.slice(0, 5).join(', ')}），请重新派单 \`pstack-comment-sicko\` 补审。`,
        );
      }
    } else if (role === 'pstack-qa-monkey') {
      const staleByInvalidation = invalidatedAt > 0 && lastOk <= invalidatedAt;
      const staleByFresh = requiredFreshSince > 0 && lastOk < requiredFreshSince - 1500;
      if (staleByInvalidation || staleByFresh) {
        staleRoles.push(role);
        advisoryBlockers.push(
          `【缺门禁 7 · 质检报告已过期 (${tierInfo.tier})】最终改码/候选构建/验证中断之后尚未重新派单 \`pstack-qa-monkey\` 独立验收，请实名派单 \`pstack-qa-monkey\` 复检后再交付。`,
        );
      }
    }
  }

  const blockers = enforced ? advisoryBlockers : [];
  if (!enforced && advisoryBlockers.length > 0) {
    logGateEvent({
      event: 'separation-of-powers-advisory',
      host,
      workspaceDir: root,
      tier: tierInfo.tier,
      missingRoles,
      staleRoles,
    });
  }

  return {
    ok: blockers.length === 0,
    enforced,
    host,
    ...tierInfo,
    missingRoles,
    staleRoles,
    blockers,
    advisoryBlockers,
  };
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

function tokenizeCommandArgs(cmdStr) {
  const text = String(cmdStr || '');
  const tokens = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (quote === '"' && ch === '\\' && i + 1 < text.length && (text[i + 1] === '"' || text[i + 1] === '\\')) {
        cur += text[++i];
        continue;
      }
      if (ch === quote) {
        quote = null;
        continue;
      }
      cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = '';
      }
      continue;
    }
    cur += ch;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

export function extractExplicitOutputPathsFromCommand(root, commandOrArgs) {
  let tokenGroups = [];
  if (Array.isArray(commandOrArgs)) {
    if (commandOrArgs.length === 1 && /\s/.test(String(commandOrArgs[0] || ''))) {
      tokenGroups = splitShellSegments(commandOrArgs[0]).map(tokenizeCommandArgs);
    } else {
      tokenGroups = [commandOrArgs.map((a) => String(a || '').replace(/^["']|["']$/g, '')).filter(Boolean)];
    }
  } else if (typeof commandOrArgs === 'string') {
    tokenGroups = splitShellSegments(commandOrArgs).map(tokenizeCommandArgs);
  }
  const base = root ? resolve(root) : process.cwd();
  const out = [];
  const seen = new Set();
  const pushPath = (rawVal) => {
    const cleaned = String(rawVal || '').trim().replace(/^["']|["']$/g, '');
    if (!cleaned || cleaned.startsWith('-')) return;
    const abs = isAbsolute(cleaned) ? resolve(cleaned) : resolve(base, cleaned);
    const key = normalizePathKey(abs);
    if (!seen.has(key)) {
      seen.add(key);
      out.push(abs);
    }
  };
  for (const tokens of tokenGroups) {
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      const eqMatch = tok.match(EXPLICIT_OUT_EQ_RE);
      if (eqMatch) {
        pushPath(eqMatch[1]);
        continue;
      }
      if (EXPLICIT_OUT_FLAG_RE.test(tok) && i + 1 < tokens.length) {
        pushPath(tokens[++i]);
      }
    }
  }
  return out;
}

function normalizeEvidencePlatformToken(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return null;
  const stripped = s.startsWith('full-accept-') ? s.slice('full-accept-'.length) : s;
  if (stripped === 'all' || stripped === 'runtime' || stripped === 'full-accept') return null;
  if (stripped === 'windows' || stripped === 'win32' || stripped === 'tauri' || stripped === 'electron' || stripped === 'desktop') {
    return 'desktop';
  }
  if (stripped === 'android' || stripped === 'mobile') return 'android';
  if (stripped === 'web' || stripped === 'browser') return 'web';
  if (stripped === 'server' || stripped === 'backend') return 'server';
  if (stripped === 'ios') return 'ios';
  return null;
}

function detectEvidenceFilePlatforms(fileName, doc, rawHead) {
  const plats = new Set();
  const structuredTokens = [];
  if (typeof doc?.platform === 'string') structuredTokens.push(doc.platform);
  if (Array.isArray(doc?.coveredPlatforms)) structuredTokens.push(...doc.coveredPlatforms);
  for (const tok of structuredTokens) {
    const norm = normalizeEvidencePlatformToken(tok);
    if (norm) plats.add(norm);
  }
  const blob = `${fileName || ''} ${String(rawHead || '').slice(0, 2000)}`;
  if (/(?:android|apk|aab|adb\b|gradle|mobile|autotest|手机)/i.test(blob)) plats.add('android');
  if (/(?:desktop|windows|win32|tauri|electron|webview2|\.exe\b|ui-probe|src-tauri|桌面)/i.test(blob)) plats.add('desktop');
  if (/(?:\bweb\b|playwright|cypress|browser|localhost:\d+)/i.test(blob)) plats.add('web');
  if (/(?:\bserver\b|backend|api-test|systemd)/i.test(blob)) plats.add('server');
  if (/(?:\bios\b|iphone|ipad|xcrun|xcodebuild|simulator)/i.test(blob)) plats.add('ios');
  return [...plats];
}

function inspectEvidenceDocFailure(doc, displayName) {
  if (!doc || typeof doc !== 'object') return null;
  if (doc.exitCode !== undefined && Number(doc.exitCode) !== 0) {
    return `证据文件 ${displayName} 记录 exitCode=${doc.exitCode}`;
  }
  if (doc.ok === false || doc.passed === false) {
    return `证据文件 ${displayName} 记录失败状态`;
  }
  if (typeof doc.failed === 'number' && doc.failed > 0) {
    return `证据文件 ${displayName} 记录 failed=${doc.failed}`;
  }
  return null;
}

export function checkRecentEvidenceFailure(root, sinceMs, opts = {}) {
  const explicitPaths = Array.isArray(opts?.explicitOutputPaths) ? opts.explicitOutputPaths.filter(Boolean) : [];
  if (explicitPaths.length > 0) {
    for (const p of explicitPaths) {
      if (!existsSync(p)) continue;
      let raw = '';
      try {
        const st = statSync(p);
        if (!st.isFile() || st.size >= 2 * 1024 * 1024) continue;
        raw = readFileSync(p, 'utf8');
      } catch {
        continue;
      }
      const doc = safeJsonParse(raw, null);
      const failure = inspectEvidenceDocFailure(doc, basename(p));
      if (failure) return failure;
    }
    return null;
  }

  const evDir = join(root, '.audit', 'evidence');
  if (!existsSync(evDir)) return null;
  let names = [];
  try {
    names = readdirSync(evDir).filter((f) => f.endsWith('.json'));
  } catch {
    return null;
  }

  const targetPlatforms = new Set();
  if (Array.isArray(opts?.coveredPlatforms)) {
    for (const p of opts.coveredPlatforms) {
      const norm = normalizeEvidencePlatformToken(p);
      if (norm) targetPlatforms.add(norm);
    }
  }
  if (opts?.platform) {
    const norm = normalizeEvidencePlatformToken(opts.platform);
    if (norm) targetPlatforms.add(norm);
  }

  const latestPassMap = {};
  if (opts?.latestPassAtByPlatform && typeof opts.latestPassAtByPlatform === 'object') {
    for (const [k, v] of Object.entries(opts.latestPassAtByPlatform)) {
      const ts = Number(v || 0);
      if (ts <= 0) continue;
      const norm = normalizeEvidencePlatformToken(k);
      const mapKey = norm || (String(k).toLowerCase() === 'runtime' ? 'runtime' : null);
      if (mapKey) latestPassMap[mapKey] = Math.max(latestPassMap[mapKey] || 0, ts);
    }
  }

  const entries = [];
  for (const f of names) {
    const full = join(evDir, f);
    try {
      const st = statSync(full);
      if (st.mtimeMs >= sinceMs - 2000 && st.size < 512 * 1024) {
        entries.push({ name: f, full, mtimeMs: st.mtimeMs, size: st.size });
      }
    } catch {}
  }
  entries.sort((a, b) => b.mtimeMs - a.mtimeMs);
  for (const item of entries.slice(0, 16)) {
    let raw = '';
    try {
      raw = readFileSync(item.full, 'utf8');
    } catch {
      continue;
    }
    const doc = safeJsonParse(raw, null);
    if (!doc || typeof doc !== 'object') continue;

    const evPlats = detectEvidenceFilePlatforms(item.name, doc, raw);
    if (targetPlatforms.size > 0 && evPlats.length > 0 && !evPlats.some((p) => targetPlatforms.has(p))) {
      continue;
    }

    if (Object.keys(latestPassMap).length > 0) {
      if (evPlats.length > 0 && evPlats.every((p) => Number(latestPassMap[p] || 0) > item.mtimeMs)) {
        continue;
      }
      if (evPlats.length === 0 && targetPlatforms.size > 0 && [...targetPlatforms].every((p) => Number(latestPassMap[p] || 0) > item.mtimeMs)) {
        continue;
      }
      if (evPlats.length === 0 && targetPlatforms.size === 0 && Number(latestPassMap.runtime || 0) > item.mtimeMs) {
        continue;
      }
    }

    const failure = inspectEvidenceDocFailure(doc, item.name);
    if (failure) return failure;
  }
  return null;
}

function collectLatestPassAtByPlatform(root, sinceMs, currentTreeDigest, invalidatedAt = 0) {
  const passMap = {};
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return passMap;
  let names = [];
  try {
    names = readdirSync(auditDir).filter((f) => /^runtime-verify-.+\.json$/i.test(f));
  } catch {
    return passMap;
  }
  for (const name of names) {
    const rp = join(auditDir, name);
    let doc = null;
    try {
      doc = safeJsonParse(readFileSync(rp, 'utf8'), null);
    } catch {
      continue;
    }
    if (!doc || !verifyReceiptSignature(doc)) continue;
    if (doc.ok !== true || Number(doc.exitCode) !== 0) continue;
    const verifiedAt = Number(doc.verifiedAtMs || 0);
    if (verifiedAt <= 0) continue;
    if (invalidatedAt > 0 && verifiedAt <= invalidatedAt) continue;
    if (sinceMs > 0 && verifiedAt < sinceMs - 1500) continue;
    if (currentTreeDigest && doc.treeDigest && doc.treeDigest !== currentTreeDigest) continue;
    if (doc.artifactPath && doc.artifactSha256 && existsSync(doc.artifactPath)) {
      const actualSha = sha256File(doc.artifactPath);
      if (actualSha && actualSha !== doc.artifactSha256) continue;
    }
    const platTokens = [
      doc.platform,
      ...(Array.isArray(doc.coveredPlatforms) ? doc.coveredPlatforms : []),
    ];
    let recordedSpecific = false;
    for (const p of platTokens) {
      const norm = normalizeEvidencePlatformToken(p);
      if (norm) {
        passMap[norm] = Math.max(passMap[norm] || 0, verifiedAt);
        recordedSpecific = true;
      }
    }
    if (!recordedSpecific) {
      passMap.runtime = Math.max(passMap.runtime || 0, verifiedAt);
    }
  }
  return passMap;
}

function receiptCoversPlatform(doc, requestedPlatform) {
  if (requestedPlatform === 'full-accept') return doc.scope === 'full-accept';
  if (requestedPlatform.startsWith('full-accept-')) {
    const targetPlat = requestedPlatform.slice('full-accept-'.length);
    if (doc.scope !== 'full-accept') return false;
    if (doc.platform === requestedPlatform || doc.platform === targetPlat) return true;
    return Array.isArray(doc.coveredPlatforms) && doc.coveredPlatforms.includes(targetPlat);
  }
  if (requestedPlatform === 'runtime') return true;
  if (doc.platform === requestedPlatform) return true;
  if (Array.isArray(doc.coveredPlatforms)) {
    return doc.coveredPlatforms.includes(requestedPlatform);
  }
  return false;
}

function hasStructuredEvidenceMetrics(doc) {
  if (verifyReceiptSignature(doc)) return true;
  if (doc.exitCode !== 0) return false;
  if (typeof doc.durationMs === 'number' && doc.durationMs >= 0) return true;
  if (typeof doc.passed === 'number' && doc.passed > 0) return true;
  if (typeof doc.total === 'number' && doc.total > 0) return true;
  if (Array.isArray(doc.checks) && doc.checks.length > 0) return true;
  if (Array.isArray(doc.scenarios) && doc.scenarios.length > 0) return true;
  if (Array.isArray(doc.steps) && doc.steps.length > 0) return true;
  return false;
}

function inspectValidRuntimeProofOnDisk(root, platform, sinceMs, currentTreeDigest, invalidatedAt = 0) {
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return { ok: false, reason: 'NO_AUDIT_DIR' };

  const receiptCandidates = [];
  if (platform === 'full-accept') {
    receiptCandidates.push(join(auditDir, 'runtime-verify-full-accept.json'));
  } else if (platform.startsWith('full-accept-')) {
    receiptCandidates.push(join(auditDir, `runtime-verify-${platform}.json`));
    receiptCandidates.push(join(auditDir, 'runtime-verify-full-accept.json'));
  } else {
    receiptCandidates.push(join(auditDir, `runtime-verify-${platform}.json`));
    receiptCandidates.push(join(auditDir, `runtime-verify-full-accept-${platform}.json`));
    receiptCandidates.push(join(auditDir, 'runtime-verify-full-accept.json'));
    if (platform === 'runtime') {
      for (const p of ['desktop', 'android', 'web', 'server']) {
        receiptCandidates.push(
          join(auditDir, `runtime-verify-full-accept-${p}.json`),
          join(auditDir, `runtime-verify-${p}.json`),
        );
      }
    }
  }

  const loadedCandidates = [];
  for (const rp of [...new Set(receiptCandidates)]) {
    if (!existsSync(rp)) continue;
    const doc = safeJsonParse(readFileSync(rp, 'utf8'), null);
    if (!doc) continue;
    if (!verifyReceiptSignature(doc)) {
      return { ok: false, reason: `SIGNATURE_INVALID:${basename(rp)}（疑似手改伪造回执）` };
    }
    loadedCandidates.push({ rp, doc, verifiedAt: Number(doc.verifiedAtMs || 0) });
  }
  loadedCandidates.sort((a, b) => b.verifiedAt - a.verifiedAt);

  let lastRejectReason = null;
  for (const { rp, doc, verifiedAt } of loadedCandidates) {
    if (!receiptCoversPlatform(doc, platform)) {
      lastRejectReason = `PLATFORM_NOT_COVERED:${basename(rp)} 未覆盖 ${platform}`;
      continue;
    }
    if (doc.ok !== true || Number(doc.exitCode) !== 0) {
      return { ok: false, reason: `RECEIPT_FAILED:${basename(rp)}` };
    }
    if (invalidatedAt > 0 && verifiedAt <= invalidatedAt) {
      return { ok: false, reason: `RECEIPT_INVALIDATED_BY_ABORT:${basename(rp)} 已被验证强杀/中断水印作废` };
    }
    if (sinceMs > 0 && verifiedAt < sinceMs - 1500) {
      lastRejectReason = `RECEIPT_STALE:${basename(rp)} 早于最新改码或构建`;
      continue;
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

  if (platform === 'full-accept' || platform.startsWith('full-accept-')) {
    return { ok: false, reason: lastRejectReason || `NO_FRESH_FULL_ACCEPT_ROBOT_PROOF:${platform}` };
  }

  const evDir = join(auditDir, 'evidence');
  if (existsSync(evDir)) {
    let names = [];
    try {
      names = readdirSync(evDir).filter((f) => f.endsWith('.json'));
    } catch {}
    const files = [];
    for (const f of names) {
      const full = join(evDir, f);
      try {
        const st = statSync(full);
        if (st.mtimeMs >= sinceMs - 1500 && (invalidatedAt <= 0 || st.mtimeMs > invalidatedAt) && st.size < 512 * 1024) {
          files.push({ name: f, full, mtimeMs: st.mtimeMs, size: st.size });
        }
      } catch {}
    }
    files.sort((a, b) => b.mtimeMs - a.mtimeMs);

    for (const item of files.slice(0, 12)) {
      if (AD_HOC_LOCAL_PROBE_RE.test(item.name) || /\bprobe-/i.test(item.name)) continue;
      let raw = '';
      try {
        raw = readFileSync(item.full, 'utf8');
      } catch {
        continue;
      }
      const doc = safeJsonParse(raw, null);
      if (!doc || typeof doc !== 'object') continue;
      if (doc.adHoc === true || doc.partial === true) continue;

      const rawJson = JSON.stringify(doc).slice(0, 4000);
      if (AD_HOC_LOCAL_PROBE_RE.test(rawJson) || /["'](?:\.audit[\\/])?probe-/i.test(rawJson)) continue;

      const explicitFail =
        (doc.exitCode !== undefined && Number(doc.exitCode) !== 0) ||
        doc.ok === false ||
        doc.passed === false ||
        (typeof doc.failed === 'number' && doc.failed > 0);
      if (explicitFail) continue;

      if (!hasStructuredEvidenceMetrics(doc)) continue;

      const blob = `${item.name} ${rawJson.slice(0, 2000)}`;
      const detectedPlats = detectPlatformFromText(blob);
      if (platform === 'runtime' || detectedPlats.length === 0 || detectedPlats.includes(platform)) {
        return { ok: true, source: 'evidence_json', path: item.full, doc };
      }
    }
  }

  return { ok: false, reason: lastRejectReason || `NO_FRESH_RUNTIME_PROOF:${platform}` };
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
  const robotCmds = collectRobotConfigEntries(profile).map((e) => e.cmd);
  if (robotCmds.length > 0 && commandMatchesSuiteList(cmd, robotCmds)) return true;
  return false;
}

function requiresRuntimeVerify(root, profile, state, requiredPlats = []) {
  if ((state.deliveredToDesktopAt || 0) > 0) return true;
  if (requiredPlats.length > 0) return true;
  if ((state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 && (state.builtPlatforms || []).some((p) => p === 'desktop' || p === 'android')) {
    return true;
  }
  const realPlats = detectProjectRealPlatforms(root, profile);
  if (realPlats.some((p) => p === 'desktop' || p === 'android') && (state.codeMutatedAt || 0) > 0) {
    return true;
  }
  if (collectRobotConfigEntries(profile).length > 0) return true;
  const fullAcceptCmds = [
    ...(Array.isArray(profile?.commands?.fullAccept) ? profile.commands.fullAccept : []),
    ...(Array.isArray(profile?.commands?.accept) ? profile.commands.accept : []),
  ].filter((c) => String(c || '').trim().length > 0);
  const byPlatCfg = profile?.commands?.fullAcceptByPlatform;
  const hasFullAcceptByPlat = Boolean(
    byPlatCfg &&
    typeof byPlatCfg === 'object' &&
    Object.values(byPlatCfg).some(
      (arr) => Array.isArray(arr) && arr.some((c) => String(c || '').trim().length > 0),
    ),
  );
  if (fullAcceptCmds.length > 0 || hasFullAcceptByPlat) return true;
  const scriptsDir = join(root, 'scripts');
  if (existsSync(scriptsDir)) {
    try {
      if (readdirSync(scriptsDir).some((f) => SCRIPTS_ROBOT_FILE_RE.test(f))) return true;
    } catch {}
  }
  if (profile?.verifySkill?.name) {
    const verifyCmds = Array.isArray(profile?.commands?.verify) ? profile.commands.verify : [];
    const hasUiVerify = verifyCmds.some((c) => /(?:ui|e2e|probe|real|smoke|android|desktop)/i.test(String(c)));
    if (hasUiVerify && realPlats.length > 0) return true;
  }
  return false;
}

function isCircuitBreakerTripped(workspaceDir, state) {
  if (state?.circuitBreaker?.tripped === true) return true;
  const cbPath = join(workspaceDir, '.audit', 'gate-circuit-breaker.json');
  if (!existsSync(cbPath)) return false;
  const doc = safeJsonParse(readFileSync(cbPath, 'utf8'), null);
  return Boolean(doc && doc.tripped === true);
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
    const isHostCopyOrConfig = /(?:^|\/)(?:\.claude|\.cursor)\/(?:settings\.json|hooks\.json|tools\/studio-[^/]+\.mjs)$/i.test(norm);
    const isInsideWorkspace =
      workspaceDir &&
      normalizePathKey(absOrRelPath).startsWith(normalizePathKey(workspaceDir) + '/');
    if (isHostCopyOrConfig || !isInsideWorkspace) {
      return {
        blocked: true,
        reason: `【大师工坊自保护拦截】禁止直接修改全局监管钩子配置或门禁脚本 (${basename(norm)})！请使用正规安装/更新脚本维护，严禁自行关闭监管。`,
      };
    }
  }
  return { blocked: false };
}

function isDesktopDeliveryCommand(cmd) {
  const raw = String(cmd || '').trim();
  if (!raw) return false;
  for (const seg of unwrapSubshellCommands(raw)) {
    const { rawHead, firstWord, argsRest, rest } = extractSegmentHead(seg);
    if (!firstWord) continue;
    if (NON_BUILD_FIRST_WORDS.has(firstWord)) continue;
    if (firstWord === 'git') {
      const gitSub = stripQuotedText(argsRest).trim().split(/\s+/).find((tok) => tok && !tok.startsWith('-'));
      if (!gitSub || NON_BUILD_GIT_SUBCMDS.has(gitSub.toLowerCase())) continue;
    }

    const hasScriptCopy = SCRIPT_COPY_CALL_RE.test(rest);
    if (firstWord === 'node' && !hasScriptCopy) {
      const unquotedNode = stripQuotedText(argsRest);
      if (/(?:^|\s)--test(?:\s|$)/.test(unquotedNode)) continue;
    }

    const hasGnuInstall =
      firstWord === 'install' &&
      !rawHead.includes('.') &&
      argsRest.trim().split(/\s+/).filter((tok) => tok && !tok.startsWith('-')).length >= 2;
    const hasCopyVerb =
      SHELL_COPY_FIRST_WORDS.has(firstWord) ||
      hasGnuInstall ||
      hasScriptCopy ||
      SUBSHELL_COPY_VERB_RE.test(stripQuotedText(rest));
    if (!hasCopyVerb) continue;
    if (!DESKTOP_COPY_TARGET_RE.test(rest)) continue;
    if (DOC_ONLY_COPY_RE.test(rest) && !BINARY_ARTIFACT_RE.test(rest) && !BUILD_DIR_HINT_RE.test(rest)) {
      continue;
    }
    if (BINARY_ARTIFACT_RE.test(rest) || BUILD_DIR_HINT_RE.test(rest)) {
      return true;
    }
  }
  return false;
}

function invalidateByKill(state, now) {
  const monotonicInvalidatedAt = Math.max(now, (state.runtimeVerifyPassedAt || 0) + 1, (state.invalidatedAt || 0) + 1);
  state.invalidatedAt = monotonicInvalidatedAt;
  state.lastRuntimeVerifyFailed = true;
  state.lastRuntimeVerifyFailure = 'VERIFY_ABORTED_BY_KILL';
  state.runtimeVerifyPassedAt = 0;
  state.runtimeVerifyPlatforms = {};
  state.activeVerifyRun = null;
}

export function getFullAcceptCheckTargets(suiteInfo, requiredPlats, realPlatforms = []) {
  const targets = [];
  if (Array.isArray(requiredPlats) && requiredPlats.length > 0) {
    let hasUncoveredPlat = false;
    for (const plat of requiredPlats) {
      if (suiteInfo.byPlatform[plat]?.length > 0) {
        targets.push({ key: `full-accept-${plat}`, suites: suiteInfo.byPlatform[plat], platform: plat });
      } else {
        hasUncoveredPlat = true;
      }
    }
    if ((hasUncoveredPlat || targets.length === 0) && suiteInfo.general.length > 0) {
      targets.push({ key: 'full-accept', suites: suiteInfo.general, platform: null });
    }
    return targets;
  }

  if (suiteInfo.general.length > 0) {
    targets.push({ key: 'full-accept', suites: suiteInfo.general, platform: null });
    return targets;
  }
  for (const [plat, suites] of Object.entries(suiteInfo.byPlatform || {})) {
    if (suites.length > 0 && (realPlatforms.length === 0 || realPlatforms.includes(plat))) {
      targets.push({ key: `full-accept-${plat}`, suites, platform: plat });
    }
  }
  return targets;
}

function hasValidVerifySkillObject(val) {
  if (!val || typeof val !== 'object' || Array.isArray(val)) return false;
  return Object.values(val).some((v) => typeof v === 'string' && v.trim().length > 0);
}

function isValidVerifySkillDocument(text) {
  if (typeof text !== 'string' || !text.trim()) return false;
  const parsed = safeJsonParse(text, null);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return false;
  return hasValidVerifySkillObject(parsed.verifySkill);
}

function isValidVerifySkillReplacement(newText) {
  if (typeof newText !== 'string' || !newText.includes('verifySkill')) return false;
  if (/"?verifySkill"?\s*:\s*(?:null|false|""|''|\{\s*\}|\[\s*\])(?=\s*[,}\r\n]|$)/i.test(newText)) {
    return false;
  }
  const objMatch = newText.match(/"?verifySkill"?\s*:\s*(\{[^{}]*\})/s);
  if (objMatch) {
    const parsedObj = safeJsonParse(objMatch[1], null);
    if (parsedObj !== null) return hasValidVerifySkillObject(parsedObj);
    return /"[^"]+"\s*:\s*"[^"\s][^"]*"/.test(objMatch[1]);
  }
  return true;
}

function editMatchesTarget(editPath, targetInfo, workspaceDir) {
  if (!editPath || !targetInfo) return true;
  const abs = isAbsolute(editPath) ? resolve(editPath) : resolve(workspaceDir || process.cwd(), editPath);
  return normalizePathKey(abs) === normalizePathKey(targetInfo.abs);
}

function violatesVerifySkillPreservation(args, targetInfo = null, workspaceDir = '') {
  for (const key of ['Content', 'content', 'CodeContent']) {
    if (typeof args?.[key] === 'string' && !isValidVerifySkillDocument(args[key])) {
      return true;
    }
  }

  const checkPair = (oldText, newText) => {
    if (typeof oldText === 'string' && oldText.includes('verifySkill')) {
      return !isValidVerifySkillReplacement(typeof newText === 'string' ? newText : '');
    }
    return false;
  };

  if (checkPair(args?.TargetContent, args?.ReplacementContent ?? args?.Replacement)) return true;
  if (checkPair(args?.Target, args?.Replacement)) return true;
  if (checkPair(args?.old_string, args?.new_string)) return true;

  if (Array.isArray(args?.ReplacementChunks)) {
    for (const chunk of args.ReplacementChunks) {
      if (checkPair(chunk?.TargetContent, chunk?.ReplacementContent ?? chunk?.Replacement)) {
        return true;
      }
    }
  }

  if (Array.isArray(args?.edits)) {
    for (const e of args.edits) {
      if (!e || typeof e !== 'object') continue;
      if (typeof e.path === 'string' && e.path.trim() && !editMatchesTarget(e.path.trim(), targetInfo, workspaceDir)) {
        continue;
      }
      if (typeof e.create === 'string' && !isValidVerifySkillDocument(e.create)) {
        return true;
      }
      if (checkPair(e.old_string, e.new_string)) return true;
      if (checkPair(e.target, e.replacement)) return true;
      if (Array.isArray(e.hunks)) {
        for (const h of e.hunks) {
          if (checkPair(h?.target, h?.replacement)) return true;
        }
      }
    }
  }

  return false;
}

export function evaluatePreToolGate(payload) {
  const toolName = getToolName(payload);
  const workspaceDir = resolveWorkspaceDir(payload);
  const args = getToolArgs(payload);

  if (SUBAGENT_TOOL_NAMES.has(toolName)) {
    const statePath = resolveWorkspaceStatePath(workspaceDir);
    const state = loadGateState(statePath, workspaceDir);
    const now = Date.now();
    prunePendingSubagents(state, now);
    const convId = getConversationId(payload);
    if (convId && !state.knownSubagentConversationIds.includes(convId)) {
      state.parentConversationId = convId;
    }
    const role = extractSubagentRoleFromArgs(args);
    state.pendingSubagentCalls.push({ role: role || null, startedAt: now });
    state.pendingSubagentCalls = state.pendingSubagentCalls.slice(-30);
    saveGateState(statePath, state);
    return { decision: 'allow' };
  }

  if (WRITE_TOOL_NAMES.has(toolName)) {
    const targets = extractEditedPaths(args, workspaceDir);
    for (const t of targets) {
      const chk = isProtectedWritePath(t.abs, workspaceDir);
      if (chk.blocked) {
        logGateEvent({ event: 'pre-tool-deny', rule: 'PROTECTED_FILE_TAMPER', toolName, target: t.rel });
        return { decision: 'deny', reason: chk.reason };
      }
      if (/(?:^|\/)\.agents\/studio-project\.json$/i.test(t.rel) && violatesVerifySkillPreservation(args, t, workspaceDir)) {
        logGateEvent({ event: 'pre-tool-deny', rule: 'STRIP_VERIFY_SKILL', target: t.rel });
        return {
          decision: 'deny',
          reason: '【大师工坊防篡改拦截】禁止清空或移除 .agents/studio-project.json 中的 verifySkill 配置！',
        };
      }
    }
    return { decision: 'allow' };
  }

  const cmds = getCommandList(args);
  if (cmds.length === 0) return { decision: 'allow' };

  const statePath = resolveWorkspaceStatePath(workspaceDir);
  const state = loadGateState(statePath, workspaceDir);
  const fp = captureWorkspaceGitFingerprint(workspaceDir);
  let stateDirty = false;
  if (!state.baselineTreeDigest && fp.digest) {
    state.baselineTreeDigest = fp.digest;
    state.baselineCapturedAt = Date.now();
    stateDirty = true;
  }

  const profile = loadStudioProjectProfile(workspaceDir);
  const suiteInfo = discoverFullAcceptSuitesByPlatform(workspaceDir, profile);
  const realPlatforms = detectProjectRealPlatforms(workspaceDir, profile);
  const cbTripped = isCircuitBreakerTripped(workspaceDir, state);
  const requiredFreshSince = getRequiredFreshSince(state);
  const tauriProject = isTauriProject(workspaceDir);

  for (const cmd of cmds) {
    for (const seg of unwrapSubshellCommands(cmd)) {
      const head = extractSegmentHead(seg);
      const unquotedSeg = stripQuotedText(seg);
      const isSafeGit =
        head.firstWord === 'git' &&
        (() => {
          const gitSub = stripQuotedText(head.argsRest).trim().split(/\s+/).find((tok) => tok && !tok.startsWith('-'));
          return !gitSub || NON_BUILD_GIT_SUBCMDS.has(gitSub.toLowerCase());
        })();
      const skipPassive = NON_BUILD_FIRST_WORDS.has(head.firstWord) || isSafeGit;

      if (!skipPassive) {
        for (const r of GENERIC_DANGER_RULES) {
          const hit =
            r.kind === 'rm'
              ? (head.firstWord === 'rm' || head.firstWord === 'sudo') && r.re.test(seg)
              : r.re.test(unquotedSeg);
          if (hit) {
            if (stateDirty) saveGateState(statePath, state);
            return { decision: 'deny', reason: r.reason };
          }
        }
      }

      const segHasWrite = SHELL_EXPLICIT_WRITE_RE.test(seg) || SHELL_REDIRECT_RE.test(unquotedSeg);
      if (!isTrustedNodeToolSegment(head, unquotedSeg) && segHasWrite) {
        if (/(?:verify-pass-|verify-latest-|delivery-qualified-|runtime-verify-|gate-circuit-breaker|studio-gate-states)/i.test(seg)) {
          if (stateDirty) saveGateState(statePath, state);
          logGateEvent({ event: 'pre-tool-deny', rule: 'SHELL_TAMPER_GATE_EVIDENCE', workspaceDir });
          return {
            decision: 'deny',
            reason: '【大师工坊防篡改拦截】禁止通过 Shell 直接写入、伪造或删除门禁验证证据/熔断状态文件！请正规运行 `studio-engine.mjs` 或 `studio-delivery-gate-hook.mjs --run-verified`。',
          };
        }
        if (
          /(?:\.gemini[\\/]config[\\/](?:hooks\.json|tools[\\/]studio-)|\.claude[\\/](?:settings\.json|tools[\\/]studio-)|\.cursor[\\/](?:hooks\.json|tools[\\/]studio-))/i.test(seg) &&
          !isTrustedInstallerSegment(head, unquotedSeg)
        ) {
          if (stateDirty) saveGateState(statePath, state);
          logGateEvent({ event: 'pre-tool-deny', rule: 'SHELL_TAMPER_GLOBAL_HOOKS', workspaceDir });
          return {
            decision: 'deny',
            reason: '【大师工坊自保护拦截】禁止通过 Shell 篡改或禁用全局监管钩子配置！请仅使用官方安装/升级脚本。',
          };
        }
        if (/(?:Remove-Item|\brm\b|\bdel\b|\berase\b|unlink(?:Sync)?|rmSync|os\.(?:remove|unlink))[^\r\n]*studio-project\.json/i.test(seg)) {
          if (stateDirty) saveGateState(statePath, state);
          return {
            decision: 'deny',
            reason: '【大师工坊防篡改拦截】禁止删除 .agents/studio-project.json 逃避项目研发治理门禁！',
          };
        }
      }

      if (!skipPassive && tauriProject) {
        const isBareCargoRelease =
          /\bcargo\s+(?:build|b|rustc)\b/i.test(unquotedSeg) &&
          /(?:--release\b|-r\b|--profile(?:=|\s+)release\b)/i.test(unquotedSeg) &&
          !/\btauri\s+build\b/i.test(unquotedSeg) &&
          !/--features(?:=|\s+)["']?[^\r\n"']*custom-protocol/i.test(seg) &&
          !/\bcargo\s+test\b/i.test(unquotedSeg);
        if (isBareCargoRelease) {
          if (stateDirty) saveGateState(statePath, state);
          logGateEvent({ event: 'pre-tool-deny', rule: 'TAURI_BARE_CARGO_RELEASE', workspaceDir, cmd: cmd.slice(0, 180) });
          return {
            decision: 'deny',
            reason:
              '【大师工坊物理防呆拦截】检测到当前为 Tauri 桌面项目，禁止使用裸 `cargo build --release`！裸编译会漏掉 `custom-protocol` 嵌入式前端资源，编出连开发端口的黑屏空壳程序。请改用 `npx tauri build --no-bundle` 或项目正式构建脚本。',
          };
        }
      }
    }

    const buildCls = classifyBuildOrReleaseCommand(cmd, profile);

    if (buildCls.kind === 'formal_release') {
      if (cbTripped) {
        if (stateDirty) saveGateState(statePath, state);
        logGateEvent({ event: 'pre-tool-deny', rule: 'CIRCUIT_BREAKER_BLOCKS_FORMAL_RELEASE', workspaceDir });
        return {
          decision: 'deny',
          reason: '【大师工坊物理拦截 · 熔断红灯未解除】上轮门禁触发防死循环熔断，仍有未闭环红灯（.audit/gate-circuit-breaker.json），严禁执行正式发版！请先逐项补齐验收并通过全绿 Stop 终审。',
        };
      }
      if (suiteInfo.all.length > 0) {
        let relPlats = buildCls.platforms.filter((p) => realPlatforms.length === 0 || realPlatforms.includes(p));
        if (relPlats.length === 0) relPlats = computeRequiredPlatforms(workspaceDir, profile, state, fp);
        if (relPlats.length === 0) relPlats = [...realPlatforms];
        const targets = getFullAcceptCheckTargets(suiteInfo, relPlats, realPlatforms);
        for (const tgt of targets) {
          const fullProof = inspectValidRuntimeProofOnDisk(workspaceDir, tgt.key, requiredFreshSince, fp.digest, state.invalidatedAt || 0);
          if (!fullProof.ok) {
            if (stateDirty) saveGateState(statePath, state);
            logGateEvent({ event: 'pre-tool-deny', rule: 'FORMAL_RELEASE_BEFORE_FULL_ACCEPT_ROBOT', workspaceDir, strict: buildCls.strictNoOverride, cmd: cmd.slice(0, 140) });
            const platArg = tgt.platform ? ` --platform ${tgt.platform}` : '';
            const exitHint = buildCls.strictNoOverride
              ? `此为硬正式发版命令（\`STUDIO_TEST_BUILD=1\` 不可绕过），必须先经 \`--run-verified --scope full-accept${platArg}\` 跑通全功能验收机器人 100% 全绿后再发版。`
              : `双路出口：① 若只需打测试/候选包以便自测，请加 \`--test\` / \`--debug\` 或前置 \`STUDIO_TEST_BUILD=1\` 走候选构建；② 若要正式构建发版，请先经 \`--run-verified --scope full-accept${platArg}\` 跑通全功能验收机器人 100% 全绿！`;
            return {
              decision: 'deny',
              reason: `【大师工坊物理拦截 · 未过全功能验收机器人禁止发布正式版】必须先由 AI 完整跑通本项目全功能验收机器人（${tgt.suites.join(' / ')}）并达到 100% 全绿（当前状态: ${fullProof.reason}）！${exitHint}`,
            };
          }
        }
      }
    }

    if (isDesktopDeliveryCommand(cmd)) {
      if (cbTripped) {
        if (stateDirty) saveGateState(statePath, state);
        logGateEvent({ event: 'pre-tool-deny', rule: 'CIRCUIT_BREAKER_BLOCKS_DESKTOP_COPY', workspaceDir });
        return {
          decision: 'deny',
          reason: '【大师工坊物理拦截 · 熔断红灯未解除】上轮门禁触发防死循环熔断，仍有未闭环红灯（.audit/gate-circuit-breaker.json），严禁向桌面复制交付测试版！请先逐项修通验收。',
        };
      }
      const hasGitDrift = Boolean(fp.digest && state.baselineTreeDigest && fp.digest !== state.baselineTreeDigest);
      const copyPlats = detectPlatformFromText(cmd);
      const targetPlat = copyPlats.includes('android') && !copyPlats.includes('desktop') ? 'android' : 'desktop';

      if (state.lastRuntimeVerifyFailed) {
        if (stateDirty) saveGateState(statePath, state);
        logGateEvent({ event: 'pre-tool-deny', rule: 'DESKTOP_COPY_AFTER_VERIFY_FAIL', workspaceDir });
        return {
          decision: 'deny',
          reason: `【大师工坊物理拦截】上一次真机/运行态验证已失败（${state.lastRuntimeVerifyFailure || '命令报错'}），严禁在未修通并重跑绿灯前把可执行产物复制到桌面交付！`,
        };
      }

      const reqPlats = computeRequiredPlatforms(workspaceDir, profile, state, fp);
      if (requiredFreshSince > 0 || hasGitDrift || requiresRuntimeVerify(workspaceDir, profile, state, reqPlats)) {
        const diskProof = inspectValidRuntimeProofOnDisk(workspaceDir, targetPlat, requiredFreshSince, fp.digest, state.invalidatedAt || 0);
        if (!diskProof.ok) {
          if (stateDirty) saveGateState(statePath, state);
          logGateEvent({ event: 'pre-tool-deny', rule: 'DESKTOP_COPY_BEFORE_RUNTIME_VERIFY', workspaceDir, targetPlat, detail: diskProof.reason });
          return {
            decision: 'deny',
            reason: `【大师工坊物理拦截】禁止将未经本轮最终构建后真机验证的 ${targetPlat} 产物复制到桌面（原因: ${diskProof.reason}）！请先用 \`node "${join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs')}" --run-verified --platform ${targetPlat} --project "${workspaceDir}" --artifact "<最终产物路径>" -- <真机探针命令>\` 实测通过后再投放桌面。`,
          };
        }
        if (suiteInfo.all.length > 0) {
          const targets = getFullAcceptCheckTargets(suiteInfo, [targetPlat], realPlatforms);
          for (const tgt of targets) {
            const fullProof = inspectValidRuntimeProofOnDisk(workspaceDir, tgt.key, requiredFreshSince, fp.digest, state.invalidatedAt || 0);
            if (!fullProof.ok) {
              if (stateDirty) saveGateState(statePath, state);
              logGateEvent({ event: 'pre-tool-deny', rule: 'DESKTOP_COPY_BEFORE_FULL_ACCEPT_ROBOT', workspaceDir, suites: tgt.suites });
              return {
                decision: 'deny',
                reason: `【大师工坊物理拦截 · 严禁跳过全功能测试机器人】检测到本项目已内置全功能自动验收套件（${tgt.suites.join(' / ')}），禁止只用局部小脚本敷衍就把测试版放到桌面！请先通过 \`--run-verified --scope full-accept\` 完整跑通全功能机器人且 100% 全绿后再投放桌面！`,
              };
            }
          }
        }
      }

      if (profile && (requiredFreshSince > 0 || hasGitDrift)) {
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
          if (stateDirty) saveGateState(statePath, state);
          logGateEvent({ event: 'pre-tool-deny', rule: 'DESKTOP_COPY_BEFORE_FREEZE_VERIFY', workspaceDir, taskId });
          return {
            decision: 'deny',
            reason: `【大师工坊物理拦截】当前项目已接入大师工坊治理体系，向桌面投放测试版前必须先对最终代码跑通 \`studio-engine.mjs freeze-and-verify\` 并生成有效通过记录（.audit/verify-pass-${taskId || '<taskId>'}.json），严禁跳过治理引擎直接交付桌面产物！`,
          };
        }
      }
    }

    if (
      matchesProjectVerifyCommand(cmd, profile) ||
      commandMatchesFullAcceptSuite(cmd, suiteInfo.all) ||
      /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd)
    ) {
      state.activeVerifyRun = { startedAt: Date.now(), cmd: cmd.slice(0, 200) };
      stateDirty = true;
    }
  }

  if (stateDirty) saveGateState(statePath, state);
  return { decision: 'allow' };
}

function recordWriterConversation(state, convId, payload = null, now = Date.now()) {
  if (!convId) return;
  const id = String(convId);
  if (payload && isSubagentFromTranscript(payload)) {
    state.knownSubagentConversationIds = [...new Set([...state.knownSubagentConversationIds, id])].slice(-60);
    return;
  }
  if (state.knownSubagentConversationIds.includes(id)) return;
  if (state.parentConversationId && id !== state.parentConversationId && hasActivePendingSubagent(state, now)) {
    state.knownSubagentConversationIds = [...new Set([...state.knownSubagentConversationIds, id])].slice(-60);
    return;
  }
  if (payload && isParentSessionFromTranscript(payload)) {
    state.parentConversationId = id;
    state.knownSubagentConversationIds = (state.knownSubagentConversationIds || []).filter((x) => x !== id);
  }
  if (!state.writerConversationIds.includes(id)) {
    state.writerConversationIds = [...state.writerConversationIds, id].slice(-20);
  }
}

function recordCodeMutation(state, files, now, convId, realPlatforms, payload = null) {
  if (!state.cycleStartAt) state.cycleStartAt = now;
  if (!state.firstCodeMutatedAt) state.firstCodeMutatedAt = now;
  state.codeMutatedAt = now;
  state.mutatedFiles = [...new Set([...(state.mutatedFiles || []), ...(files || [])])].slice(-80);
  state.freezePassedAt = 0;
  state.deliveryPassedAt = 0;
  state.anyTestPassedAt = 0;
  state.runtimeVerifyPassedAt = 0;
  state.runtimeVerifyPlatforms = {};
  state.stopBlockCount = 0;
  recordWriterConversation(state, convId, payload, now);
  for (const f of files || []) {
    for (const p of detectPlatformFromPath(f)) {
      if ((realPlatforms.length === 0 || realPlatforms.includes(p)) && !state.builtPlatforms.includes(p)) {
        state.builtPlatforms.push(p);
      }
    }
  }
}

export function evaluatePostToolGate(payload) {
  const toolName = getToolName(payload);
  const workspaceDir = resolveWorkspaceDir(payload);
  const args = getToolArgs(payload);
  const hasError = Boolean(payload?.error && String(payload.error).trim());

  const isWrite = WRITE_TOOL_NAMES.has(toolName);
  const isExec = EXEC_TOOL_NAMES.has(toolName);
  const isSubagent = SUBAGENT_TOOL_NAMES.has(toolName);
  const isManageTask = MANAGE_TASK_TOOL_NAMES.has(toolName);
  if (!isWrite && !isExec && !isSubagent && !isManageTask) {
    return {};
  }

  const statePath = resolveWorkspaceStatePath(workspaceDir);
  const state = loadGateState(statePath, workspaceDir);
  state.workspaceDir = workspaceDir;
  const now = Date.now();
  const fp = captureWorkspaceGitFingerprint(workspaceDir);
  let changed = false;

  if (!state.baselineTreeDigest && fp.digest) {
    state.baselineTreeDigest = fp.digest;
    state.baselineCapturedAt = now;
    changed = true;
  }

  const hadBgSuspend = (state.bgSuspend?.count || 0) > 0;
  state.bgSuspend = { count: 0, firstAt: 0, lastAt: 0, lastToolAt: now };
  if (hadBgSuspend) changed = true;

  if (isManageTask) {
    const action = String(args?.Action || args?.action || '').toLowerCase();
    if (action === 'kill') {
      invalidateByKill(state, now);
      changed = true;
      logGateEvent({ event: 'post-tool-kill-invalidate', toolName, workspaceDir, invalidatedAt: state.invalidatedAt });
    }
    if (changed) saveGateState(statePath, state);
    return {};
  }

  if (isSubagent) {
    const convId = getConversationId(payload);
    if (convId && !state.knownSubagentConversationIds.includes(convId)) {
      state.parentConversationId = convId;
    }
    const childIds = extractSubagentConversationIds(payload);
    if (childIds.length > 0) {
      state.knownSubagentConversationIds = [...new Set([...state.knownSubagentConversationIds, ...childIds])].slice(-60);
    }

    const role = extractSubagentRoleFromArgs(args);
    prunePendingSubagents(state, now);
    if (state.pendingSubagentCalls.length > 0) {
      const idx = role ? state.pendingSubagentCalls.findIndex((p) => p.role === role) : 0;
      state.pendingSubagentCalls.splice(idx >= 0 ? idx : 0, 1);
    }
    if (role) {
      if (!state.cycleStartAt) state.cycleStartAt = now;
      const entry = state.subagents[role] || createEmptySubagentEntry();
      if (hasSubagentResultError(payload)) {
        entry.lastErrorAt = now;
      } else {
        entry.lastOkAt = now;
        entry.count = (entry.count || 0) + 1;
        entry.lastTreeDigest = fp.digest || null;
        if (role === 'pstack-comment-sicko') {
          const curSubstantive = [...new Set([...(state.mutatedFiles || []), ...(fp.codeChangedFiles || [])])]
            .map((f) => String(f || '').replace(/\\/g, '/'))
            .filter(isSubstantiveCodePath)
            .sort();
          entry.mutatedFilesAtAudit = curSubstantive;
        }
      }
      state.subagents[role] = entry;
    }
    saveGateState(statePath, state);
    return {};
  }

  const profile = loadStudioProjectProfile(workspaceDir);
  const realPlatforms = detectProjectRealPlatforms(workspaceDir, profile);
  const convId = getConversationId(payload);

  if (isWrite && !hasError) {
    const edited = extractEditedPaths(args, workspaceDir);
    const substantive = edited.map((e) => e.rel).filter(isSubstantiveCodePath);
    if (substantive.length > 0) {
      recordCodeMutation(state, substantive, now, convId, realPlatforms, payload);
      saveGateState(statePath, state);
      return {};
    }
    if (changed) saveGateState(statePath, state);
    return {};
  }

  if (isExec) {
    const cmds = getCommandList(args);
    if (cmds.length === 0) {
      if (changed) saveGateState(statePath, state);
      return {};
    }
    const cmd = cmds.join(' ; ');
    const suiteInfo = discoverFullAcceptSuitesByPlatform(workspaceDir, profile);

    if (KILL_CMD_RE.test(cmd) && (state.activeVerifyRun !== null || TEST_RUNNER_KILL_TARGET_RE.test(cmd))) {
      invalidateByKill(state, now);
      changed = true;
      logGateEvent({ event: 'post-tool-shell-kill-invalidate', workspaceDir, invalidatedAt: state.invalidatedAt });
    }

    if (
      state.activeVerifyRun &&
      (matchesProjectVerifyCommand(cmd, profile) ||
        commandMatchesFullAcceptSuite(cmd, suiteInfo.all) ||
        /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd))
    ) {
      state.activeVerifyRun = null;
      changed = true;
    }

    if (fp.digest && state.baselineTreeDigest && fp.digest !== state.baselineTreeDigest) {
      const prevDigest = state.lastObservedTreeDigest || state.baselineTreeDigest;
      if (fp.digest !== prevDigest) {
        changed = true;
        state.lastObservedTreeDigest = fp.digest;
        recordCodeMutation(state, fp.codeChangedFiles || [], now, convId, realPlatforms, payload);
      }
    }

    if (/studio-engine\.mjs/i.test(cmd)) {
      changed = true;
      if (/\bintake\b/i.test(cmd) && !hasError) {
        if (!state.cycleStartAt) state.cycleStartAt = now;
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

    const buildCls = classifyBuildOrReleaseCommand(cmd, profile);
    if (buildCls.kind !== 'none' && !hasError) {
      changed = true;
      if (!state.cycleStartAt) state.cycleStartAt = now;
      recordWriterConversation(state, convId, payload, now);
      const validPlats = buildCls.platforms.filter((p) => realPlatforms.length === 0 || realPlatforms.includes(p));

      let allApproved = false;
      if (buildCls.kind === 'formal_release') {
        const freshSince = getRequiredFreshSince(state);
        let relPlats = validPlats.length > 0 ? validPlats : computeRequiredPlatforms(workspaceDir, profile, state, fp);
        if (relPlats.length === 0) relPlats = [...realPlatforms];
        const relTargets = getFullAcceptCheckTargets(suiteInfo, relPlats, realPlatforms);
        if (relTargets.length > 0) {
          allApproved = relTargets.every(
            (t) => inspectValidRuntimeProofOnDisk(workspaceDir, t.key, freshSince, fp.digest, state.invalidatedAt || 0).ok,
          );
        } else if (!state.lastRuntimeVerifyFailed) {
          const checkPlats = relPlats.length > 0 ? relPlats : ['runtime'];
          allApproved = checkPlats.every(
            (p) => inspectValidRuntimeProofOnDisk(workspaceDir, p, freshSince, fp.digest, state.invalidatedAt || 0).ok,
          );
        }
      }

      if (allApproved) {
        state.lastFormalReleaseAt = now;
        state.formalReleaseTreeDigest = fp.digest || null;
      } else {
        state.lastCandidateBuildAt = now;
        state.lastBuildAt = now;
        for (const p of validPlats) {
          if (!state.builtPlatforms.includes(p)) state.builtPlatforms.push(p);
          delete state.runtimeVerifyPlatforms[p];
        }
        if (validPlats.length === 0) {
          state.runtimeVerifyPassedAt = 0;
          state.runtimeVerifyPlatforms = {};
        }
      }
      state.stopBlockCount = 0;
    }

    if (isDesktopDeliveryCommand(cmd) && !hasError) {
      changed = true;
      if (!state.cycleStartAt) state.cycleStartAt = now;
      state.deliveredToDesktopAt = now;
      state.deliveredTargets = [...new Set([...(state.deliveredTargets || []), cmd.slice(0, 512)])].slice(-10);
      recordWriterConversation(state, convId, payload, now);
    }

    if (matchesProjectVerifyCommand(cmd, profile)) {
      changed = true;
      const explicitPlatMatch = cmd.match(/--platform(?:=|\s+)["']?([a-z0-9_-]+)["']?/i);
      const explicitPlats = explicitPlatMatch
        ? [normalizeEvidencePlatformToken(explicitPlatMatch[1])].filter(Boolean)
        : [];
      const targetPlats = explicitPlats.length > 0 ? explicitPlats : detectPlatformFromText(cmd);
      const explicitOutputPaths = extractExplicitOutputPathsFromCommand(workspaceDir, cmd);
      const evidenceFail = checkRecentEvidenceFailure(workspaceDir, now - 60000, {
        coveredPlatforms: targetPlats,
        explicitOutputPaths,
      });
      if (hasError || evidenceFail) {
        state.lastRuntimeVerifyFailed = true;
        state.lastRuntimeVerifyFailure = evidenceFail || String(payload.error || 'EXIT_NON_ZERO').slice(0, 200);
        state.runtimeVerifyPassedAt = 0;
        for (const p of targetPlats) delete state.runtimeVerifyPlatforms[p];
      } else {
        const checkPlats = targetPlats.length > 0 ? targetPlats : ['runtime'];
        const freshSince = getRequiredFreshSince(state);
        for (const plat of checkPlats) {
          const proof = inspectValidRuntimeProofOnDisk(workspaceDir, plat, freshSince, fp.digest, state.invalidatedAt || 0);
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

function applyStopBlockWithCircuitBreaker(state, statePath, workspaceDir, fp, blockers, buildReason) {
  const fpKey = blockers.join('|');
  if (state.lastStopBlockFingerprint === fpKey) {
    state.stopBlockCount = (state.stopBlockCount || 0) + 1;
  } else {
    state.lastStopBlockFingerprint = fpKey;
    state.stopBlockCount = 1;
  }

  if (state.stopBlockCount > MAX_CONSECUTIVE_STOP_BLOCKS) {
    const now = Date.now();
    state.circuitBreaker = {
      tripped: true,
      trippedAt: now,
      totalTrips: (state.circuitBreaker?.totalTrips || 0) + 1,
      unresolvedBlockers: blockers.slice(0, 8),
      treeDigest: fp?.digest || null,
    };
    state.stopBlockCount = 0;
    state.lastStopBlockFingerprint = null;
    if (statePath) saveGateState(statePath, state);

    const cbDoc = {
      schema: 1,
      ok: false,
      tripped: true,
      trippedAtMs: now,
      trippedAt: new Date(now).toISOString(),
      totalTrips: state.circuitBreaker.totalTrips,
      treeDigest: fp?.digest || null,
      unresolvedBlockers: blockers.slice(0, 8),
    };
    cbDoc.integritySig = signReceiptPayload(cbDoc);
    try {
      mkdirSync(join(workspaceDir, '.audit'), { recursive: true });
      writeFileSync(join(workspaceDir, '.audit', 'gate-circuit-breaker.json'), JSON.stringify(cbDoc, null, 2) + '\n', 'utf8');
    } catch (err) {
      logGateEvent({
        event: 'circuit-breaker-io-error',
        action: 'write',
        workspaceDir,
        error: err instanceof Error ? err.message : String(err),
      });
    }

    logGateEvent({ event: 'stop-circuit-breaker-tripped', workspaceDir, totalTrips: state.circuitBreaker.totalTrips, blockersCount: blockers.length });
    return {};
  }

  if (statePath) saveGateState(statePath, state);

  logGateEvent({
    event: 'stop-block',
    workspaceDir,
    blockCount: state.stopBlockCount,
    blockersCount: blockers.length,
  });

  return {
    decision: 'continue',
    reason: buildReason(state.stopBlockCount),
  };
}

export function evaluateNonIdleStop(payload, state, workspaceDir, fp, statePath = null) {
  const now = Date.now();
  const msg = String(
    payload?.lastAssistantMessage || payload?.last_assistant_message || payload?.assistantMessage || payload?.finalResponse || '',
  );
  const requiredFreshSince = getRequiredFreshSince(state);

  if (PREMATURE_DELIVERY_CLAIM_RE.test(msg) && !WAIT_BG_DECLARE_RE.test(msg)) {
    const blocker = '【大师工坊物理停机拦截 · 严禁后台任务未完偷跑交货】检测到后台任务仍在运行（fullyIdle=false），但末条回复已宣称完工或可交付！请等待后台任务完成并核实真实结果后再交付。';
    return applyStopBlockWithCircuitBreaker(state, statePath, workspaceDir, fp, [blocker], () => blocker);
  }

  if ((state.deliveredToDesktopAt || 0) > 0) {
    const targetsBlob = (state.deliveredTargets || []).join(' ');
    const targetPlats = detectPlatformFromText(targetsBlob);
    const targetPlat = targetPlats.includes('android') && !targetPlats.includes('desktop') ? 'android' : 'desktop';
    const proof = inspectValidRuntimeProofOnDisk(workspaceDir, targetPlat, requiredFreshSince, fp?.digest || null, state.invalidatedAt || 0);
    if (!proof.ok) {
      const blocker = `【大师工坊物理停机拦截 · 未验桌面交付禁止挂起】检测到已向桌面投放 ${targetPlat} 产物但尚无新鲜真机回执（${proof.reason}），且后台任务未结束，严禁带未验产物挂起交货！`;
      return applyStopBlockWithCircuitBreaker(state, statePath, workspaceDir, fp, [blocker], () => blocker);
    }
  }

  const suspendCount = Number(state.bgSuspend?.count || 0);
  const firstAt = Number(state.bgSuspend?.firstAt || 0);
  const lastToolAt = Number(state.bgSuspend?.lastToolAt || 0);
  const timedOutIdle = firstAt > 0 && now - firstAt > MAX_BG_SUSPEND_IDLE_MS;

  if (suspendCount >= MAX_BG_SUSPEND_COUNT || timedOutIdle) {
    const blocker = `【大师工坊物理停机拦截 · 僵尸后台任务告警】后台任务挂起等待已达上限（连续挂起 ${suspendCount} 次${timedOutIdle ? '，且挂起总时长超过 15 分钟' : ''}），请立即检查并清理僵尸后台任务后继续闭环验收！`;
    return applyStopBlockWithCircuitBreaker(state, statePath, workspaceDir, fp, [blocker], () => blocker);
  }

  state.bgSuspend = {
    count: suspendCount + 1,
    firstAt: firstAt || now,
    lastAt: now,
    lastToolAt: lastToolAt || state.updatedAt || now,
  };
  if (statePath) saveGateState(statePath, state);
  logGateEvent({ event: 'stop-allow-bg-suspend', workspaceDir, suspendCount: state.bgSuspend.count });
  return {};
}

export function evaluateStopGate(payload, opts = {}) {
  if (
    payload?.isSubagent === true ||
    Boolean(payload?.parentConversationId) ||
    Boolean(payload?.subagentName) ||
    Boolean(payload?.subagentType) ||
    Boolean(payload?.agent_id && payload?.agent_type)
  ) {
    return {};
  }

  if (isSubagentFromTranscript(payload)) {
    return {};
  }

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
  const convId = getConversationId(payload);
  const isParentSession = isParentSessionFromTranscript(payload);

  if (isParentSession) {
    if (convId) {
      state.parentConversationId = convId;
      state.knownSubagentConversationIds = (state.knownSubagentConversationIds || []).filter((x) => x !== convId);
    }
  } else {
    if (convId && state.knownSubagentConversationIds.includes(convId)) {
      return {};
    }
    if (
      (state.parentConversationId &&
        convId &&
        convId !== state.parentConversationId &&
        !state.writerConversationIds.includes(convId)) ||
      (!state.parentConversationId &&
        state.writerConversationIds.length > 0 &&
        convId &&
        !state.writerConversationIds.includes(convId))
    ) {
      return {};
    }
  }

  const fp = captureWorkspaceGitFingerprint(workspaceDir);
  const hasGitCodeDrift = Boolean(
    fp.digest &&
    state.baselineTreeDigest &&
    fp.digest !== state.baselineTreeDigest &&
    (fp.codeChangedFiles || []).length > 0,
  );

  const hasWorkToVerify =
    (state.codeMutatedAt || 0) > 0 ||
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
    (state.deliveredToDesktopAt || 0) > 0 ||
    hasGitCodeDrift ||
    isCircuitBreakerTripped(workspaceDir, state);

  if (!hasWorkToVerify) {
    return {};
  }

  if (payload?.fullyIdle === false) {
    return evaluateNonIdleStop(payload, state, workspaceDir, fp, statePath);
  }

  const profile = loadStudioProjectProfile(workspaceDir);
  const latestCodeChangeAt = state.codeMutatedAt || 0;
  const requiredFreshSince = getRequiredFreshSince(state);
  const invalidatedAt = state.invalidatedAt || 0;
  const blockers = [];
  const contractInfo = profile ? findLatestTaskContract(workspaceDir) : null;

  if (profile) {
    if (!contractInfo) {
      blockers.push('【缺门禁 1 · 建单锁】项目已接入大师工坊，但未调用 `studio-engine.mjs intake` 建立本轮任务合同（.audit/contract-*.json）。');
    } else {
      const { auditDir, contract } = contractInfo;
      const taskId = contract.taskId;
      const passPath = join(auditDir, `verify-pass-${taskId}.json`);
      const latestPath = join(auditDir, `verify-latest-${taskId}.json`);
      const deliveryPath = join(auditDir, `delivery-qualified-${taskId}.json`);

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
    if (state.lastTestFailed) {
      blockers.push(`【保底门禁 · 最新测试失败】最近一次测试/校验失败（${state.lastTestFailureReason || 'EXIT_NON_ZERO'}），严禁带红灯交货。`);
    } else if ((latestCodeChangeAt > 0 || hasGitCodeDrift) && (state.anyTestPassedAt || 0) < latestCodeChangeAt) {
      blockers.push('【保底门禁 · 改后未测】本轮修改了业务源码，但修改后尚未执行并通过任何自动化测试或校验命令。');
    }
  }

  const requiredPlats = computeRequiredPlatforms(workspaceDir, profile, state, fp, contractInfo?.contract || null);
  if (requiresRuntimeVerify(workspaceDir, profile, state, requiredPlats)) {
    const latestPassAtByPlatform = collectLatestPassAtByPlatform(
      workspaceDir,
      requiredFreshSince,
      fp.digest,
      invalidatedAt,
    );
    const checkPlats = requiredPlats.length > 0 ? requiredPlats : ['runtime'];
    const platProofResults = [];
    for (const plat of checkPlats) {
      const diskProof = inspectValidRuntimeProofOnDisk(workspaceDir, plat, requiredFreshSince, fp.digest, invalidatedAt);
      platProofResults.push({ plat, diskProof });
      if (diskProof.ok) {
        const passAt = Number(
          diskProof.doc?.verifiedAtMs ||
            (diskProof.path && existsSync(diskProof.path) ? statSync(diskProof.path).mtimeMs : 0),
        );
        if (passAt > 0) {
          const normP = normalizeEvidencePlatformToken(plat);
          if (normP) latestPassAtByPlatform[normP] = Math.max(latestPassAtByPlatform[normP] || 0, passAt);
          else latestPassAtByPlatform.runtime = Math.max(latestPassAtByPlatform.runtime || 0, passAt);
        }
      }
    }

    const recentEvFail = checkRecentEvidenceFailure(workspaceDir, Math.max(0, requiredFreshSince - 5000), {
      coveredPlatforms: requiredPlats,
      latestPassAtByPlatform,
    });
    if (state.lastRuntimeVerifyFailed || recentEvFail) {
      blockers.push(
        `【缺门禁 4 · 真机探针失败未修复】检测到本轮真机/运行态验证失败（${recentEvFail || state.lastRuntimeVerifyFailure || 'EXIT_NON_ZERO'}），严禁装作没看见直接交货！`,
      );
    }

    for (const { plat, diskProof } of platProofResults) {
      if (!diskProof.ok) {
        blockers.push(
          `【缺门禁 4/5 · 缺受影响端 (${plat}) 真实可信真机回执】本轮最终改码/构建后尚未拿到 ${plat} 端有效真机通过凭证（原因: ${diskProof.reason}）。请使用 \`node "${join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs')}" --run-verified --platform ${plat} --project "${workspaceDir}" [--artifact "<最终产物路径>"] -- <真实探针命令>\` 跑通全集真机实测并自动签发防伪回执！`,
        );
      }
    }
  }

  const suiteInfo = discoverFullAcceptSuitesByPlatform(workspaceDir, profile);
  const realPlatforms = detectProjectRealPlatforms(workspaceDir, profile);
  if (suiteInfo.all.length > 0) {
    const fullTargets = getFullAcceptCheckTargets(suiteInfo, requiredPlats, realPlatforms);
    for (const tgt of fullTargets) {
      const fullProof = inspectValidRuntimeProofOnDisk(workspaceDir, tgt.key, requiredFreshSince, fp.digest, invalidatedAt);
      if (!fullProof.ok) {
        const platArg = tgt.platform ? ` --platform ${tgt.platform}` : '';
        blockers.push(
          `【缺门禁 6 · 跳过项目全功能测试机器人】本项目已配置官方全功能自动验收套件（${tgt.suites.join(' / ')}），严禁只用局部小探针敷衍了事！必须使用 \`node "${join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs')}" --run-verified --scope full-accept${platArg} --project "${workspaceDir}" -- ${tgt.suites[0]}\` 完整跑通全功能机器人并达到 100% 全绿（原因: ${fullProof.reason}）！`,
        );
      }
    }
  }

  syncSubagentsFromTranscript(state, payload, fp);

  const sep = evaluateSeparationOfPowers(workspaceDir, state, fp, profile, { host: opts.host || 'antigravity' });
  if (sep.blockers.length > 0) {
    blockers.push(...sep.blockers);
  }

  if (blockers.length === 0) {
    state.stopBlockCount = 0;
    state.lastStopBlockFingerprint = null;
    if (fp.digest) state.baselineTreeDigest = fp.digest;
    state.cycleStartAt = 0;
    state.firstCodeMutatedAt = 0;
    state.codeMutatedAt = 0;
    state.mutatedFiles = [];
    state.lastCandidateBuildAt = 0;
    state.lastBuildAt = 0;
    state.lastFormalReleaseAt = 0;
    state.formalReleaseTreeDigest = null;
    state.deliveredToDesktopAt = 0;
    state.deliveredTargets = [];
    state.builtPlatforms = [];
    state.invalidatedAt = 0;
    state.activeVerifyRun = null;
    state.pendingSubagentCalls = [];
    state.lastGreenClearedAt = Date.now();
    state.bgSuspend = { count: 0, firstAt: 0, lastAt: 0, lastToolAt: 0 };
    for (const role of CANONICAL_SUBAGENT_ROLES) {
      const prevCount = state.subagents[role]?.count || 0;
      state.subagents[role] = { ...createEmptySubagentEntry(), count: prevCount };
    }
    state.circuitBreaker = {
      tripped: false,
      trippedAt: 0,
      totalTrips: state.circuitBreaker?.totalTrips || 0,
      unresolvedBlockers: [],
      treeDigest: null,
    };
    const cbPath = join(workspaceDir, '.audit', 'gate-circuit-breaker.json');
    if (existsSync(cbPath)) {
      try {
        rmSync(cbPath, { force: true });
      } catch (err) {
        logGateEvent({
          event: 'circuit-breaker-io-error',
          action: 'remove',
          workspaceDir,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
    saveGateState(statePath, state);
    return {};
  }

  const latestCpPath = join(workspaceDir, '.audit', 'checkpoints', 'latest.json');
  if (
    existsSync(latestCpPath) &&
    (state.deliveredToDesktopAt || 0) === 0 &&
    !state.lastRuntimeVerifyFailed
  ) {
    const cp = safeJsonParse(readFileSync(latestCpPath, 'utf8'), null);
    if (cp && cp.blockedByHuman === true && statSync(latestCpPath).mtimeMs >= requiredFreshSince - 1500) {
      logGateEvent({ event: 'stop-allow-checkpoint-human-block', workspaceDir, blockersCount: blockers.length });
      return {};
    }
  }

  return applyStopBlockWithCircuitBreaker(state, statePath, workspaceDir, fp, blockers, (count) =>
    [
      `【大师工坊物理停机拦截（第 ${count}/${MAX_CONSECUTIVE_STOP_BLOCKS} 次）· 严禁绕过插件交付未验半成品】`,
      '检测到本轮修改了源码或产出了构建/桌面测试版，但以下物理硬门禁未过关：',
      ...blockers.map((b, i) => `${i + 1}. ${b}`),
      '',
      '你已被系统物理打回执行循环，禁止现在向老板报 OK 或交付测试版！请立即逐项补齐：',
      '- 严禁「挑软柿子测」，必须覆盖冷态全集、异常边界、非黑屏渲染与零报错；',
      '- 真机探针严禁后台启动就当通过，必须经 `--run-verified` 同步跑完零错误并落盘防伪回执；',
      '- L2+ 改动必须实名派单对应专家岗独立审查/质检，严禁总管身兼多岗自审自验；',
      '- 全绿后再跑通 `studio-engine.mjs freeze-and-verify` 与 `studio-engine.mjs verify-delivery` 拿到正式合格单方可结束。',
    ].join('\n'),
  );
}

export function runVerifiedRuntimeCommand({
  projectDir,
  platform = 'desktop',
  platformExplicit = false,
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
  const cmdStr = commandArgs.join(' ');

  if (WEAK_NON_VERIFY_RE.test(cmdStr)) {
    return {
      ok: false,
      error: 'WEAK_COMMAND_REJECTED',
      reason: '禁止用 doctor / --help / echo / adb devices 等弱命令冒充真机运行验收！',
    };
  }

  const profile = loadStudioProjectProfile(root);
  const suiteInfo = discoverFullAcceptSuitesByPlatform(root, profile);
  const fullSuites = suiteInfo.all;
  const realPlatforms = detectProjectRealPlatforms(root, profile);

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
  } else if (AD_HOC_LOCAL_PROBE_RE.test(cmdStr) && hasOfficialVerifyOrProbe(root, profile, fullSuites)) {
    return {
      ok: false,
      error: 'LOCAL_PROBE_REJECTED_OFFICIAL_VERIFY_EXISTS',
      reason: `项目已存在正式验证/探针套件，严禁用临时脚本 (${cmdStr}) 冒充正式真机验证！`,
    };
  }

  let receiptKey;
  let coveredPlatforms = [];
  const normPlat = String(platform || 'desktop').toLowerCase();

  if (normScope === 'full-accept') {
    const cmdPlatSet = new Set(classifySuiteTargetPlatforms(cmdStr));
    for (const plat of ['desktop', 'android', 'web', 'server']) {
      const platSuites = suiteInfo.byPlatform?.[plat] || [];
      if (platSuites.length > 0 && commandMatchesSuiteList(cmdStr, platSuites)) {
        cmdPlatSet.add(plat);
      }
    }
    const cmdPlats = [...cmdPlatSet];
    if (
      platformExplicit &&
      normPlat &&
      normPlat !== 'all' &&
      normPlat !== 'full-accept' &&
      cmdPlats.length > 0 &&
      !cmdPlats.includes(normPlat)
    ) {
      return {
        ok: false,
        exitCode: 2,
        error: 'PLATFORM_SUITE_MISMATCH',
        requestedPlatform: normPlat,
        commandPlatforms: cmdPlats,
        reason: `命令 (${cmdStr}) 属于 ${cmdPlats.join('/')} 端验收套件，禁止跨端伪签 ${normPlat} 端 full-accept 回执！`,
      };
    }
    if (platformExplicit && normPlat && normPlat !== 'all' && normPlat !== 'full-accept') {
      receiptKey = `full-accept-${normPlat}`;
      coveredPlatforms = [normPlat];
    } else if (cmdPlats.length === 1) {
      receiptKey = `full-accept-${cmdPlats[0]}`;
      coveredPlatforms = [cmdPlats[0]];
    } else {
      receiptKey = 'full-accept';
      const artPlats = artifactPath ? detectPlatformFromText(artifactPath) : [];
      if (artPlats.length > 0) {
        coveredPlatforms = [...new Set(artPlats)];
      } else {
        const separatePlats = Object.entries(suiteInfo.byPlatform)
          .filter(([, arr]) => arr.length > 0)
          .map(([k]) => k);
        const uncoveredBySeparate = realPlatforms.filter((p) => !separatePlats.includes(p));
        coveredPlatforms = uncoveredBySeparate.length > 0 ? uncoveredBySeparate : (realPlatforms.length > 0 ? [...realPlatforms] : ['desktop']);
      }
    }
  } else {
    receiptKey = normPlat;
    coveredPlatforms = [normPlat];
  }

  const startedAt = Date.now();
  let execBin = commandArgs[0];
  let execArgs = commandArgs.slice(1);
  let useShell = false;
  if (process.platform === 'win32') {
    const trimmedBin = String(execBin || '').trim().replace(/^["']|["']$/g, '');
    if (/\.ps1$/i.test(trimmedBin)) {
      execArgs = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', trimmedBin, ...execArgs];
      execBin = 'powershell.exe';
    } else if (commandArgs.length === 1) {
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
  const abortedSignal = run.signal || null;
  const timedOut = Boolean(run.error && run.error.code === 'ETIMEDOUT');
  const combinedOut = `${run.stdout || ''}\n${run.stderr || ''}`;
  const fatalOutputHit = exitCode === 0 && RUNTIME_OUTPUT_FATAL_RE.test(combinedOut);
  const explicitOutputPaths = extractExplicitOutputPathsFromCommand(root, commandArgs);
  const evFail = checkRecentEvidenceFailure(root, startedAt, {
    platform: receiptKey,
    coveredPlatforms,
    explicitOutputPaths,
  });
  const passed = exitCode === 0 && !abortedSignal && !timedOut && !fatalOutputHit && !evFail;

  const fp = captureWorkspaceGitFingerprint(root);
  const absArtifact = artifactPath ? (isAbsolute(artifactPath) ? resolve(artifactPath) : resolve(root, artifactPath)) : null;
  const artifactSha = absArtifact && existsSync(absArtifact) ? sha256File(absArtifact) : null;

  const statePath = resolveWorkspaceStatePath(root);
  const state = loadGateState(statePath, root);
  const verifiedAtMs = Math.max(finishedAt, (state.invalidatedAt || 0) + 1);

  const auditDir = join(root, '.audit');
  mkdirSync(auditDir, { recursive: true });
  const receiptPath = join(auditDir, `runtime-verify-${receiptKey}.json`);

  const receipt = {
    schema: 3,
    ok: passed,
    scope: normScope,
    platform: receiptKey,
    coveredPlatforms,
    projectDir: root,
    command: cmdStr.slice(0, 400),
    scenarios: String(scenarios || '').slice(0, 400),
    exitCode,
    abortedSignal,
    timedOut,
    fatalOutputHit,
    evidenceFailure: evFail || null,
    durationMs: finishedAt - startedAt,
    verifiedAtMs,
    verifiedAt: new Date(verifiedAtMs).toISOString(),
    treeDigest: fp.digest || null,
    artifactPath: absArtifact,
    artifactSha256: artifactSha,
    stdoutTail: (run.stdout || '').slice(-1000),
    stderrTail: (run.stderr || '').slice(-600),
  };
  receipt.integritySig = signReceiptPayload(receipt);
  writeFileSync(receiptPath, JSON.stringify(receipt, null, 2) + '\n', 'utf8');

  state.activeVerifyRun = null;
  if (passed) {
    state.lastRuntimeVerifyFailed = false;
    state.lastRuntimeVerifyFailure = null;
    state.runtimeVerifyPassedAt = verifiedAtMs;
    state.anyTestPassedAt = verifiedAtMs;
    state.lastTestFailed = false;
    state.runtimeVerifyPlatforms[receiptKey] = { at: verifiedAtMs, source: 'signed_receipt', path: receiptPath };
    for (const cp of coveredPlatforms) {
      state.runtimeVerifyPlatforms[cp] = { at: verifiedAtMs, source: 'signed_receipt', path: receiptPath };
    }
    state.stopBlockCount = 0;
  } else if (abortedSignal || timedOut) {
    invalidateByKill(state, finishedAt);
    state.lastRuntimeVerifyFailure = timedOut ? 'VERIFY_TIMED_OUT' : `VERIFY_ABORTED_${abortedSignal}`;
  } else {
    state.lastRuntimeVerifyFailed = true;
    state.lastRuntimeVerifyFailure = evFail || (fatalOutputHit ? 'FATAL_ERROR_IN_OUTPUT' : `EXIT_${exitCode}`);
    delete state.runtimeVerifyPlatforms[receiptKey];
    for (const cp of coveredPlatforms) delete state.runtimeVerifyPlatforms[cp];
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
    platformExplicit: false,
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
    else if (a === '--platform' && ownArgs[i + 1]) {
      out.platform = ownArgs[++i];
      out.platformExplicit = true;
    } else if (a.startsWith('--platform=')) {
      out.platform = a.slice('--platform='.length);
      out.platformExplicit = true;
    } else if (a === '--scope' && ownArgs[i + 1]) out.scope = ownArgs[++i];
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

function isMainEntry(metaUrl) {
  if (!process.argv[1]) return false;
  const norm = (p) => {
    let resolved = resolve(p);
    try {
      resolved = realpathSync(resolved);
    } catch {
      resolved = resolve(p);
    }
    return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
  };
  return norm(process.argv[1]) === norm(fileURLToPath(metaUrl));
}

if (isMainEntry(import.meta.url)) {
  if (process.env.STUDIO_HOOK_SIMULATE_FAILURE === '1') {
    process.exit(2);
  }
  const opts = parseArgs(process.argv.slice(2));
  if (opts.runVerified) {
    const res = runVerifiedRuntimeCommand({
      projectDir: opts.project || process.cwd(),
      platform: opts.platform,
      platformExplicit: opts.platformExplicit,
      scope: opts.scope,
      artifactPath: opts.artifact,
      scenarios: opts.scenarios,
      commandArgs: opts.commandArgs,
    });
    process.stdout.write(JSON.stringify(res, null, 2) + '\n');
    process.exit(res.ok ? 0 : (Number(res.exitCode) || 1));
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
      result = evaluateStopGate(payload, { host: opts.host });
    }
  } catch (err) {
    logGateEvent({ event: `${opts.event}-exception`, error: err instanceof Error ? err.message : String(err) });
    result = opts.event === 'pre-tool' ? { decision: 'allow' } : {};
  }

  const formatted = formatHostOutput(opts.event, result, opts.host);
  process.stdout.write(JSON.stringify(formatted) + '\n');
  process.exit(0);
}
