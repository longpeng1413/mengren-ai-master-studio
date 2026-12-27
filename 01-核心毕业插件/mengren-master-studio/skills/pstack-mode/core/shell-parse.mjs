import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const NODE_VALUED_FLAGS = new Set([
  '-r',
  '--require',
  '--import',
  '--loader',
  '--experimental-loader',
  '--conditions',
  '-C',
  '--env-file',
  '--title',
  '--max-old-space-size',
  '--inspect-port',
  '--test-name-pattern',
]);

export const SHELL_PASSIVE_CONTEXT_FIRST_WORDS = new Set([
  'cd',
  'pushd',
  'popd',
  'set-location',
  'sl',
  'chdir',
  'export',
  'unset',
]);

export const NON_BUILD_FIRST_WORDS = new Set([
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
  'get-process',
  'gps',
  'get-ciminstance',
  'gcim',
  'get-wmiobject',
  'gwmi',
  'ps',
  'pgrep',
  'pidof',
  'tasklist',
  'get-item',
  'gi',
  'get-childitem',
  'gci',
  'get-itemproperty',
  'gp',
  'test-path',
  'resolve-path',
  'get-filehash',
  'stat',
  'file',
  'wc',
  'which',
  'type',
  'select-object',
  'select',
  'format-table',
  'ft',
  'format-list',
  'fl',
  'where-object',
  'where',
  'measure-object',
  'measure',
  'sort-object',
  'sort',
]);

export const PS_SCRIPTBLOCK_CAPABLE_WORDS = new Set([
  'select-object',
  'select',
  'format-table',
  'ft',
  'format-list',
  'fl',
  'where-object',
  'where',
  'measure-object',
  'measure',
  'sort-object',
  'sort',
]);

export const NON_BUILD_GIT_SUBCMDS = new Set([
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

const READ_ONLY_GIT_SUBCMDS = new Set([
  'status',
  'log',
  'diff',
  'show',
  'rev-parse',
  'ls-files',
  'grep',
  'describe',
  'blame',
  'shortlog',
]);

export const SHELL_EXPLICIT_WRITE_RE =
  /(?:Set-Content|Add-Content|Out-File|Remove-Item|Clear-Content|Rename-Item|Move-Item|Copy-Item|(?:^|[\s;|&(])(?:ri|sc|ac|clc|cpi|mi|rni)\s+(?!=)|\brm\b|\bdel\b|\berase\b|\bmv\b|\bcp\b|\btee\b|writeFileSync|appendFileSync|unlinkSync|rmSync|\bfs(?:\.promises)?\.(?:writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\b|\b(?:writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\s*\(|truncate|sed\s+-i|open\s*\([^)\r\n]*['"][wax+][bt+]*['"]|\.write_(?:text|bytes)\s*\(|os\.(?:remove|unlink)\s*\(|shutil\.rmtree\s*\(|\[(?:System\.)?IO\.File\]::(?:WriteAllText|WriteAllBytes|AppendAllText|Delete)\b)/i;

export const SHELL_REDIRECT_RE = /(?<![=\-!<>])(?:>{1,2}|>\|)(?!=|\s*&)\s*["']?[^\s&|;]+/;
export const UNQUOTED_SHELL_META_RE = /[|&;`]|\$\(/;

const EXTRA_WRITE_VERB_RE =
  /\b(?:rmdir|rd|cpSync|renameSync|shutil\.move|shutil\.copy(?:2|file|tree)?)\b|\[(?:System\.)?IO\.(?:File|Directory)\]::(?:Copy|Move|Delete)\b/i;

const WIN_CMD_SHIM_BASE_RE = /^(?:npm|npx|pnpm|pnpx|yarn|yarnpkg|corepack|gradlew|gradle)$/i;
const WIN_CMD_EXT_RE = /\.(?:cmd|bat)$/i;
const WIN_CMD_META_RE = /([()%!^"<>&|;, ])/g;

const SUBSHELL_WRAPPER_PAT = '(?:(?:env(?:\\s+[A-Za-z_]\\w*=\\S+)*|sudo|command|exec)\\s+)*';
const POSIX_SUBSHELL_BIN_PAT =
  '(?:"(?:[^"\\r\\n]*[\\\\/])?(?:bash|sh|zsh)(?:\\.exe)?"|\'(?:[^\'\\r\\n]*[\\\\/])?(?:bash|sh|zsh)(?:\\.exe)?\'|(?:[^\\s"\']*[\\\\/])?(?:bash|sh|zsh)(?:\\.exe)?)';
const WIN_SUBSHELL_BIN_PAT =
  '(?:"(?:[^"\\r\\n]*[\\\\/])?(?:pwsh|powershell|cmd)(?:\\.exe)?"|\'(?:[^\'\\r\\n]*[\\\\/])?(?:pwsh|powershell|cmd)(?:\\.exe)?\'|(?:[^\\s"\']*[\\\\/])?(?:pwsh|powershell|cmd)(?:\\.exe)?)';

const POSIX_SUBSHELL_PREFIX_RE = new RegExp(
  `^${SUBSHELL_WRAPPER_PAT}${POSIX_SUBSHELL_BIN_PAT}\\s+(?:(?:--[A-Za-z0-9-]+|-(?!-[A-Za-z0-9])[A-Za-z0-9]+(?:\\s+(?!-[A-Za-z]*c\\b)[A-Za-z0-9_.][A-Za-z0-9_.-]*)?)\\s+)*-[A-Za-z]*c\\s+`,
  'i',
);

const WIN_SUBSHELL_PREFIX_RE = new RegExp(
  `^${SUBSHELL_WRAPPER_PAT}(?:${WIN_SUBSHELL_BIN_PAT}\\s+(?:(?:-[A-Za-z0-9]+(?:\\s+(?!-Command\\b|-c\\b|\\/[ck]\\b)[A-Za-z0-9_.][A-Za-z0-9_.-]*)?|\\/[A-Za-z]+(?::\\S+)?)\\s+)*(?:-Command|-c|\\/[ck])|(?:iex|invoke-expression))\\s+`,
  'i',
);

const GATE_EVIDENCE_SHELL_RE =
  /(?:verify-pass-|verify-latest-|delivery-qualified-|runtime-verify-|contract-[^\\/\s"'`]+\.(?:json|md)|first-failure-[^\\/\s"'`]+\.json|frozen-candidate\.json|gate-circuit-breaker|circuit-breaker\.json|blocker-report[^\\/\s"'`]*\.json|studio-gate-states|\.audit[\\/](?:evidence|checkpoints)[\\/][^\\/\s"'`]+\.json)/i;
const GATE_EVIDENCE_SUBDIR_WRITE_RE = /(?:^|[\\/\s"'`])\.audit[\\/](?:evidence|checkpoints)(?:[\\/]|$|[\\/\s"'`])/i;
const GATE_EVIDENCE_DIR_RE =
  /(?:^|[\\/\s"'`])(?:\.audit(?:[\\/](?:evidence|checkpoints))?|studio-gate-states)(?:[\\/]?$|[\\/\s"'`])/i;
const GLOBAL_HOOK_SHELL_RE =
  /(?:\.gemini[\\/]config[\\/](?:hooks\.json|tools[\\/]studio-)|\.claude[\\/](?:settings\.json|tools[\\/]studio-)|\.cursor[\\/](?:hooks\.json|tools[\\/]studio-))/i;
const STUDIO_PROJECT_PATH_RE = /(?:^|[\\/\s"'`])(?:\.agents[\\/])?studio-project\.json(?:$|[\\/\s"'`])/i;
const SENSITIVE_TAIL_BASENAME_RE =
  /^(?:hooks\.json|settings\.json|studio-project\.json|gate-circuit-breaker\.json|circuit-breaker\.json|frozen-candidate\.json|latest\.json|blocker-report.*\.json|(?:verify-pass-|verify-latest-|delivery-qualified-|runtime-verify-|contract-|first-failure-).*)$/i;
const SENSITIVE_DIR_BASENAME_RE = /^(?:\.audit|evidence|checkpoints|studio-gate-states)$/i;

const SHELL_DELETE_HEADS = new Set(['rm', 'del', 'erase', 'remove-item', 'ri', 'rmdir', 'rd']);
const SHELL_MOVE_HEADS = new Set(['mv', 'move', 'move-item', 'mi', 'rename-item', 'rni']);
const SHELL_COPY_WRITE_HEADS = new Set(['cp', 'copy', 'copy-item', 'cpi']);
const SHELL_CONTENT_WRITE_HEADS = new Set([
  'set-content',
  'sc',
  'add-content',
  'ac',
  'clear-content',
  'clc',
  'out-file',
  'tee',
  'truncate',
  'sed',
]);

const SAFE_TEMP_REDIR_TARGET_RE =
  /^(?:\$env:(?:TEMP|TMP)|%(?:TEMP|TMP)%|\$\{(?:TMPDIR|TEMP|TMP)\}|\$(?:TMPDIR|TEMP|TMP)|\/tmp)(?:[\\/][^\\/]+)+$/i;

const SAFE_TEMP_BASE_EXPR_RE =
  /^(?:process\.env\.(?:TEMP|TMP|TMPDIR)|process\.env\[['"](?:TEMP|TMP|TMPDIR)['"]\]|(?:os\.)?tmpdir\s*\(\s*\)|tempfile\.gettempdir\s*\(\s*\)|os\.environ\[['"](?:TEMP|TMP|TMPDIR)['"]\]|os\.environ\.get\s*\(\s*['"](?:TEMP|TMP|TMPDIR)['"]\s*(?:,\s*['"][^'"]*['"]\s*)?\)|os\.getenv\s*\(\s*['"](?:TEMP|TMP|TMPDIR)['"]\s*\)|\$env:(?:TEMP|TMP)|\[(?:System\.)?IO\.Path\]::GetTempPath\s*\(\s*\))$/i;

const SAFE_RUNTIME_BASE_EXPR_RE =
  /^(?:process\.cwd\s*\(\s*\)|__dirname|__filename|os\.getcwd\s*\(\s*\)|Path\.cwd\s*\(\s*\)|(?:path\.)?resolve\s*\(\s*\)|(?:fs\.)?mkdtempSync\s*\(|tempfile\.mkdtemp\s*\()/i;

const SCRIPT_WRITE_CALL_RE =
  /(?:\b(?:fs(?:\.promises)?\.)?(writeFileSync|appendFileSync|unlinkSync|rmSync|renameSync|copyFileSync|cpSync|writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\s*\(|\b(os\.(?:remove|unlink)|shutil\.(?:rmtree|move|copy2|copyfile|copytree|copy))\s*\(|\b(open)\s*\(|\.(write_text|write_bytes)\s*\(|\[(?:System\.)?IO\.(?:File|Directory)\]::(WriteAllText|WriteAllBytes|AppendAllText|Delete|Copy|Move)\s*\()/gi;

function needsWindowsCmdWrapper(cmd, opts = {}) {
  if (process.platform !== 'win32') return false;
  if (opts && opts.shell) return false;
  const raw = String(cmd || '').trim();
  if (!raw) return false;
  if (WIN_CMD_EXT_RE.test(raw)) return true;
  return WIN_CMD_SHIM_BASE_RE.test(basename(raw));
}

function escapeWinCmdExecutable(cmd) {
  return String(cmd ?? '').replace(WIN_CMD_META_RE, '^$1');
}

function escapeWinCmdArgument(arg) {
  let s = String(arg ?? '');
  s = s.replace(/(\\*)"/g, '$1$1\\"');
  s = s.replace(/(\\*)$/, '$1$1');
  s = `"${s}"`;
  // cmd 双轮解析，双 ^ 防 BatBadBut
  s = s.replace(WIN_CMD_META_RE, '^$1');
  s = s.replace(WIN_CMD_META_RE, '^$1');
  return s;
}

function buildWinCmdLine(cmd, args = []) {
  return [escapeWinCmdExecutable(cmd), ...args.map(escapeWinCmdArgument)].join(' ');
}

export function spawnCommandCrossPlatform(cmd, args = [], opts = {}) {
  const safeArgs = Array.isArray(args) ? args.map((a) => String(a ?? '')) : [];
  const mergedOpts = {
    encoding: 'utf8',
    windowsHide: true,
    maxBuffer: 64 * 1024 * 1024,
    timeout: 300_000,
    ...opts,
  };
  let res;
  if (needsWindowsCmdWrapper(cmd, mergedOpts)) {
    const cmdStr = String(cmd ?? '');
    if (/[\r\n\0]/.test(cmdStr) || safeArgs.some((a) => /[\r\n\0]/.test(a))) {
      const err = Object.assign(new Error('Command or arguments contain illegal control characters'), {
        code: 'EINVAL',
      });
      res = { pid: 0, output: [null, '', ''], stdout: '', stderr: '', status: 1, signal: null, error: err };
    } else {
      const comspec = process.env.ComSpec || process.env.COMSPEC || 'cmd.exe';
      const cmdLine = buildWinCmdLine(cmdStr, safeArgs);
      res = spawnSync(comspec, ['/d', '/s', '/c', `"${cmdLine}"`], {
        ...mergedOpts,
        shell: false,
        windowsVerbatimArguments: true,
      });
    }
  } else {
    res = spawnSync(cmd, safeArgs, mergedOpts);
  }
  if (res && res.error && res.error.code !== 'ETIMEDOUT') {
    const errCode = res.error.code || 'UNKNOWN';
    const errMsg = res.error.message || String(res.error);
    const tag = `[SPAWN_ERROR:${errCode}] ${errMsg}`;
    const prevStderr = typeof res.stderr === 'string' ? res.stderr : '';
    res.stderr = prevStderr ? `${prevStderr}\n${tag}` : tag;
    if (res.status === null || res.status === undefined || res.status === 0) {
      res.status = 1;
    }
  }
  return res;
}

const SAFE_BARE_ARG_RE = /^[A-Za-z0-9_./:\\@%+,=-]+$/;
const SINGLE_EXEC_PATH_RE =
  /^(?:[A-Za-z]:[\\/]|\\\\|\/|\.{1,2}[\\/]).+\.(?:exe|cmd|bat|ps1|sh|mjs|js|cjs|ts|py)$/i;
const SINGLE_EXEC_WITH_ARGS_RE = /\.(?:exe|cmd|bat|ps1|sh|mjs|js|cjs|ts|py)\s+/i;

export function quoteCommandArgs(args) {
  if (!Array.isArray(args)) return '';
  return args
    .map((a, idx) => {
      const s = String(a ?? '');
      if (!s) return '""';
      if (SAFE_BARE_ARG_RE.test(s) && !(idx === 0 && /^[A-Za-z_]\w*=/.test(s))) return s;
      if (!/["'`$\r\n]/.test(s) && !s.includes('\\\\') && !s.endsWith('\\')) return `"${s}"`;
      if (!s.includes("'")) return `'${s}'`;
      return (
        s
          .split("'")
          .map((part) => (part ? `'${part}'` : ''))
          .join(`"'"`) || '""'
      );
    })
    .join(' ');
}

export function isSingleExecutablePathArg(arg, root = '') {
  const s = String(arg ?? '').trim();
  if (!s || /[\r\n;|&<>`]|^\s*["']/.test(s)) return false;
  if (root) {
    try {
      const abs = isAbsolute(s) ? resolve(s) : resolve(root, s);
      if (existsSync(abs) && statSync(abs).isFile()) return true;
    } catch {}
  }
  if (!SINGLE_EXEC_PATH_RE.test(s)) return false;
  if (SINGLE_EXEC_WITH_ARGS_RE.test(s)) return false;
  return true;
}

export function formatCommandArgsForClassify(argv, root = '') {
  if (!Array.isArray(argv) || argv.length === 0) return '';
  if (argv.length > 1) return quoteCommandArgs(argv);
  const single = String(argv[0] ?? '').trim();
  if (!single) return '';
  return isSingleExecutablePathArg(single, root) ? quoteCommandArgs([single]) : single;
}

export function stripQuotes(str) {
  const s = String(str ?? '').trim();
  if (s.length >= 2 && ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")))) {
    return s.slice(1, -1);
  }
  return s;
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

export function stripInlineShellComment(seg) {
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

export function tokenizeShellWords(cmdStr) {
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

const GIT_VALUED_GLOBAL_FLAGS = new Set([
  '-C',
  '-c',
  '--git-dir',
  '--work-tree',
  '--namespace',
  '--super-prefix',
  '--exec-path',
  '--config-env',
  '--list-cmds',
]);

export function parseGitInvocation(argsRest) {
  const tokens = Array.isArray(argsRest) ? [...argsRest] : tokenizeShellWords(argsRest);
  const aliases = new Map();
  let idx = 0;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (!tok) { idx++; continue; }
    if (tok === '--') { idx++; break; }
    if (!tok.startsWith('-')) break;
    if (tok === '-c' && idx + 1 < tokens.length) {
      const kv = tokens[++idx];
      const eq = kv.indexOf('=');
      if (eq > 0 && kv.slice(0, eq).toLowerCase().startsWith('alias.')) {
        const aliasName = kv.slice(6, eq).trim().toLowerCase();
        const aliasVal = kv.slice(eq + 1).trim();
        if (aliasName && aliasVal) aliases.set(aliasName, aliasVal);
      }
      idx++;
      continue;
    }
    if (tok.startsWith('-c') && tok.length > 2) {
      const kv = tok.slice(2);
      const eq = kv.indexOf('=');
      if (eq > 0 && kv.slice(0, eq).toLowerCase().startsWith('alias.')) {
        const aliasName = kv.slice(6, eq).trim().toLowerCase();
        const aliasVal = kv.slice(eq + 1).trim();
        if (aliasName && aliasVal) aliases.set(aliasName, aliasVal);
      }
      idx++;
      continue;
    }
    if (GIT_VALUED_GLOBAL_FLAGS.has(tok) && idx + 1 < tokens.length) {
      idx += 2;
      continue;
    }
    idx++;
  }

  let subcommand = (tokens[idx] || '').toLowerCase();
  let subArgs = tokens.slice(idx + 1);
  let expandedShell = null;

  for (let depth = 0; depth < 3 && subcommand && aliases.has(subcommand); depth++) {
    const rawTarget = aliases.get(subcommand);
    if (rawTarget.startsWith('!')) {
      const shellBody = rawTarget.slice(1).trim();
      expandedShell = subArgs.length > 0 ? `${shellBody} ${subArgs.join(' ')}`.trim() : shellBody;
      subcommand = '';
      break;
    }
    const aliasToks = tokenizeShellWords(rawTarget);
    if (aliasToks.length === 0) break;
    subcommand = aliasToks[0].toLowerCase();
    subArgs = [...aliasToks.slice(1), ...subArgs];
  }

  return { tokens, subcommand, subArgs, aliases, expandedShell };
}

const SPLIT_SEGMENTS_CACHE = new Map();
const UNWRAP_CACHE = new Map();
const MAX_PARSE_CACHE = 256;

export function splitShellSegments(cmdStr) {
  const text = String(cmdStr || '');
  const cached = SPLIT_SEGMENTS_CACHE.get(text);
  if (cached) return [...cached];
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
    if (
      ch === '&' &&
      cur.trim().length > 0 &&
      text[i - 1] !== '>' &&
      text[i - 1] !== '<' &&
      text[i - 1] !== '|' &&
      text[i - 1] !== '&' &&
      text[i + 1] !== '>' &&
      text[i + 1] !== '&'
    ) {
      segments.push(cur.trim());
      cur = '';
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
  if (SPLIT_SEGMENTS_CACHE.size >= MAX_PARSE_CACHE) SPLIT_SEGMENTS_CACHE.clear();
  SPLIT_SEGMENTS_CACHE.set(text, segments);
  return [...segments];
}

function scanLeadingEnvAssignment(str) {
  const eq = str.indexOf('=');
  if (eq <= 0) return -1;
  const name = str.slice(0, eq);
  if (!/^[A-Za-z_]\w*$/.test(name)) return -1;
  let i = eq + 1;
  if (i >= str.length) return -1;
  const first = str[i];
  if (first === '"' || first === "'") {
    i++;
    while (i < str.length) {
      const ch = str[i];
      if (first === '"' && ch === '\\' && i + 1 < str.length) {
        i += 2;
        continue;
      }
      if (ch === first) {
        i++;
        break;
      }
      i++;
    }
    if (i > str.length || (i < str.length && !/\s/.test(str[i]))) return -1;
  } else {
    while (i < str.length && !/\s/.test(str[i])) i++;
  }
  let j = i;
  while (j < str.length && /\s/.test(str[j])) j++;
  if (j === i || j >= str.length) return -1;
  return j;
}

function scanFirstShellWord(text) {
  const s = String(text || '');
  if (!s) return null;
  let cur = '';
  let quote = null;
  let i = 0;
  for (; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      if (quote === '"' && ch === '\\' && i + 1 < s.length && (s[i + 1] === '"' || s[i + 1] === '\\')) {
        cur += s[++i];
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
    if (/\s/.test(ch)) break;
    cur += ch;
  }
  let j = i;
  while (j < s.length && /\s/.test(s[j])) j++;
  return { rawHead: cur, argsRest: s.slice(j) };
}

export function extractSegmentHead(seg) {
  let rest = String(seg || '').trim();
  const envPrefixTokens = [];
  let guard = 0;
  while (rest && guard++ < 64) {
    const nextIdx = scanLeadingEnvAssignment(rest);
    if (nextIdx > 0) {
      envPrefixTokens.push(rest.slice(0, nextIdx).trim());
      rest = rest.slice(nextIdx);
      continue;
    }
    if ((rest[0] === '&' || rest[0] === '.') && rest.length > 1 && /\s/.test(rest[1])) {
      rest = rest.slice(1).trimStart();
      continue;
    }
    break;
  }
  const envPart = envPrefixTokens.join(' ');
  const scanned = scanFirstShellWord(rest);
  if (!scanned) return { envPart, rawHead: '', firstWord: '', argsRest: '', rest };
  const rawHead = scanned.rawHead;
  const firstWord = basename(rawHead.replace(/\\/g, '/')).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, '');
  return { envPart, rawHead, firstWord, argsRest: scanned.argsRest, rest };
}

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
    if (ch === quote) return { inner, endIdx: i + 1 };
    inner += ch;
  }
  return null;
}

export function hasShellCommandSubstitution(seg) {
  const text = String(seg || '');
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      if (ch === '\\' && i + 1 < text.length) {
        i++;
        continue;
      }
      if (ch === '`' && i + 1 < text.length) {
        const next = text[i + 1];
        if (next === '"' || next === '$' || next === '`' || /[nrt0abfvux]/i.test(next)) {
          i++;
          continue;
        }
        return true;
      }
      if (ch === '$' && text[i + 1] === '(') return true;
      if (ch === '"') quote = null;
      continue;
    }
    if (ch === '\\' && i + 1 < text.length && (text[i + 1] === '$' || text[i + 1] === '`')) {
      i++;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === '$' && text[i + 1] === '(') return true;
    if (ch === '`') return true;
  }
  return false;
}

export function hasPowerShellScriptBlock(seg) {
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
    if (ch === '{') return true;
  }
  return false;
}

export function isSafeReadOnlySegment(head, seg) {
  if (!head?.firstWord || !NON_BUILD_FIRST_WORDS.has(head.firstWord)) return false;
  if (hasShellCommandSubstitution(seg)) return false;
  if (PS_SCRIPTBLOCK_CAPABLE_WORDS.has(head.firstWord) && hasPowerShellScriptBlock(seg)) return false;
  return true;
}

export function extractCommandSubstitutions(seg) {
  const text = String(seg || '');
  const out = [];
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      if (ch === '\\' && i + 1 < text.length) {
        i++;
        continue;
      }
      if (ch === '`' && i + 1 < text.length) {
        const next = text[i + 1];
        if (next === '"' || next === '$' || next === '`' || /[nrt0abfvux]/i.test(next)) {
          i++;
          continue;
        }
      }
      if (ch === '"') {
        quote = null;
        continue;
      }
    } else {
      if (ch === '\\' && i + 1 < text.length && text[i + 1] === '$') {
        i++;
        continue;
      }
      if (ch === "'" || ch === '"') {
        quote = ch;
        continue;
      }
    }
    if (ch === '$' && text[i + 1] === '(') {
      let depth = 1;
      let innerQuote = null;
      let j = i + 2;
      for (; j < text.length && depth > 0; j++) {
        const c = text[j];
        if (innerQuote === "'") {
          if (c === "'") innerQuote = null;
          continue;
        }
        if (innerQuote === '"') {
          if ((c === '\\' || c === '`') && j + 1 < text.length) {
            j++;
            continue;
          }
          if (c === '"') innerQuote = null;
          continue;
        }
        if (c === "'" || c === '"') {
          innerQuote = c;
          continue;
        }
        if (c === '(') depth++;
        else if (c === ')') depth--;
      }
      if (depth === 0) {
        const inner = text.slice(i + 2, j - 1).trim();
        if (inner) out.push(inner);
        i = j - 1;
      }
    }
  }
  return out;
}

function decodePsEncodedCommand(rawSeg) {
  const m = String(rawSeg || '').match(/(?:^|\s)(?:-EncodedCommand|-enc|-ec)\s+["']?([A-Za-z0-9+/=]{8,})["']?(?=$|\s)/i);
  if (!m) return '';
  try {
    const decoded = Buffer.from(m[1], 'base64').toString('utf16le').replace(/\0/g, '').trim();
    return decoded;
  } catch {
    return '';
  }
}

function expandStartProcessSegment(head, vars) {
  if (!['start-process', 'saps'].includes(head.firstWord)) return '';
  const tokens = tokenizeShellWords(head.argsRest);
  let filePath = '';
  const argParts = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (/^(?:-FilePath|-Path)$/i.test(tok) && tokens[i + 1]) {
      filePath = resolveShellVars(tokens[++i], vars);
      continue;
    }
    if (/^(?:-ArgumentList|-Args)$/i.test(tok) && tokens[i + 1]) {
      let rawArgs = resolveShellVars(tokens[++i], vars);
      while (i + 1 < tokens.length && !tokens[i + 1].startsWith('-')) {
        if (rawArgs.endsWith(',') || tokens[i + 1].startsWith(',')) {
          rawArgs += ' ' + resolveShellVars(tokens[++i], vars);
        } else {
          break;
        }
      }
      argParts.push(rawArgs.replace(/,\s*/g, ' '));
      continue;
    }
    if (tok.startsWith('-')) {
      if (/^(?:-WorkingDirectory|-Verb|-WindowStyle|-RedirectStandardOutput|-RedirectStandardError)$/i.test(tok)) i++;
      continue;
    }
    if (!filePath) filePath = resolveShellVars(tok, vars);
    else argParts.push(resolveShellVars(tok, vars).replace(/,\s*/g, ' '));
  }
  return filePath ? `${filePath} ${argParts.join(' ')}`.trim() : '';
}

export function unwrapSubshellCommands(cmd, depth = 0, opts = {}) {
  const leafOnly = opts?.leafOnly === true;
  const canCache = depth === 0 && !(opts?.vars instanceof Map);
  const cacheKey = canCache ? `${leafOnly ? 'L' : 'A'}\0${String(cmd || '')}` : '';
  if (canCache) {
    const hit = UNWRAP_CACHE.get(cacheKey);
    if (hit) return [...hit];
  }
  const out = [];
  const rawSegs = splitShellSegments(cmd).map(stripInlineShellComment).filter(Boolean);
  const vars = opts?.vars instanceof Map ? new Map(opts.vars) : new Map();
  const localVars = collectShellAssignments(rawSegs);
  for (const [k, v] of localVars.entries()) vars.set(k, v);
  const nextOpts = { ...opts, vars };

  for (const seg of rawSegs) {
    if (depth >= 3) {
      out.push(seg);
      continue;
    }
    const head = extractSegmentHead(seg);
    const { envPart, rest } = head;

    const isVarAssignment = /^\$(?:env:)?[A-Za-z_]\w*\s*=/i.test(seg) || /^[A-Za-z_]\w*\s*=/.test(seg);
    if (
      !isVarAssignment &&
      head.rawHead &&
      /^(?:\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%)$/.test(head.rawHead) &&
      vars.size > 0
    ) {
      const resolvedHead = resolveShellVars(head.rawHead, vars);
      if (resolvedHead && resolvedHead !== head.rawHead) {
        const resolvedCmd = [envPart, `${resolvedHead} ${resolveShellVars(head.argsRest, vars)}`.trim()].filter(Boolean).join(' ').trim();
        if (!leafOnly) out.push(seg);
        out.push(...unwrapSubshellCommands(resolvedCmd, depth + 1, nextOpts));
        continue;
      }
    }

    if (head.firstWord === 'git') {
      const gi = parseGitInvocation(head.argsRest);
      if (gi.expandedShell) {
        if (!leafOnly) out.push(seg);
        out.push(...unwrapSubshellCommands(gi.expandedShell, depth + 1, nextOpts));
        continue;
      }
    }

    if (['pwsh', 'powershell'].includes(head.firstWord)) {
      const decoded = decodePsEncodedCommand(rest);
      if (decoded) {
        if (!leafOnly) out.push(seg);
        out.push(...unwrapSubshellCommands(decoded, depth + 1, nextOpts));
        continue;
      }
    }

    if (['start-process', 'saps'].includes(head.firstWord)) {
      const synthetic = expandStartProcessSegment(head, vars);
      if (synthetic) {
        if (!leafOnly) out.push(seg);
        out.push(...unwrapSubshellCommands(synthetic, depth + 1, nextOpts));
        continue;
      }
    }

    const expandQuotedSubshell = (prefixLen) => {
      const quoted = extractQuotedArgument(rest, prefixLen);
      if (!quoted || !quoted.inner.trim()) return false;
      let qStart = prefixLen;
      while (qStart < rest.length && /\s/.test(rest[qStart])) qStart++;
      const shellResidual = [envPart, `${rest.slice(0, qStart)}""${rest.slice(quoted.endIdx)}`]
        .filter(Boolean)
        .join(' ')
        .trim();
      if (!leafOnly) out.push(seg);
      else if (shellResidual) out.push(shellResidual);
      for (const sub of extractCommandSubstitutions(shellResidual)) {
        out.push(...unwrapSubshellCommands(sub, depth + 1, nextOpts));
      }
      out.push(...unwrapSubshellCommands(quoted.inner, depth + 1, nextOpts));
      return true;
    };
    const posixMatch = rest.match(POSIX_SUBSHELL_PREFIX_RE);
    if (posixMatch && expandQuotedSubshell(posixMatch[0].length)) continue;
    const winMatch = rest.match(WIN_SUBSHELL_PREFIX_RE);
    if (winMatch) {
      if (expandQuotedSubshell(winMatch[0].length)) continue;
      const bare = rest.slice(winMatch[0].length).trim();
      if (bare) {
        if (!leafOnly) out.push(seg);
        out.push(...unwrapSubshellCommands(bare, depth + 1, nextOpts));
        continue;
      }
    }
    out.push(seg);
    for (const sub of extractCommandSubstitutions(seg)) {
      out.push(...unwrapSubshellCommands(sub, depth + 1, nextOpts));
    }
  }
  if (canCache) {
    if (UNWRAP_CACHE.size >= MAX_PARSE_CACHE) UNWRAP_CACHE.clear();
    UNWRAP_CACHE.set(cacheKey, out);
    return [...out];
  }
  return out;
}

const THIS_SHELL_PARSE_DIR = dirname(fileURLToPath(import.meta.url));
const ALLOWED_TRUSTED_NODE_FLAGS = new Set(['--no-warnings']);
const SHELL_NODE_OPTIONS_RE = /(?:^|[\s;|&"'`$:(\[])NODE_OPTIONS(?:\s*=|[\s;|&"'\])]|$)/i;
const TRUSTED_SYNTHETIC_PATH_RE =
  /(?:^|[\\/])(?:\.gemini[\\/]config[\\/](?:plugins[\\/]mengren-master-studio|tools)|\.claude[\\/]tools|\.cursor[\\/]tools|mengren-master-studio|01-核心毕业插件|02-全局自动化配套层)[\\/]/i;

function realpathSafeLocal(p) {
  try {
    return realpathSync.native ? realpathSync.native(p) : realpathSync(p);
  } catch {
    return resolve(p);
  }
}

function isInsideTrustedGovernanceDir(fileReal, dirAbs) {
  if (!fileReal || !dirAbs || !existsSync(dirAbs)) return false;
  const dirReal = realpathSafeLocal(dirAbs);
  const fNorm = fileReal.replace(/\\/g, '/');
  const dNorm = dirReal.replace(/\\/g, '/').replace(/\/+$/, '');
  if (process.platform === 'win32') {
    const fl = fNorm.toLowerCase();
    const dl = dNorm.toLowerCase();
    return fl === dl || fl.startsWith(`${dl}/`);
  }
  return fNorm === dNorm || fNorm.startsWith(`${dNorm}/`);
}

function collectTrustedNodeDirs() {
  const geminiDir = process.env.STUDIO_GEMINI_DIR || join(homedir(), '.gemini');
  const geminiCfg = process.env.STUDIO_GEMINI_CONFIG_DIR || join(geminiDir, 'config');
  const dirs = [
    join(geminiCfg, 'plugins', 'mengren-master-studio'),
    join(geminiCfg, 'tools'),
    join(homedir(), '.claude', 'tools'),
    join(homedir(), '.cursor', 'tools'),
    resolve(THIS_SHELL_PARSE_DIR, '..'),
  ];
  let cur = resolve(THIS_SHELL_PARSE_DIR, '..');
  for (let depth = 0; depth < 6; depth++) {
    const srcPlugin = join(cur, '01-核心毕业插件', 'mengren-master-studio');
    const srcTools = join(cur, '02-全局自动化配套层', 'tools');
    if (existsSync(srcPlugin) && existsSync(srcTools)) {
      dirs.push(srcPlugin, srcTools);
      break;
    }
    const parent = dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  const extra = String(process.env.STUDIO_TRUSTED_GOVERNANCE_DIRS || '').trim();
  if (extra) {
    for (const part of extra.split(process.platform === 'win32' ? ';' : ':')) {
      if (part.trim()) dirs.push(resolve(part.trim()));
    }
  }
  return [...new Set(dirs.map((d) => resolve(d)))];
}

function verifyTrustedNodeScriptPath(scriptTok, workspaceDir = '') {
  if (!scriptTok || /(?:^|[\\/])\.\.(?:$|[\\/])/.test(scriptTok)) return false;
  if (/(?:^|[\\/])(?:tmp|temp|sandbox|scratch)[\\/]/i.test(scriptTok)) return false;
  const baseDir = workspaceDir ? resolve(workspaceDir) : process.cwd();
  const abs = isAbsolute(scriptTok) ? resolve(scriptTok) : resolve(baseDir, scriptTok);
  if (existsSync(abs)) {
    const realScript = realpathSafeLocal(abs);
    const envEngine = String(process.env.STUDIO_ENGINE_SCRIPT || '').trim();
    if (envEngine && existsSync(envEngine)) {
      const envReal = realpathSafeLocal(resolve(envEngine));
      if (
        process.platform === 'win32'
          ? realScript.toLowerCase() === envReal.toLowerCase()
          : realScript === envReal
      ) {
        return true;
      }
    }
    return collectTrustedNodeDirs().some((dir) => isInsideTrustedGovernanceDir(realScript, dir));
  }
  return TRUSTED_SYNTHETIC_PATH_RE.test(scriptTok);
}

export function isTrustedNodeToolSegment(head, unquotedSeg, workspaceDir = '') {
  if (
    (head.firstWord !== 'node' && head.firstWord !== 'nodejs') ||
    SHELL_REDIRECT_RE.test(unquotedSeg) ||
    UNQUOTED_SHELL_META_RE.test(unquotedSeg) ||
    SHELL_NODE_OPTIONS_RE.test(head.envPart || '') ||
    SHELL_NODE_OPTIONS_RE.test(unquotedSeg || '')
  ) {
    return false;
  }
  const tokens = tokenizeShellWords(head.argsRest);
  let scriptIdx = -1;
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (!tok) continue;
    if (tok.startsWith('-')) {
      if (!ALLOWED_TRUSTED_NODE_FLAGS.has(tok)) return false;
      continue;
    }
    scriptIdx = i;
    break;
  }
  if (scriptIdx === -1) return false;
  const scriptTok = tokens[scriptIdx];
  const scriptArgs = tokens.slice(scriptIdx + 1);
  const scriptBase = basename(scriptTok.replace(/\\/g, '/')).toLowerCase();
  if (!verifyTrustedNodeScriptPath(scriptTok, workspaceDir)) return false;
  if (scriptBase === 'studio-engine.mjs' || scriptBase === 'studio-session-start-hook.mjs') return true;
  if (scriptBase === 'studio-delivery-gate-hook.mjs') {
    return scriptArgs.includes('--run-verified') || scriptArgs.some((a) => a === '--event' || a.startsWith('--event='));
  }
  if (scriptBase === 'studio-project-bootstrap.mjs') {
    return scriptArgs.includes('--init') || scriptArgs.includes('--upgrade');
  }
  return false;
}

export function isTrustedInstallerSegment(head, unquotedSeg) {
  if (
    SHELL_REDIRECT_RE.test(unquotedSeg) ||
    UNQUOTED_SHELL_META_RE.test(unquotedSeg) ||
    SHELL_NODE_OPTIONS_RE.test(head.envPart || '') ||
    SHELL_NODE_OPTIONS_RE.test(unquotedSeg || '')
  ) {
    return false;
  }
  if (head.firstWord === 'npm' || head.firstWord === 'pnpm' || head.firstWord === 'yarn') {
    return /^(?:run\s+)?(?:install:studio|install:core|install:multi(?::all)?|update|uninstall:studio|uninstall:multi|rollback)(?:\s|$)/i.test(
      head.argsRest.trim(),
    );
  }
  if (head.firstWord === 'node' || head.firstWord === 'nodejs') {
    const tokens = tokenizeShellWords(head.argsRest);
    for (const tok of tokens) {
      if (!tok) continue;
      if (tok.startsWith('-')) {
        if (!ALLOWED_TRUSTED_NODE_FLAGS.has(tok)) return false;
        continue;
      }
      return /(?:^|[\\/])scripts[\\/](?:install|install-universal|update|uninstall)\.mjs$/i.test(tok);
    }
  }
  return false;
}

function classifyProtectedTarget(rawTarget, { allowDirDelete = false } = {}) {
  const val = String(rawTarget || '').trim().replace(/^["']|["']$/g, '');
  if (!val) return null;
  if (
    GATE_EVIDENCE_SHELL_RE.test(val) ||
    GATE_EVIDENCE_SUBDIR_WRITE_RE.test(val) ||
    (allowDirDelete && GATE_EVIDENCE_DIR_RE.test(val))
  ) {
    return 'SHELL_TAMPER_GATE_EVIDENCE';
  }
  if (GLOBAL_HOOK_SHELL_RE.test(val)) return 'SHELL_TAMPER_GLOBAL_HOOKS';
  if (STUDIO_PROJECT_PATH_RE.test(val)) {
    return allowDirDelete ? 'SHELL_DELETE_STUDIO_PROJECT' : 'SHELL_TAMPER_STUDIO_PROJECT';
  }
  return null;
}

function segmentMentionsProtected(text, { includeDirTargets = true } = {}) {
  const s = String(text || '');
  if (
    GATE_EVIDENCE_SHELL_RE.test(s) ||
    GATE_EVIDENCE_SUBDIR_WRITE_RE.test(s) ||
    (includeDirTargets && GATE_EVIDENCE_DIR_RE.test(s))
  ) {
    return 'SHELL_TAMPER_GATE_EVIDENCE';
  }
  if (GLOBAL_HOOK_SHELL_RE.test(s)) return 'SHELL_TAMPER_GLOBAL_HOOKS';
  if (STUDIO_PROJECT_PATH_RE.test(s)) return 'SHELL_DELETE_STUDIO_PROJECT';
  return null;
}

function hasParentTraversal(str) {
  return /(?:^|[\\/])\.\.(?:$|[\\/])/.test(String(str || ''));
}

function hasUnresolvedUnsafeVar(str) {
  const masked = String(str || '').replace(
    /\$env:(?:TEMP|TMP)\b|%(?:TEMP|TMP)%|\$\{(?:TMPDIR|TEMP|TMP)\}|\$(?:TMPDIR|TEMP|TMP)\b/gi,
    'SAFE_TMP',
  );
  return /\$\{|\$\(|`|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%/.test(masked);
}

export function extractShellRedirectionTargets(seg) {
  const text = String(seg || '');
  const targets = [];
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (quote === '"' && (ch === '\\' || ch === '`') && i + 1 < text.length) i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch !== '>') continue;
    const prev = i > 0 ? text[i - 1] : '';
    const next = text[i + 1] || '';
    if (prev === '=' || prev === '-' || prev === '!' || prev === '<') continue;
    if (next === '=') continue;
    let j = i + 1;
    if (next === '>' || next === '|') j++;
    while (j < text.length && /\s/.test(text[j])) j++;
    if (text[j] === '&') {
      i = j;
      continue;
    }
    let tok = '';
    if (text[j] === '"' || text[j] === "'") {
      const q = text[j++];
      tok += q;
      while (j < text.length) {
        const c = text[j++];
        tok += c;
        if (q === '"' && (c === '\\' || c === '`') && j < text.length) {
          tok += text[j++];
          continue;
        }
        if (c === q) break;
      }
    } else {
      while (j < text.length && !/[\s;|&<>]/.test(text[j])) tok += text[j++];
    }
    i = j - 1;
    const bare = tok.trim().replace(/^["']|["']$/g, '');
    if (!bare || /^(?:\/dev\/null|nul|\$null)$/i.test(bare)) continue;
    targets.push(tok.trim());
  }
  return targets;
}

export function stripRedirectionsFromSegment(seg) {
  const text = String(seg || '');
  let out = '';
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      out += ch;
      if (quote === '"' && (ch === '\\' || ch === '`') && i + 1 < text.length) out += text[++i];
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === '>') {
      const prev = i > 0 ? text[i - 1] : '';
      const next = text[i + 1] || '';
      if (prev !== '=' && prev !== '-' && prev !== '!' && prev !== '<' && next !== '=') {
        if (/[0-9&*]/.test(prev) && (out.length === 1 || /\s/.test(out[out.length - 2]))) {
          out = out.slice(0, -1);
        }
        let j = i + 1;
        if (next === '>' || next === '|') j++;
        while (j < text.length && /\s/.test(text[j])) j++;
        if (text[j] === '&') {
          j++;
          while (j < text.length && /[0-9]/.test(text[j])) j++;
        } else if (text[j] === '"' || text[j] === "'") {
          const q = text[j++];
          while (j < text.length) {
            const c = text[j++];
            if (q === '"' && (c === '\\' || c === '`') && j < text.length) {
              j++;
              continue;
            }
            if (c === q) break;
          }
        } else {
          while (j < text.length && !/[\s;|&<>]/.test(text[j])) j++;
        }
        out += ' ';
        i = j - 1;
        continue;
      }
    }
    out += ch;
  }
  return out.trim();
}

export function evalSimpleShellExpr(rawExpr, vars) {
  let expr = String(rawExpr || '').trim();
  if (/GetFolderPath\s*\(\s*['"]Desktop['"]\s*\)|SpecialFolder(?:\.|::)Desktop/i.test(expr)) {
    return '$env:USERPROFILE/Desktop';
  }
  expr = expr.replace(/^\(([\s\S]+)\)$/, '$1').trim();
  const joinMatch = expr.match(/^Join-Path\s+(.+)$/i);
  if (joinMatch) {
    const tokens = tokenizeShellWords(joinMatch[1]);
    const parts = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (/^(?:-Path|-ChildPath|-AdditionalChildPath)$/i.test(tok) && tokens[i + 1]) {
        parts.push(resolveShellVars(tokens[++i], vars));
        continue;
      }
      if (tok.startsWith('-')) continue;
      parts.push(resolveShellVars(tok, vars));
    }
    if (parts.length >= 2) {
      return parts
        .map((p, idx) => (idx === 0 ? p.replace(/[\\/]+$/, '') : p.replace(/^[\\/]+/, '')))
        .join('/');
    }
  }
  return resolveShellVars(expr.replace(/^["']|["']$/g, ''), vars);
}

export function resolveShellVars(val, vars) {
  let out = String(val || '').trim();
  if (!out || !vars || vars.size === 0) return out;
  for (let round = 0; round < 4; round++) {
    const before = out;
    out = out.replace(/\(\s*(Join-Path\s+[^()\r\n]+)\)/gi, (_, inner) => evalSimpleShellExpr(inner, vars));
    const direct = vars.get(out.toLowerCase());
    if (direct !== undefined) {
      out = direct;
    } else {
      out = out.replace(/\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)|%([A-Za-z_]\w*)%/g, (m, braced, plain, pct) => {
        const key = `$${(braced || plain || pct).toLowerCase()}`;
        return vars.has(key) ? vars.get(key) : m;
      });
    }
    if (out === before) break;
  }
  return out;
}

export function collectShellAssignments(segments) {
  const vars = new Map();
  for (const seg of segments) {
    const trimmed = String(seg || '').trim();
    const psM = trimmed.match(/^\$([A-Za-z_]\w*)\s*=\s*(.+)$/);
    if (psM) {
      vars.set(`$${psM[1].toLowerCase()}`, evalSimpleShellExpr(psM[2], vars));
      continue;
    }
    const cmdSetM = trimmed.match(/^set\s+["']?([A-Za-z_]\w*)=([^"'\r\n]+)["']?$/i);
    if (cmdSetM) {
      vars.set(`$${cmdSetM[1].toLowerCase()}`, evalSimpleShellExpr(cmdSetM[2], vars));
      continue;
    }
    const posixM = trimmed.match(/^(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.+)$/);
    if (posixM) {
      vars.set(`$${posixM[1].toLowerCase()}`, evalSimpleShellExpr(posixM[2], vars));
    }
  }
  return vars;
}

function isSafeTempRedirectionTarget(rawTarget) {
  const bare = stripQuotes(rawTarget);
  if (!bare) return false;
  if (hasShellCommandSubstitution(rawTarget) || hasParentTraversal(bare) || hasUnresolvedUnsafeVar(bare)) {
    return false;
  }
  if (classifyProtectedTarget(bare, { allowDirDelete: false }) !== null) return false;
  return SAFE_TEMP_REDIR_TARGET_RE.test(bare);
}

export function isReadOnlyQueryCommand(cmdStr) {
  const raw = String(cmdStr || '').trim();
  if (!raw) return false;
  if (hasShellCommandSubstitution(raw)) return false;

  const segments = splitShellSegments(raw).map(stripInlineShellComment).filter(Boolean);
  if (segments.length === 0) return false;

  for (const seg of segments) {
    if (extractShellRedirectionTargets(seg).length > 0) return false;
    const head = extractSegmentHead(seg);
    if (!head.firstWord) return false;
    const unquotedSeg = `${head.firstWord} ${stripQuotedText(head.argsRest)}`.trim();
    if (SHELL_EXPLICIT_WRITE_RE.test(unquotedSeg) || EXTRA_WRITE_VERB_RE.test(unquotedSeg)) return false;
    if (POSIX_SUBSHELL_PREFIX_RE.test(head.rest) || WIN_SUBSHELL_PREFIX_RE.test(head.rest)) return false;
    if (isSafeReadOnlySegment(head, seg)) continue;
    if (head.firstWord === 'git') {
      const gi = parseGitInvocation(head.argsRest);
      if (gi.expandedShell) return false;
      const sub = gi.subcommand;
      if (READ_ONLY_GIT_SUBCMDS.has(sub)) continue;
      if (sub === 'branch' && !gi.subArgs.some((t) => /^-(?:[dDmMf]|-delete|-move|-copy|-force)$/.test(t))) continue;
      if (sub === 'tag' && gi.subArgs.some((t) => /^(?:-l|--list|-v|--verify)$/.test(t))) continue;
      return false;
    }
    return false;
  }
  return true;
}

function extractBalancedCallArgs(text, openParenIdx) {
  let depth = 1;
  let quote = null;
  const args = [];
  let cur = '';
  let i = openParenIdx + 1;
  for (; i < text.length && depth > 0; i++) {
    const ch = text[i];
    if (quote) {
      cur += ch;
      if ((quote === '"' || quote === '`') && (ch === '\\' || ch === '`') && i + 1 < text.length) {
        cur += text[++i];
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth++;
      cur += ch;
      continue;
    }
    if (ch === ')' || ch === ']' || ch === '}') {
      depth--;
      if (depth === 0) {
        if (cur.trim()) args.push(cur.trim());
        return { args, endIdx: i + 1 };
      }
      cur += ch;
      continue;
    }
    if (ch === ',' && depth === 1) {
      args.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  return null;
}

function parseStaticStringLiteral(rawExpr) {
  let s = String(rawExpr || '').trim();
  if (/^[rRbBuUfF]?["']/.test(s) && !/^[fF]["']/.test(s)) {
    if (/^[rRbBuU]/.test(s)) s = s.slice(1);
  }
  if (s.length < 2) return null;
  const q = s[0];
  if ((q !== '"' && q !== "'" && q !== '`') || s[s.length - 1] !== q) return null;
  const inner = s.slice(1, -1);
  if (q === '`' && inner.includes('${')) return null;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if ((q === '"' || q === '`') && ch === '\\' && i + 1 < inner.length) {
      i++;
      continue;
    }
    if (ch === q) return null;
  }
  return inner.replace(/\\(["'\\])/g, '$1');
}

function stripOuterParens(rawExpr) {
  let expr = String(rawExpr || '').trim();
  while (expr.startsWith('(') && expr.endsWith(')')) {
    const inner = extractBalancedCallArgs(expr, 0);
    if (inner && inner.endIdx === expr.length && inner.args.length === 1) expr = inner.args[0].trim();
    else break;
  }
  return expr;
}

function splitTopLevelByOp(expr, opChar) {
  const parts = []; let cur = ''; let depth = 0; let quote = null;
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (quote) {
      cur += ch;
      if ((quote === '"' || quote === '`') && ch === '\\' && i + 1 < expr.length) cur += expr[++i];
      else if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'" || ch === '`') { quote = ch; cur += ch; }
    else if (ch === '(' || ch === '[' || ch === '{') { depth++; cur += ch; }
    else if (ch === ')' || ch === ']' || ch === '}') { depth--; cur += ch; }
    else if (depth === 0 && ch === opChar) { parts.push(cur.trim()); cur = ''; }
    else cur += ch;
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

const extractTailName = (p) => { const c = String(p || '').trim().replace(/[\\/]+$/, ''); return c ? basename(c.replace(/\\/g, '/')) : ''; };

const PROTECTED_DIR_EXACT_RE = /(?:^|[\\/])(?:\.audit|studio-gate-states|\.agents)[\\/]?$/i;

function isProtectedPrefixExpr(rawText, resolvedText) {
  for (const s of [resolvedText, rawText]) {
    if (!s) continue;
    const trimmed = String(s).trim().replace(/^["']|["']$/g, '');
    if (GATE_EVIDENCE_SHELL_RE.test(trimmed) || GATE_EVIDENCE_SUBDIR_WRITE_RE.test(trimmed) || PROTECTED_DIR_EXACT_RE.test(trimmed)) {
      return /(?:^|[\\/])\.agents[\\/]?$/i.test(trimmed) ? 'SHELL_DELETE_STUDIO_PROJECT' : 'SHELL_TAMPER_GATE_EVIDENCE';
    }
    if (GLOBAL_HOOK_SHELL_RE.test(trimmed)) return 'SHELL_TAMPER_GLOBAL_HOOKS';
    if (STUDIO_PROJECT_PATH_RE.test(trimmed)) return 'SHELL_DELETE_STUDIO_PROJECT';
  }
  return null;
}

function makeEvalResult(resolved, prefixProtected, hasTraversal, hasUnsafeVar, tailStatic = !hasUnsafeVar && Boolean(extractTailName(resolved))) {
  return { resolved, tailStatic, tailName: extractTailName(resolved), prefixProtected, hasTraversal, hasUnsafeVar };
}

function isSensitivePrefixWrite(ev, allowDirDelete = false) {
  if (!ev?.prefixProtected) return false;
  if (allowDirDelete || !ev.tailStatic || !ev.tailName) return true;
  if (ev.prefixProtected !== 'SHELL_TAMPER_GATE_EVIDENCE') return true;
  if (GATE_EVIDENCE_SHELL_RE.test(ev.resolved || '') || GATE_EVIDENCE_SUBDIR_WRITE_RE.test(ev.resolved || '') || /studio-gate-states/i.test(ev.resolved || '')) return true;
  return /\.json$/i.test(ev.tailName) || SENSITIVE_TAIL_BASENAME_RE.test(ev.tailName);
}

function evaluateScriptPathExpr(rawExpr, vars, bindings = null, depth = 0) {
  const fail = { resolved: null, tailStatic: false, tailName: '', prefixProtected: null, hasTraversal: false, hasUnsafeVar: false };
  if (depth > 5) return fail;
  const expr = stripOuterParens(rawExpr);
  if (!expr) return fail;
  if (SAFE_TEMP_BASE_EXPR_RE.test(expr) || (SAFE_RUNTIME_BASE_EXPR_RE.test(expr) && !isProtectedPrefixExpr(expr, null))) {
    return { ...fail, resolved: 'SAFE_BASE', isSafeBase: true };
  }

  const lit = parseStaticStringLiteral(expr);
  if (lit !== null) {
    const exp = resolveShellVars(lit, vars);
    return makeEvalResult(exp, isProtectedPrefixExpr(null, exp), hasParentTraversal(exp), hasUnresolvedUnsafeVar(exp));
  }
  if (/^[A-Za-z_$]\w*$/.test(expr)) {
    const bound = bindings?.get(expr);
    if (bound) return { ...bound };
    const sh = vars?.get(`$${expr.toLowerCase()}`);
    if (sh !== undefined) return makeEvalResult(sh, isProtectedPrefixExpr(null, sh), hasParentTraversal(sh), hasUnresolvedUnsafeVar(sh));
    return { ...fail, isUnboundIdent: true, rawIdent: expr };
  }

  const arrJoinM = expr.match(/^\[([\s\S]+)\]\.join\s*\(\s*(['"`][^'"`]*['"`])\s*\)$/);
  if (arrJoinM) {
    const sepLit = parseStaticStringLiteral(arrJoinM[2]);
    if (sepLit !== null) {
      const items = splitTopLevelByOp(arrJoinM[1], ',').map((x) => evaluateScriptPathExpr(x, vars, bindings, depth + 1));
      if (items.length > 0 && items.every((it) => it.resolved && it.tailStatic)) {
        const joined = items.map((it) => it.resolved).join(sepLit);
        const prot = items.map((it) => it.prefixProtected).find(Boolean) || isProtectedPrefixExpr(null, joined);
        return makeEvalResult(joined, prot, items.some((it) => it.hasTraversal) || hasParentTraversal(joined), items.some((it) => it.hasUnsafeVar) || hasUnresolvedUnsafeVar(joined));
      }
      return { ...fail, prefixProtected: items.map((it) => it.prefixProtected).find(Boolean) || isProtectedPrefixExpr(expr, null) };
    }
  }

  const combine = (argExprs, sep = '/') => {
    if (argExprs.length === 0) return fail;
    const firstEv = evaluateScriptPathExpr(argExprs[0], vars, bindings, depth + 1);
    let prefixProt = firstEv.prefixProtected || isProtectedPrefixExpr(argExprs[0], firstEv.resolved);
    if (!firstEv.resolved) {
      const restEvs = argExprs.slice(1).map((a) => evaluateScriptPathExpr(a, vars, bindings, depth + 1));
      const staticRest = restEvs.filter((r) => r.resolved).map((r) => (sep === '/' ? r.resolved.replace(/^[\\/]+/, '') : r.resolved));
      const suffixJoined = staticRest.join(sep);
      const tailEv = restEvs.length > 0 ? restEvs[restEvs.length - 1] : fail;
      const suffixProt = prefixProt || restEvs.map((r) => r.prefixProtected).find(Boolean) || (suffixJoined ? isProtectedPrefixExpr(null, suffixJoined) : null);
      const anyTrav = Boolean(firstEv.hasTraversal || restEvs.some((r) => r.hasTraversal) || hasParentTraversal(suffixJoined));
      return { ...fail, tailName: tailEv.tailName || extractTailName(suffixJoined), prefixProtected: suffixProt, hasTraversal: anyTrav };
    }
    const basePart = firstEv.resolved;
    if (argExprs.length === 1) return { ...firstEv, prefixProtected: prefixProt };
    const tailParts = []; let anyTrav = Boolean(firstEv.hasTraversal); let anyUnsafeVar = Boolean(firstEv.hasUnsafeVar);
    for (let i = 1; i < argExprs.length; i++) {
      const pev = evaluateScriptPathExpr(argExprs[i], vars, bindings, depth + 1);
      if (!pev.tailStatic || !pev.resolved) return { ...fail, prefixProtected: prefixProt || pev.prefixProtected, hasTraversal: anyTrav || pev.hasTraversal };
      anyTrav = anyTrav || Boolean(pev.hasTraversal); anyUnsafeVar = anyUnsafeVar || Boolean(pev.hasUnsafeVar);
      tailParts.push(sep === '/' ? pev.resolved.replace(/^[\\/]+/, '') : pev.resolved);
    }
    const joined = sep === '/' ? `${basePart.replace(/[\\/]+$/, '')}/${tailParts.join('/')}` : `${basePart}${tailParts.join('')}`;
    if (!prefixProt && sep === '/' && tailParts.length >= 2) prefixProt = isProtectedPrefixExpr(null, `${basePart.replace(/[\\/]+$/, '')}/${tailParts.slice(0, -1).join('/')}`);
    return makeEvalResult(joined, prefixProt, anyTrav || hasParentTraversal(joined), anyUnsafeVar || hasUnresolvedUnsafeVar(joined));
  };

  const joinCallMatch = expr.match(/^(?:(?:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*|require\s*\(\s*['"](?:node:)?path['"]\s*\))\.)?(?:join|resolve|Path)\s*\(/i);
  if (joinCallMatch) {
    const parsed = extractBalancedCallArgs(expr, joinCallMatch[0].length - 1);
    if (parsed && parsed.endIdx === expr.length && parsed.args.length >= 1) return combine(parsed.args, '/');
  }
  const divParts = splitTopLevelByOp(expr, '/');
  if (divParts.length >= 2 && /\bPath\s*\(|^[A-Za-z_]\w*$/i.test(divParts[0])) return combine(divParts, '/');
  const psJoin = expr.match(/^Join-Path\s+(.+)$/i);
  if (psJoin) {
    const tokens = tokenizeShellWords(psJoin[1]).filter((t) => !/^(?:-Path|-ChildPath|-AdditionalChildPath)$/i.test(t));
    if (tokens.length >= 2) return combine(tokens.map((t, idx) => (idx === 0 && (SAFE_TEMP_BASE_EXPR_RE.test(t) || SAFE_RUNTIME_BASE_EXPR_RE.test(t)) ? t : JSON.stringify(resolveShellVars(t, vars)))), '/');
  }
  const plusParts = splitTopLevelByOp(expr, '+');
  if (plusParts.length >= 2) return combine(plusParts, '');

  if (expr.startsWith('`') && expr.endsWith('`')) {
    let out = ''; let prefixProt = null; let anyTrav = false; let anyUnsafeVar = false; let lastTailStatic = false;
    const tokenRe = /\$\{([^}]+)\}|([^$]+|\$(?!\{))/g; let tm;
    while ((tm = tokenRe.exec(expr.slice(1, -1))) !== null) {
      if (tm[1] !== undefined) {
        const sub = evaluateScriptPathExpr(tm[1].trim(), vars, bindings, depth + 1);
        prefixProt = prefixProt || sub.prefixProtected || isProtectedPrefixExpr(tm[1].trim(), sub.resolved);
        anyTrav = anyTrav || sub.hasTraversal; anyUnsafeVar = anyUnsafeVar || sub.hasUnsafeVar;
        if (sub.resolved) { out += sub.resolved; lastTailStatic = sub.tailStatic; }
        else return { ...fail, prefixProtected: prefixProt, hasTraversal: anyTrav };
      } else if (tm[2] !== undefined) { out += tm[2]; lastTailStatic = true; }
    }
    return makeEvalResult(out, prefixProt, anyTrav || hasParentTraversal(out), anyUnsafeVar || hasUnresolvedUnsafeVar(out), lastTailStatic && !anyUnsafeVar && !hasUnresolvedUnsafeVar(out) && Boolean(extractTailName(out)));
  }
  return { ...fail, prefixProtected: isProtectedPrefixExpr(expr, null) };
}

function collectScriptPathBindings(scriptBody, shellVars) {
  const rawDecls = [];
  const pushAssign = (part) => {
    const m = String(part || '').trim().match(/^([A-Za-z_$]\w*)\s*=(?!=)\s*([\s\S]+)$/);
    if (!m || /^(?:if|for|while|return|import|export|from|function|class|async|await)$/.test(m[1])) return;
    const rhs = m[2].trim().replace(/,$/, '').trim();
    if (rhs && !rhs.startsWith('>')) rawDecls.push([m[1], rhs]);
  };
  for (const stmt of String(scriptBody || '').split(/[;\r\n]+/)) {
    const t = stmt.trim();
    if (!t) continue;
    const kwM = t.match(/^(?:const|let|var)\s+([\s\S]+)$/);
    if (kwM) {
      for (const item of splitTopLevelByOp(kwM[1], ',')) pushAssign(item);
    } else {
      pushAssign(t);
    }
  }
  const bindings = new Map();
  for (let round = 0; round < 3; round++) {
    let updated = false;
    for (const [name, rhs] of rawDecls) {
      const ev = evaluateScriptPathExpr(rhs, shellVars, bindings, 0);
      const prev = bindings.get(name);
      if (!prev || prev.resolved !== ev.resolved || prev.prefixProtected !== ev.prefixProtected || prev.tailStatic !== ev.tailStatic) {
        bindings.set(name, { ...ev, rawExpr: rhs }); updated = true;
      }
    }
    if (!updated) break;
  }
  return bindings;
}

function isProvenSafeWriteArgExpr(rawExpr, vars, bindings = null, { allowDirDelete = false } = {}) {
  const ev = evaluateScriptPathExpr(rawExpr, vars, bindings, 0);
  if (ev.hasTraversal || ev.hasUnsafeVar || !ev.tailStatic || !ev.tailName || !ev.resolved) return false;
  if (isSensitivePrefixWrite(ev, allowDirDelete)) return false;
  if (SENSITIVE_TAIL_BASENAME_RE.test(ev.tailName) || (allowDirDelete && SENSITIVE_DIR_BASENAME_RE.test(ev.tailName))) return false;
  return classifyProtectedTarget(ev.resolved, { allowDirDelete }) === null;
}

function extractScriptWriteChecks(scriptText) {
  const checks = [];
  const text = String(scriptText || '');
  SCRIPT_WRITE_CALL_RE.lastIndex = 0;
  let m;
  while ((m = SCRIPT_WRITE_CALL_RE.exec(text)) !== null) {
    const fnName = (m[1] || m[2] || m[3] || m[4] || m[5] || '').toLowerCase();
    const openIdx = m.index + m[0].length - 1;
    const parsed = extractBalancedCallArgs(text, openIdx);
    if (!parsed) return null;

    if (fnName === 'write_text' || fnName === 'write_bytes') {
      const prefix = text.slice(0, m.index).trimEnd();
      let receiver = '';
      if (prefix.endsWith(')')) {
        let depth = 0;
        let start = prefix.length - 1;
        for (; start >= 0; start--) {
          if (prefix[start] === ')') depth++;
          else if (prefix[start] === '(') {
            depth--;
            if (depth === 0) break;
          }
        }
        let headStart = start;
        while (headStart > 0 && /[A-Za-z0-9_.]/.test(prefix[headStart - 1])) headStart--;
        receiver = prefix.slice(headStart).trim();
      } else {
        const idM = prefix.match(/([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)$/);
        receiver = idM ? idM[1] : '';
      }
      checks.push({ expr: receiver, allowDirDelete: false });
      continue;
    }

    if (fnName === 'open') {
      const modeArg = parsed.args[1] || parsed.args.find((a) => /^mode\s*=/i.test(a)) || '';
      if (!modeArg || !/['"][wax+][bt+]*['"]/.test(modeArg)) continue;
      checks.push({ expr: parsed.args[0] || '', allowDirDelete: false });
      continue;
    }

    if (fnName === 'renamesync' || fnName === 'rename' || fnName === 'shutil.move' || fnName === 'move') {
      checks.push({ expr: parsed.args[0] || '', allowDirDelete: true });
      checks.push({ expr: parsed.args[1] || '', allowDirDelete: true });
      continue;
    }

    if (
      fnName === 'copyfilesync' ||
      fnName === 'copyfile' ||
      fnName === 'cpsync' ||
      fnName.startsWith('shutil.copy') ||
      fnName === 'copy'
    ) {
      checks.push({ expr: parsed.args[1] || '', allowDirDelete: false });
      continue;
    }

    const isDel =
      fnName === 'unlinksync' ||
      fnName === 'unlink' ||
      fnName === 'rmsync' ||
      fnName === 'rm' ||
      fnName === 'os.remove' ||
      fnName === 'os.unlink' ||
      fnName === 'shutil.rmtree' ||
      fnName === 'delete';
    checks.push({ expr: parsed.args[0] || '', allowDirDelete: isDel });
  }
  return checks;
}

function extractShellWriteCommandTargets(head, segWithoutRedir, vars) {
  const fw = head.firstWord;
  const cleanedHead = extractSegmentHead(segWithoutRedir);
  const expandedArgsRest = cleanedHead.argsRest.replace(
    /\((?:\s*)(Join-Path\s+[^()\r\n]+)\)/gi,
    (_, inner) => `"${evalSimpleShellExpr(inner, vars).replace(/"/g, '\\"')}"`,
  );
  const tokens = tokenizeShellWords(expandedArgsRest);

  if (SHELL_COPY_WRITE_HEADS.has(fw)) {
    const dests = [];
    const positionals = [];
    let hasExplicitSource = false;
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (/^(?:-Destination|-DestinationPath|-Dest|-t|--target-directory)$/i.test(tok) && tokens[i + 1]) {
        dests.push(tokens[++i]);
        continue;
      }
      const eq = tok.match(/^(?:--target-directory|-Destination|-DestinationPath)=(.+)$/i);
      if (eq) {
        dests.push(eq[1]);
        continue;
      }
      if (/^(?:-Path|-LiteralPath|-Source)$/i.test(tok)) {
        hasExplicitSource = true;
        i++;
        continue;
      }
      if (/^(?:-Filter|-Include|-Exclude|-Encoding)$/i.test(tok)) {
        i++;
        continue;
      }
      if (tok.startsWith('-')) continue;
      positionals.push(tok);
    }
    if (dests.length > 0) return dests;
    if (positionals.length >= 2) return [positionals[positionals.length - 1]];
    if (hasExplicitSource && positionals.length === 1) return [positionals[0]];
    return [];
  }

  if (SHELL_MOVE_HEADS.has(fw)) {
    const targets = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (/^(?:-Path|-LiteralPath|-Destination|-NewName)$/i.test(tok) && tokens[i + 1]) {
        targets.push(tokens[++i]);
        continue;
      }
      const eq = tok.match(/^(?:-Path|-LiteralPath|-Destination|-NewName)=(.+)$/i);
      if (eq) {
        targets.push(eq[1]);
        continue;
      }
      if (/^(?:-Filter|-Include|-Exclude)$/i.test(tok)) {
        i++;
        continue;
      }
      if (tok.startsWith('-')) continue;
      targets.push(tok);
    }
    return targets;
  }

  if (fw === 'sed') {
    const files = [];
    let hasInlineScriptFlag = false;
    let skippedFirstPositionalExpr = false;
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (/^(?:-e|-f|--expression|--file)$/i.test(tok)) {
        hasInlineScriptFlag = true;
        i++;
        continue;
      }
      if (tok.startsWith('-')) continue;
      if (!hasInlineScriptFlag && !skippedFirstPositionalExpr) {
        skippedFirstPositionalExpr = true;
        continue;
      }
      files.push(tok);
    }
    return files;
  }

  const explicitPaths = [];
  const positionals = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (/^(?:-Path|-LiteralPath|-FilePath)$/i.test(tok) && tokens[i + 1]) {
      explicitPaths.push(tokens[++i]);
      continue;
    }
    const eq = tok.match(/^(?:-Path|-LiteralPath|-FilePath)=(.+)$/i);
    if (eq) {
      explicitPaths.push(eq[1]);
      continue;
    }
    if (/^(?:-Value|-Encoding|-Filter|-Include|-Exclude|-Width|-s|--size)$/i.test(tok)) {
      i++;
      continue;
    }
    if (tok.startsWith('-')) continue;
    positionals.push(tok);
  }
  if (explicitPaths.length > 0) return explicitPaths;
  if (fw === 'set-content' || fw === 'sc' || fw === 'add-content' || fw === 'ac') {
    return positionals.length > 0 ? [positionals[0]] : [];
  }
  return positionals;
}

export function detectShellProtectedWriteTamper(cmdStr, opts = {}) {
  const raw = String(cmdStr || '').trim();
  if (!raw) return { tampered: false };
  const workspaceDir = typeof opts?.workspaceDir === 'string' ? opts.workspaceDir : '';

  const leafSegments = unwrapSubshellCommands(raw, 0, { leafOnly: true });
  const vars = collectShellAssignments(leafSegments);

  for (const seg of leafSegments) {
    const head = extractSegmentHead(seg);
    const unquotedSeg = head.firstWord
      ? `${head.firstWord} ${stripQuotedText(head.argsRest)}`.trim()
      : stripQuotedText(seg);

    if (isTrustedNodeToolSegment(head, unquotedSeg, workspaceDir)) continue;

    const expandedSeg = resolveShellVars(seg, vars);
    const isTrustedInst = isTrustedInstallerSegment(head, unquotedSeg);
    const redirMentionRule =
      segmentMentionsProtected(expandedSeg, { includeDirTargets: false }) ||
      segmentMentionsProtected(seg, { includeDirTargets: false });

    const redirTargets = extractShellRedirectionTargets(seg);
    for (const rt of redirTargets) {
      if (hasShellCommandSubstitution(rt) && redirMentionRule) {
        if (!(redirMentionRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
          return { tampered: true, rule: redirMentionRule, detail: rt };
        }
      }
      const expandedRt = resolveShellVars(rt, vars).replace(/^["']|["']$/g, '');
      const hitRule = classifyProtectedTarget(expandedRt, { allowDirDelete: false });
      if (hitRule && !(hitRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
        return { tampered: true, rule: hitRule, detail: expandedRt };
      }
      if ((hasUnresolvedUnsafeVar(expandedRt) || hasParentTraversal(expandedRt)) && redirMentionRule) {
        if (!(redirMentionRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
          return { tampered: true, rule: redirMentionRule, detail: expandedRt };
        }
      }
    }

    const fw = head.firstWord;
    const isDeleteOrMoveHead = SHELL_DELETE_HEADS.has(fw) || SHELL_MOVE_HEADS.has(fw);
    const isShellWriteHead =
      isDeleteOrMoveHead || SHELL_COPY_WRITE_HEADS.has(fw) || SHELL_CONTENT_WRITE_HEADS.has(fw);
    const isInlineInterpreterEval =
      (fw === 'node' || fw === 'python' || fw === 'python3' || fw === 'py') &&
      /(?:^|\s)(?:-e|--eval|-p|--print|-c)(?:\s|$)/.test(stripQuotedText(head.argsRest));
    const hasInlineScriptCall = SCRIPT_WRITE_CALL_RE.test(seg);
    SCRIPT_WRITE_CALL_RE.lastIndex = 0;

    if (isSafeReadOnlySegment(head, seg) && !hasInlineScriptCall) continue;
    if (fw === 'git') {
      const gi = parseGitInvocation(head.argsRest);
      if (!gi.expandedShell && (NON_BUILD_GIT_SUBCMDS.has(gi.subcommand) || READ_ONLY_GIT_SUBCMDS.has(gi.subcommand))) {
        continue;
      }
    }

    const hasExplicitWrite = isInlineInterpreterEval
      ? hasInlineScriptCall
      : SHELL_EXPLICIT_WRITE_RE.test(unquotedSeg) || EXTRA_WRITE_VERB_RE.test(unquotedSeg) || hasInlineScriptCall;
    if (!hasExplicitWrite) continue;

    if (isShellWriteHead && !hasInlineScriptCall && !isInlineInterpreterEval) {
      const shellMentionRule =
        segmentMentionsProtected(expandedSeg, { includeDirTargets: isDeleteOrMoveHead }) ||
        segmentMentionsProtected(seg, { includeDirTargets: isDeleteOrMoveHead });
      if (!shellMentionRule) continue;
      if (shellMentionRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst) continue;
      if (hasShellCommandSubstitution(seg)) {
        return { tampered: true, rule: shellMentionRule, detail: 'command_substitution' };
      }
      const segWithoutRedir = stripRedirectionsFromSegment(seg);
      const targets = extractShellWriteCommandTargets(head, segWithoutRedir, vars);
      if (targets.length === 0) {
        return { tampered: true, rule: shellMentionRule, detail: 'unresolved_write_target' };
      }
      for (const t of targets) {
        const exp = resolveShellVars(t, vars).replace(/^["']|["']$/g, '');
        if (!exp || hasParentTraversal(exp) || hasUnresolvedUnsafeVar(exp)) {
          return { tampered: true, rule: shellMentionRule, detail: exp || t };
        }
        const hit = classifyProtectedTarget(exp, { allowDirDelete: isDeleteOrMoveHead });
        if (hit && !(hit === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
          return { tampered: true, rule: hit, detail: exp };
        }
      }
      continue;
    }

    let scriptBody = seg;
    if (fw === 'node' || fw === 'python' || fw === 'python3' || fw === 'py') {
      const toks = tokenizeShellWords(head.argsRest);
      const codeParts = [];
      for (let i = 0; i < toks.length; i++) {
        if ((toks[i] === '-e' || toks[i] === '--eval' || toks[i] === '-c') && toks[i + 1]) {
          codeParts.push(toks[++i]);
        }
      }
      if (codeParts.length > 0) scriptBody = codeParts.join('\n');
    }

    const bindings = collectScriptPathBindings(scriptBody, vars);
    const checks = extractScriptWriteChecks(scriptBody);
    const anyDirDelete = Array.isArray(checks) && checks.some((c) => c.allowDirDelete);
    const segMentionRule =
      segmentMentionsProtected(expandedSeg, { includeDirTargets: anyDirDelete }) ||
      segmentMentionsProtected(seg, { includeDirTargets: anyDirDelete });

    if (segMentionRule && hasShellCommandSubstitution(seg)) {
      if (!(segMentionRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
        return { tampered: true, rule: segMentionRule, detail: 'command_substitution' };
      }
    }

    if (!checks || checks.length === 0) {
      if (segMentionRule && !(segMentionRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
        return { tampered: true, rule: segMentionRule, detail: 'unproven_script_write' };
      }
      continue;
    }

    const hasAuditLiteralInScript = GATE_EVIDENCE_DIR_RE.test(scriptBody) || GATE_EVIDENCE_DIR_RE.test(expandedSeg);
    for (const chk of checks) {
      const ev = evaluateScriptPathExpr(chk.expr, vars, bindings, 0);
      const directHit = ev.resolved ? classifyProtectedTarget(ev.resolved, { allowDirDelete: chk.allowDirDelete }) : null;
      if (directHit && !(directHit === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
        return { tampered: true, rule: directHit, detail: ev.resolved || chk.expr };
      }
      if (isSensitivePrefixWrite(ev, chk.allowDirDelete) && !(ev.prefixProtected === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
        return { tampered: true, rule: ev.prefixProtected, detail: ev.resolved || chk.expr };
      }
      if (
        !ev.resolved &&
        /\b(?:process\.env|process\.argv|os\.environ|sys\.argv)\b/.test(chk.expr) &&
        (/\.json$/i.test(ev.tailName || '') || SENSITIVE_TAIL_BASENAME_RE.test(ev.tailName || ''))
      ) {
        return { tampered: true, rule: 'SHELL_TAMPER_GATE_EVIDENCE', detail: chk.expr };
      }
      const chkMentionRule =
        segmentMentionsProtected(expandedSeg, { includeDirTargets: chk.allowDirDelete }) ||
        segmentMentionsProtected(seg, { includeDirTargets: chk.allowDirDelete }) ||
        (hasAuditLiteralInScript && !isProvenSafeWriteArgExpr(chk.expr, vars, bindings, { allowDirDelete: chk.allowDirDelete })
          ? 'SHELL_TAMPER_GATE_EVIDENCE'
          : null);
      if (!chkMentionRule) continue;
      if (chkMentionRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst) continue;
      if (!isProvenSafeWriteArgExpr(chk.expr, vars, bindings, { allowDirDelete: chk.allowDirDelete })) {
        return { tampered: true, rule: chkMentionRule, detail: chk.expr || 'dynamic_write_arg' };
      }
    }
  }

  return { tampered: false };
}

const EARLY_STOP_NOISE_FLAGS = new Set([
  '--run-id', '--runid', '--id', '--tag', '--label', '--trace-id', '--attempt', '--retry', '--name', '--case-id',
  '--out', '-o', '--output', '--report', '--json-out', '--log', '--log-file', '--artifact', '--artifacts-dir',
  '--screenshot-dir', '--evidence', '--timeout', '--timeout-ms', '--wait', '--delay', '--sleep', '--poll',
  '--interval', '--retries', '--max-retries', '--workers', '--concurrency',
]);
const EARLY_STOP_VERIFY_TARGET_FLAGS = new Set(['--server', '--host', '--url', '--endpoint', '--base-url', '--target', '--env', '--cluster', '--node', '--port', '--addr', '--ip']);
const EARLY_STOP_INTERPRETERS = new Set(['node', 'tsx', 'ts-node', 'python', 'python3', 'py', 'bash', 'sh', 'zsh', 'pwsh', 'powershell']);
const VERIFY_SCRIPT_TOKEN_RE = /(?:^|\/)(?:(?:verify|audit|accept|robot|e2e|probe|smoke|check|test)[-_a-z0-9]*|[a-z0-9_-]*[-_](?:robot|accept|verify|audit|e2e|probe|smoke))\.(?:mjs|cjs|js|ts|py|sh|ps1)$/i;
const VERIFY_CMD_HINT_RE = /\b(?:playwright\s+test|cypress\s+run|pytest|vitest|jest|mocha|cargo\s+test|go\s+test|flutter\s+(?:test|drive)|node\s+[^\r\n]*--test\b|(?:npm|pnpm|yarn)\s+(?:run\s+)?(?:test|verify(?::\S+)?|robot(?::\S+)?|accept(?::\S+)?|e2e(?::\S+)?))\b/i;

export function isPassiveContextOrAssignSegment(seg) {
  const t = String(seg || '').trim();
  if (!t || /^\$(?:env:)?[A-Za-z_]\w*\s*=/i.test(t) || /^[A-Za-z_]\w*=(?:"[^"]*"|'[^']*'|[^\s;|&]*)$/.test(t)) return true;
  const h = extractSegmentHead(t);
  return !h.firstWord || SHELL_PASSIVE_CONTEXT_FIRST_WORDS.has(h.firstWord);
}

function normalizeTokenDynamicValue(tok, workspaceDir = '', { normalizeNumericSuffix = true } = {}) {
  let out = String(tok || '').trim();
  if (!out) return '';
  if (workspaceDir && isAbsolute(out)) {
    const wsN = resolve(workspaceDir).replace(/\\/g, '/');
    const tokN = resolve(out).replace(/\\/g, '/');
    if (
      process.platform === 'win32'
        ? tokN.toLowerCase().startsWith(`${wsN.toLowerCase()}/`)
        : tokN.startsWith(`${wsN}/`)
    ) {
      out = relative(resolve(workspaceDir), resolve(out)).replace(/\\/g, '/');
    }
  }
  out = out
    .replace(/\\/g, '/')
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<UUID>')
    .replace(/(?:\$env:(?:TEMP|TMP)|%(?:TEMP|TMP)%|\/tmp|appdata\/local\/temp)\/[^\s"']+/gi, '<TMP>')
    .replace(/\b\d{4}-\d{2}-\d{2}(?:[T_ ]\d{2}[:_-]?\d{2}(?:[:_-]?\d{2})?(?:\.\d+)?Z?)?\b/g, '<TS>')
    .replace(/\b\d{10,13}\b/g, '<TS>');
  if (
    normalizeNumericSuffix &&
    !out.includes('/') &&
    !out.includes('.') &&
    !out.startsWith('-') &&
    !/^(?:python3|webview2|es\d+|sha256|sha512|utf8|v\d+)$/i.test(out)
  ) {
    out = out.replace(/^([a-z][a-z0-9_-]*[a-z_-])\d+$/i, '$1<N>');
  }
  return out;
}

function expandPkgRunScript(fw, tokens, workspaceDir) {
  if (!workspaceDir || !/^(?:npm|pnpm|yarn)$/.test(fw) || tokens.length === 0) return null;
  const p = join(resolve(workspaceDir), 'package.json');
  if (!existsSync(p)) return null;
  let scripts = null;
  try {
    scripts = JSON.parse(readFileSync(p, 'utf8'))?.scripts;
  } catch {
    return null;
  }
  if (!scripts || typeof scripts !== 'object') return null;
  const [name, restIdx] =
    tokens[0] === 'run' && tokens[1]
      ? [tokens[1], 2]
      : tokens[0] === 'test'
        ? ['test', 1]
        : fw !== 'npm' && !tokens[0].startsWith('-') && typeof scripts[tokens[0]] === 'string'
          ? [tokens[0], 1]
          : ['', -1];
  if (!name || typeof scripts[name] !== 'string' || !scripts[name].trim()) return null;
  const extra = tokens.slice(restIdx).filter((t, i) => !(i === 0 && t === '--'));
  return extra.length > 0 ? `${scripts[name].trim()} ${extra.join(' ')}` : scripts[name].trim();
}

function inferIdentityPlatform(text) {
  const s = String(text || '').toLowerCase();
  if (/(?:^|[^a-z0-9])(?:android|mobile|apk|adb)(?=$|[^a-z0-9])/.test(s)) return 'android';
  if (/(?:^|[^a-z0-9])(?:desktop|windows|win32|tauri|electron)(?=$|[^a-z0-9])/.test(s)) return 'desktop';
  if (/(?:^|[^a-z0-9])(?:server|backend|api)(?=$|[^a-z0-9])/.test(s)) return 'server';
  return /(?:^|[^a-z0-9])(?:web|browser)(?=$|[^a-z0-9])/.test(s) ? 'web' : '';
}

function collectProfileVerifyStrings(profile) {
  const out = [];
  const push = (v) => {
    if (typeof v === 'string' && v.trim()) out.push(v.trim().toLowerCase());
    else if (Array.isArray(v)) v.forEach(push);
    else if (v && typeof v === 'object') Object.values(v).forEach(push);
  };
  if (profile?.commands) {
    [
      profile.commands.verify,
      profile.commands.fullAccept,
      profile.commands.accept,
      profile.commands.robot,
      profile.commands.fullAcceptByPlatform,
    ].forEach(push);
  }
  return out;
}

export function extractEarlyStopIdentity(cmdStr, profile = null, workspaceDir = '', opts = {}) {
  const empty = { key: '', exactSig: '', kind: 'command', coreTarget: '', platform: '', scope: '' };
  const rawSegs = unwrapSubshellCommands(String(cmdStr || '').trim(), 0, { leafOnly: true })
    .map(stripInlineShellComment)
    .map(stripRedirectionsFromSegment)
    .filter((s) => s && !isPassiveContextOrAssignSegment(s));
  if (rawSegs.length === 0) return empty;
  let fromRv = false;
  let scope = String(opts?.scopeHint || '').trim().toLowerCase();
  let platform = String(opts?.platformHint || '').trim().toLowerCase();
  const expandedSegs = [];
  for (const seg of rawSegs) {
    const head = extractSegmentHead(seg);
    if (!head.firstWord) continue;
    let fw = head.firstWord;
    let toks = tokenizeShellWords(head.argsRest);
    const rvIdx = toks.findIndex((t) => t === '--run-verified');
    if (rvIdx !== -1) {
      fromRv = true;
      const ddIdx = toks.indexOf('--', rvIdx + 1);
      const own = ddIdx === -1 ? toks.slice(rvIdx + 1) : toks.slice(rvIdx + 1, ddIdx);
      for (let i = 0; i < own.length; i++) {
        if (own[i] === '--platform' && own[i + 1]) platform = own[++i].toLowerCase();
        else if (own[i].startsWith('--platform=')) platform = own[i].slice(11).toLowerCase();
        else if (own[i] === '--scope' && own[i + 1]) scope = own[++i].toLowerCase();
        else if (own[i].startsWith('--scope=')) scope = own[i].slice(8).toLowerCase();
      }
      if (ddIdx !== -1 && ddIdx + 1 < toks.length) {
        const inner = toks.slice(ddIdx + 1);
        let idx = 0;
        while (idx < inner.length && /^[A-Za-z_]\w*=/.test(inner[idx])) idx++;
        if (idx < inner.length) {
          fw = basename(inner[idx].replace(/\\/g, '/')).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, '');
          toks = inner.slice(idx + 1);
        }
      }
    }
    const pkgExp = expandPkgRunScript(fw, toks, workspaceDir);
    if (pkgExp) {
      for (const sub of unwrapSubshellCommands(pkgExp, 0, { leafOnly: true })
        .map(stripInlineShellComment)
        .filter((s) => s && !isPassiveContextOrAssignSegment(s))) {
        const sh = extractSegmentHead(sub);
        if (sh.firstWord) expandedSegs.push({ fw: sh.firstWord, toks: tokenizeShellWords(sh.argsRest) });
      }
    } else {
      expandedSegs.push({ fw, toks });
    }
  }
  if (expandedSegs.length === 0) return empty;
  const fullJoined = expandedSegs
    .map((s) => [s.fw, ...s.toks.map((t) => normalizeTokenDynamicValue(t, workspaceDir, { normalizeNumericSuffix: false }))].join(' '))
    .join(' && ');
  let scriptTarget = '';
  for (const s of expandedSegs) {
    if (!EARLY_STOP_INTERPRETERS.has(s.fw)) continue;
    for (let i = 0; i < s.toks.length; i++) {
      const t = s.toks[i];
      if (t === '-e' || t === '--eval' || t === '-c') break;
      if (t.startsWith('-')) {
        if (/^(?:-File|-f)$/i.test(t) && s.toks[i + 1]) {
          scriptTarget = normalizeTokenDynamicValue(s.toks[i + 1], workspaceDir, { normalizeNumericSuffix: false }).toLowerCase();
          break;
        }
        if (NODE_VALUED_FLAGS.has(t)) i++;
        continue;
      }
      if (/\.(?:mjs|cjs|js|ts|py|sh|ps1|bat|cmd)$/i.test(t)) {
        scriptTarget = normalizeTokenDynamicValue(t, workspaceDir, { normalizeNumericSuffix: false }).toLowerCase();
      }
      break;
    }
    if (scriptTarget) break;
  }
  const isVerify =
    fromRv ||
    VERIFY_CMD_HINT_RE.test(fullJoined) ||
    (scriptTarget && VERIFY_SCRIPT_TOKEN_RE.test(scriptTarget)) ||
    collectProfileVerifyStrings(profile).some((vs) => fullJoined.toLowerCase().includes(vs));
  const cleanedSegs = expandedSegs.map((s) => {
    const out = [];
    for (let i = 0; i < s.toks.length; i++) {
      const tok = s.toks[i];
      const eqIdx = tok.indexOf('=');
      const flag = (eqIdx !== -1 ? tok.slice(0, eqIdx) : tok).toLowerCase();
      if (flag === '--platform') {
        const val = eqIdx !== -1 ? tok.slice(eqIdx + 1) : s.toks[++i] || '';
        if (!platform && val) platform = val.toLowerCase();
        if (!isVerify) out.push('--platform', normalizeTokenDynamicValue(val, workspaceDir));
      } else if (EARLY_STOP_NOISE_FLAGS.has(flag) || (isVerify && EARLY_STOP_VERIFY_TARGET_FLAGS.has(flag))) {
        if (eqIdx === -1 && i + 1 < s.toks.length && !s.toks[i + 1].startsWith('-')) i++;
      } else {
        out.push(normalizeTokenDynamicValue(tok, workspaceDir));
      }
    }
    return [s.fw, ...out].join(' ').trim();
  });
  const exactSig = cleanedSegs.join(' && ').replace(/\s+/g, ' ').trim();
  const coreTarget = isVerify ? scriptTarget || exactSig.toLowerCase() : exactSig;
  if (!platform && isVerify) platform = inferIdentityPlatform(scriptTarget || coreTarget) || 'any';
  const normPlat = platform === 'all' || platform === 'full-accept' ? 'any' : platform || (isVerify ? 'any' : '');
  return {
    key: isVerify ? `verify::${coreTarget}::${normPlat || 'any'}` : exactSig,
    exactSig,
    kind: isVerify ? 'verify' : 'command',
    coreTarget,
    platform: normPlat,
    scope,
  };
}
