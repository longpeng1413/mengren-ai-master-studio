import { spawnSync } from 'node:child_process';
import { basename } from 'node:path';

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

const POSIX_SUBSHELL_PREFIX_RE =
  /^(?:(?:env|sudo|command|exec)\s+)*(?:["']?[^\s"']*[\\/])?(?:bash|sh|zsh)(?:\.exe)?["']?\s+(?:(?:--[A-Za-z0-9-]+|-(?!-[A-Za-z0-9])[A-Za-z0-9]+(?:\s+(?!-[A-Za-z]*c\b)[A-Za-z0-9_.][A-Za-z0-9_.-]*)?)\s+)*-[A-Za-z]*c\s+/i;

const WIN_SUBSHELL_PREFIX_RE =
  /^(?:(?:env|sudo|command|exec)\s+)*(?:["']?[^\s"']*[\\/])?(?:(?:pwsh|powershell|cmd)(?:\.exe)?["']?\s+(?:(?:-[A-Za-z0-9]+(?:\s+(?!-Command\b|-c\b|\/c\b)[A-Za-z0-9_.][A-Za-z0-9_.-]*)?|\/[A-Za-z]+(?::\S+)?)\s+)*(?:-Command|-c|\/c)|(?:iex|invoke-expression))\s+/i;

const GATE_EVIDENCE_SHELL_RE =
  /(?:verify-pass-|verify-latest-|delivery-qualified-|runtime-verify-|gate-circuit-breaker|studio-gate-states|\.audit[\\/]evidence[\\/][^\\/\s"'`]+\.json)/i;
const GATE_EVIDENCE_DIR_RE =
  /(?:^|[\\/\s"'`])(?:\.audit(?:[\\/]evidence)?|studio-gate-states)(?:[\\/]?$|[\\/\s"'`])/i;
const GLOBAL_HOOK_SHELL_RE =
  /(?:\.gemini[\\/]config[\\/](?:hooks\.json|tools[\\/]studio-)|\.claude[\\/](?:settings\.json|tools[\\/]studio-)|\.cursor[\\/](?:hooks\.json|tools[\\/]studio-))/i;
const STUDIO_PROJECT_PATH_RE = /(?:^|[\\/\s"'`])(?:\.agents[\\/])?studio-project\.json(?:$|[\\/\s"'`])/i;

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
  const mergedOpts = { encoding: 'utf8', windowsHide: true, ...opts };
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

export function splitShellSegments(cmdStr) {
  const text = String(cmdStr || '');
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

export function extractSegmentHead(seg) {
  let rest = String(seg || '').trim();
  const envPrefixTokens = [];
  while (/^[A-Za-z_]\w*=(?:"(?:\\.|[^"])*"|'[^']*'|\S+)\s+/.test(rest) || /^[&.]\s+/.test(rest)) {
    const envM = rest.match(/^([A-Za-z_]\w*=(?:"(?:\\.|[^"])*"|'[^']*'|\S+))\s+/);
    if (envM) {
      envPrefixTokens.push(envM[1]);
      rest = rest.slice(envM[0].length);
      continue;
    }
    const psCallM = rest.match(/^[&.]\s+/);
    if (psCallM) rest = rest.slice(psCallM[0].length);
  }
  const envPart = envPrefixTokens.join(' ');
  const headMatch = rest.match(/^(?:"([^"]+)"|'([^']+)'|(\S+))(?:\s+(.*))?$/s);
  if (!headMatch) return { envPart, rawHead: '', firstWord: '', argsRest: '', rest };
  const rawHead = headMatch[1] ?? headMatch[2] ?? headMatch[3] ?? '';
  const firstWord = basename(rawHead).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, '');
  return { envPart, rawHead, firstWord, argsRest: headMatch[4] || '', rest };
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

export function unwrapSubshellCommands(cmd, depth = 0, opts = {}) {
  const leafOnly = opts?.leafOnly === true;
  const out = [];
  for (const rawSeg of splitShellSegments(cmd)) {
    const seg = stripInlineShellComment(rawSeg);
    if (!seg) continue;
    if (depth >= 3) {
      out.push(seg);
      continue;
    }
    const { envPart, rest } = extractSegmentHead(seg);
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
        out.push(...unwrapSubshellCommands(sub, depth + 1, opts));
      }
      out.push(...unwrapSubshellCommands(quoted.inner, depth + 1, opts));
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
        out.push(...unwrapSubshellCommands(bare, depth + 1, opts));
        continue;
      }
    }
    out.push(seg);
    for (const sub of extractCommandSubstitutions(seg)) {
      out.push(...unwrapSubshellCommands(sub, depth + 1, opts));
    }
  }
  return out;
}

export function extractSubshells(cmdStr, opts = {}) {
  return unwrapSubshellCommands(cmdStr, 0, opts);
}

export function isTrustedNodeToolSegment(head, unquotedSeg) {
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

export function isTrustedInstallerSegment(head, unquotedSeg) {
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

function classifyProtectedTarget(rawTarget, { allowDirDelete = false } = {}) {
  const val = String(rawTarget || '').trim().replace(/^["']|["']$/g, '');
  if (!val) return null;
  if (GATE_EVIDENCE_SHELL_RE.test(val) || (allowDirDelete && GATE_EVIDENCE_DIR_RE.test(val))) {
    return 'SHELL_TAMPER_GATE_EVIDENCE';
  }
  if (GLOBAL_HOOK_SHELL_RE.test(val)) return 'SHELL_TAMPER_GLOBAL_HOOKS';
  if (allowDirDelete && STUDIO_PROJECT_PATH_RE.test(val)) return 'SHELL_DELETE_STUDIO_PROJECT';
  return null;
}

function segmentMentionsProtected(text) {
  const s = String(text || '');
  if (GATE_EVIDENCE_SHELL_RE.test(s) || GATE_EVIDENCE_DIR_RE.test(s)) return 'SHELL_TAMPER_GATE_EVIDENCE';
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
      out = out.replace(/\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)/g, (m, braced, plain) => {
        const key = `$${(braced || plain).toLowerCase()}`;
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
    if (SHELL_EXPLICIT_WRITE_RE.test(seg) || EXTRA_WRITE_VERB_RE.test(seg)) return false;
    const head = extractSegmentHead(seg);
    if (!head.firstWord) return false;
    if (POSIX_SUBSHELL_PREFIX_RE.test(head.rest) || WIN_SUBSHELL_PREFIX_RE.test(head.rest)) return false;
    if (isSafeReadOnlySegment(head, seg)) continue;
    if (head.firstWord === 'git') {
      const toks = tokenizeShellWords(head.argsRest);
      const sub = toks.find((t) => t && !t.startsWith('-'))?.toLowerCase() || '';
      if (READ_ONLY_GIT_SUBCMDS.has(sub)) continue;
      if (sub === 'branch' && !toks.some((t) => /^-(?:[dDmMf]|-delete|-move|-copy|-force)$/.test(t))) continue;
      if (sub === 'tag' && toks.some((t) => /^(?:-l|--list|-v|--verify)$/.test(t))) continue;
      return false;
    }
    return false;
  }
  return true;
}

export function hasShellFileWriteOp(cmdStr) {
  const raw = String(cmdStr || '');
  if (!raw.trim()) return false;
  for (const seg of unwrapSubshellCommands(raw)) {
    if (SHELL_EXPLICIT_WRITE_RE.test(seg) || EXTRA_WRITE_VERB_RE.test(seg)) return true;
    const targets = extractShellRedirectionTargets(seg);
    for (const target of targets) {
      if (!isSafeTempRedirectionTarget(target)) return true;
    }
  }
  return false;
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

function isProvenSafeWriteArgExpr(rawExpr, vars, { allowDirDelete = false } = {}) {
  let expr = String(rawExpr || '').trim();
  if (!expr) return false;
  while (expr.startsWith('(') && expr.endsWith(')')) {
    const inner = extractBalancedCallArgs(expr, 0);
    if (inner && inner.endIdx === expr.length && inner.args.length === 1) {
      expr = inner.args[0].trim();
    } else {
      break;
    }
  }

  const lit = parseStaticStringLiteral(expr);
  if (lit !== null) {
    const exp = resolveShellVars(lit, vars);
    if (!exp || hasParentTraversal(exp) || hasUnresolvedUnsafeVar(exp)) return false;
    return classifyProtectedTarget(exp, { allowDirDelete }) === null;
  }

  const joinCallMatch = expr.match(
    /^(?:(?:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*|require\s*\(\s*['"](?:node:)?path['"]\s*\))\.)?(?:join|resolve|Path)\s*\(/i,
  );
  if (joinCallMatch) {
    const openIdx = joinCallMatch[0].length - 1;
    const parsed = extractBalancedCallArgs(expr, openIdx);
    if (!parsed || parsed.endIdx !== expr.length || parsed.args.length < 2) return false;
    if (!SAFE_TEMP_BASE_EXPR_RE.test(parsed.args[0].trim())) return false;
    const parts = [];
    for (let i = 1; i < parsed.args.length; i++) {
      const partLit = parseStaticStringLiteral(parsed.args[i]);
      if (partLit === null) return false;
      parts.push(partLit);
    }
    const joined = `SAFE_TMP/${parts.join('/')}`;
    if (hasParentTraversal(joined) || hasUnresolvedUnsafeVar(joined)) return false;
    return classifyProtectedTarget(joined, { allowDirDelete }) === null;
  }

  const pyPathDiv = expr.match(/^Path\s*\(\s*([^)]+)\)\s*\/\s*(.+)$/i);
  if (pyPathDiv && SAFE_TEMP_BASE_EXPR_RE.test(pyPathDiv[1].trim())) {
    const segs = pyPathDiv[2].split('/').map((x) => parseStaticStringLiteral(x.trim()));
    if (segs.length > 0 && segs.every((x) => x !== null)) {
      const joined = `SAFE_TMP/${segs.join('/')}`;
      if (!hasParentTraversal(joined) && !hasUnresolvedUnsafeVar(joined)) {
        return classifyProtectedTarget(joined, { allowDirDelete }) === null;
      }
    }
  }

  const psJoin = expr.match(/^Join-Path\s+(.+)$/i);
  if (psJoin) {
    const tokens = tokenizeShellWords(psJoin[1]).filter(
      (t) => !/^(?:-Path|-ChildPath|-AdditionalChildPath)$/i.test(t),
    );
    if (tokens.length >= 2 && SAFE_TEMP_BASE_EXPR_RE.test(tokens[0])) {
      const restParts = tokens.slice(1);
      if (restParts.every((p) => !hasUnresolvedUnsafeVar(p) && !hasParentTraversal(p))) {
        const joined = `SAFE_TMP/${restParts.join('/')}`;
        return classifyProtectedTarget(joined, { allowDirDelete }) === null;
      }
    }
  }

  const plusMatch = expr.match(/^(.+?)\s*\+\s*(.+)$/);
  if (plusMatch && SAFE_TEMP_BASE_EXPR_RE.test(plusMatch[1].trim())) {
    const suffixLit = parseStaticStringLiteral(plusMatch[2].trim());
    if (suffixLit !== null) {
      const joined = `SAFE_TMP/${suffixLit.replace(/^[\\/]+/, '')}`;
      if (!hasParentTraversal(joined) && !hasUnresolvedUnsafeVar(joined)) {
        return classifyProtectedTarget(joined, { allowDirDelete }) === null;
      }
    }
  }

  if (expr.startsWith('`') && expr.endsWith('`')) {
    const tpl = expr.slice(1, -1);
    const tplMatch = tpl.match(/^\$\{([^}]+)\}([\\/][^$`]*)$/);
    if (tplMatch && SAFE_TEMP_BASE_EXPR_RE.test(tplMatch[1].trim())) {
      const joined = `SAFE_TMP${tplMatch[2]}`;
      if (!hasParentTraversal(joined) && !hasUnresolvedUnsafeVar(joined)) {
        return classifyProtectedTarget(joined, { allowDirDelete }) === null;
      }
    }
  }

  return false;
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

export function detectShellProtectedWriteTamper(cmdStr) {
  const raw = String(cmdStr || '').trim();
  if (!raw) return { tampered: false };

  const leafSegments = unwrapSubshellCommands(raw, 0, { leafOnly: true });
  const vars = collectShellAssignments(leafSegments);

  for (const seg of leafSegments) {
    const head = extractSegmentHead(seg);
    const unquotedSeg = head.firstWord
      ? `${head.firstWord} ${stripQuotedText(head.argsRest)}`.trim()
      : stripQuotedText(seg);

    if (isTrustedNodeToolSegment(head, unquotedSeg)) continue;

    const expandedSeg = resolveShellVars(seg, vars);
    const isTrustedInst = isTrustedInstallerSegment(head, unquotedSeg);
    const mentionRule = segmentMentionsProtected(expandedSeg) || segmentMentionsProtected(seg);

    const redirTargets = extractShellRedirectionTargets(seg);
    for (const rt of redirTargets) {
      if (hasShellCommandSubstitution(rt) && mentionRule) {
        if (!(mentionRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
          return { tampered: true, rule: mentionRule, detail: rt };
        }
      }
      const expandedRt = resolveShellVars(rt, vars).replace(/^["']|["']$/g, '');
      const hitRule = classifyProtectedTarget(expandedRt, { allowDirDelete: false });
      if (hitRule && !(hitRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
        return { tampered: true, rule: hitRule, detail: expandedRt };
      }
      if ((hasUnresolvedUnsafeVar(expandedRt) || hasParentTraversal(expandedRt)) && mentionRule) {
        if (!(mentionRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
          return { tampered: true, rule: mentionRule, detail: expandedRt };
        }
      }
    }

    const hasExplicitWrite = SHELL_EXPLICIT_WRITE_RE.test(seg) || EXTRA_WRITE_VERB_RE.test(seg);
    if (!hasExplicitWrite) continue;
    if (!mentionRule) continue;
    if (mentionRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst) continue;

    if (hasShellCommandSubstitution(seg)) {
      return { tampered: true, rule: mentionRule, detail: 'command_substitution' };
    }

    const fw = head.firstWord;
    const isDeleteOrMoveHead = SHELL_DELETE_HEADS.has(fw) || SHELL_MOVE_HEADS.has(fw);
    const isShellWriteHead =
      isDeleteOrMoveHead || SHELL_COPY_WRITE_HEADS.has(fw) || SHELL_CONTENT_WRITE_HEADS.has(fw);
    const hasInlineScriptCall =
      SCRIPT_WRITE_CALL_RE.test(seg) ||
      ((fw === 'node' || fw === 'python' || fw === 'python3' || fw === 'py') &&
        /(?:^|\s)(?:-e|--eval|-c)(?:\s|$)/.test(stripQuotedText(head.argsRest)));
    SCRIPT_WRITE_CALL_RE.lastIndex = 0;

    if (isShellWriteHead && !hasInlineScriptCall) {
      const segWithoutRedir = stripRedirectionsFromSegment(seg);
      const targets = extractShellWriteCommandTargets(head, segWithoutRedir, vars);
      if (targets.length === 0) {
        return { tampered: true, rule: mentionRule, detail: 'unresolved_write_target' };
      }
      for (const t of targets) {
        const exp = resolveShellVars(t, vars).replace(/^["']|["']$/g, '');
        if (!exp || hasParentTraversal(exp) || hasUnresolvedUnsafeVar(exp)) {
          return { tampered: true, rule: mentionRule, detail: exp || t };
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

    const checks = extractScriptWriteChecks(scriptBody);
    if (!checks || checks.length === 0) {
      return { tampered: true, rule: mentionRule, detail: 'unproven_script_write' };
    }
    for (const chk of checks) {
      if (!isProvenSafeWriteArgExpr(chk.expr, vars, { allowDirDelete: chk.allowDirDelete })) {
        return { tampered: true, rule: mentionRule, detail: chk.expr || 'dynamic_write_arg' };
      }
    }
  }

  return { tampered: false };
}

export function normalizeCommandForSignature(cmdStr) {
  const raw = String(cmdStr || '').trim();
  if (!raw) return '';
  const segs = splitShellSegments(raw)
    .map(stripInlineShellComment)
    .map(stripRedirectionsFromSegment)
    .filter(Boolean);
  const normalized = [];
  for (const seg of segs) {
    const head = extractSegmentHead(seg);
    if (!head.firstWord) continue;
    const toks = tokenizeShellWords(head.argsRest).map((tok) =>
      tok
        .replace(/\\/g, '/')
        .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<UUID>')
        .replace(/(?:\$env:(?:TEMP|TMP)|%(?:TEMP|TMP)%|\/tmp|appdata\/local\/temp)\/[^\s"']+/gi, '<TMP>')
        .replace(/\b\d{10,13}\b/g, '<TS>'),
    );
    normalized.push([head.firstWord, ...toks].join(' '));
  }
  return normalized.join(' && ').replace(/\s+/g, ' ').trim();
}
