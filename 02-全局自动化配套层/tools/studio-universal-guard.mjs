import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

function isTauriWorkspace(dir) {
  if (!dir || !existsSync(dir)) return false;
  return (
    existsSync(join(dir, 'src-tauri', 'tauri.conf.json')) ||
    existsSync(join(dir, 'app', 'src-tauri', 'tauri.conf.json')) ||
    existsSync(join(dir, 'tauri.conf.json'))
  );
}

const PROTECTED_GATE_EVIDENCE_RE =
  /(?:verify-pass-|verify-latest-|delivery-qualified-|runtime-verify-|gate-circuit-breaker\.json|studio-gate-states|\.audit[\\/]evidence[\\/][^\\/\s"']+\.json)/i;
const PROTECTED_HOOK_CONFIG_RE =
  /(?:\.gemini[\\/]config[\\/](?:hooks\.json|tools[\\/]studio-)|\.claude[\\/](?:settings\.json|tools[\\/]studio-)|\.cursor[\\/](?:hooks\.json|tools[\\/]studio-))/i;
const PROTECTED_PROJECT_PROFILE_DELETE_RE =
  /(?:Remove-Item|(?:^|[\s;|&(])ri\s+(?!=)|\brm\b|\bdel\b|\berase\b|unlink(?:Sync)?|rmSync|os\.(?:remove|unlink))[^\r\n]*studio-project\.json/i;
export const SHELL_EXPLICIT_WRITE_RE =
  /(?:Set-Content|Add-Content|Out-File|Remove-Item|Clear-Content|Rename-Item|Move-Item|Copy-Item|(?:^|[\s;|&(])(?:ri|sc|ac|clc|cpi|mi|rni)\s+(?!=)|\brm\b|\bdel\b|\berase\b|\bmv\b|\bcp\b|\btee\b|writeFileSync|appendFileSync|unlinkSync|rmSync|\bfs(?:\.promises)?\.(?:writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\b|\b(?:writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\s*\(|truncate|sed\s+-i|open\s*\([^)\r\n]*['"][wax+][bt+]*['"]|\.write_(?:text|bytes)\s*\(|os\.(?:remove|unlink)\s*\(|shutil\.rmtree\s*\(|\[(?:System\.)?IO\.File\]::(?:WriteAllText|WriteAllBytes|AppendAllText|Delete)\b)/i;
const SHELL_REDIRECT_RE = /(?<![=\-!<>])(?:>{1,2}|>\|)(?!=|\s*&)\s*["']?[^\s&|;]+/;
const UNQUOTED_SHELL_META_RE = /[|&;`]|\$\(/;

const NON_EXEC_FIRST_WORDS = new Set([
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

const SAFE_GIT_SUBCMDS = new Set([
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

const GENERIC_DANGER_RULES = [
  {
    kind: 'git',
    re: /\bgit(?:\s+(?:-[A-Za-z]\s+(?:"[^"]*"|'[^']*'|\S+)|--[A-Za-z0-9-]+(?:=\S+)?))*\s+(?:push\b[^\r\n]*--force\b|reset\s+--hard\b)/i,
    reason: '大师工坊全局护栏：禁止未经老板明确授权执行破坏性 git push --force 或 git reset --hard',
  },
  {
    kind: 'rm',
    re: /\brm\s+-rf\s+(?:\/(?:\s|$)|"\$[A-Za-z_]\w*"(?:\s|\/\*|$))/i,
    reason: '大师工坊全局护栏：禁止根目录或无前缀锁定的裸变量递归 rm -rf，请使用受限句柄清理器',
  },
];

function stripQuotedText(cmd) {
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
  while (/^[A-Za-z_]\w*=\S+\s+/.test(rest) || /^[&.]\s+/.test(rest)) {
    if (/^[A-Za-z_]\w*=\S+\s+/.test(rest)) {
      rest = rest.replace(/^[A-Za-z_]\w*=\S+\s+/, '');
    } else {
      rest = rest.replace(/^[&.]\s+/, '');
    }
  }
  const headMatch = rest.match(/^(?:"([^"]+)"|'([^']+)'|(\S+))(?:\s+(.*))?$/s);
  if (!headMatch) return { firstWord: '', argsRest: '', rest };
  const rawHead = headMatch[1] ?? headMatch[2] ?? headMatch[3] ?? '';
  const firstWord = basename(rawHead).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, '');
  return { firstWord, argsRest: headMatch[4] || '', rest };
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

function unwrapSubshellCommands(cmd, depth = 0) {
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

function hasShellWriteOp(seg, unquotedSeg) {
  return SHELL_EXPLICIT_WRITE_RE.test(seg) || SHELL_REDIRECT_RE.test(unquotedSeg);
}

export function evaluateStudioGuard(payload) {
  const input = payload?.toolCall?.args || payload?.tool_input || payload?.toolInput || payload || {};
  const cmd = String(input.CommandLine || input.commandLine || input.command || '');
  if (!cmd) return { decision: 'allow' };

  const ws = payload?.cwd || (Array.isArray(payload?.workspacePaths) ? payload.workspacePaths[0] : '') || '';
  const tauriWs = Boolean(ws && isTauriWorkspace(resolve(String(ws))));

  for (const seg of unwrapSubshellCommands(cmd)) {
    const head = extractSegmentHead(seg);
    const unquotedSeg = head.firstWord
      ? `${head.firstWord} ${stripQuotedText(head.argsRest)}`.trim()
      : stripQuotedText(seg);
    const isSafeGit =
      head.firstWord === 'git' &&
      (() => {
        const sub = stripQuotedText(head.argsRest).trim().split(/\s+/).find((tok) => tok && !tok.startsWith('-'));
        return !sub || SAFE_GIT_SUBCMDS.has(sub.toLowerCase());
      })();
    const skipPassive = NON_EXEC_FIRST_WORDS.has(head.firstWord) || isSafeGit;

    if (!skipPassive) {
      for (const r of GENERIC_DANGER_RULES) {
        if (r.kind === 'rm') {
          if ((head.firstWord === 'rm' || head.firstWord === 'sudo') && r.re.test(seg)) {
            return { decision: 'deny', reason: r.reason };
          }
        } else if (r.re.test(unquotedSeg)) {
          return { decision: 'deny', reason: r.reason };
        }
      }
    }

    if (!isTrustedNodeToolSegment(head, unquotedSeg) && hasShellWriteOp(seg, unquotedSeg)) {
      if (PROTECTED_GATE_EVIDENCE_RE.test(seg)) {
        return {
          decision: 'deny',
          reason: '大师工坊防篡改护栏：禁止直接伪造或删除门禁验证证据与熔断审计文件，请正规执行治理引擎与真机探针',
        };
      }
      if (PROTECTED_HOOK_CONFIG_RE.test(seg) && !isTrustedInstallerSegment(head, unquotedSeg)) {
        return {
          decision: 'deny',
          reason: '大师工坊自保护护栏：禁止通过 Shell 篡改或禁用全局监管钩子配置，请仅使用官方安装/升级脚本',
        };
      }
      if (PROTECTED_PROJECT_PROFILE_DELETE_RE.test(seg)) {
        return {
          decision: 'deny',
          reason: '大师工坊防篡改护栏：禁止删除 .agents/studio-project.json 逃避项目研发治理门禁',
        };
      }
    }

    if (!skipPassive && tauriWs) {
      const isBareCargoRelease =
        /\bcargo\s+(?:build|b|rustc)\b/i.test(unquotedSeg) &&
        /(?:--release\b|-r\b|--profile(?:=|\s+)release\b)/i.test(unquotedSeg) &&
        !/\btauri\s+build\b/i.test(unquotedSeg) &&
        !/--features(?:=|\s+)["']?[^\r\n"']*custom-protocol/i.test(seg) &&
        !/\bcargo\s+test\b/i.test(unquotedSeg);
      if (isBareCargoRelease) {
        return {
          decision: 'deny',
          reason: '大师工坊物理防呆护栏：Tauri 桌面项目禁止裸跑 `cargo build --release`（会漏掉嵌入式前端资源导致黑屏空壳），请改用 `npx tauri build --no-bundle` 或项目正式构建脚本',
        };
      }
    }
  }

  return { decision: 'allow' };
}

export function formatHostGuardOutput(result, host = 'antigravity') {
  const normalized = String(host || 'antigravity').toLowerCase();
  if (normalized === 'claude') {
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
  if (normalized === 'cursor') {
    if (result.decision === 'deny') {
      return {
        permission: 'deny',
        userMessage: result.reason,
        agentMessage: result.reason,
      };
    }
    return { permission: 'allow' };
  }
  return result;
}

function parseHostArg(argv) {
  const idx = argv.indexOf('--host');
  if (idx !== -1 && argv[idx + 1]) return argv[idx + 1];
  const eq = argv.find((a) => a.startsWith('--host='));
  return eq ? eq.slice('--host='.length) : 'antigravity';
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
  let raw = '';
  try { raw = readFileSync(0, 'utf8'); } catch {}
  let parsed = {};
  try { parsed = raw.trim() ? JSON.parse(raw) : {}; } catch {}
  const host = parseHostArg(process.argv.slice(2));
  const out = formatHostGuardOutput(evaluateStudioGuard(parsed), host);
  process.stdout.write(JSON.stringify(out) + '\n');
  process.exit(0);
}
