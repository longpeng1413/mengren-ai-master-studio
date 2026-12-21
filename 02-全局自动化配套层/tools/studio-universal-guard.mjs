import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export function evaluateStudioGuard(payload) {
  const input = payload?.toolCall?.args || payload?.tool_input || payload?.toolInput || payload || {};
  const cmd = String(input.CommandLine || input.commandLine || input.command || '');
  if (!cmd) return { decision: 'allow' };

  const genericDangerRules = [
    {
      re: /\bgit(?:\s+(?:-[A-Za-z]\s+(?:"[^"]*"|'[^']*'|\S+)|--[A-Za-z0-9-]+(?:=\S+)?))*\s+(?:push\b[^\r\n]*--force\b|reset\s+--hard\b)/i,
      reason: '大师工坊全局护栏：禁止未经老板明确授权执行破坏性 git push --force 或 git reset --hard',
    },
    {
      re: /\brm\s+-rf\s+(?:\/(?:\s|$)|"\$[A-Za-z_]\w*"(?:\s|\/\*|$))/i,
      reason: '大师工坊全局护栏：禁止根目录或无前缀锁定的裸变量递归 rm -rf，请使用受限句柄清理器',
    },
  ];

  for (const r of genericDangerRules) {
    if (r.re.test(cmd)) {
      return { decision: 'deny', reason: r.reason };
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

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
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
