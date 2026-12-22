import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

function isTauriWorkspace(dir) {
  if (!dir || !existsSync(dir)) return false;
  return (
    existsSync(join(dir, 'src-tauri', 'tauri.conf.json')) ||
    existsSync(join(dir, 'app', 'src-tauri', 'tauri.conf.json')) ||
    existsSync(join(dir, 'tauri.conf.json'))
  );
}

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
    {
      re: /(?:Set-Content|Out-File|Remove-Item|\brm\b|writeFileSync|>{1,2})[^\r\n]*(?:verify-pass-|verify-latest-|delivery-qualified-|runtime-verify-)/i,
      reason: '大师工坊防篡改护栏：禁止直接伪造或删除门禁验证证据文件，请正规执行治理引擎与真机探针',
    },
  ];

  for (const r of genericDangerRules) {
    if (r.re.test(cmd)) {
      return { decision: 'deny', reason: r.reason };
    }
  }

  const ws = payload?.cwd || (Array.isArray(payload?.workspacePaths) ? payload.workspacePaths[0] : '') || '';
  const isBareCargoRelease =
    /\bcargo\s+(?:build|b|rustc)\b/i.test(cmd) &&
    /(?:--release\b|-r\b|--profile(?:=|\s+)release\b)/i.test(cmd) &&
    !/\btauri\s+build\b/i.test(cmd) &&
    !/--features(?:=|\s+)["']?[^\r\n"']*custom-protocol/i.test(cmd) &&
    !/\bcargo\s+test\b/i.test(cmd);
  if (isBareCargoRelease && ws && isTauriWorkspace(resolve(String(ws)))) {
    return {
      decision: 'deny',
      reason: '大师工坊物理防呆护栏：Tauri 桌面项目禁止裸跑 `cargo build --release`（会漏掉嵌入式前端资源导致黑屏空壳），请改用 `npx tauri build --no-bundle` 或项目正式构建脚本',
    };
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
