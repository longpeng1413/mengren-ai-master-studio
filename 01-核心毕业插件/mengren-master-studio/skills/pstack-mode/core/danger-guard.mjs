import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  NON_BUILD_GIT_SUBCMDS,
  SHELL_EXPLICIT_WRITE_RE,
  detectShellProtectedWriteTamper,
  extractSegmentHead,
  isSafeReadOnlySegment,
  parseGitInvocation,
  stripQuotedText,
  tokenizeShellWords,
  unwrapSubshellCommands,
} from './shell-parse.mjs';

export { SHELL_EXPLICIT_WRITE_RE };

function isTauriWorkspace(dir) {
  if (!dir || !existsSync(dir)) return false;
  return (
    existsSync(join(dir, 'src-tauri', 'tauri.conf.json')) ||
    existsSync(join(dir, 'app', 'src-tauri', 'tauri.conf.json')) ||
    existsSync(join(dir, 'tauri.conf.json'))
  );
}

const DANGEROUS_ROOT_TARGET_RE =
  /^(?:\/+\*?|\.\.(?:[\\/]\.\.)*[\\/]*\*?|~(?:[\\/]\*?)?|[A-Za-z]:[\\/]*\*?|\$(?:HOME|env:USERPROFILE|env:SystemDrive|env:SystemRoot)(?:[\\/]\*?)?|\$\{HOME\}(?:[\\/]\*?)?|%(?:USERPROFILE|SystemDrive|SystemRoot)%(?:[\\/]\*?)?)$/i;

const BARE_VAR_TARGET_RE = /^(?:\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*\}|%[A-Za-z_]\w*%)(?:[\\/]\*?)?$/;

function isDangerousDeleteTarget(rawTok) {
  const t = String(rawTok || '').trim();
  if (!t) return false;
  return DANGEROUS_ROOT_TARGET_RE.test(t) || BARE_VAR_TARGET_RE.test(t);
}

function checkGitDanger(argsRest) {
  const gi = parseGitInvocation(argsRest);
  if (gi.expandedShell) return null;
  const sub = gi.subcommand;
  const args = gi.subArgs;

  if (sub === 'push') {
    let seenDoubleDash = false;
    let positionalIdx = 0;
    for (let i = 0; i < args.length; i++) {
      const tok = args[i];
      if (tok === '--') {
        seenDoubleDash = true;
        continue;
      }
      if (!seenDoubleDash && tok.startsWith('-')) {
        if (/^(?:-f|--force|--force-with-lease(?:=.*)?|--force-if-includes)$/.test(tok)) {
          return {
            rule: 'DANGER_GIT_FORCE_PUSH',
            reason: '大师工坊全局护栏：禁止未经老板明确授权执行破坏性 git push --force / -f / --force-with-lease',
          };
        }
        if (/^-[A-Za-z]*f[A-Za-z]*$/.test(tok)) {
          return {
            rule: 'DANGER_GIT_FORCE_PUSH',
            reason: '大师工坊全局护栏：禁止未经老板明确授权执行破坏性 git push -f',
          };
        }
        if (/^(?:-o|--push-option|--receive-pack|--exec|--repo)$/.test(tok)) i++;
        continue;
      }
      if (positionalIdx >= 1 && (tok.startsWith('+') || tok.includes(':+'))) {
        return {
          rule: 'DANGER_GIT_FORCE_PUSH_REFSPEC',
          reason: '大师工坊全局护栏：禁止未经老板明确授权通过 +refspec 强推覆盖远端分支',
        };
      }
      positionalIdx++;
    }
  }

  if (sub === 'reset') {
    if (args.some((t) => t === '--hard')) {
      return {
        rule: 'DANGER_GIT_RESET_HARD',
        reason: '大师工坊全局护栏：禁止未经老板明确授权执行破坏性 git reset --hard',
      };
    }
  }

  if (sub === 'clean') {
    let hasForce = false;
    let hasDirOrIgnored = false;
    for (const tok of args) {
      if (tok === '--') break;
      if (tok === '--force') hasForce = true;
      else if (tok === '-d' || tok === '-x' || tok === '-X') hasDirOrIgnored = true;
      else if (/^-[A-Za-z]+$/.test(tok)) {
        if (tok.includes('f')) hasForce = true;
        if (tok.includes('d') || tok.includes('x') || tok.includes('X')) hasDirOrIgnored = true;
      }
    }
    if (hasForce && hasDirOrIgnored) {
      return {
        rule: 'DANGER_GIT_CLEAN',
        reason: '大师工坊全局护栏：禁止未经老板明确授权执行破坏性 git clean -fd / -fdx 清理未跟踪文件',
      };
    }
  }

  return null;
}

function checkRmDanger(firstWord, argsRest) {
  let toks = tokenizeShellWords(argsRest);
  if (firstWord === 'sudo') {
    let i = 0;
    while (i < toks.length && toks[i].startsWith('-')) {
      if (/^(?:-u|-g|-h|-p|-C)$/.test(toks[i])) i++;
      i++;
    }
    if ((toks[i] || '').toLowerCase() !== 'rm') return null;
    toks = toks.slice(i + 1);
  }
  let hasRecursive = false;
  let hasForce = false;
  const targets = [];
  let afterDD = false;
  for (const tok of toks) {
    if (!afterDD && tok === '--') {
      afterDD = true;
      continue;
    }
    if (!afterDD && tok.startsWith('-')) {
      if (tok === '--recursive') hasRecursive = true;
      else if (tok === '--force') hasForce = true;
      else if (/^-[A-Za-z]+$/.test(tok)) {
        if (/[rR]/.test(tok)) hasRecursive = true;
        if (tok.includes('f')) hasForce = true;
      }
      continue;
    }
    targets.push(tok);
  }
  if (!hasRecursive) return null;
  for (const t of targets) {
    if (isDangerousDeleteTarget(t)) {
      return {
        rule: 'DANGER_RM_RF_ROOT',
        reason: `大师工坊全局护栏：禁止对根目录、家目录或裸变量路径执行递归删除 (${hasForce ? 'rm -rf' : 'rm -r'} ${t})`,
      };
    }
  }
  return null;
}

function checkPsDeleteDanger(firstWord, argsRest) {
  const toks = tokenizeShellWords(argsRest);
  let hasRecursive = firstWord === 'rmdir' || firstWord === 'rd';
  const targets = [];
  for (let i = 0; i < toks.length; i++) {
    const tok = toks[i];
    if (/^(?:-Path|-LiteralPath)$/i.test(tok) && toks[i + 1]) {
      targets.push(toks[++i]);
      continue;
    }
    const eq = tok.match(/^(?:-Path|-LiteralPath)=(.+)$/i);
    if (eq) {
      targets.push(eq[1]);
      continue;
    }
    if (/^(?:-Recurse|-r|\/s)$/i.test(tok)) {
      hasRecursive = true;
      continue;
    }
    if (/^(?:-Filter|-Include|-Exclude)$/i.test(tok)) {
      i++;
      continue;
    }
    if (tok.startsWith('-') || (['rd', 'rmdir', 'del', 'erase'].includes(firstWord) && tok.startsWith('/'))) continue;
    targets.push(tok);
  }
  if (!hasRecursive) return null;
  for (const t of targets) {
    if (isDangerousDeleteTarget(t)) {
      return {
        rule: 'DANGER_PS_REMOVE_ITEM_ROOT',
        reason: `大师工坊全局护栏：禁止对盘符根、家目录或裸变量路径执行递归删除 (${firstWord} ${t})`,
      };
    }
  }
  return null;
}

export function evaluateDangerCommand(cmd, { workspaceDir = '' } = {}) {
  const raw = String(cmd || '').trim();
  if (!raw) return { blocked: false };
  const tauriWs = Boolean(workspaceDir && isTauriWorkspace(resolve(String(workspaceDir))));

  for (const seg of unwrapSubshellCommands(raw)) {
    const head = extractSegmentHead(seg);
    const fw = head.firstWord;
    if (!fw) continue;
    if (isSafeReadOnlySegment(head, seg)) continue;

    if (fw === 'git') {
      const gi = parseGitInvocation(head.argsRest);
      if (!gi.expandedShell && (!gi.subcommand || NON_BUILD_GIT_SUBCMDS.has(gi.subcommand))) continue;
      const gitHit = checkGitDanger(head.argsRest);
      if (gitHit) return { blocked: true, ...gitHit };
      continue;
    }

    if (fw === 'rm' || fw === 'sudo') {
      const rmHit = checkRmDanger(fw, head.argsRest);
      if (rmHit) return { blocked: true, ...rmHit };
    }

    if (['remove-item', 'ri', 'rmdir', 'rd', 'del', 'erase'].includes(fw)) {
      const psHit = checkPsDeleteDanger(fw, head.argsRest);
      if (psHit) return { blocked: true, ...psHit };
    }

    if (tauriWs) {
      const uSeg = `${fw} ${stripQuotedText(head.argsRest)}`.trim();
      const isBareCargoRelease =
        /\bcargo\s+(?:build|b|rustc)\b/i.test(uSeg) &&
        /(?:--release\b|-r\b|--profile(?:=|\s+)release\b)/i.test(uSeg) &&
        !/\btauri\s+build\b/i.test(uSeg) &&
        !/--features(?:=|\s+)["']?[^\r\n"']*custom-protocol/i.test(seg) &&
        !/\bcargo\s+test\b/i.test(uSeg);
      if (isBareCargoRelease) {
        return {
          blocked: true,
          rule: 'TAURI_BARE_CARGO_RELEASE',
          reason:
            '大师工坊防呆护栏：Tauri 桌面项目禁止裸跑 `cargo build --release`（会漏掉嵌入式前端资源导致黑屏空壳），请改用 `npx tauri build --no-bundle` 或项目正式构建脚本',
        };
      }
    }
  }
  return { blocked: false };
}

export function evaluateStudioGuard(payload) {
  const input = payload?.toolCall?.args || payload?.tool_input || payload?.toolInput || payload || {};
  const cmd = String(input.CommandLine || input.commandLine || input.command || '');
  if (!cmd) return { decision: 'allow' };

  const ws = payload?.cwd || (Array.isArray(payload?.workspacePaths) ? payload.workspacePaths[0] : '') || '';
  const danger = evaluateDangerCommand(cmd, { workspaceDir: ws });
  if (danger.blocked) return { decision: 'deny', reason: danger.reason, rule: danger.rule };

  const tamper = detectShellProtectedWriteTamper(cmd);
  if (tamper.tampered) {
    if (tamper.rule === 'SHELL_TAMPER_GATE_EVIDENCE') {
      return {
        decision: 'deny',
        reason: '大师工坊防篡改护栏：禁止直接伪造或删除门禁验证证据与熔断审计文件，请正规执行治理引擎与真机探针',
      };
    }
    if (tamper.rule === 'SHELL_TAMPER_GLOBAL_HOOKS') {
      return {
        decision: 'deny',
        reason: '大师工坊自保护护栏：禁止通过 Shell 篡改或禁用全局监管钩子配置，请仅使用官方安装/升级脚本',
      };
    }
    return {
      decision: 'deny',
      reason: '大师工坊防篡改护栏：禁止删除 .agents/studio-project.json 逃避项目研发治理门禁',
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
