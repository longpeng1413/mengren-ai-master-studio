import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { formatHostOutput } from './fs-safety.mjs';
import {
  NON_BUILD_GIT_SUBCMDS,
  detectShellProtectedWriteTamper,
  extractSegmentHead,
  isSafeReadOnlySegment,
  parseGitInvocation,
  stripQuotedText,
  tokenizeShellWords,
  unwrapSubshellCommands,
} from './shell-parse.mjs';

const DANGEROUS_TARGET_RE =
  /^(?:\/+\*?|\.\.(?:[\\/]\.\.)*[\\/]*\*?|(?:~|[A-Za-z]:|\$(?:HOME|env:(?:USERPROFILE|SystemDrive|SystemRoot)|[A-Za-z_]\w*)|\$\{(?:HOME|[A-Za-z_]\w*)\}|%(?:USERPROFILE|SystemDrive|SystemRoot|[A-Za-z_]\w*)%)(?:[\\/]\*?)?)$/i;
const PS_DEL_WORDS = new Set(['remove-item', 'ri', 'rmdir', 'rd', 'del', 'erase']);
const SHORT_FLAG_RE = /^-[A-Za-z]+$/;
const isBadDel = (t) => DANGEROUS_TARGET_RE.test(String(t || '').trim());
const hit = (rule, detail) => ({ rule, reason: `全局护栏：禁未授权执行 ${detail}` });

function checkGit(argsRest) {
  const gi = parseGitInvocation(argsRest);
  if (gi.expandedShell) return null;
  const { subcommand: sub, subArgs: args } = gi;
  if (sub === 'push') {
    for (let i = 0, dd = false, pos = 0; i < args.length; i++) {
      const tok = args[i];
      if (tok === '--') {
        dd = true;
        continue;
      }
      if (!dd && tok.startsWith('-')) {
        if (/^(?:-[A-Za-z]*f[A-Za-z]*|--force(?:-(?:with-lease(?:=.*)?|if-includes))?)$/.test(tok))
          return hit('DANGER_GIT_FORCE_PUSH', 'git push --force/-f/--force-with-lease');
        if (/^(?:-o|--(?:push-option|receive-pack|exec|repo))$/.test(tok)) i++;
        continue;
      }
      if (pos++ >= 1 && (tok.startsWith('+') || tok.includes(':+')))
        return hit('DANGER_GIT_FORCE_PUSH_REFSPEC', '+refspec 强推');
    }
  }
  if (sub === 'reset' && args.includes('--hard')) return hit('DANGER_GIT_RESET_HARD', 'git reset --hard');
  if (sub === 'clean') {
    let f = false;
    let d = false;
    for (const tok of args) {
      if (tok === '--') break;
      if (tok === '--force' || (SHORT_FLAG_RE.test(tok) && tok.includes('f'))) f = true;
      if (SHORT_FLAG_RE.test(tok) && /[dxX]/.test(tok)) d = true;
    }
    if (f && d) return hit('DANGER_GIT_CLEAN', 'git clean -fd/-fdx');
  }
  return null;
}

function checkRm(fw, argsRest) {
  let toks = tokenizeShellWords(argsRest);
  if (fw === 'sudo') {
    let i = 0;
    while (i < toks.length && toks[i].startsWith('-')) i += /^-[ughpC]$/.test(toks[i]) ? 2 : 1;
    if ((toks[i] || '').toLowerCase() !== 'rm') return null;
    toks = toks.slice(i + 1);
  }
  let r = false;
  let f = false;
  let dd = false;
  const targets = [];
  for (const tok of toks) {
    if (!dd && tok === '--') dd = true;
    else if (!dd && tok.startsWith('-')) {
      if (tok === '--recursive' || (SHORT_FLAG_RE.test(tok) && /[rR]/.test(tok))) r = true;
      if (tok === '--force' || (SHORT_FLAG_RE.test(tok) && tok.includes('f'))) f = true;
    } else targets.push(tok);
  }
  const bad = r ? targets.find(isBadDel) : null;
  return bad ? hit('DANGER_RM_RF_ROOT', `递归删除 (${f ? 'rm -rf' : 'rm -r'} ${bad})`) : null;
}

function checkPsDel(fw, argsRest) {
  const toks = tokenizeShellWords(argsRest);
  const targets = [];
  let rec = fw === 'rmdir' || fw === 'rd';
  for (let i = 0; i < toks.length; i++) {
    const tok = toks[i];
    if (/^-(?:Literal)?Path$/i.test(tok) && toks[i + 1]) targets.push(toks[++i]);
    else if (/^-(?:Literal)?Path=(.+)$/i.test(tok)) targets.push(tok.slice(tok.indexOf('=') + 1));
    else if (/^(?:-Recurse|-r|\/s)$/i.test(tok)) rec = true;
    else if (/^-(?:Filter|Include|Exclude)$/i.test(tok)) i++;
    else if (!tok.startsWith('-') && !(tok.startsWith('/') && /^(?:rd|rmdir|del|erase)$/.test(fw))) targets.push(tok);
  }
  const bad = rec ? targets.find(isBadDel) : null;
  return bad ? hit('DANGER_PS_REMOVE_ITEM_ROOT', `递归删除 (${fw} ${bad})`) : null;
}

export function evaluateDangerCommand(cmd, { workspaceDir = '' } = {}) {
  const raw = String(cmd || '').trim();
  if (!raw) return { blocked: false };
  const dir = workspaceDir ? resolve(String(workspaceDir)) : '';
  const tauriWs = Boolean(
    dir &&
    existsSync(dir) &&
    ['src-tauri', 'app/src-tauri', '.'].some((d) => existsSync(join(dir, d, 'tauri.conf.json'))),
  );
  for (const seg of unwrapSubshellCommands(raw)) {
    const head = extractSegmentHead(seg);
    const fw = head.firstWord;
    if (!fw || isSafeReadOnlySegment(head, seg)) continue;
    if (fw === 'git') {
      const gi = parseGitInvocation(head.argsRest);
      if (!gi.expandedShell && (!gi.subcommand || NON_BUILD_GIT_SUBCMDS.has(gi.subcommand))) continue;
      const g = checkGit(head.argsRest);
      if (g) return { blocked: true, ...g };
      continue;
    }
    const del =
      fw === 'rm' || fw === 'sudo'
        ? checkRm(fw, head.argsRest)
        : PS_DEL_WORDS.has(fw)
          ? checkPsDel(fw, head.argsRest)
          : null;
    if (del) return { blocked: true, ...del };
    if (tauriWs) {
      const u = `${fw} ${stripQuotedText(head.argsRest)}`.trim();
      if (
        /\bcargo\s+(?:build|b|rustc)\b/i.test(u) &&
        /(?:--release\b|-r\b|--profile(?:=|\s+)release\b)/i.test(u) &&
        !/\b(?:tauri\s+build|cargo\s+test)\b/i.test(u) &&
        !/--features(?:=|\s+)["']?[^\r\n"']*custom-protocol/i.test(seg)
      )
        return {
          blocked: true,
          rule: 'TAURI_BARE_CARGO_RELEASE',
          reason: 'Tauri 禁裸跑 cargo build --release，请改用 npx tauri build --no-bundle',
        };
    }
  }
  return { blocked: false };
}

export function evaluateStudioGuard(payload) {
  const input = payload?.toolCall?.args || payload?.tool_input || payload?.toolInput || payload || {};
  const cmd = String(input.CommandLine || input.commandLine || input.command || '');
  if (!cmd) return { decision: 'allow' };
  const ws = payload?.cwd || (Array.isArray(payload?.workspacePaths) ? payload.workspacePaths[0] : '') || '';
  const d = evaluateDangerCommand(cmd, { workspaceDir: ws });
  if (d.blocked) return { decision: 'deny', reason: d.reason, rule: d.rule };
  const t = detectShellProtectedWriteTamper(cmd);
  return t.tampered ? { decision: 'deny', reason: `【防篡改】${t.rule || 'PROTECTED_FILE'}` } : { decision: 'allow' };
}

export const formatHostGuardOutput = (result, host = 'antigravity') =>
  String(host || 'antigravity').toLowerCase() === 'antigravity' ? result : formatHostOutput('pre-tool', result, host);

export { SHELL_EXPLICIT_WRITE_RE } from './shell-parse.mjs';
