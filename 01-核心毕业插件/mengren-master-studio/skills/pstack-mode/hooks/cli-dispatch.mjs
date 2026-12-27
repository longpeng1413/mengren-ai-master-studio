import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

const IMAGE_EXT_RE = /\.(?:png|jpe?g|webp|gif|bmp|ico|avif|heic|heif)$/i;
const FAST_READ_TOOLS = new Set(['read_file', 'view_file', 'read']);

const HIGH_RISK_RAW_RE =
  /(?:git\s+(?:-[A-Za-z]\s+\S+\s+)*(?:push|tag|reset\s+--hard|clean\s+-[a-z]*f)|gh\s+release|(?:npm|pnpm|yarn|bun|cargo|poetry|vsce|ovsx|jsr)\s+publish|twine\s+upload|gem\s+push|nuget\s+push|docker\s+push|helm\s+push|Desktop|桌面|\.audit[\\/]|verify-pass-|runtime-verify-|gate-circuit-breaker|circuit-breaker\.json|frozen-candidate|studio-project\.json|hooks\.json|rm\s+-rf|\b(?:rmdir|rd|del|sudo\s+rm)\b|Remove-Item|Copy-Item|Start-Process|adb\s+install|tauri\s+build|gradlew?|node\s+|python3?\s+|pwsh|powershell|cmd\s+\/c|deploy|release|install|apply_edits|write_file|edit_file|manage_task|call_mcp_tool)/i;

export function formatHostOutput(event, result, host = 'antigravity') {
  const h = String(host || 'antigravity').toLowerCase();
  if (h === 'claude') {
    if (event === 'pre-tool') {
      return result.decision === 'deny'
        ? {
            hookSpecificOutput: {
              hookEventName: 'PreToolUse',
              permissionDecision: 'deny',
              permissionDecisionReason: result.reason,
            },
          }
        : {};
    }
    return event === 'stop' && result.decision === 'continue' ? { decision: 'block', reason: result.reason } : {};
  }
  if (h === 'cursor') {
    if (event === 'pre-tool') {
      return result.decision === 'deny'
        ? { permission: 'deny', userMessage: result.reason, agentMessage: result.reason }
        : { permission: 'allow' };
    }
    return {};
  }
  if (event === 'pre-tool') {
    return result.decision === 'deny' ? { decision: 'deny', reason: result.reason } : { decision: 'allow' };
  }
  if (event === 'stop') {
    return result.decision === 'continue' ? { decision: 'continue', reason: result.reason } : {};
  }
  return {};
}

export function parseGateArgs(argv) {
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
    reports: [],
    commandArgs: [],
  };
  const sepIdx = argv.indexOf('--');
  const own = sepIdx === -1 ? argv : argv.slice(0, sepIdx);
  if (sepIdx !== -1) out.commandArgs = argv.slice(sepIdx + 1);
  for (let i = 0; i < own.length; i++) {
    const a = own[i];
    if (a === '--run-verified') {
      out.runVerified = true;
    } else if (a === '--event' && own[i + 1]) {
      out.event = own[++i];
    } else if (a.startsWith('--event=')) {
      out.event = a.slice(8);
    } else if (a === '--host' && own[i + 1]) {
      out.host = own[++i];
    } else if (a.startsWith('--host=')) {
      out.host = a.slice(7);
    } else if (a === '--platform' && own[i + 1]) {
      out.platform = own[++i];
      out.platformExplicit = true;
    } else if (a.startsWith('--platform=')) {
      out.platform = a.slice(11);
      out.platformExplicit = true;
    } else if (a === '--scope' && own[i + 1]) {
      out.scope = own[++i];
    } else if (a.startsWith('--scope=')) {
      out.scope = a.slice(8);
    } else if (a === '--project' && own[i + 1]) {
      out.project = own[++i];
    } else if (a.startsWith('--project=')) {
      out.project = a.slice(10);
    } else if (a === '--artifact' && own[i + 1]) {
      out.artifact = own[++i];
    } else if (a.startsWith('--artifact=')) {
      out.artifact = a.slice(11);
    } else if (a === '--scenarios' && own[i + 1]) {
      out.scenarios = own[++i];
    } else if (a.startsWith('--scenarios=')) {
      out.scenarios = a.slice(12);
    } else if (a === '--report' && own[i + 1]) {
      out.reports.push(own[++i]);
    } else if (a.startsWith('--report=')) {
      out.reports.push(a.slice(9));
    }
  }
  return out;
}

export function recordHookErrorAlertLight(workspaceDir, entry) {
  if (process.env.STUDIO_HOOK_DISABLE_LOG !== '1') {
    try {
      const geminiDir = process.env.STUDIO_GEMINI_DIR || join(homedir(), '.gemini');
      const diagLog = join(geminiDir, 'antigravity', 'scratch', 'studio-delivery-gate.log');
      mkdirSync(dirname(diagLog), { recursive: true });
      appendFileSync(diagLog, JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n', 'utf8');
    } catch {}
  }
  if (!workspaceDir || !existsSync(workspaceDir)) return;
  try {
    const logPath = join(workspaceDir, '.audit', 'gate-hook-errors.jsonl');
    mkdirSync(dirname(logPath), { recursive: true });
    appendFileSync(logPath, `${JSON.stringify({ at: new Date().toISOString(), ...entry })}\n`, 'utf8');
  } catch {}
}

function isFastNoopPostToolRead(payload) {
  const name = String(payload?.toolCall?.name || payload?.tool_name || payload?.toolName || '').toLowerCase();
  if (!FAST_READ_TOOLS.has(name)) return false;
  const args = payload?.toolCall?.args || payload?.tool_input || payload?.toolInput || {};
  const rawPath = String(
    args?.Path ?? args?.path ?? args?.file_path ?? args?.AbsolutePath ?? args?.filePath ?? '',
  ).trim();
  if (!rawPath) return true;
  return !IMAGE_EXT_RE.test(rawPath);
}

export async function runGateCliAsync(argv = process.argv.slice(2)) {
  if (process.env.STUDIO_HOOK_SIMULATE_FAILURE === '1') process.exit(2);
  const opts = parseGateArgs(argv);
  if (opts.runVerified) {
    const { runVerifiedRuntimeCommand } = await import('./run-verified.mjs');
    const res = runVerifiedRuntimeCommand({
      projectDir: opts.project || process.cwd(),
      platform: opts.platform,
      platformExplicit: opts.platformExplicit,
      scope: opts.scope,
      artifactPath: opts.artifact,
      scenarios: opts.scenarios,
      reportPaths: opts.reports,
      commandArgs: opts.commandArgs,
    });
    process.stdout.write(JSON.stringify(res, null, 2) + '\n');
    process.exit(res.ok ? 0 : Number(res.exitCode) || 1);
  }
  let raw = '';
  if (process.env._STUDIO_CACHED_STDIN !== undefined) {
    raw = process.env._STUDIO_CACHED_STDIN;
    delete process.env._STUDIO_CACHED_STDIN;
  } else {
    try {
      raw = readFileSync(0, 'utf8');
    } catch {}
  }
  let payload = {};
  let jsonParseErr = null;
  const trimmed = raw.replace(/^\uFEFF/, '').trim();
  if (trimmed) {
    try {
      payload = JSON.parse(trimmed);
    } catch (err) {
      jsonParseErr = err;
    }
  }
  if (!jsonParseErr && opts.event === 'post-tool' && isFastNoopPostToolRead(payload)) {
    process.stdout.write('{}\n');
    process.exit(0);
  }
  let result = {};
  if (jsonParseErr && opts.event === 'pre-tool') {
    const errMsg = jsonParseErr instanceof Error ? jsonParseErr.message : String(jsonParseErr);
    recordHookErrorAlertLight('', { event: 'pre-tool-json-parse-error', error: errMsg });
    if (HIGH_RISK_RAW_RE.test(trimmed)) {
      result = {
        decision: 'deny',
        reason: `【大师工坊 Fail-Closed 拦截 · PRE_TOOL_JSON_PARSE_ERROR】门禁输入 JSON 解析失败且疑似涉及高危/发版/受保护文件操作，为防止静默放行已拒绝执行（诊断: ${errMsg}）。`,
      };
    } else {
      result = { decision: 'allow' };
    }
  } else {
    try {
      if (opts.event === 'pre-tool') {
        const { evaluatePreToolGate } = await import('./pre-tool.mjs');
        result = evaluatePreToolGate(payload);
      } else if (opts.event === 'post-tool') {
        const { evaluatePostToolGate } = await import('./post-tool.mjs');
        result = evaluatePostToolGate(payload);
      } else if (opts.event === 'stop') {
        const { evaluateStopGate } = await import('./stop.mjs');
        result = evaluateStopGate(payload, { host: opts.host });
      }
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      const ws = payload?.cwd || (Array.isArray(payload?.workspacePaths) ? payload.workspacePaths[0] : '') || '';
      recordHookErrorAlertLight(ws, { event: `${opts.event}-exception`, error: errMsg });
      if (opts.event === 'pre-tool' && HIGH_RISK_RAW_RE.test(trimmed || JSON.stringify(payload))) {
        result = {
          decision: 'deny',
          reason: `【大师工坊 Fail-Closed 拦截 · PRE_TOOL_EXCEPTION】高危/发版/受保护操作校验过程中发生内部异常，已按 Fail-Closed 拒绝放行（诊断: ${errMsg}）。`,
        };
      } else {
        result = opts.event === 'pre-tool' ? { decision: 'allow' } : {};
      }
    }
  }
  process.stdout.write(JSON.stringify(formatHostOutput(opts.event, result, opts.host)) + '\n');
  process.exit(0);
}
