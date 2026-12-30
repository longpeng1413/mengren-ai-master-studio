import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ensureDir, formatHostOutput, normRealKey, resolveGeminiPaths, sp } from '../core/fs-safety.mjs';

const HIGH_RISK_RAW_RE =
  /(?:git\s+(?:-[A-Za-z]\s+\S+\s+)*(?:push|tag|reset\s+--hard|clean\s+-[a-z]*f)|gh\s+release|(?:npm|pnpm|yarn|bun|cargo|poetry|vsce|ovsx|jsr)\s+publish|twine\s+upload|gem\s+push|nuget\s+push|docker\s+push|helm\s+push|Desktop|桌面|\.audit[\\/]|verify-pass-|runtime-verify-|gate-circuit-breaker|circuit-breaker\.json|frozen-candidate|studio-project\.json|hooks\.json|rm\s+-rf|\b(?:rmdir|rd|del|sudo\s+rm)\b|Remove-Item|Copy-Item|Start-Process|adb\s+install|tauri\s+build|gradlew?|node\s+|python3?\s+|pwsh|powershell|cmd\s+\/c|deploy|release|install|apply_edits|write_file|edit_file|manage_task|call_mcp_tool)/i;

export function parseGateArgs(argv) {
  const out = {
    event: 'stop',
    host: 'antigravity',
    runVerified: false,
    execTarget: false,
    label: '',
    stdinText: '',
    platform: 'desktop',
    platformExplicit: false,
    scope: 'platform',
    project: '',
    artifact: '',
    scenarios: '',
    reports: [],
    commandArgs: [],
  };
  const sep = argv.indexOf('--');
  const own = sep < 0 ? argv : argv.slice(0, sep);
  if (sep >= 0) out.commandArgs = argv.slice(sep + 1);
  const keys = new Set(sp('event host platform scope project artifact scenarios report label stdin'));
  for (let i = 0; i < own.length; i++) {
    const a = own[i];
    if (a === '--run-verified') out.runVerified = true;
    else if (a === '--exec-target') out.execTarget = true;
    else if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const k = eq > 2 ? a.slice(2, eq) : a.slice(2);
      const v = keys.has(k) ? (eq > 2 ? a.slice(eq + 1) : own[i + 1] ? own[++i] : '') : '';
      if (!v) continue;
      if (k === 'report') out.reports.push(v);
      else if (k === 'stdin') out.stdinText = v;
      else ((out[k] = v), k === 'platform' && (out.platformExplicit = true));
    }
  }
  return out;
}

export function recordHookErrorAlertLight(ws, entry) {
  const line = `${JSON.stringify({ at: new Date().toISOString(), ...entry })}\n`;
  const app = (p) => {
    try {
      ensureDir(dirname(p));
      appendFileSync(p, line, 'utf8');
    } catch {}
  };
  if (process.env.STUDIO_HOOK_DISABLE_LOG !== '1')
    app(join(resolveGeminiPaths().geminiDir, 'antigravity', 'scratch', 'studio-delivery-gate.log'));
  if (ws && existsSync(ws)) app(join(ws, '.audit', 'gate-hook-errors.jsonl'));
}

export async function runGateCliAsync(argv = process.argv.slice(2)) {
  if (process.env.STUDIO_HOOK_SIMULATE_FAILURE === '1') process.exit(2);
  const o = parseGateArgs(argv);
  if (o.execTarget) {
    const { runWitnessedTargetProcess } = await import('../core/receipt.mjs');
    const res = runWitnessedTargetProcess({
      workspaceDir: o.project || process.env.STUDIO_EXEC_WITNESS_ROOT || process.cwd(),
      commandArgs: o.commandArgs,
      stdinText: o.stdinText,
      label: o.label,
    });
    if (res.stdout) process.stdout.write(res.stdout);
    if (res.stderr) process.stderr.write(res.stderr);
    if (res.error) process.stderr.write(`[${res.error}]\n`);
    process.exit(res.exitCode ?? (res.ok ? 0 : 1));
  }
  if (o.runVerified) {
    const { runVerifiedRuntimeCommand } = await import('./run-verified.mjs');
    const res = runVerifiedRuntimeCommand({
      projectDir: o.project || process.cwd(),
      platform: o.platform,
      platformExplicit: o.platformExplicit,
      scope: o.scope,
      artifactPath: o.artifact,
      scenarios: o.scenarios,
      reportPaths: o.reports,
      commandArgs: o.commandArgs,
    });
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    process.exit(res.ok ? 0 : Number(res.exitCode) || 1);
  }
  let raw = process.env._STUDIO_CACHED_STDIN;
  if (raw !== undefined) delete process.env._STUDIO_CACHED_STDIN;
  else
    try {
      raw = readFileSync(0, 'utf8');
    } catch {
      raw = '';
    }
  const trimmed = raw.replace(/^\uFEFF/, '').trim();
  let [payload, parseErr, result] = [{}, null, {}];
  if (trimmed)
    try {
      payload = JSON.parse(trimmed);
    } catch (e) {
      parseErr = e;
    }
  const failPre = (tag, msg) => ({ decision: 'deny', reason: `【Fail-Closed 拦截 · ${tag}】${msg}` });
  if (parseErr && o.event === 'pre-tool') {
    const msg = parseErr instanceof Error ? parseErr.message : String(parseErr);
    recordHookErrorAlertLight('', { event: 'pre-tool-json-parse-error', error: msg });
    result = HIGH_RISK_RAW_RE.test(trimmed) ? failPre('PRE_TOOL_JSON_PARSE_ERROR', msg) : { decision: 'allow' };
  } else {
    try {
      if (o.event === 'pre-tool') {
        const { evaluatePreToolGate } = await import('./pre-tool.mjs');
        result = evaluatePreToolGate(payload);
      } else if (o.event === 'post-tool') {
        const { evaluatePostToolGate } = await import('./post-tool.mjs');
        result = evaluatePostToolGate(payload);
      } else if (o.event === 'stop') {
        const { evaluateStopGate } = await import('./stop.mjs');
        result = evaluateStopGate(payload, { host: o.host });
      } else {
        result = {};
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const ws = payload?.cwd || (Array.isArray(payload?.workspacePaths) ? payload.workspacePaths[0] : '') || '';
      recordHookErrorAlertLight(ws, { event: `${o.event}-exception`, error: msg });
      result =
        o.event === 'pre-tool'
          ? HIGH_RISK_RAW_RE.test(trimmed || JSON.stringify(payload))
            ? failPre('PRE_TOOL_EXCEPTION', msg)
            : { decision: 'allow' }
          : {};
    }
  }
  const outDoc =
    o.event === 'post-tool' && result?.statePersistFailed
      ? (recordHookErrorAlertLight(
          payload?.cwd || (Array.isArray(payload?.workspacePaths) ? payload.workspacePaths[0] : '') || '',
          { event: 'post-tool-state-persist-failed', ...result },
        ),
        result)
      : formatHostOutput(o.event, result, o.host);
  process.stdout.write(`${JSON.stringify(outDoc)}\n`);
  process.exit(0);
}

export const runGateCli = (argv = process.argv.slice(2)) => runGateCliAsync(argv);

export async function runGateCliIfMain(argv = process.argv, entryUrl = '') {
  if (argv[1] && entryUrl && normRealKey(argv[1]) === normRealKey(fileURLToPath(entryUrl)))
    await runGateCliAsync(argv.slice(2));
}

runGateCliIfMain(process.argv, import.meta.url);

export { formatHostOutput } from '../core/fs-safety.mjs';
