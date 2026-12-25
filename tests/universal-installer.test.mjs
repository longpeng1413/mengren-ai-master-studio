import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmdirSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  BLOCK_END,
  BLOCK_START,
  BUNDLED_PLUGIN_SOURCE,
  BUNDLED_UNIVERSAL_GUARD,
  SUPPORTED_TARGETS,
  detectInstalledTargets,
  exportWebPromptBundle,
  listSourceAgents,
  listSourceSkills,
  runUniversalInstaller,
} from '../scripts/install-universal.mjs';

const THIS_DIR = resolve(fileURLToPath(new URL('.', import.meta.url)));
const KIT_ROOT = resolve(THIS_DIR, '..');
const INSTALLER_SCRIPT = join(KIT_ROOT, 'scripts', 'install-universal.mjs');

function makeSandbox(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

function writeText(root, rel, content) {
  const full = join(root, rel);
  mkdirSync(resolve(full, '..'), { recursive: true });
  writeFileSync(full, content, 'utf8');
  return full;
}

function runGuardCli(payload, extraArgs = []) {
  const res = spawnSync(process.execPath, [BUNDLED_UNIVERSAL_GUARD, ...extraArgs], {
    input: JSON.stringify(payload),
    encoding: 'utf8',
    windowsHide: true,
  });
  assert.equal(res.status, 0, `guard exited ${res.status}: ${res.stderr}`);
  return JSON.parse((res.stdout || '{}').trim() || '{}');
}

test('All 10 AI hosts install, idempotency, existing-config preservation, and Junction-safe uninstall', () => {
  const sandbox = makeSandbox('mengren-universal-kit-');
  const fakeHome = join(sandbox, 'home');
  const fakeProject = join(sandbox, 'project');
  const sentinelBefore = readFileSync(join(BUNDLED_PLUGIN_SOURCE, 'skills', 'pstack-mode', 'SKILL.md'), 'utf8');
  assert.equal(listSourceSkills(BUNDLED_PLUGIN_SOURCE).length, 12);
  assert.equal(listSourceAgents(BUNDLED_PLUGIN_SOURCE).length, 4);

  try {
    writeText(fakeHome, '.claude/CLAUDE.md', '# 用户原有全局中文规矩\n严禁覆盖此行。\n');
    writeText(
      fakeHome,
      '.claude/settings.json',
      JSON.stringify(
        {
          language: 'chinese',
          hooks: {
            UserPromptSubmit: [{ hooks: [{ type: 'command', command: 'echo keep-user-hook' }] }],
            PreToolUse: [{ matcher: 'Write', hooks: [{ type: 'command', command: 'echo user-write-hook' }] }],
          },
        },
        null,
        2,
      ),
    );
    writeText(fakeHome, '.claude/skills/custom-user-skill/SKILL.md', '# keep custom skill\n');
    writeText(fakeHome, '.codex/AGENTS.md', '# 用户原有 Codex 规矩\n');
    writeText(fakeHome, '.codex/skills/.system/keep.txt', 'system-owned');
    writeText(
      fakeHome,
      '.cursor/hooks.json',
      JSON.stringify({ version: 1, hooks: { beforeShellExecution: [{ command: 'echo user-cursor-hook' }] } }, null, 2),
    );
    writeText(fakeHome, '.dsh/AGENTS.md', '# 用户原有 DeepSeek 规矩\n');
    writeText(fakeHome, 'Documents/deepseek-harness-default-workspace/keep.txt', 'ws-ok');
    writeText(fakeHome, '.kimi-work/bin/keep.txt', 'kimi-bin');
    writeText(fakeHome, '.trae-cn/builtin_skills/TRAE-debugger/SKILL.md', '# keep trae builtin\n');
    writeText(fakeHome, '.workbuddy-ai/skills/.keep-marker.json', '{}');
    writeText(fakeHome, '.copilot/copilot-instructions.md', '# 用户原有 Copilot 规矩\n');

    const detected = detectInstalledTargets({ homeDir: fakeHome });
    for (const host of ['claude', 'codex', 'cursor', 'deepseek', 'kimi', 'trae', 'workbuddy', 'copilot', 'agents']) {
      assert.ok(detected.includes(host), `auto-detect should find ${host}`);
    }

    const first = runUniversalInstaller({
      action: 'install',
      target: 'all',
      mode: 'link',
      sourceRoot: BUNDLED_PLUGIN_SOURCE,
      homeDir: fakeHome,
    });
    assert.equal(first.ok, true);
    assert.deepEqual(first.targets, SUPPORTED_TARGETS);

    const second = runUniversalInstaller({
      action: 'install',
      target: 'all',
      mode: 'link',
      sourceRoot: BUNDLED_PLUGIN_SOURCE,
      homeDir: fakeHome,
    });
    assert.equal(second.ok, true);

    const claudeMd = readFileSync(join(fakeHome, '.claude', 'CLAUDE.md'), 'utf8');
    assert.ok(claudeMd.includes('严禁覆盖此行。'));
    assert.ok(claudeMd.includes('六位一体实名播报'));
    assert.ok(claudeMd.includes('异常即红灯'));
    assert.equal(claudeMd.split(BLOCK_START).length - 1, 1);
    assert.equal(claudeMd.split(BLOCK_END).length - 1, 1);

    const claudeSettings = JSON.parse(readFileSync(join(fakeHome, '.claude', 'settings.json'), 'utf8'));
    const claudeGateScript = join(fakeHome, '.claude', 'tools', 'studio-delivery-gate-hook.mjs');
    const cursorGuardScript = join(fakeHome, '.cursor', 'tools', 'studio-universal-guard.mjs');
    assert.equal(existsSync(claudeGateScript), true);
    assert.equal(existsSync(cursorGuardScript), true);
    assert.equal(claudeSettings.hooks.PreToolUse.length, 2);
    assert.ok(
      claudeSettings.hooks.PreToolUse.some(
        (h) =>
          h.matcher === 'Bash|Edit|Write|MultiEdit|NotebookEdit|Agent|Task' &&
          h.hooks[0].command.includes('--host claude') &&
          h.hooks[0].command.includes(claudeGateScript),
      ),
    );
    assert.ok(
      claudeSettings.hooks.PostToolUse.some(
        (h) =>
          h.matcher === 'Bash|Edit|Write|MultiEdit|NotebookEdit|read_file|view_file|Read|Agent|Task|SendMessage' &&
          h.hooks[0].command.includes('--host claude') &&
          h.hooks[0].command.includes(claudeGateScript),
      ),
    );
    const cursorHooks = JSON.parse(readFileSync(join(fakeHome, '.cursor', 'hooks.json'), 'utf8'));
    assert.ok(
      cursorHooks.hooks.beforeShellExecution.some(
        (h) => h.command.includes('--host cursor') && h.command.includes(cursorGuardScript),
      ),
    );
    assert.ok(existsSync(join(fakeHome, '.claude', 'skills', 'custom-user-skill', 'SKILL.md')));
    assert.ok(existsSync(join(fakeHome, '.codex', 'skills', '.system', 'keep.txt')));
    assert.ok(existsSync(join(fakeHome, '.dsh', 'skills', 'pstack-mode', 'SKILL.md')));
    assert.ok(existsSync(join(fakeHome, '.kimi', 'skills', 'pstack-mode', 'SKILL.md')));
    assert.ok(existsSync(join(fakeHome, '.kimi-work', 'skills', 'pstack-mode', 'SKILL.md')));
    assert.ok(existsSync(join(fakeHome, '.trae-cn', 'skills', 'pstack-mode', 'SKILL.md')));
    assert.ok(existsSync(join(fakeHome, '.workbuddy-ai', 'skills', 'pstack-mode', 'SKILL.md')));
    assert.ok(existsSync(join(fakeHome, '.copilot', 'skills', 'pstack-mode', 'SKILL.md')));

    const projInstall = runUniversalInstaller({
      action: 'install',
      target: 'cursor,trae,copilot,agents',
      mode: 'link',
      sourceRoot: BUNDLED_PLUGIN_SOURCE,
      homeDir: fakeHome,
      projectDir: fakeProject,
    });
    assert.equal(projInstall.ok, true);
    assert.ok(existsSync(join(fakeProject, '.cursor', 'rules', 'mengren-master-studio.mdc')));
    assert.ok(existsSync(join(fakeProject, '.trae', 'rules', 'mengren-master-studio.md')));
    assert.ok(existsSync(join(fakeProject, '.github', 'copilot-instructions.md')));
    assert.ok(existsSync(join(fakeProject, 'AGENTS.md')));

    const statusReport = runUniversalInstaller({
      action: 'status',
      target: 'auto',
      sourceRoot: BUNDLED_PLUGIN_SOURCE,
      homeDir: fakeHome,
    });
    assert.equal(statusReport.ok, true);
    for (const item of statusReport.results) {
      assert.equal(item.installed, true, `${item.target} should report installed`);
    }

    const uninst = runUniversalInstaller({
      action: 'uninstall',
      target: 'all',
      sourceRoot: BUNDLED_PLUGIN_SOURCE,
      homeDir: fakeHome,
    });
    assert.equal(uninst.ok, true);
    assert.equal(readFileSync(join(BUNDLED_PLUGIN_SOURCE, 'skills', 'pstack-mode', 'SKILL.md'), 'utf8'), sentinelBefore);
    assert.equal(existsSync(join(fakeHome, '.claude', 'skills', 'pstack-mode')), false);
    assert.equal(existsSync(join(fakeHome, '.claude', 'tools', 'studio-delivery-gate-hook.mjs')), false);
    assert.equal(existsSync(join(fakeHome, '.cursor', 'tools', 'studio-universal-guard.mjs')), false);
    assert.equal(existsSync(join(fakeHome, '.claude', 'skills', 'custom-user-skill', 'SKILL.md')), true);
    const claudeAfterUninst = JSON.parse(readFileSync(join(fakeHome, '.claude', 'settings.json'), 'utf8'));
    assert.equal(claudeAfterUninst.hooks.UserPromptSubmit.length, 1);
    assert.equal(claudeAfterUninst.hooks.PreToolUse.length, 1);
    assert.equal(claudeAfterUninst.hooks.PostToolUse, undefined);
    assert.equal(claudeAfterUninst.hooks.Stop, undefined);
    const cursorAfterUninst = JSON.parse(readFileSync(join(fakeHome, '.cursor', 'hooks.json'), 'utf8'));
    assert.equal(cursorAfterUninst.hooks.beforeShellExecution.length, 1);
    assert.equal(cursorAfterUninst.hooks.beforeShellExecution[0].command, 'echo user-cursor-hook');
    assert.equal(readFileSync(join(fakeHome, '.claude', 'CLAUDE.md'), 'utf8').includes('严禁覆盖此行。'), true);
    assert.equal(readFileSync(join(fakeHome, '.claude', 'CLAUDE.md'), 'utf8').includes(BLOCK_START), false);
    assert.equal(existsSync(join(fakeHome, '.trae-cn', 'builtin_skills', 'TRAE-debugger', 'SKILL.md')), true);
    assert.equal(existsSync(join(fakeHome, '.workbuddy-ai', 'skills', '.keep-marker.json')), true);
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
});

test('Universal pre-tool guard outputs native protocol for Antigravity, Claude Code, and Cursor', () => {
  const agyDeny = runGuardCli({ toolCall: { args: { CommandLine: 'git reset --hard HEAD' } } });
  assert.equal(agyDeny.decision, 'deny');
  const agyAllow = runGuardCli({ toolCall: { args: { CommandLine: 'git status' } } });
  assert.equal(agyAllow.decision, 'allow');

  const claudeDeny = runGuardCli({ tool_input: { command: 'git push origin main --force' } }, ['--host', 'claude']);
  assert.equal(claudeDeny.hookSpecificOutput?.permissionDecision, 'deny');
  const claudeAllow = runGuardCli({ tool_input: { command: 'npm test' } }, ['--host', 'claude']);
  assert.deepEqual(claudeAllow, {});

  const cursorDeny = runGuardCli({ command: 'rm -rf /' }, ['--host', 'cursor']);
  assert.equal(cursorDeny.permission, 'deny');
  const cursorAllow = runGuardCli({ command: 'node --version' }, ['--host', 'cursor']);
  assert.deepEqual(cursorAllow, { permission: 'allow' });

  const jsArrowAllow = runGuardCli({
    toolCall: { args: { CommandLine: 'node -e "arr.map(x => x + 1); console.log(\'runtime-verify\')"' } },
  });
  assert.equal(jsArrowAllow.decision, 'allow');
  const realRedirectDeny = runGuardCli({
    toolCall: { args: { CommandLine: 'echo \'{"ok":true}\' > .audit/runtime-verify-t1.json' } },
  });
  assert.equal(realRedirectDeny.decision, 'deny');
  const pyWriteDeny = runGuardCli({
    toolCall: { args: { CommandLine: 'python -c "open(\'.audit/delivery-qualified-t1.json\',\'w\').write(\'{}\')"' } },
  });
  assert.equal(pyWriteDeny.decision, 'deny');
  const breakerRmDeny = runGuardCli({
    toolCall: { args: { CommandLine: 'rm -f .audit/gate-circuit-breaker.json' } },
  });
  assert.equal(breakerRmDeny.decision, 'deny');

  for (const safeCmd of [
    'git commit -m "block git push --force"',
    'echo "git reset --hard"',
    'rg "cargo build --release" src/',
  ]) {
    const ok = runGuardCli({ toolCall: { args: { CommandLine: safeCmd } } });
    assert.equal(ok.decision, 'allow', `guard should allow benign cmd: ${safeCmd}`);
  }

  for (const badCmd of [
    'bash -c "git push --force"',
    'bash -lc "git push --force"',
    'bash -c "git push --force" 2>&1',
    'echo ok | git push --force',
    'node studio-engine.mjs --help | rm -f .audit/gate-circuit-breaker.json',
    'npm run update | rm -f ~/.gemini/config/hooks.json',
    'rm -f .cursor/hooks.json',
    'rm -f .cursor/tools/studio-universal-guard.mjs',
    'rm -f .claude/tools/studio-delivery-gate-hook.mjs',
    'rm -f .agents/studio-project.json',
    'echo ok >| .audit/verify-pass-t1.json',
    'node -e "fs.promises.writeFile(\'.audit/runtime-verify-desktop.json\', \'{}\')"',
    'rm -f .audit/gate-circuit-breaker.json # studio-engine.mjs',
  ]) {
    const blocked = runGuardCli({ toolCall: { args: { CommandLine: badCmd } } });
    assert.equal(blocked.decision, 'deny', `guard should deny bypass cmd: ${badCmd}`);
  }

  const tauriSb = makeSandbox('mengren-guard-tauri-');
  const junctionTools = join(tauriSb, 'guard-tools-junction');
  try {
    writeText(tauriSb, 'proj/src-tauri/tauri.conf.json', '{"productName":"demo"}\n');
    for (const tauriCmd of ['echo ok | cargo build --release', 'sh -c "cargo build --release" 2>&1', 'bash -lc "cargo build --release"']) {
      const blocked = runGuardCli({ cwd: join(tauriSb, 'proj'), toolCall: { args: { CommandLine: tauriCmd } } });
      assert.equal(blocked.decision, 'deny', `guard should deny tauri bypass: ${tauriCmd}`);
    }

    symlinkSync(join(KIT_ROOT, '02-全局自动化配套层', 'tools'), junctionTools, process.platform === 'win32' ? 'junction' : 'dir');
    const jRun = spawnSync(
      process.execPath,
      [join(junctionTools, 'studio-universal-guard.mjs'), '--host', 'cursor'],
      {
        input: JSON.stringify({ command: 'echo ok | git push --force' }),
        encoding: 'utf8',
        windowsHide: true,
      },
    );
    assert.equal(jRun.status, 0, jRun.stderr);
    assert.equal(JSON.parse(jRun.stdout).permission, 'deny');
  } finally {
    if (existsSync(junctionTools)) {
      try { unlinkSync(junctionTools); } catch { rmdirSync(junctionTools); }
    }
    rmSync(tauriSb, { recursive: true, force: true });
  }
});

test('Cross-host tools remain self-contained after Antigravity uninstall and Claude cleans empty hooks', () => {
  const sandbox = makeSandbox('mengren-cross-host-');
  const fakeHome = join(sandbox, 'home');
  try {
    writeText(fakeHome, '.claude/settings.json', JSON.stringify({ language: 'chinese' }, null, 2));
    writeText(fakeHome, '.cursor/hooks.json', JSON.stringify({ version: 1, hooks: {} }, null, 2));

    const inst = runUniversalInstaller({
      action: 'install',
      target: 'antigravity,claude,cursor',
      mode: 'copy',
      sourceRoot: BUNDLED_PLUGIN_SOURCE,
      homeDir: fakeHome,
    });
    assert.equal(inst.ok, true);

    const claudeGateScript = join(fakeHome, '.claude', 'tools', 'studio-delivery-gate-hook.mjs');
    const cursorGuardScript = join(fakeHome, '.cursor', 'tools', 'studio-universal-guard.mjs');
    assert.equal(existsSync(claudeGateScript), true);
    assert.equal(existsSync(cursorGuardScript), true);

    const rmAgy = runUniversalInstaller({
      action: 'uninstall',
      target: 'antigravity',
      sourceRoot: BUNDLED_PLUGIN_SOURCE,
      homeDir: fakeHome,
    });
    assert.equal(rmAgy.ok, true);
    rmSync(join(fakeHome, '.gemini'), { recursive: true, force: true });

    const st = runUniversalInstaller({
      action: 'status',
      target: 'claude,cursor',
      sourceRoot: BUNDLED_PLUGIN_SOURCE,
      homeDir: fakeHome,
    });
    assert.equal(st.ok, true);
    for (const item of st.results) {
      assert.equal(item.installed, true, `${item.target} should remain installed without ~/.gemini`);
      assert.equal(item.hookConfigured, true, `${item.target} hook should remain configured`);
    }

    const claudeExec = spawnSync(process.execPath, [claudeGateScript, '--event', 'pre-tool', '--host', 'claude'], {
      input: JSON.stringify({ tool_input: { command: 'git push --force' } }),
      encoding: 'utf8',
      env: { ...process.env, STUDIO_HOOK_DISABLE_LOG: '1', STUDIO_GATE_STATE_DIR: join(sandbox, 'states') },
      windowsHide: true,
    });
    assert.equal(claudeExec.status, 0, claudeExec.stderr);
    assert.equal(JSON.parse(claudeExec.stdout).hookSpecificOutput?.permissionDecision, 'deny');

    const cursorExec = spawnSync(process.execPath, [cursorGuardScript, '--host', 'cursor'], {
      input: JSON.stringify({ command: 'git push --force' }),
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(cursorExec.status, 0, cursorExec.stderr);
    assert.equal(JSON.parse(cursorExec.stdout).permission, 'deny');

    const rmClaude = runUniversalInstaller({
      action: 'uninstall',
      target: 'claude',
      sourceRoot: BUNDLED_PLUGIN_SOURCE,
      homeDir: fakeHome,
    });
    assert.equal(rmClaude.ok, true);
    assert.equal(existsSync(claudeGateScript), false);
    assert.equal(existsSync(join(fakeHome, '.claude', 'tools')), false);
    const cleanedSettings = JSON.parse(readFileSync(join(fakeHome, '.claude', 'settings.json'), 'utf8'));
    assert.equal(cleanedSettings.language, 'chinese');
    assert.equal('hooks' in cleanedSettings, false);
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
});

test('Web/DeepSeek/Kimi prompt exports and CLI entrypoint work end-to-end', () => {
  const sandbox = makeSandbox('mengren-kit-web-');
  try {
    const res = exportWebPromptBundle({ sourceRoot: BUNDLED_PLUGIN_SOURCE, outDir: sandbox });
    assert.equal(res.ok, true);
    assert.ok(existsSync(res.exports.universal));
    assert.ok(existsSync(res.exports.deepseek));
    assert.ok(existsSync(res.exports.kimi));
    const webPromptText = readFileSync(res.exports.universal, 'utf8');
    assert.ok(webPromptText.includes('六位一体实名播报'));
    assert.ok(webPromptText.includes('异常即红灯'));

    const help = spawnSync(process.execPath, [INSTALLER_SCRIPT, '--help'], { encoding: 'utf8', windowsHide: true });
    assert.equal(help.status, 0);
    assert.ok(help.stdout.includes('全平台多软件一键安装器'));

    const bad = spawnSync(process.execPath, [INSTALLER_SCRIPT, '--target', 'unknown-ai'], { encoding: 'utf8', windowsHide: true });
    assert.notEqual(bad.status, 0);
    assert.ok(bad.stderr.includes('UNKNOWN_TARGET:unknown-ai'));

    const unknownFlag = spawnSync(process.execPath, [INSTALLER_SCRIPT, '--bogus-flag'], { encoding: 'utf8', windowsHide: true });
    assert.equal(unknownFlag.status, 2);
    assert.ok(unknownFlag.stderr.includes('UNKNOWN_CLI_FLAG'));

    const missingHomeVal = spawnSync(process.execPath, [INSTALLER_SCRIPT, '--home'], { encoding: 'utf8', windowsHide: true });
    assert.equal(missingHomeVal.status, 2);
    assert.ok(missingHomeVal.stderr.includes('MISSING_CLI_FLAG_VALUE'));
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
});

test('Copy mode produces self-contained pstack-mode studio-engine.mjs CLI without ERR_MODULE_NOT_FOUND', () => {
  const sandbox = makeSandbox('mengren-copy-engine-');
  const fakeHome = join(sandbox, 'home');
  try {
    const inst = runUniversalInstaller({
      action: 'install',
      target: 'antigravity,claude,codex',
      mode: 'copy',
      sourceRoot: BUNDLED_PLUGIN_SOURCE,
      homeDir: fakeHome,
    });
    assert.equal(inst.ok, true);

    const copiedEngines = [
      join(fakeHome, '.claude', 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs'),
      join(fakeHome, '.codex', 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs'),
      join(fakeHome, '.gemini', 'config', 'plugins', 'mengren-master-studio', 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs'),
    ];
    for (const enginePath of copiedEngines) {
      assert.equal(existsSync(enginePath), true, `copied engine missing: ${enginePath}`);
      const res = spawnSync(process.execPath, [enginePath, '--help'], {
        encoding: 'utf8',
        windowsHide: true,
      });
      assert.equal(res.status, 0, `${enginePath} failed (${res.status}): ${res.stderr}`);
      assert.equal(res.stderr.includes('ERR_MODULE_NOT_FOUND'), false, res.stderr);
      assert.ok(res.stdout.includes('Studio Deterministic Governance Engine CLI'));
      assert.ok(res.stdout.includes('report-blocker'));
      assert.ok(res.stdout.includes('sweep-zombies'));
      assert.ok(res.stdout.includes('lessons'));
    }
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
});
