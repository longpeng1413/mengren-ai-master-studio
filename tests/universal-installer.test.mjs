import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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
    assert.equal(claudeMd.split(BLOCK_START).length - 1, 1);
    assert.equal(claudeMd.split(BLOCK_END).length - 1, 1);

    const claudeSettings = JSON.parse(readFileSync(join(fakeHome, '.claude', 'settings.json'), 'utf8'));
    assert.equal(claudeSettings.hooks.PreToolUse.length, 2);
    assert.ok(claudeSettings.hooks.PreToolUse.some((h) => h.matcher === 'Bash' && h.hooks[0].command.includes('--host claude')));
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
    assert.equal(existsSync(join(fakeHome, '.claude', 'skills', 'custom-user-skill', 'SKILL.md')), true);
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
});

test('Web/DeepSeek/Kimi prompt exports and CLI entrypoint work end-to-end', () => {
  const sandbox = makeSandbox('mengren-kit-web-');
  try {
    const res = exportWebPromptBundle({ sourceRoot: BUNDLED_PLUGIN_SOURCE, outDir: sandbox });
    assert.equal(res.ok, true);
    assert.ok(existsSync(res.exports.universal));
    assert.ok(existsSync(res.exports.deepseek));
    assert.ok(existsSync(res.exports.kimi));

    const help = spawnSync(process.execPath, [INSTALLER_SCRIPT, '--help'], { encoding: 'utf8', windowsHide: true });
    assert.equal(help.status, 0);
    assert.ok(help.stdout.includes('全平台多软件一键安装器'));

    const bad = spawnSync(process.execPath, [INSTALLER_SCRIPT, '--target', 'unknown-ai'], { encoding: 'utf8', windowsHide: true });
    assert.notEqual(bad.status, 0);
    assert.ok(bad.stderr.includes('UNKNOWN_TARGET:unknown-ai'));
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
});
