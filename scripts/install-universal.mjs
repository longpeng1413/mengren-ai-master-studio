import {
  copyFileSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmdirSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isCliArgError,
  isMainEntry,
  parseCliArgs as parseSharedCliArgs,
  PLUGIN_DIR_NAME,
  PLUGIN_VERSION,
} from './lib/kit-utils.mjs';

export const BLOCK_START = '<!-- MENGREN-MASTER-STUDIO:START -->';
export const BLOCK_END = '<!-- MENGREN-MASTER-STUDIO:END -->';
export const GUARD_MARKERS = [
  'studio-universal-guard.mjs',
  'studio-pre-tool-guard.mjs',
  'studio-delivery-gate-hook.mjs',
];
export const SUPPORTED_TARGETS = [
  'antigravity',
  'claude',
  'codex',
  'cursor',
  'deepseek',
  'kimi',
  'trae',
  'workbuddy',
  'copilot',
  'agents',
];

const THIS_DIR = dirname(fileURLToPath(new URL(import.meta.url)));
export const KIT_ROOT = resolve(THIS_DIR, '..');
export const BUNDLED_PLUGIN_SOURCE = join(KIT_ROOT, PLUGIN_DIR_NAME, 'mengren-master-studio');
export const BUNDLED_UNIVERSAL_GUARD = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-universal-guard.mjs');
export const BUNDLED_DELIVERY_GATE = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-delivery-gate-hook.mjs');
export const BUNDLED_PROBES = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-probes.mjs');
export const BUNDLED_RESOLVE_ROOT = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-resolve-root.mjs');

function backupHostFileOnce(hostDir, relName, absPath) {
  if (!existsSync(absPath)) return;
  const dst = join(hostDir, '.studio-pre-multi-backup', relName);
  if (existsSync(dst)) return;
  try {
    ensureDir(dirname(dst));
    copyFileSync(absPath, dst);
  } catch {}
}

function ensureDir(dirPath) {
  mkdirSync(dirPath, { recursive: true });
}

function samePhysicalPath(a, b) {
  if (!existsSync(a) || !existsSync(b)) {
    return resolve(a).toLowerCase() === resolve(b).toLowerCase();
  }
  try {
    return realpathSync(a).toLowerCase() === realpathSync(b).toLowerCase();
  } catch {
    return resolve(a).toLowerCase() === resolve(b).toLowerCase();
  }
}

function isSymlink(targetPath) {
  try {
    return lstatSync(targetPath).isSymbolicLink();
  } catch {
    return false;
  }
}

export function resolveDefaultSourceRoot(homeDir = homedir()) {
  const installedPlugin = join(resolve(homeDir), '.gemini', 'config', 'plugins', 'mengren-master-studio');
  if (existsSync(join(installedPlugin, 'plugin.json'))) {
    return installedPlugin;
  }
  return BUNDLED_PLUGIN_SOURCE;
}

export function resolveUniversalGuardScript(sourceRoot, homeDir = homedir()) {
  const globalGuard = join(resolve(homeDir), '.gemini', 'config', 'tools', 'studio-universal-guard.mjs');
  if (existsSync(globalGuard)) return globalGuard;
  if (existsSync(BUNDLED_UNIVERSAL_GUARD)) return BUNDLED_UNIVERSAL_GUARD;
  return join(sourceRoot, 'hooks', 'studio-pre-tool-guard.mjs');
}

export function resolveDeliveryGateScript(homeDir = homedir()) {
  const globalGate = join(resolve(homeDir), '.gemini', 'config', 'tools', 'studio-delivery-gate-hook.mjs');
  if (existsSync(globalGate)) return globalGate;
  return BUNDLED_DELIVERY_GATE;
}

export function resolveProbesScript(homeDir = homedir()) {
  const globalProbes = join(resolve(homeDir), '.gemini', 'config', 'tools', 'studio-probes.mjs');
  if (existsSync(globalProbes)) return globalProbes;
  return BUNDLED_PROBES;
}

export function removeEntrySafely(targetPath) {
  let stat;
  try {
    stat = lstatSync(targetPath);
  } catch {
    return false;
  }
  if (stat.isSymbolicLink()) {
    try {
      unlinkSync(targetPath);
    } catch {
      rmdirSync(targetPath);
    }
    return true;
  }
  if (stat.isDirectory()) {
    rmSync(targetPath, { recursive: true, force: true });
    return true;
  }
  unlinkSync(targetPath);
  return true;
}

function linkOrCopyDir(srcDir, dstDir, mode = 'link') {
  ensureDir(dirname(dstDir));
  if (samePhysicalPath(srcDir, dstDir)) return 'in-place';
  if (existsSync(dstDir) || isSymlink(dstDir)) removeEntrySafely(dstDir);
  if (mode === 'link') {
    try {
      const linkType = process.platform === 'win32' ? 'junction' : 'dir';
      symlinkSync(srcDir, dstDir, linkType);
      return linkType;
    } catch {
      cpSync(srcDir, dstDir, { recursive: true });
      return 'copy-fallback';
    }
  }
  cpSync(srcDir, dstDir, { recursive: true });
  return 'copy';
}

function removeDirIfEmpty(dirPath) {
  try {
    if (existsSync(dirPath) && readdirSync(dirPath).length === 0) {
      rmdirSync(dirPath);
    }
  } catch {}
}

function syncFile(srcFile, dstFile) {
  ensureDir(dirname(dstFile));
  if (samePhysicalPath(srcFile, dstFile)) return 'in-place';
  if (isSymlink(dstFile)) removeEntrySafely(dstFile);
  copyFileSync(srcFile, dstFile);
  return 'copy';
}

export function listSourceSkills(sourceRoot) {
  const skillsRoot = join(sourceRoot, 'skills');
  if (!existsSync(skillsRoot)) return [];
  return readdirSync(skillsRoot, { withFileTypes: true })
    .filter((d) => d.isDirectory() && d.name.startsWith('pstack-') && existsSync(join(skillsRoot, d.name, 'SKILL.md')))
    .map((d) => d.name)
    .sort();
}

export function listSourceAgents(sourceRoot) {
  const agentsRoot = join(sourceRoot, 'agents');
  if (!existsSync(agentsRoot)) return [];
  return readdirSync(agentsRoot, { withFileTypes: true })
    .filter((d) => d.isFile() && d.name.startsWith('pstack-') && d.name.endsWith('.md'))
    .map((d) => d.name)
    .sort();
}

function mountSkills(sourceRoot, skillsDestDir, mode) {
  const skills = listSourceSkills(sourceRoot);
  const modes = new Set();
  for (const name of skills) {
    modes.add(linkOrCopyDir(join(sourceRoot, 'skills', name), join(skillsDestDir, name), mode));
  }
  return { count: skills.length, mode: [...modes].join(',') || mode };
}

function unmountSkills(sourceRoot, skillsDestDir) {
  let removed = 0;
  for (const name of listSourceSkills(sourceRoot)) {
    if (removeEntrySafely(join(skillsDestDir, name))) removed += 1;
  }
  return removed;
}

function countMountedSkills(sourceRoot, skillsDestDir) {
  return listSourceSkills(sourceRoot).filter((n) => existsSync(join(skillsDestDir, n, 'SKILL.md'))).length;
}

export function upsertManagedBlock(existingContent, innerContent) {
  const block = `${BLOCK_START}\n${innerContent.trim()}\n${BLOCK_END}`;
  const startIdx = existingContent.indexOf(BLOCK_START);
  const endIdx = existingContent.indexOf(BLOCK_END);
  if (startIdx !== -1 && endIdx !== -1 && endIdx > startIdx) {
    const before = existingContent.slice(0, startIdx).replace(/\s+$/, '');
    const after = existingContent.slice(endIdx + BLOCK_END.length).replace(/^\s+/, '');
    const parts = [];
    if (before) parts.push(before);
    parts.push(block);
    if (after) parts.push(after);
    return parts.join('\n\n') + '\n';
  }
  const trimmed = existingContent.trim();
  return trimmed ? `${trimmed}\n\n${block}\n` : `${block}\n`;
}

export function removeManagedBlock(existingContent) {
  const startIdx = existingContent.indexOf(BLOCK_START);
  const endIdx = existingContent.indexOf(BLOCK_END);
  if (startIdx === -1 || endIdx === -1 || endIdx < startIdx) {
    return { changed: false, content: existingContent };
  }
  const before = existingContent.slice(0, startIdx).replace(/\s+$/, '');
  const after = existingContent.slice(endIdx + BLOCK_END.length).replace(/^\s+/, '');
  const parts = [];
  if (before) parts.push(before);
  if (after) parts.push(after);
  return {
    changed: true,
    content: parts.length ? parts.join('\n\n') + '\n' : '',
  };
}

function upsertManagedMarkdownFile(filePath, innerContent) {
  ensureDir(dirname(filePath));
  const existing = existsSync(filePath) ? readFileSync(filePath, 'utf8') : '';
  writeFileSync(filePath, upsertManagedBlock(existing, innerContent), 'utf8');
}

function cleanManagedMarkdownFile(filePath) {
  if (!existsSync(filePath)) return false;
  const res = removeManagedBlock(readFileSync(filePath, 'utf8'));
  if (res.changed) {
    writeFileSync(filePath, res.content, 'utf8');
    return true;
  }
  return false;
}

function buildHostRulesContent(sourceRoot, hostName) {
  const coreRules = readFileSync(join(sourceRoot, 'rules', 'AGENTS.md'), 'utf8').trim();
  const enginePath = join(sourceRoot, 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs');
  const agentsDir = join(sourceRoot, 'agents');
  const hostHints = {
    claude:
      '当前宿主为 Claude Code：终端命令使用 Bash 工具，子智能体位于 ~/.claude/agents/pstack-*.md，技能位于 ~/.claude/skills/pstack-*。',
    codex:
      '当前宿主为 OpenAI Codex：终端命令直接执行本地 shell，技能位于 ~/.codex/skills/pstack-*，各角色规范见源码 agents 目录。',
    cursor:
      '当前宿主为 Cursor：终端命令通过 Cursor Terminal 执行，技能位于 .cursor/skills/pstack-*，子智能体位于 .cursor/agents/pstack-*.md。',
    deepseek:
      '当前宿主为 DeepSeek Harness：技能已挂载至 ~/.dsh/skills/pstack-* 及默认工作区 .agents/skills，请通过本地终端调用确定性治理引擎。',
    kimi: '当前宿主为 Kimi（Kimi Desktop / Kimi CLI）：技能已挂载至 ~/.kimi/skills/pstack-* 与 ~/.kimi-work/skills/pstack-*，请通过终端执行验证与治理引擎。',
    trae: '当前宿主为 Trae CN：技能已挂载至 ~/.trae-cn/skills/pstack-*，规则位于 ~/.trae-cn/rules/mengren-master-studio.md。',
    workbuddy:
      '当前宿主为 WorkBuddy AI / CodeBuddy：技能已挂载至 ~/.workbuddy-ai/skills/pstack-*，规则位于 ~/.workbuddy-ai/rules/mengren-master-studio.md。',
    copilot:
      '当前宿主为 GitHub Copilot：全局指令位于 ~/.copilot/copilot-instructions.md，技能已挂载至 ~/.copilot/skills/pstack-*。',
  };
  const hint = hostHints[hostName] || `当前宿主为 ${hostName}。`;
  const verTag = `v${PLUGIN_VERSION}`;
  return [
    `> **猛人大师研发工坊 ${verTag}（通用插件自动同步块，请勿手改起止标记）**`,
    `> - ${hint}`,
    `> - 确定性治理引擎路径：\`${enginePath}\``,
    `> - 内置 GUI 标准探针：\`${join(sourceRoot, 'probes', 'gui-evidence.mjs')}\`（及全局 \`tools/studio-probes.mjs\`）`,
    `> - 五岗角色定义目录：\`${agentsDir}\``,
    `> - ${verTag} 信任根架构：本地护栏 + 事后快照篡改检出 + 服务端 CI 分支保护终审；支持通用内核 + 可选领域 Profile、三层指纹隔离、Quick/Release 双轨、连败早停与合法阻塞直通车（\`studio-engine.mjs report-blocker\`），严禁打补丁式特判。`,
    `> - 六位一体实名播报与异常即红灯：总管统筹 + 架构/研发/洁癖/质检四岗实名派单回报 + 确定性引擎落盘；任何报错、强杀、超时或证据异常立即判定红灯，严禁瞒报或把未验证当通过。`,
    `> - 反假绿 4.0 确定性审计与门禁 9 视觉目检红线：质检报告经 \`studio-engine.mjs audit-qa-report\` 校验真窗像素截图与零乱码文本，签发 \`schema: 5\` 视觉防伪回执并由研发总管或 QA 通过 \`read_file\` 完成门禁 9 视觉目检。`,
    '',
    coreRules,
  ].join('\n');
}

function readJsonOrEmpty(filePath) {
  if (!existsSync(filePath)) return {};
  const raw = readFileSync(filePath, 'utf8').trim();
  if (!raw) return {};
  return JSON.parse(raw);
}

function writeJsonPretty(filePath, data) {
  ensureDir(dirname(filePath));
  writeFileSync(filePath, JSON.stringify(data, null, 2) + '\n', 'utf8');
}

function buildGuardCommand(guardScript, hostName) {
  if (hostName === 'antigravity') return `node "${guardScript}"`;
  return `node "${guardScript}" --host ${hostName}`;
}

function matchesGuardMarker(cmd) {
  return typeof cmd === 'string' && GUARD_MARKERS.some((m) => cmd.includes(m));
}

function isStudioHookEntry(entry) {
  if (!entry || typeof entry !== 'object') return false;
  if (matchesGuardMarker(entry.command)) return true;
  if (Array.isArray(entry.hooks)) {
    return entry.hooks.some((h) => matchesGuardMarker(h?.command));
  }
  return false;
}

function installAntigravity({ sourceRoot, homeDir, mode }) {
  const targetDir = join(homeDir, '.gemini', 'config', 'plugins', 'mengren-master-studio');
  let linkMode = 'in-place';
  if (!samePhysicalPath(sourceRoot, targetDir)) {
    linkMode = linkOrCopyDir(sourceRoot, targetDir, mode);
  }
  return {
    target: 'antigravity',
    ok: true,
    action: 'installed',
    mode: linkMode,
    root: targetDir,
    skillsCount: listSourceSkills(sourceRoot).length,
    agentsCount: listSourceAgents(sourceRoot).length,
  };
}

function uninstallAntigravity({ sourceRoot, homeDir }) {
  const targetDir = join(homeDir, '.gemini', 'config', 'plugins', 'mengren-master-studio');
  if (samePhysicalPath(sourceRoot, targetDir)) {
    return {
      target: 'antigravity',
      ok: true,
      action: 'skipped-source-in-place',
      note: '当前源码目录即 Antigravity 插件目录，已跳过以保护唯一源码原件',
    };
  }
  const removed = removeEntrySafely(targetDir);
  return { target: 'antigravity', ok: true, action: removed ? 'uninstalled' : 'not-installed' };
}

function statusAntigravity({ sourceRoot, homeDir }) {
  const targetDir = join(homeDir, '.gemini', 'config', 'plugins', 'mengren-master-studio');
  const installed = existsSync(join(targetDir, 'plugin.json'));
  return {
    target: 'antigravity',
    detected: existsSync(join(homeDir, '.gemini')),
    installed,
    inPlace: samePhysicalPath(sourceRoot, targetDir),
    skillsMounted: installed ? listSourceSkills(targetDir).length : 0,
    agentsMounted: installed ? listSourceAgents(targetDir).length : 0,
    root: targetDir,
  };
}

function installClaude({ sourceRoot, homeDir, mode, deliveryGateScript, probesScript }) {
  const claudeDir = join(homeDir, '.claude');
  ensureDir(claudeDir);
  const mounted = mountSkills(sourceRoot, join(claudeDir, 'skills'), mode);
  const agents = listSourceAgents(sourceRoot);
  for (const file of agents) {
    syncFile(join(sourceRoot, 'agents', file), join(claudeDir, 'agents', file));
  }
  const claudeMdPath = join(claudeDir, 'CLAUDE.md');
  backupHostFileOnce(claudeDir, 'CLAUDE.md', claudeMdPath);
  upsertManagedMarkdownFile(claudeMdPath, buildHostRulesContent(sourceRoot, 'claude'));

  const srcGateScript = deliveryGateScript || resolveDeliveryGateScript(homeDir);
  const hostGateScript = join(claudeDir, 'tools', 'studio-delivery-gate-hook.mjs');
  syncFile(srcGateScript, hostGateScript);
  if (existsSync(BUNDLED_RESOLVE_ROOT)) {
    syncFile(BUNDLED_RESOLVE_ROOT, join(claudeDir, 'tools', 'studio-resolve-root.mjs'));
  }
  const srcProbesScript = probesScript || resolveProbesScript(homeDir);
  const hostProbesScript = join(claudeDir, 'tools', 'studio-probes.mjs');
  if (existsSync(srcProbesScript)) {
    syncFile(srcProbesScript, hostProbesScript);
  }

  const settingsPath = join(claudeDir, 'settings.json');
  backupHostFileOnce(claudeDir, 'settings.json', settingsPath);
  const settings = readJsonOrEmpty(settingsPath);
  if (!settings.hooks || typeof settings.hooks !== 'object') settings.hooks = {};
  const existingPre = Array.isArray(settings.hooks.PreToolUse) ? settings.hooks.PreToolUse : [];
  const filteredPre = existingPre.filter((entry) => !isStudioHookEntry(entry));
  filteredPre.push({
    matcher: 'Bash|Edit|Write|MultiEdit|NotebookEdit|Agent|Task',
    hooks: [{ type: 'command', command: `node "${hostGateScript}" --event pre-tool --host claude`, timeout: 8 }],
  });
  settings.hooks.PreToolUse = filteredPre;

  const existingPost = Array.isArray(settings.hooks.PostToolUse) ? settings.hooks.PostToolUse : [];
  const filteredPost = existingPost.filter((entry) => !isStudioHookEntry(entry));
  filteredPost.push({
    matcher: 'Bash|Edit|Write|MultiEdit|NotebookEdit|read_file|view_file|Read|Agent|Task|SendMessage',
    hooks: [{ type: 'command', command: `node "${hostGateScript}" --event post-tool --host claude`, timeout: 8 }],
  });
  settings.hooks.PostToolUse = filteredPost;

  const existingStop = Array.isArray(settings.hooks.Stop) ? settings.hooks.Stop : [];
  const filteredStop = existingStop.filter((entry) => !isStudioHookEntry(entry));
  filteredStop.push({
    hooks: [{ type: 'command', command: `node "${hostGateScript}" --event stop --host claude`, timeout: 10 }],
  });
  settings.hooks.Stop = filteredStop;

  writeJsonPretty(settingsPath, settings);

  return {
    target: 'claude',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: claudeDir,
    skillsCount: mounted.count,
    agentsCount: agents.length,
    rulesUpdated: claudeMdPath,
    hookConfigured: true,
    hookScript: hostGateScript,
    probesScript: existsSync(hostProbesScript) ? hostProbesScript : null,
  };
}

function uninstallClaude({ sourceRoot, homeDir }) {
  const claudeDir = join(homeDir, '.claude');
  if (!existsSync(claudeDir)) return { target: 'claude', ok: true, action: 'not-installed' };
  const removedSkills = unmountSkills(sourceRoot, join(claudeDir, 'skills'));
  let removedAgents = 0;
  for (const file of listSourceAgents(sourceRoot)) {
    if (removeEntrySafely(join(claudeDir, 'agents', file))) removedAgents += 1;
  }
  const rulesCleaned = cleanManagedMarkdownFile(join(claudeDir, 'CLAUDE.md'));
  const hostGateRemoved = removeEntrySafely(join(claudeDir, 'tools', 'studio-delivery-gate-hook.mjs'));
  const hostProbesRemoved = removeEntrySafely(join(claudeDir, 'tools', 'studio-probes.mjs'));
  removeEntrySafely(join(claudeDir, 'tools', 'studio-resolve-root.mjs'));
  removeDirIfEmpty(join(claudeDir, 'tools'));
  const settingsPath = join(claudeDir, 'settings.json');
  let hookCleaned = false;
  if (existsSync(settingsPath)) {
    const settings = readJsonOrEmpty(settingsPath);
    for (const ev of ['PreToolUse', 'PostToolUse', 'Stop']) {
      if (Array.isArray(settings?.hooks?.[ev])) {
        const nextList = settings.hooks[ev].filter((entry) => !isStudioHookEntry(entry));
        if (nextList.length !== settings.hooks[ev].length) {
          hookCleaned = true;
          if (nextList.length > 0) settings.hooks[ev] = nextList;
          else delete settings.hooks[ev];
        }
      }
    }
    if (hookCleaned) {
      if (settings.hooks && Object.keys(settings.hooks).length === 0) {
        delete settings.hooks;
      }
      writeJsonPretty(settingsPath, settings);
    }
  }
  return {
    target: 'claude',
    ok: true,
    action: 'uninstalled',
    removedSkills,
    removedAgents,
    rulesCleaned,
    hookCleaned,
    hostGateRemoved,
    hostProbesRemoved,
  };
}

function statusClaude({ sourceRoot, homeDir }) {
  const claudeDir = join(homeDir, '.claude');
  const skills = listSourceSkills(sourceRoot);
  const agents = listSourceAgents(sourceRoot);
  const skillsMounted = countMountedSkills(sourceRoot, join(claudeDir, 'skills'));
  const agentsMounted = agents.filter((f) => existsSync(join(claudeDir, 'agents', f))).length;
  const claudeMdPath = join(claudeDir, 'CLAUDE.md');
  const rulesInjected = existsSync(claudeMdPath) && readFileSync(claudeMdPath, 'utf8').includes(BLOCK_START);
  const settingsPath = join(claudeDir, 'settings.json');
  const settings = existsSync(settingsPath) ? readJsonOrEmpty(settingsPath) : {};
  const hasPre =
    Array.isArray(settings?.hooks?.PreToolUse) && settings.hooks.PreToolUse.some((e) => isStudioHookEntry(e));
  const hasPost =
    Array.isArray(settings?.hooks?.PostToolUse) && settings.hooks.PostToolUse.some((e) => isStudioHookEntry(e));
  const hasStop = Array.isArray(settings?.hooks?.Stop) && settings.hooks.Stop.some((e) => isStudioHookEntry(e));
  const hostGateExists = existsSync(join(claudeDir, 'tools', 'studio-delivery-gate-hook.mjs'));
  const hostProbesExists = existsSync(join(claudeDir, 'tools', 'studio-probes.mjs'));
  const hookConfigured = hasPre && hasPost && hasStop && hostGateExists;
  return {
    target: 'claude',
    detected: existsSync(claudeDir),
    installed: skillsMounted === skills.length && rulesInjected && hookConfigured,
    skillsMounted,
    agentsMounted,
    rulesInjected,
    hookConfigured,
    hostProbesExists,
    root: claudeDir,
  };
}

function installCodex({ sourceRoot, homeDir, mode }) {
  const codexDir = join(homeDir, '.codex');
  ensureDir(codexDir);
  const mounted = mountSkills(sourceRoot, join(codexDir, 'skills'), mode);
  const agentsMdPath = join(codexDir, 'AGENTS.md');
  upsertManagedMarkdownFile(agentsMdPath, buildHostRulesContent(sourceRoot, 'codex'));
  return {
    target: 'codex',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: codexDir,
    skillsCount: mounted.count,
    rulesUpdated: agentsMdPath,
  };
}

function uninstallCodex({ sourceRoot, homeDir }) {
  const codexDir = join(homeDir, '.codex');
  if (!existsSync(codexDir)) return { target: 'codex', ok: true, action: 'not-installed' };
  const removedSkills = unmountSkills(sourceRoot, join(codexDir, 'skills'));
  const rulesCleaned = cleanManagedMarkdownFile(join(codexDir, 'AGENTS.md'));
  return { target: 'codex', ok: true, action: 'uninstalled', removedSkills, rulesCleaned };
}

function statusCodex({ sourceRoot, homeDir }) {
  const codexDir = join(homeDir, '.codex');
  const total = listSourceSkills(sourceRoot).length;
  const skillsMounted = countMountedSkills(sourceRoot, join(codexDir, 'skills'));
  const agentsMdPath = join(codexDir, 'AGENTS.md');
  const rulesInjected = existsSync(agentsMdPath) && readFileSync(agentsMdPath, 'utf8').includes(BLOCK_START);
  return {
    target: 'codex',
    detected: existsSync(codexDir),
    installed: skillsMounted === total && rulesInjected,
    skillsMounted,
    rulesInjected,
    root: codexDir,
  };
}

function resolveCursorRoot(homeDir, projectDir) {
  return projectDir ? join(projectDir, '.cursor') : join(homeDir, '.cursor');
}

function buildCursorRuleMdc(sourceRoot) {
  return [
    '---',
    'description: 猛人大师研发工坊全自动总调度宪章（老板定目标、五岗大师闭环交付）',
    'alwaysApply: true',
    '---',
    '',
    buildHostRulesContent(sourceRoot, 'cursor'),
    '',
  ].join('\n');
}

function installCursor({ sourceRoot, homeDir, projectDir, mode, guardScript }) {
  const cursorDir = resolveCursorRoot(homeDir, projectDir);
  ensureDir(cursorDir);
  const mounted = mountSkills(sourceRoot, join(cursorDir, 'skills'), mode);
  const agents = listSourceAgents(sourceRoot);
  for (const file of agents) {
    syncFile(join(sourceRoot, 'agents', file), join(cursorDir, 'agents', file));
  }
  const rulePath = join(cursorDir, 'rules', 'mengren-master-studio.mdc');
  ensureDir(dirname(rulePath));
  writeFileSync(rulePath, buildCursorRuleMdc(sourceRoot), 'utf8');

  const srcGuardScript = guardScript || resolveUniversalGuardScript(sourceRoot, homeDir);
  const hostGuardScript = join(cursorDir, 'tools', 'studio-universal-guard.mjs');
  syncFile(srcGuardScript, hostGuardScript);
  if (existsSync(BUNDLED_RESOLVE_ROOT)) {
    syncFile(BUNDLED_RESOLVE_ROOT, join(cursorDir, 'tools', 'studio-resolve-root.mjs'));
  }

  const hooksPath = join(cursorDir, 'hooks.json');
  backupHostFileOnce(cursorDir, 'hooks.json', hooksPath);
  const hooksDoc = readJsonOrEmpty(hooksPath);
  if (typeof hooksDoc.version !== 'number') hooksDoc.version = 1;
  if (!hooksDoc.hooks || typeof hooksDoc.hooks !== 'object') hooksDoc.hooks = {};
  const existingShell = Array.isArray(hooksDoc.hooks.beforeShellExecution) ? hooksDoc.hooks.beforeShellExecution : [];
  const nextShell = existingShell.filter((entry) => !isStudioHookEntry(entry));
  nextShell.push({ command: buildGuardCommand(hostGuardScript, 'cursor') });
  hooksDoc.hooks.beforeShellExecution = nextShell;
  writeJsonPretty(hooksPath, hooksDoc);

  return {
    target: 'cursor',
    scope: projectDir ? 'project' : 'global',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: cursorDir,
    skillsCount: mounted.count,
    agentsCount: agents.length,
    rulesUpdated: rulePath,
    hookConfigured: true,
    hookScript: hostGuardScript,
  };
}

function uninstallCursor({ sourceRoot, homeDir, projectDir }) {
  const cursorDir = resolveCursorRoot(homeDir, projectDir);
  if (!existsSync(cursorDir)) {
    return { target: 'cursor', scope: projectDir ? 'project' : 'global', ok: true, action: 'not-installed' };
  }
  const removedSkills = unmountSkills(sourceRoot, join(cursorDir, 'skills'));
  let removedAgents = 0;
  for (const file of listSourceAgents(sourceRoot)) {
    if (removeEntrySafely(join(cursorDir, 'agents', file))) removedAgents += 1;
  }
  const rulesCleaned = removeEntrySafely(join(cursorDir, 'rules', 'mengren-master-studio.mdc'));
  const hostGuardRemoved = removeEntrySafely(join(cursorDir, 'tools', 'studio-universal-guard.mjs'));
  removeEntrySafely(join(cursorDir, 'tools', 'studio-resolve-root.mjs'));
  removeDirIfEmpty(join(cursorDir, 'tools'));
  const hooksPath = join(cursorDir, 'hooks.json');
  let hookCleaned = false;
  if (existsSync(hooksPath)) {
    const hooksDoc = readJsonOrEmpty(hooksPath);
    if (Array.isArray(hooksDoc?.hooks?.beforeShellExecution)) {
      const nextShell = hooksDoc.hooks.beforeShellExecution.filter((e) => !isStudioHookEntry(e));
      if (nextShell.length !== hooksDoc.hooks.beforeShellExecution.length) {
        hookCleaned = true;
        if (nextShell.length > 0) hooksDoc.hooks.beforeShellExecution = nextShell;
        else delete hooksDoc.hooks.beforeShellExecution;
        writeJsonPretty(hooksPath, hooksDoc);
      }
    }
  }
  return {
    target: 'cursor',
    scope: projectDir ? 'project' : 'global',
    ok: true,
    action: 'uninstalled',
    removedSkills,
    removedAgents,
    rulesCleaned,
    hookCleaned,
    hostGuardRemoved,
  };
}

function statusCursor({ sourceRoot, homeDir, projectDir }) {
  const cursorDir = resolveCursorRoot(homeDir, projectDir);
  const total = listSourceSkills(sourceRoot).length;
  const agents = listSourceAgents(sourceRoot);
  const skillsMounted = countMountedSkills(sourceRoot, join(cursorDir, 'skills'));
  const agentsMounted = agents.filter((f) => existsSync(join(cursorDir, 'agents', f))).length;
  const rulesInjected = existsSync(join(cursorDir, 'rules', 'mengren-master-studio.mdc'));
  const hooksPath = join(cursorDir, 'hooks.json');
  const hooksDoc = existsSync(hooksPath) ? readJsonOrEmpty(hooksPath) : {};
  const hasBeforeShell =
    Array.isArray(hooksDoc?.hooks?.beforeShellExecution) &&
    hooksDoc.hooks.beforeShellExecution.some((e) => isStudioHookEntry(e));
  const hostGuardExists = existsSync(join(cursorDir, 'tools', 'studio-universal-guard.mjs'));
  const hookConfigured = hasBeforeShell && hostGuardExists;
  return {
    target: 'cursor',
    scope: projectDir ? 'project' : 'global',
    detected: existsSync(cursorDir),
    installed: skillsMounted === total && rulesInjected && hookConfigured,
    skillsMounted,
    agentsMounted,
    rulesInjected,
    hookConfigured,
    root: cursorDir,
  };
}

function resolveDeepSeekDefaultWorkspace(homeDir) {
  return join(homeDir, 'Documents', 'deepseek-harness-default-workspace');
}

function installDeepSeek({ sourceRoot, homeDir, mode }) {
  const dshDir = join(homeDir, '.dsh');
  ensureDir(dshDir);
  const mounted = mountSkills(sourceRoot, join(dshDir, 'skills'), mode);
  const dshAgentsMd = join(dshDir, 'AGENTS.md');
  const rulesContent = buildHostRulesContent(sourceRoot, 'deepseek');
  upsertManagedMarkdownFile(dshAgentsMd, rulesContent);

  const defaultWs = resolveDeepSeekDefaultWorkspace(homeDir);
  let workspaceSynced = false;
  if (existsSync(defaultWs)) {
    mountSkills(sourceRoot, join(defaultWs, '.agents', 'skills'), mode);
    upsertManagedMarkdownFile(join(defaultWs, 'AGENTS.md'), rulesContent);
    workspaceSynced = true;
  }

  return {
    target: 'deepseek',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: dshDir,
    skillsCount: mounted.count,
    rulesUpdated: dshAgentsMd,
    defaultWorkspaceSynced: workspaceSynced,
  };
}

function uninstallDeepSeek({ sourceRoot, homeDir }) {
  const dshDir = join(homeDir, '.dsh');
  const defaultWs = resolveDeepSeekDefaultWorkspace(homeDir);
  if (!existsSync(dshDir) && !existsSync(defaultWs)) {
    return { target: 'deepseek', ok: true, action: 'not-installed' };
  }
  const removedSkills = unmountSkills(sourceRoot, join(dshDir, 'skills'));
  const rulesCleaned = cleanManagedMarkdownFile(join(dshDir, 'AGENTS.md'));
  let workspaceCleaned = false;
  if (existsSync(defaultWs)) {
    unmountSkills(sourceRoot, join(defaultWs, '.agents', 'skills'));
    workspaceCleaned = cleanManagedMarkdownFile(join(defaultWs, 'AGENTS.md'));
  }
  return { target: 'deepseek', ok: true, action: 'uninstalled', removedSkills, rulesCleaned, workspaceCleaned };
}

function statusDeepSeek({ sourceRoot, homeDir }) {
  const dshDir = join(homeDir, '.dsh');
  const total = listSourceSkills(sourceRoot).length;
  const skillsMounted = countMountedSkills(sourceRoot, join(dshDir, 'skills'));
  const rulesInjected =
    existsSync(join(dshDir, 'AGENTS.md')) && readFileSync(join(dshDir, 'AGENTS.md'), 'utf8').includes(BLOCK_START);
  return {
    target: 'deepseek',
    detected: existsSync(dshDir) || existsSync(resolveDeepSeekDefaultWorkspace(homeDir)),
    installed: skillsMounted === total && rulesInjected,
    skillsMounted,
    rulesInjected,
    root: dshDir,
  };
}

function installKimi({ sourceRoot, homeDir, mode }) {
  const kimiCliDir = join(homeDir, '.kimi');
  const kimiWorkDir = join(homeDir, '.kimi-work');
  ensureDir(kimiCliDir);
  const rulesContent = buildHostRulesContent(sourceRoot, 'kimi');
  const mountedCli = mountSkills(sourceRoot, join(kimiCliDir, 'skills'), mode);
  const cliRulesPath = join(kimiCliDir, 'AGENTS.md');
  upsertManagedMarkdownFile(cliRulesPath, rulesContent);

  let workSynced = false;
  if (existsSync(kimiWorkDir)) {
    mountSkills(sourceRoot, join(kimiWorkDir, 'skills'), mode);
    upsertManagedMarkdownFile(join(kimiWorkDir, 'AGENTS.md'), rulesContent);
    workSynced = true;
  }

  return {
    target: 'kimi',
    ok: true,
    action: 'installed',
    mode: mountedCli.mode,
    root: kimiCliDir,
    skillsCount: mountedCli.count,
    rulesUpdated: cliRulesPath,
    kimiWorkSynced: workSynced,
  };
}

function uninstallKimi({ sourceRoot, homeDir }) {
  const kimiCliDir = join(homeDir, '.kimi');
  const kimiWorkDir = join(homeDir, '.kimi-work');
  if (!existsSync(kimiCliDir) && !existsSync(kimiWorkDir)) {
    return { target: 'kimi', ok: true, action: 'not-installed' };
  }
  const removedCliSkills = unmountSkills(sourceRoot, join(kimiCliDir, 'skills'));
  const cliRulesCleaned = cleanManagedMarkdownFile(join(kimiCliDir, 'AGENTS.md'));
  let removedWorkSkills = 0;
  let workRulesCleaned = false;
  if (existsSync(kimiWorkDir)) {
    removedWorkSkills = unmountSkills(sourceRoot, join(kimiWorkDir, 'skills'));
    workRulesCleaned = cleanManagedMarkdownFile(join(kimiWorkDir, 'AGENTS.md'));
  }
  return {
    target: 'kimi',
    ok: true,
    action: 'uninstalled',
    removedSkills: removedCliSkills + removedWorkSkills,
    rulesCleaned: cliRulesCleaned || workRulesCleaned,
  };
}

function statusKimi({ sourceRoot, homeDir }) {
  const kimiCliDir = join(homeDir, '.kimi');
  const kimiWorkDir = join(homeDir, '.kimi-work');
  const total = listSourceSkills(sourceRoot).length;
  const skillsMounted = countMountedSkills(sourceRoot, join(kimiCliDir, 'skills'));
  const rulesInjected =
    existsSync(join(kimiCliDir, 'AGENTS.md')) &&
    readFileSync(join(kimiCliDir, 'AGENTS.md'), 'utf8').includes(BLOCK_START);
  return {
    target: 'kimi',
    detected: existsSync(kimiCliDir) || existsSync(kimiWorkDir),
    installed: skillsMounted === total && rulesInjected,
    skillsMounted,
    rulesInjected,
    kimiWorkMounted: existsSync(kimiWorkDir) ? countMountedSkills(sourceRoot, join(kimiWorkDir, 'skills')) : 0,
    root: kimiCliDir,
  };
}

function resolveTraeRoot(homeDir, projectDir) {
  if (projectDir) return join(projectDir, '.trae');
  const cn = join(homeDir, '.trae-cn');
  return existsSync(cn) ? cn : join(homeDir, '.trae');
}

function installTrae({ sourceRoot, homeDir, projectDir, mode }) {
  const traeDir = resolveTraeRoot(homeDir, projectDir);
  ensureDir(traeDir);
  const mounted = mountSkills(sourceRoot, join(traeDir, 'skills'), mode);
  const rulePath = join(traeDir, 'rules', 'mengren-master-studio.md');
  ensureDir(dirname(rulePath));
  writeFileSync(rulePath, buildHostRulesContent(sourceRoot, 'trae') + '\n', 'utf8');
  return {
    target: 'trae',
    scope: projectDir ? 'project' : 'global',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: traeDir,
    skillsCount: mounted.count,
    rulesUpdated: rulePath,
  };
}

function uninstallTrae({ sourceRoot, homeDir, projectDir }) {
  const traeDir = resolveTraeRoot(homeDir, projectDir);
  if (!existsSync(traeDir)) return { target: 'trae', ok: true, action: 'not-installed' };
  const removedSkills = unmountSkills(sourceRoot, join(traeDir, 'skills'));
  const rulesCleaned = removeEntrySafely(join(traeDir, 'rules', 'mengren-master-studio.md'));
  return { target: 'trae', ok: true, action: 'uninstalled', removedSkills, rulesCleaned };
}

function statusTrae({ sourceRoot, homeDir, projectDir }) {
  const traeDir = resolveTraeRoot(homeDir, projectDir);
  const total = listSourceSkills(sourceRoot).length;
  const skillsMounted = countMountedSkills(sourceRoot, join(traeDir, 'skills'));
  const rulesInjected = existsSync(join(traeDir, 'rules', 'mengren-master-studio.md'));
  return {
    target: 'trae',
    scope: projectDir ? 'project' : 'global',
    detected:
      existsSync(join(homeDir, '.trae-cn')) ||
      existsSync(join(homeDir, '.trae')) ||
      Boolean(projectDir && existsSync(join(projectDir, '.trae'))),
    installed: skillsMounted === total && rulesInjected,
    skillsMounted,
    rulesInjected,
    root: traeDir,
  };
}

function installWorkBuddy({ sourceRoot, homeDir, mode }) {
  const wbDir = join(homeDir, '.workbuddy-ai');
  ensureDir(wbDir);
  const mounted = mountSkills(sourceRoot, join(wbDir, 'skills'), mode);
  const rulePath = join(wbDir, 'rules', 'mengren-master-studio.md');
  ensureDir(dirname(rulePath));
  writeFileSync(rulePath, buildHostRulesContent(sourceRoot, 'workbuddy') + '\n', 'utf8');
  return {
    target: 'workbuddy',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: wbDir,
    skillsCount: mounted.count,
    rulesUpdated: rulePath,
  };
}

function uninstallWorkBuddy({ sourceRoot, homeDir }) {
  const wbDir = join(homeDir, '.workbuddy-ai');
  if (!existsSync(wbDir)) return { target: 'workbuddy', ok: true, action: 'not-installed' };
  const removedSkills = unmountSkills(sourceRoot, join(wbDir, 'skills'));
  const rulesCleaned = removeEntrySafely(join(wbDir, 'rules', 'mengren-master-studio.md'));
  return { target: 'workbuddy', ok: true, action: 'uninstalled', removedSkills, rulesCleaned };
}

function statusWorkBuddy({ sourceRoot, homeDir }) {
  const wbDir = join(homeDir, '.workbuddy-ai');
  const total = listSourceSkills(sourceRoot).length;
  const skillsMounted = countMountedSkills(sourceRoot, join(wbDir, 'skills'));
  const rulesInjected = existsSync(join(wbDir, 'rules', 'mengren-master-studio.md'));
  return {
    target: 'workbuddy',
    detected: existsSync(wbDir),
    installed: skillsMounted === total && rulesInjected,
    skillsMounted,
    rulesInjected,
    root: wbDir,
  };
}

function installCopilot({ sourceRoot, homeDir, projectDir, mode }) {
  const copilotDir = join(homeDir, '.copilot');
  ensureDir(copilotDir);
  const mounted = mountSkills(sourceRoot, join(copilotDir, 'skills'), mode);
  const instrPath = projectDir
    ? join(projectDir, '.github', 'copilot-instructions.md')
    : join(copilotDir, 'copilot-instructions.md');
  upsertManagedMarkdownFile(instrPath, buildHostRulesContent(sourceRoot, 'copilot'));
  return {
    target: 'copilot',
    scope: projectDir ? 'project' : 'global',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: copilotDir,
    skillsCount: mounted.count,
    rulesUpdated: instrPath,
  };
}

function uninstallCopilot({ sourceRoot, homeDir, projectDir }) {
  const copilotDir = join(homeDir, '.copilot');
  const instrPath = projectDir
    ? join(projectDir, '.github', 'copilot-instructions.md')
    : join(copilotDir, 'copilot-instructions.md');
  if (!existsSync(copilotDir) && !existsSync(instrPath)) {
    return { target: 'copilot', ok: true, action: 'not-installed' };
  }
  const removedSkills = projectDir ? 0 : unmountSkills(sourceRoot, join(copilotDir, 'skills'));
  const rulesCleaned = cleanManagedMarkdownFile(instrPath);
  return { target: 'copilot', ok: true, action: 'uninstalled', removedSkills, rulesCleaned };
}

function statusCopilot({ sourceRoot, homeDir, projectDir }) {
  const copilotDir = join(homeDir, '.copilot');
  const total = listSourceSkills(sourceRoot).length;
  const skillsMounted = countMountedSkills(sourceRoot, join(copilotDir, 'skills'));
  const instrPath = projectDir
    ? join(projectDir, '.github', 'copilot-instructions.md')
    : join(copilotDir, 'copilot-instructions.md');
  const rulesInjected = existsSync(instrPath) && readFileSync(instrPath, 'utf8').includes(BLOCK_START);
  return {
    target: 'copilot',
    scope: projectDir ? 'project' : 'global',
    detected: existsSync(copilotDir),
    installed: skillsMounted === total && rulesInjected,
    skillsMounted,
    rulesInjected,
    root: copilotDir,
  };
}

function resolveAgentsStandardRoot(homeDir, projectDir) {
  return projectDir ? join(projectDir, '.agents') : join(homeDir, '.agents');
}

function installAgentsStandard({ sourceRoot, homeDir, projectDir, mode }) {
  const agentsRoot = resolveAgentsStandardRoot(homeDir, projectDir);
  ensureDir(agentsRoot);
  const mounted = mountSkills(sourceRoot, join(agentsRoot, 'skills'), mode);
  let projectAgentsMd = null;
  if (projectDir) {
    projectAgentsMd = join(projectDir, 'AGENTS.md');
    upsertManagedMarkdownFile(projectAgentsMd, buildHostRulesContent(sourceRoot, 'agents'));
  }
  return {
    target: 'agents',
    scope: projectDir ? 'project' : 'global',
    ok: true,
    action: 'installed',
    mode: mounted.mode,
    root: agentsRoot,
    skillsCount: mounted.count,
    rulesUpdated: projectAgentsMd,
  };
}

function uninstallAgentsStandard({ sourceRoot, homeDir, projectDir }) {
  const agentsRoot = resolveAgentsStandardRoot(homeDir, projectDir);
  if (!existsSync(agentsRoot)) {
    return { target: 'agents', scope: projectDir ? 'project' : 'global', ok: true, action: 'not-installed' };
  }
  const removedSkills = unmountSkills(sourceRoot, join(agentsRoot, 'skills'));
  const rulesCleaned = projectDir ? cleanManagedMarkdownFile(join(projectDir, 'AGENTS.md')) : false;
  return {
    target: 'agents',
    scope: projectDir ? 'project' : 'global',
    ok: true,
    action: 'uninstalled',
    removedSkills,
    rulesCleaned,
  };
}

function statusAgentsStandard({ sourceRoot, homeDir, projectDir }) {
  const agentsRoot = resolveAgentsStandardRoot(homeDir, projectDir);
  const total = listSourceSkills(sourceRoot).length;
  const skillsMounted = countMountedSkills(sourceRoot, join(agentsRoot, 'skills'));
  return {
    target: 'agents',
    scope: projectDir ? 'project' : 'global',
    detected: existsSync(agentsRoot),
    installed: skillsMounted === total,
    skillsMounted,
    root: agentsRoot,
  };
}

function stripFrontmatter(md) {
  return md.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n*/, '').trim();
}

function buildWebPromptMarkdown({ coreRules, agents, skillSections, title, introLines, version = PLUGIN_VERSION }) {
  return [
    `# ${title}`,
    '',
    ...introLines.map((l) => `> ${l}`),
    '',
    '---',
    '',
    coreRules,
    '',
    '---',
    '',
    `## 六位一体实名播报、v${version} 信任根架构与异常即红灯铁律`,
    '',
    '- 每次跨岗执行须实名标注「总管统筹 / 架构·研发·洁癖·质检专家回报 / 确定性引擎落盘」。',
    `- 遵循 v${version} 信任根架构（本地护栏 + 事后快照篡改检出 + 服务端 CI 分支保护终审）与 Quick/Release 双轨制：通用内核零垂类词、按项目能力自适应、三层指纹隔离、连败早停与合法阻塞直通车（\`studio-engine.mjs report-blocker\`），严禁打补丁式修复。`,
    '- 任何报错、强杀、超时、探针失败或校验缺失立即判定红灯，严禁瞒报或把未验证当通过。',
    '- 质检报告优先接入内置 `studio-probes`，并强制附带反假绿自证四栏（探针活性 + 最差 Top 3 极值 + 前置命中率 + GUI 真窗像素截图/零乱码文本审计），经 `studio-engine.mjs audit-qa-report` / `audit-verify-skill` 机械拦截假绿并签发 `schema: 5` 视觉防伪回执；总管转报 PASS 前须完成门禁 9 `read_file` 视觉目检与二次独立核验，放水事故一律双单连坐硬化。',
    '',
    '## 五岗专家视角（按需在单会话中切换扮演）',
    '',
    ...agents.flatMap((section) => [section, '']),
    '---',
    '',
    '## 核心作战剧本与汇报规范',
    '',
    ...skillSections.flatMap((section) => [section, '']),
  ].join('\n');
}

export function exportWebPromptBundle({ sourceRoot = BUNDLED_PLUGIN_SOURCE, outPath, outDir, version } = {}) {
  const pkgMeta = readJsonOrEmpty(join(sourceRoot, 'plugin.json'));
  const resolvedVersion = String(version || pkgMeta.version || PLUGIN_VERSION);
  const coreRules = readFileSync(join(sourceRoot, 'rules', 'AGENTS.md'), 'utf8').trim();
  const agents = listSourceAgents(sourceRoot).map((file) =>
    stripFrontmatter(readFileSync(join(sourceRoot, 'agents', file), 'utf8')),
  );
  const keySkills = ['pstack-mode', 'pstack-clarify', 'pstack-boss-brief', 'pstack-correct', 'pstack-handoff'];
  const skillSections = keySkills
    .filter((name) => existsSync(join(sourceRoot, 'skills', name, 'SKILL.md')))
    .map((name) => stripFrontmatter(readFileSync(join(sourceRoot, 'skills', name, 'SKILL.md'), 'utf8')));

  const baseDir = outDir || (outPath ? dirname(outPath) : join(KIT_ROOT, 'exports'));
  ensureDir(baseDir);

  const universalPath = outPath || join(baseDir, 'mengren-master-studio-web-prompt.md');
  const deepseekPath = join(baseDir, 'deepseek-master-studio.md');
  const kimiPath = join(baseDir, 'kimi-master-studio.md');

  const universalContent = buildWebPromptMarkdown({
    coreRules,
    agents,
    skillSections,
    version: resolvedVersion,
    title: `${pkgMeta.displayName || '猛人大师研发工坊'} · 通用网页/桌面版系统指令`,
    introLines: [
      '适用平台：ChatGPT（Projects / Custom GPT）、Claude.ai（Projects）、DeepSeek、Kimi、豆包等网页版或桌面聊天 AI。',
      '使用方式：把本文件全文粘贴进「项目指令 / System Prompt」即可生效；由唯一插件源码自动生成，更新源码后重新导出即同步。',
      '执行约定：若当前环境不能直接操作本地终端，先给出精简设计、代码改动与可复制验证命令，由老板执行后贴回结果闭环验收。',
    ],
  });

  const deepseekContent = buildWebPromptMarkdown({
    coreRules,
    agents,
    skillSections: skillSections.slice(0, 4),
    version: resolvedVersion,
    title: '猛人大师研发工坊 · DeepSeek 专属系统指令',
    introLines: [
      '适用平台：DeepSeek 网页版 / DeepSeek App / DeepSeek Harness 对话预设。',
      '使用方式：新建对话或预设时直接粘贴全文；推理过程先直击根因、拒绝反复堆创可贴，交付坚持三行大白话简报。',
    ],
  });

  const kimiContent = buildWebPromptMarkdown({
    coreRules,
    agents,
    skillSections,
    version: resolvedVersion,
    title: '猛人大师研发工坊 · Kimi 专属系统指令',
    introLines: [
      '适用平台：Kimi 网页版 / Kimi Desktop（Kimi Work）/ Kimi+ 自定义助手。',
      '使用方式：配置为 Kimi+ 提示词或工作台项目开场指令；先盘清全仓与状态机再动手改码。',
    ],
  });

  writeFileSync(universalPath, universalContent, 'utf8');
  writeFileSync(deepseekPath, deepseekContent, 'utf8');
  writeFileSync(kimiPath, kimiContent, 'utf8');

  return {
    ok: true,
    action: 'exported-web',
    outPath: universalPath,
    exports: { universal: universalPath, deepseek: deepseekPath, kimi: kimiPath },
    bytes: Buffer.byteLength(universalContent, 'utf8'),
    agentsIncluded: agents.length,
    skillsIncluded: skillSections.length,
  };
}

export function detectInstalledTargets({ homeDir = homedir(), projectDir = '' } = {}) {
  const detected = [];
  if (existsSync(join(homeDir, '.gemini'))) detected.push('antigravity');
  if (existsSync(join(homeDir, '.claude'))) detected.push('claude');
  if (existsSync(join(homeDir, '.codex'))) detected.push('codex');
  if (existsSync(join(homeDir, '.cursor')) || (projectDir && existsSync(join(projectDir, '.cursor')))) {
    detected.push('cursor');
  }
  if (existsSync(join(homeDir, '.dsh')) || existsSync(resolveDeepSeekDefaultWorkspace(homeDir))) {
    detected.push('deepseek');
  }
  if (existsSync(join(homeDir, '.kimi')) || existsSync(join(homeDir, '.kimi-work'))) {
    detected.push('kimi');
  }
  if (existsSync(join(homeDir, '.trae-cn')) || existsSync(join(homeDir, '.trae'))) {
    detected.push('trae');
  }
  if (existsSync(join(homeDir, '.workbuddy-ai'))) {
    detected.push('workbuddy');
  }
  if (existsSync(join(homeDir, '.copilot'))) {
    detected.push('copilot');
  }
  detected.push('agents');
  return [...new Set(detected)];
}

export function resolveTargets(targetSpec, { homeDir = homedir(), projectDir = '' } = {}) {
  const raw = String(targetSpec || 'auto')
    .trim()
    .toLowerCase();
  if (raw === 'auto') {
    const detected = detectInstalledTargets({ homeDir, projectDir });
    if (projectDir && !detected.includes('cursor')) detected.push('cursor');
    return detected.length ? detected : ['antigravity', 'agents'];
  }
  if (raw === 'all') return [...SUPPORTED_TARGETS];
  const parsed = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  for (const t of parsed) {
    if (!SUPPORTED_TARGETS.includes(t)) {
      throw new Error(`UNKNOWN_TARGET:${t} (supported: auto, all, ${SUPPORTED_TARGETS.join(', ')})`);
    }
  }
  return [...new Set(parsed)];
}

const TARGET_ADAPTERS = {
  antigravity: { install: installAntigravity, uninstall: uninstallAntigravity, status: statusAntigravity },
  claude: { install: installClaude, uninstall: uninstallClaude, status: statusClaude },
  codex: { install: installCodex, uninstall: uninstallCodex, status: statusCodex },
  cursor: { install: installCursor, uninstall: uninstallCursor, status: statusCursor },
  deepseek: { install: installDeepSeek, uninstall: uninstallDeepSeek, status: statusDeepSeek },
  kimi: { install: installKimi, uninstall: uninstallKimi, status: statusKimi },
  trae: { install: installTrae, uninstall: uninstallTrae, status: statusTrae },
  workbuddy: { install: installWorkBuddy, uninstall: uninstallWorkBuddy, status: statusWorkBuddy },
  copilot: { install: installCopilot, uninstall: uninstallCopilot, status: statusCopilot },
  agents: { install: installAgentsStandard, uninstall: uninstallAgentsStandard, status: statusAgentsStandard },
};

export function runUniversalInstaller({
  action = 'install',
  target = 'auto',
  mode = 'link',
  sourceRoot,
  homeDir = homedir(),
  projectDir = '',
  outPath = '',
  outDir = '',
} = {}) {
  const resolvedHome = resolve(homeDir);
  const defaultSourceRoot =
    action === 'export-web' && existsSync(join(BUNDLED_PLUGIN_SOURCE, 'plugin.json'))
      ? BUNDLED_PLUGIN_SOURCE
      : resolveDefaultSourceRoot(resolvedHome);
  const resolvedSource = resolve(sourceRoot || defaultSourceRoot);
  const resolvedProject = projectDir ? resolve(projectDir) : '';
  const guardScript = resolveUniversalGuardScript(resolvedSource, resolvedHome);
  const deliveryGateScript = resolveDeliveryGateScript(resolvedHome);
  const probesScript = resolveProbesScript(resolvedHome);

  if (action === 'export-web') {
    return exportWebPromptBundle({
      sourceRoot: resolvedSource,
      outPath: outPath || undefined,
      outDir: outDir || undefined,
    });
  }

  const targets =
    action === 'status' && String(target || 'auto').toLowerCase() === 'auto'
      ? [...SUPPORTED_TARGETS]
      : resolveTargets(target, { homeDir: resolvedHome, projectDir: resolvedProject });

  const results = targets.map((t) => {
    const adapter = TARGET_ADAPTERS[t];
    if (!adapter || !adapter[action]) {
      throw new Error(`UNSUPPORTED_ACTION:${action} for target ${t}`);
    }
    return adapter[action]({
      sourceRoot: resolvedSource,
      homeDir: resolvedHome,
      projectDir: resolvedProject,
      mode,
      guardScript,
      deliveryGateScript,
      probesScript,
    });
  });

  const payload = {
    ok: results.every((r) => r.ok !== false),
    action,
    sourceRoot: resolvedSource,
    guardScript,
    homeDir: resolvedHome,
    projectDir: resolvedProject || null,
    targets,
    results,
  };

  if (action === 'install' && !resolvedProject && !outPath && !outDir && resolvedHome === resolve(homedir())) {
    payload.webExports = exportWebPromptBundle({ sourceRoot: resolvedSource }).exports;
  }

  return payload;
}

const UNIVERSAL_ALLOWED_FLAGS = [
  'action',
  'target',
  'mode',
  'source',
  'home',
  'target-home',
  'project',
  'out',
  'out-dir',
  'help',
  '-h',
];
const UNIVERSAL_VALUE_FLAGS = [
  'action',
  'target',
  'mode',
  'source',
  'home',
  'target-home',
  'project',
  'out',
  'out-dir',
];

function parseCliArgs(argv) {
  const { flags, targetHome } = parseSharedCliArgs(argv, {
    allowedFlags: UNIVERSAL_ALLOWED_FLAGS,
    valueFlags: UNIVERSAL_VALUE_FLAGS,
  });
  return {
    action: flags.action || 'install',
    target: flags.target || 'auto',
    mode: flags.mode || 'link',
    sourceRoot: flags.source || '',
    homeDir: targetHome || flags['target-home'] || homedir(),
    projectDir: flags.project || '',
    outPath: flags.out || '',
    outDir: flags['out-dir'] || '',
    help: Boolean(flags.help || flags['-h']),
  };
}

if (isMainEntry(import.meta.url)) {
  try {
    const opts = parseCliArgs(process.argv.slice(2));
    if (opts.help) {
      console.log(
        [
          `猛人大师研发工坊 · 全平台多软件一键安装器 (v${PLUGIN_VERSION})`,
          '用法: node scripts/install-universal.mjs [选项]',
          '  --action  install | status | uninstall | export-web (默认: install)',
          `  --target  auto | all | ${SUPPORTED_TARGETS.join(',')} (默认: auto 自动识别本机已装软件)`,
          '  --mode    link | copy (默认: link，Windows 下使用 Directory Junction 共享唯一源码)',
          '  --home <用户主目录>   指定隔离主目录（与 --target-home 等价）',
          '  --project <项目路径>  为指定项目同步 .cursor / .trae / .agents / .github 规则及技能',
          '  --out-dir <导出目录>  export-web 模式下输出通用/DeepSeek/Kimi 专属提示词目录',
        ].join('\n'),
      );
      process.exit(0);
    }
    const output = runUniversalInstaller(opts);
    console.log(JSON.stringify(output, null, 2));
    if (!output.ok) process.exit(1);
  } catch (err) {
    const code = isCliArgError(err) ? err.code : undefined;
    console.error(
      JSON.stringify(
        { ok: false, ...(code ? { code } : {}), error: err instanceof Error ? err.message : String(err) },
        null,
        2,
      ),
    );
    process.exit(isCliArgError(err) ? 2 : 1);
  }
}
