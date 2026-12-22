import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';

export const EXPECTED_TREE_SHA =
  'c58860d78a25e8cb1836163abe573538ffa4718e13cfd7f6809f1e390400d659';
export const EXPECTED_ENGINE_SHA =
  '1f56877764e8952eb4e12363bf07802357456d9d44d27582829ea4bfba92fa4c';
export const EXPECTED_PLUGIN_FILE_COUNT = 28;
export const ORIGINAL_ADMIN_PLUGIN_DIR =
  'C:\\Users\\Administrator\\.gemini\\config\\plugins\\mengren-master-studio';
export const HOOK_KEY_NAME = 'mengren-studio-session-context';
export const DELIVERY_GATE_HOOK_KEY_NAME = 'mengren-studio-delivery-gate';
export const MANAGED_HOOK_KEYS = [HOOK_KEY_NAME, DELIVERY_GATE_HOOK_KEY_NAME];
export const PATH_ADAPTABLE_FILES = new Set([
  'hooks/hooks.json',
  'skills/pstack-audit-log/SKILL.md',
]);

export function sha256Buf(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

export function sha256File(p) {
  return sha256Buf(readFileSync(p));
}

export function walkOfficialFiles(dir, base = dir, out = {}, checkPureLf = false) {
  for (const ent of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (ent.name === '.git' || ent.name === '.audit' || ent.name === 'node_modules') continue;
    const full = join(dir, ent.name);
    if (ent.isDirectory()) {
      walkOfficialFiles(full, base, out, checkPureLf);
    } else if (ent.isFile()) {
      const rel = relative(base, full).replace(/\\/g, '/');
      const buf = readFileSync(full);
      if (checkPureLf && buf.includes(13)) {
        throw new Error(`CRLF_FOUND:${rel}`);
      }
      out[rel] = sha256Buf(buf);
    }
  }
  return out;
}

export function computeTreeSha(filesObj) {
  return sha256Buf(Buffer.from(JSON.stringify(filesObj), 'utf8'));
}

export function resolveKitPaths({ kitRoot, targetHome } = {}) {
  const root = resolve(kitRoot);
  const homeDir = resolve(targetHome || homedir());
  const geminiDir = join(homeDir, '.gemini');
  const geminiConfigDir = join(geminiDir, 'config');
  const pluginsDir = join(geminiConfigDir, 'plugins');
  const targetPluginDir = join(pluginsDir, 'mengren-master-studio');
  const rulesDir = join(geminiConfigDir, 'rules');
  const toolsDir = join(geminiConfigDir, 'tools');
  const hooksPath = join(geminiConfigDir, 'hooks.json');
  const geminiMdPath = join(geminiConfigDir, 'GEMINI.md');
  const configJsonPath = join(geminiConfigDir, 'config.json');
  const backupsBaseDir = join(geminiDir, 'antigravity', 'backups');
  const installStatePath = join(geminiDir, 'antigravity', 'studio-portable-install.json');

  return {
    kitRoot: root,
    srcPluginDir: join(root, '01-核心毕业插件-c58860d78a25', 'mengren-master-studio'),
    srcGlobalDir: join(root, '02-全局自动化配套层'),
    srcOptionalDir: join(root, '03-可选推荐全局体验规则'),
    srcManifestPath: join(root, '05-校验清单与安全声明', 'approved-plugin-files-sha256-c58860d78a25.json'),
    homeDir,
    geminiDir,
    geminiConfigDir,
    pluginsDir,
    targetPluginDir,
    rulesDir,
    toolsDir,
    hooksPath,
    geminiMdPath,
    configJsonPath,
    backupsBaseDir,
    installStatePath,
  };
}

export function loadApprovedManifest(manifestPath) {
  if (!existsSync(manifestPath)) {
    throw new Error(`APPROVED_MANIFEST_NOT_FOUND:${manifestPath}`);
  }
  const doc = JSON.parse(readFileSync(manifestPath, 'utf8'));
  if (doc.pluginTreeSha256 !== EXPECTED_TREE_SHA || doc.fileCount !== EXPECTED_PLUGIN_FILE_COUNT) {
    throw new Error(`APPROVED_MANIFEST_CORRUPT:${manifestPath}`);
  }
  return doc;
}

export function verifySourcePlugin(paths) {
  if (!existsSync(paths.srcPluginDir)) {
    throw new Error(`SOURCE_PLUGIN_DIR_NOT_FOUND:${paths.srcPluginDir}`);
  }
  const approved = loadApprovedManifest(paths.srcManifestPath);
  const actualFiles = walkOfficialFiles(paths.srcPluginDir, paths.srcPluginDir, {}, true);
  const actualCount = Object.keys(actualFiles).length;
  const actualTreeSha = computeTreeSha(actualFiles);
  if (actualCount !== EXPECTED_PLUGIN_FILE_COUNT) {
    throw new Error(`SOURCE_PLUGIN_FILE_COUNT_MISMATCH:expected=${EXPECTED_PLUGIN_FILE_COUNT},actual=${actualCount}`);
  }
  if (actualTreeSha !== EXPECTED_TREE_SHA) {
    throw new Error(`SOURCE_PLUGIN_TREE_SHA_MISMATCH:expected=${EXPECTED_TREE_SHA},actual=${actualTreeSha}`);
  }
  if (actualFiles['skills/pstack-mode/scripts/studio-engine.mjs'] !== EXPECTED_ENGINE_SHA) {
    throw new Error('SOURCE_PLUGIN_ENGINE_SHA_MISMATCH');
  }
  for (const [rel, expectedSha] of Object.entries(approved.files)) {
    if (actualFiles[rel] !== expectedSha) {
      throw new Error(`SOURCE_PLUGIN_FILE_HASH_MISMATCH:${rel}`);
    }
  }
  return {
    ok: true,
    fileCount: actualCount,
    pluginTreeSha256: actualTreeSha,
    engineSha256: actualFiles['skills/pstack-mode/scripts/studio-engine.mjs'],
    files: actualFiles,
  };
}

export function syncDirectoryExact(srcDir, dstDir) {
  mkdirSync(dstDir, { recursive: true });
  const srcEntries = new Map();
  for (const ent of readdirSync(srcDir, { withFileTypes: true })) {
    srcEntries.set(ent.name, ent);
  }
  for (const ent of readdirSync(dstDir, { withFileTypes: true })) {
    if (!srcEntries.has(ent.name)) {
      const target = join(dstDir, ent.name);
      const st = lstatSync(target);
      if (st.isSymbolicLink()) rmSync(target, { force: true });
      else rmSync(target, { recursive: true, force: true });
    }
  }
  for (const [name, ent] of srcEntries) {
    const srcPath = join(srcDir, name);
    const dstPath = join(dstDir, name);
    if (ent.isDirectory()) {
      if (existsSync(dstPath) && !lstatSync(dstPath).isDirectory()) {
        rmSync(dstPath, { force: true });
      }
      syncDirectoryExact(srcPath, dstPath);
    } else if (ent.isFile()) {
      if (existsSync(dstPath) && lstatSync(dstPath).isDirectory()) {
        rmSync(dstPath, { recursive: true, force: true });
      }
      mkdirSync(dirname(dstPath), { recursive: true });
      copyFileSync(srcPath, dstPath);
    }
  }
}

export function isSameAsOriginalAdminDir(targetPluginDir) {
  const normTarget = resolve(targetPluginDir).replace(/\//g, '\\');
  if (process.platform === 'win32') {
    return normTarget.toLowerCase() === ORIGINAL_ADMIN_PLUGIN_DIR.toLowerCase();
  }
  return false;
}

export function adaptInstalledPluginPaths(targetPluginDir) {
  if (isSameAsOriginalAdminDir(targetPluginDir)) {
    return { adapted: false, adaptedFiles: [] };
  }
  const adaptedFiles = [];
  const guardPath = join(targetPluginDir, 'hooks', 'studio-pre-tool-guard.mjs');
  const nestedHooksPath = join(targetPluginDir, 'hooks', 'hooks.json');
  if (existsSync(nestedHooksPath)) {
    const hooksObj = JSON.parse(readFileSync(nestedHooksPath, 'utf8'));
    if (Array.isArray(hooksObj?.hooks?.PreToolUse)) {
      for (const entry of hooksObj.hooks.PreToolUse) {
        if (Array.isArray(entry.hooks)) {
          for (const h of entry.hooks) {
            if (typeof h.command === 'string' && h.command.includes('studio-pre-tool-guard.mjs')) {
              h.command = `node "${guardPath}"`;
            }
          }
        }
      }
    }
    writeFileSync(nestedHooksPath, JSON.stringify(hooksObj, null, 2) + '\n', 'utf8');
    adaptedFiles.push('hooks/hooks.json');
  }

  const auditSkillPath = join(targetPluginDir, 'skills', 'pstack-audit-log', 'SKILL.md');
  if (existsSync(auditSkillPath)) {
    const logScriptPath = join(
      targetPluginDir,
      'skills',
      'pstack-audit-log',
      'scripts',
      'log-decision.mjs',
    );
    const oldText = readFileSync(auditSkillPath, 'utf8');
    const newText = oldText.replace(
      /C:\\Users\\Administrator\\\.gemini\\config\\plugins\\mengren-master-studio\\skills\\pstack-audit-log\\scripts\\log-decision\.mjs/g,
      logScriptPath,
    );
    if (newText !== oldText) {
      writeFileSync(auditSkillPath, newText.replace(/\r\n/g, '\n'), 'utf8');
      adaptedFiles.push('skills/pstack-audit-log/SKILL.md');
    }
  }
  return { adapted: adaptedFiles.length > 0, adaptedFiles };
}

export function mergeHooksJson(hooksPath, fragmentObj) {
  let existing = {};
  if (existsSync(hooksPath)) {
    const raw = readFileSync(hooksPath, 'utf8').trim();
    if (raw) {
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch (err) {
        throw new Error(`EXISTING_HOOKS_JSON_INVALID:${hooksPath}:${err.message}`);
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error(`EXISTING_HOOKS_JSON_NOT_OBJECT:${hooksPath}`);
      }
      existing = parsed;
    }
  }
  const merged = { ...existing, ...fragmentObj };
  mkdirSync(dirname(hooksPath), { recursive: true });
  writeFileSync(hooksPath, JSON.stringify(merged, null, 2) + '\n', 'utf8');
  return { mergedKeys: Object.keys(merged), preservedKeys: Object.keys(existing).filter((k) => !(k in fragmentObj)) };
}

export function stripHooksJsonKey(hooksPath, keyName = HOOK_KEY_NAME) {
  const keys = Array.isArray(keyName) ? keyName : [keyName];
  if (!existsSync(hooksPath)) return { changed: false, removedFile: false };
  const raw = readFileSync(hooksPath, 'utf8').trim();
  if (!raw) return { changed: false, removedFile: false };
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { changed: false, removedFile: false };
  }
  let changed = false;
  for (const k of keys) {
    if (k in parsed) {
      delete parsed[k];
      changed = true;
    }
  }
  if (!changed) return { changed: false, removedFile: false };
  if (Object.keys(parsed).length === 0) {
    rmSync(hooksPath, { force: true });
    return { changed: true, removedFile: true };
  }
  writeFileSync(hooksPath, JSON.stringify(parsed, null, 2) + '\n', 'utf8');
  return { changed: true, removedFile: false, remainingKeys: Object.keys(parsed) };
}

export function runGuardSelfTest(guardScriptPath) {
  const denyRun = spawnSync(process.execPath, [guardScriptPath], {
    input: JSON.stringify({ toolCall: { args: { CommandLine: 'git push origin main --force' } } }),
    encoding: 'utf8',
    timeout: 15000,
  });
  const allowRun = spawnSync(process.execPath, [guardScriptPath], {
    input: JSON.stringify({ toolCall: { args: { CommandLine: 'git status --short' } } }),
    encoding: 'utf8',
    timeout: 15000,
  });
  let denyOut = null;
  let allowOut = null;
  try {
    denyOut = JSON.parse((denyRun.stdout || '').trim());
  } catch {}
  try {
    allowOut = JSON.parse((allowRun.stdout || '').trim());
  } catch {}
  const ok =
    denyRun.status === 0 &&
    allowRun.status === 0 &&
    denyOut?.decision === 'deny' &&
    allowOut?.decision === 'allow';
  return { ok, denyOut, allowOut, denyStatus: denyRun.status, allowStatus: allowRun.status };
}

export function timestampTag() {
  return new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
}

export function parseCliArgs(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq !== -1) {
        flags[a.slice(2, eq)] = a.slice(eq + 1);
      } else {
        const key = a.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith('--') && ['target-home', 'backup-dir', 'root'].includes(key)) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(a);
    }
  }
  return { flags, positional };
}
