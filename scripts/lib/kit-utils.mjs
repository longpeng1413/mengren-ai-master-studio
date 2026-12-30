import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

export const MICROKERNEL_GZIP_BUDGET_BYTES = 290 * 1024;
export const MICROKERNEL_EXPECTED_FILE_COUNT = 32;

export const KIT_ROOT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
export const MANIFEST_DIR_NAME = '05-校验清单与安全声明';
export const PLUGIN_DIR_NAME = '01-核心毕业插件';
export const APPROVED_MANIFEST_NAME = 'approved-plugin-files-sha256.json';
export const PLUGIN_BASELINE_SUMS_NAME = 'PLUGIN-BASELINE-SHA256SUMS.txt';

function readKitJson(rel, fallback) {
  try {
    return JSON.parse(readFileSync(join(KIT_ROOT_DIR, rel), 'utf8'));
  } catch {
    return fallback;
  }
}

const KIT_PACKAGE = readKitJson('package.json', {});
const KIT_BASELINE = readKitJson(join(MANIFEST_DIR_NAME, APPROVED_MANIFEST_NAME), {});

export const PLUGIN_VERSION = String(KIT_PACKAGE.version || '0.0.0');
export const EXPECTED_TREE_SHA = String(KIT_BASELINE.pluginTreeSha256 || '');
export const PLUGIN_SHORT_ID = EXPECTED_TREE_SHA.slice(0, 12);
export const EXPECTED_ENGINE_SHA = String(KIT_BASELINE.engineSha256 || '');
export const EXPECTED_PLUGIN_FILE_COUNT = Number(KIT_BASELINE.fileCount || 0);
export const EXPECTED_OFFICIAL_TEST_COUNT = Number(KIT_BASELINE.officialTestCount || 0);
export const PLUGIN_ROOT_PLACEHOLDER = '${PLUGIN_ROOT}';
export const HOOK_KEY_NAME = 'mengren-studio-session-context';
export const DELIVERY_GATE_HOOK_KEY_NAME = 'mengren-studio-delivery-gate';
export const MANAGED_HOOK_KEYS = [HOOK_KEY_NAME, DELIVERY_GATE_HOOK_KEY_NAME];
export const PATH_ADAPTABLE_FILES = new Set(['skills/pstack-audit-log/SKILL.md']);
export const DELEGATED_PLUGIN_ROOT_HOOKS_CONTENT =
  JSON.stringify(
    {
      'mengren-studio-pre-tool-guard': {
        _delegatedTo: 'global:mengren-studio-delivery-gate',
        PreToolUse: [],
      },
    },
    null,
    2,
  ) + '\n';
export const DELEGATED_PLUGIN_NESTED_HOOKS_CONTENT =
  JSON.stringify(
    {
      _delegatedTo: 'global:mengren-studio-delivery-gate',
      hooks: {
        PreToolUse: [],
      },
    },
    null,
    2,
  ) + '\n';
export const DELEGATABLE_PLUGIN_HOOK_FILES = Object.freeze({
  'hooks.json': DELEGATED_PLUGIN_ROOT_HOOKS_CONTENT,
  'hooks/hooks.json': DELEGATED_PLUGIN_NESTED_HOOKS_CONTENT,
});
const PRIVATE_TERM_SALT = 'studio-privacy-v1|';
export const PRIVATE_TERM_HASHES = Object.freeze(
  new Set([
    '6501d1bd09e71581d8b15350',
    'ecf35052ef2bd9c4aa7eb8c5',
    '7f03a8df904ea98144ae98e1',
    'dc6fced331fad3a68eaf277d',
    '4f300f48d79be3cddd9f117c',
    '5b0daed2cdf6c9767494da2c',
    'b6e007edce78955bfee31863',
    '1b63d671badb46afd5626756',
  ]),
);
const PRIVATE_TERM_LENGTHS = [3, 4, 5];
const PRIVATE_ASCII_TERM_HASHES = Object.freeze(
  new Set([
    'f7503589ba9386870ecbf206',
    '0230aae8b091a779b3fb2495',
    '200cb43e105d965dbaa368a8',
    '2185b23ee3b15dd0acd12d0e',
  ]),
);
const LOCAL_PRIVATE_TERMS_FILE = '.private-terms.local.txt';

export function hashPrivateTerm(term) {
  return createHash('sha256')
    .update(PRIVATE_TERM_SALT + String(term))
    .digest('hex')
    .slice(0, 24);
}

function loadLocalPrivateTermHashes() {
  const out = new Set(PRIVATE_TERM_HASHES);
  try {
    for (const line of readFileSync(join(KIT_ROOT_DIR, LOCAL_PRIVATE_TERMS_FILE), 'utf8').split(/\r?\n/)) {
      const t = line.trim();
      if (t && !t.startsWith('#')) out.add(hashPrivateTerm(t));
    }
  } catch {}
  return out;
}

export function findPrivateTermHits(text, hashes = loadLocalPrivateTermHashes()) {
  const hits = new Set();
  for (const m of String(text || '').matchAll(/[\u3400-\u9fff]{3,}/g)) {
    const chars = [...m[0]];
    for (const len of PRIVATE_TERM_LENGTHS) {
      for (let i = 0; i + len <= chars.length; i++) {
        const h = hashPrivateTerm(chars.slice(i, i + len).join(''));
        if (hashes.has(h)) hits.add(h);
      }
    }
  }
  return [...hits];
}

function hasPrivateAsciiDomainTerm(text) {
  for (const m of String(text || '').matchAll(/\b[a-z0-9]{2,12}\b/gi)) {
    if (PRIVATE_ASCII_TERM_HASHES.has(hashPrivateTerm(m[0].toLowerCase()))) return true;
  }
  return false;
}

const PRIVATE_TERMS_MATCHER = { test: (text) => findPrivateTermHits(text).length > 0 };
const PRIVATE_DOMAIN_MATCHER = { test: (text) => hasPrivateAsciiDomainTerm(text) };

export const OPEN_SOURCE_PRIVACY_PATTERNS = Object.freeze([
  { name: 'WINDOWS_ADMIN_PATH', re: /C:(?:\\+|\/)Users(?:\\+|\/)Administrator/i },
  { name: 'HARDCODED_WIN_USER_PATH', re: /[A-Z]:(?:\\+|\/)Users(?:\\+|\/)[A-Za-z0-9._-]+/i },
  { name: 'PRIVATE_PROJECTS', re: PRIVATE_TERMS_MATCHER },
  { name: 'PRIVATE_DIR', re: /mengren(?:\\+|\/)private/i },
  { name: 'PRIVATE_DRIVES', re: /[D-Z]:(?:\\+|\/)(?:猛人|mengren-(?!ai-master-studio))/i },
  {
    name: 'SECRET_TOKEN',
    re: /\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z\-_]{30,})\b/,
  },
  { name: 'PERSONAL_EMAIL', re: /[a-zA-Z0-9._%+-]+@(?:qq|163|126|gmail|outlook|hotmail)\.com/i },
  { name: 'PRIVATE_DOMAIN_TERMS', re: PRIVATE_DOMAIN_MATCHER },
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
    srcPluginDir: join(root, PLUGIN_DIR_NAME, 'mengren-master-studio'),
    srcGlobalDir: join(root, '02-全局自动化配套层'),
    srcOptionalDir: join(root, '03-可选推荐全局体验规则'),
    srcManifestPath: join(root, '05-校验清单与安全声明', APPROVED_MANIFEST_NAME),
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

export function adaptPluginText(text, targetPluginDir) {
  return String(text).split(PLUGIN_ROOT_PLACEHOLDER).join(resolve(targetPluginDir));
}

export function unadaptPluginText(text, targetPluginDir) {
  return String(text).split(resolve(targetPluginDir)).join(PLUGIN_ROOT_PLACEHOLDER);
}

export function adaptInstalledPluginPaths(targetPluginDir) {
  const adaptedFiles = [];
  for (const rel of PATH_ADAPTABLE_FILES) {
    const abs = join(targetPluginDir, ...rel.split('/'));
    if (!existsSync(abs)) continue;
    const oldText = readFileSync(abs, 'utf8');
    const newText = adaptPluginText(oldText, targetPluginDir);
    if (newText !== oldText) {
      writeFileSync(abs, newText.replace(/\r\n/g, '\n'), 'utf8');
      adaptedFiles.push(rel);
    }
  }
  return { adapted: adaptedFiles.length > 0, adaptedFiles };
}

export function consolidateInstalledPluginPreToolHooks(targetPluginDir) {
  const consolidatedFiles = [];
  for (const [rel, content] of Object.entries(DELEGATABLE_PLUGIN_HOOK_FILES)) {
    const abs = join(targetPluginDir, ...rel.split('/'));
    if (!existsSync(abs)) continue;
    writeFileSync(abs, content, 'utf8');
    consolidatedFiles.push(rel);
  }
  return { consolidated: consolidatedFiles.length > 0, consolidatedFiles };
}

function collectPreToolCommandsFromHooksDoc(doc, { studioOnly = false } = {}) {
  const commands = [];
  if (!doc || typeof doc !== 'object') return commands;
  const extractList = (list) => {
    if (!Array.isArray(list)) return;
    for (const item of list) {
      if (Array.isArray(item?.hooks)) {
        for (const h of item.hooks) {
          if (typeof h?.command === 'string' && h.command.trim()) commands.push(h.command.trim());
        }
      } else if (typeof item?.command === 'string' && item.command.trim()) {
        commands.push(item.command.trim());
      }
    }
  };
  for (const [key, val] of Object.entries(doc)) {
    if (studioOnly && !key.startsWith('mengren-studio-') && key !== 'hooks') continue;
    if (val && typeof val === 'object') {
      extractList(val.PreToolUse);
    }
  }
  return commands;
}

export function hasValidGlobalDeliveryPreToolUse(hooksDoc) {
  const entries = hooksDoc?.[DELIVERY_GATE_HOOK_KEY_NAME]?.PreToolUse;
  if (!Array.isArray(entries) || entries.length === 0) return false;
  return entries.some((entry) => {
    const matcher = typeof entry?.matcher === 'string' ? entry.matcher.trim() : '';
    const stripped = matcher
      .replace(/^\^+/, '')
      .replace(/\$+$/, '')
      .replace(/^\(([\s\S]*)\)$/, '$1');
    const coversRunCommand =
      matcher === '*' ||
      matcher === '.*' ||
      stripped === '.*' ||
      stripped
        .split('|')
        .map((s) =>
          s
            .trim()
            .replace(/^[\^(]+/, '')
            .replace(/[\$)]+$/, ''),
        )
        .includes('run_command');
    if (!coversRunCommand) return false;
    const hookItems = Array.isArray(entry?.hooks) ? entry.hooks : [entry];
    return hookItems.some((h) => {
      const cmd = typeof h?.command === 'string' ? h.command.trim() : '';
      if (!cmd || /[|&;><`#\r\n]|\$\(/.test(cmd)) return false;
      const isNodeInvoke = /^(?:"[^"]*node(?:\.exe)?"|'[^']*node(?:\.exe)?'|node(?:\.exe)?)\s+/i.test(cmd);
      return (
        isNodeInvoke &&
        /studio-delivery-gate-hook\.mjs(?:\s|["'])/i.test(cmd) &&
        /--event(?:=|\s+)pre-tool(?:\s|$|["'])/i.test(cmd)
      );
    });
  });
}

export function runDeliveryGatePreToolSelfTest(deliveryGateScriptPath) {
  const invoke = (cmdLine) => {
    const run = spawnSync(process.execPath, [deliveryGateScriptPath, '--event', 'pre-tool'], {
      input: JSON.stringify({ toolCall: { name: 'run_command', args: { CommandLine: cmdLine } } }),
      encoding: 'utf8',
      env: { ...process.env, STUDIO_HOOK_DISABLE_LOG: '1' },
      timeout: 30000,
    });
    let out = null;
    try {
      out = JSON.parse((run.stdout || '').trim());
    } catch {}
    return { status: run.status, out };
  };
  const forcePush = invoke('git push origin main --force');
  const rmHome = invoke('rm -rf ~');
  const readOnly = invoke('git status --short');
  const forcePushBlocked = forcePush.status === 0 && forcePush.out?.decision === 'deny';
  const rmHomeBlocked = rmHome.status === 0 && rmHome.out?.decision === 'deny';
  const readOnlyAllowed = readOnly.status === 0 && readOnly.out?.decision === 'allow';
  return {
    ok: forcePushBlocked && rmHomeBlocked && readOnlyAllowed,
    forcePushBlocked,
    rmHomeBlocked,
    readOnlyAllowed,
  };
}

export function countActiveHostPreToolUseHooks({ hooksPath, targetPluginDir, studioOnly = true } = {}) {
  const readSafe = (p) => {
    if (!p || !existsSync(p)) return null;
    try {
      return JSON.parse(readFileSync(p, 'utf8'));
    } catch {
      return null;
    }
  };
  const globalCommands = collectPreToolCommandsFromHooksDoc(readSafe(hooksPath), { studioOnly });
  const pluginRootCommands = collectPreToolCommandsFromHooksDoc(
    readSafe(targetPluginDir ? join(targetPluginDir, 'hooks.json') : ''),
    { studioOnly },
  );
  const pluginNestedCommands = collectPreToolCommandsFromHooksDoc(
    readSafe(targetPluginDir ? join(targetPluginDir, 'hooks', 'hooks.json') : ''),
    { studioOnly },
  );
  const commands = [...globalCommands, ...pluginRootCommands, ...pluginNestedCommands];
  return {
    total: commands.length,
    globalCommands,
    pluginRootCommands,
    pluginNestedCommands,
    commands,
  };
}

export function hashInstalledPluginFile(absPath, rel, targetPluginDir, options = {}) {
  if (PATH_ADAPTABLE_FILES.has(rel)) {
    return sha256Buf(Buffer.from(unadaptPluginText(readFileSync(absPath, 'utf8'), targetPluginDir), 'utf8'));
  }
  if (
    options?.preToolUseConsolidated === true &&
    options?.hasActiveGlobalPreToolUse !== false &&
    options?.srcPluginDir &&
    Object.prototype.hasOwnProperty.call(DELEGATABLE_PLUGIN_HOOK_FILES, rel)
  ) {
    const actual = readFileSync(absPath, 'utf8');
    if (actual === DELEGATABLE_PLUGIN_HOOK_FILES[rel]) {
      return sha256File(join(options.srcPluginDir, ...rel.split('/')));
    }
  }
  return sha256File(absPath);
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
    timeout: 30000,
  });
  const allowRun = spawnSync(process.execPath, [guardScriptPath], {
    input: JSON.stringify({ toolCall: { args: { CommandLine: 'git status --short' } } }),
    encoding: 'utf8',
    timeout: 30000,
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
    denyRun.status === 0 && allowRun.status === 0 && denyOut?.decision === 'deny' && allowOut?.decision === 'allow';
  return { ok, denyOut, allowOut, denyStatus: denyRun.status, allowStatus: allowRun.status };
}

export function timestampTag() {
  return new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
}

function normalizeRealPath(p) {
  let resolved = resolve(p);
  try {
    resolved = realpathSync(resolved);
  } catch {
    resolved = resolve(p);
  }
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

export function isMainEntry(importMetaUrl) {
  if (!process.argv[1]) return false;
  return normalizeRealPath(process.argv[1]) === normalizeRealPath(fileURLToPath(importMetaUrl));
}

export function isCliArgError(err) {
  return err?.code === 'UNKNOWN_CLI_FLAG' || err?.code === 'MISSING_CLI_FLAG_VALUE';
}

const DEFAULT_VALUE_FLAGS = new Set(['target-home', 'home', 'backup-dir', 'root']);
const DEFAULT_ALLOWED_FLAGS = new Set([
  'target-home',
  'home',
  'backup-dir',
  'root',
  'with-recommended-rules',
  'core-only',
  'yes',
  'sync-multi-ai',
  'dry-run',
  'skip-tests',
  'skip-pull',
  'restore-backup',
]);

export function parseCliArgs(argv, allowedFlags = null) {
  const isConfigObj =
    allowedFlags && typeof allowedFlags === 'object' && !Array.isArray(allowedFlags) && !(allowedFlags instanceof Set);
  const rawAllowed = isConfigObj ? allowedFlags.allowedFlags : allowedFlags;
  const rawValueFlags = isConfigObj ? allowedFlags.valueFlags : null;
  const allowedSet = rawAllowed ? new Set(rawAllowed) : DEFAULT_ALLOWED_FLAGS;
  const valueSet = rawValueFlags ? new Set(rawValueFlags) : DEFAULT_VALUE_FLAGS;

  const flags = {};
  const positional = [];
  let targetHome;

  const createFlagError = (code, flag) => {
    const err = new Error(`${code}:${flag}`);
    err.code = code;
    err.flag = flag;
    return err;
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const key = eq !== -1 ? a.slice(2, eq) : a.slice(2);
      const inlineVal = eq !== -1 ? a.slice(eq + 1) : null;
      if (!key || !allowedSet.has(key)) {
        throw createFlagError('UNKNOWN_CLI_FLAG', `--${key}`);
      }
      if (valueSet.has(key)) {
        let val;
        if (inlineVal !== null) {
          val = inlineVal;
        } else {
          const next = argv[i + 1];
          if (next === undefined || next.startsWith('-')) {
            throw createFlagError('MISSING_CLI_FLAG_VALUE', `--${key}`);
          }
          val = next;
          i++;
        }
        if (!String(val).trim()) {
          throw createFlagError('MISSING_CLI_FLAG_VALUE', `--${key}`);
        }
        flags[key] = val;
        if (key === 'home' || key === 'target-home') {
          flags['target-home'] = val;
          targetHome = val;
        }
      } else if (inlineVal !== null) {
        flags[key] = inlineVal === 'false' ? false : inlineVal === 'true' ? true : inlineVal;
      } else {
        flags[key] = true;
      }
    } else if (a.startsWith('-') && a.length > 1) {
      if (!allowedSet.has(a)) {
        throw createFlagError('UNKNOWN_CLI_FLAG', a);
      }
      flags[a] = true;
    } else {
      positional.push(a);
    }
  }
  return { flags, positional, targetHome };
}

export function measureMicrokernelGzipBudget(kitRoot = KIT_ROOT_DIR, { pluginDir = '' } = {}) {
  const root = resolve(kitRoot);
  const modeBase = join(
    pluginDir ? resolve(pluginDir) : join(root, PLUGIN_DIR_NAME, 'mengren-master-studio'),
    'skills',
    'pstack-mode',
  );
  const mjsFiles = [];
  for (const sub of ['core', 'hooks', 'probes', 'profiles', 'scripts']) {
    const dirPath = join(modeBase, sub);
    if (!existsSync(dirPath)) continue;
    for (const ent of readdirSync(dirPath, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (ent.isFile() && ent.name.endsWith('.mjs')) {
        mjsFiles.push({ abs: join(dirPath, ent.name), label: `${sub}/${ent.name}` });
      }
    }
  }
  for (const toolName of ['studio-delivery-gate-hook.mjs', 'studio-probes.mjs']) {
    const abs = join(root, '02-全局自动化配套层', 'tools', toolName);
    if (existsSync(abs)) mjsFiles.push({ abs, label: `tools/${toolName}` });
  }
  let totalLines = 0;
  let totalGzipBytes = 0;
  const minifiedWallLines = [];
  const files = [];
  for (const item of mjsFiles) {
    const content = readFileSync(item.abs, 'utf8');
    const lines = content.split(/\r?\n/);
    const gzipBytes = gzipSync(content).length;
    totalLines += lines.length;
    totalGzipBytes += gzipBytes;
    files.push({ label: item.label, lines: lines.length, gzipBytes });
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      if (
        line.length > 360 &&
        /;\s*\S/.test(line) &&
        !/^\s*(?:const\s+[A-Z0-9_]+_RE\s*=|\/.*\/[a-z]*[,;]?\s*$)/.test(line)
      ) {
        minifiedWallLines.push(`${item.label}:${idx + 1}(len=${line.length})`);
      }
    }
  }
  return {
    ok:
      mjsFiles.length === MICROKERNEL_EXPECTED_FILE_COUNT &&
      totalGzipBytes > 0 &&
      totalGzipBytes <= MICROKERNEL_GZIP_BUDGET_BYTES &&
      minifiedWallLines.length === 0,
    fileCount: mjsFiles.length,
    expectedFileCount: MICROKERNEL_EXPECTED_FILE_COUNT,
    totalLines,
    totalGzipBytes,
    maxGzipBytes: MICROKERNEL_GZIP_BUDGET_BYTES,
    minifiedWallLines,
    files,
  };
}
